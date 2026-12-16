"""
Python capability extraction (stdlib ast).

PyFileExtractor walks one module's syntax tree and produces the same
normalized events as the JavaScript extractor (see
capability_rules.py), with alias tracking for

    import subprocess as sp            sp.run(...)      -> subprocess.run
    from os import system as run       run(...)         -> os.system
    from os import environ             environ["X"]     -> os.environ
    __import__("os").system(...)       getattr(os, "system")(...)

Every event records whether it happens at module level (outside any
function), which is when Python runs it: at import time. Class bodies
count as module level.

Decode-then-execute is tracked per scope: a name assigned from a
decoder (base64, zlib, lzma, bz2, codecs, bytes.fromhex, ...) in a
function or at module level is tainted, and a tainted name or a
decoder call reaching exec/eval/compile/marshal/subprocess is
reported. Assignments are processed in source order.

Every string literal also gets a text context (text_contexts()):
"documentation" for docstrings, bare string statements and values
assigned to doc-named targets (__doc__, _shared_docs, ...), "message"
for warning, log and exception messages, None for everything else
(code). Documentation and messages are never executed, so they are not
checked for high-entropy obfuscation and their URLs are scored as
references. A file that passes __doc__ or a doc-named value to
exec/eval/compile or a decoder gets no text contexts at all.

extract_python(snapshot) builds the PackageCapabilityProfile of a
(merged) Python snapshot: source files, native binaries, bytecode,
archive anomalies, install-time and import-time vectors.
"""

import ast
import logging
import posixpath
import re

from ml_engines.behavioral import capability_rules as rules
from ml_engines.behavioral import fallback_scanner
from ml_engines.behavioral.capability_extractor import (
    MAX_HITS_PER_RULE_PER_FILE,
    anomaly_hits,
    hits_from_events,
    new_stats,
    skip,
)
from ml_engines.behavioral.js_parser import MAX_FILE_BYTES, MAX_PACKAGE_PARSE_BYTES
from ml_engines.behavioral.models import CapabilityHit, FileMetrics, PackageCapabilityProfile, snippet_at
from ml_engines.behavioral.obfuscation import analyze_file
from ml_engines.behavioral.python import py_capability_rules as py_rules
from ml_engines.behavioral.python import py_install_vectors, py_obfuscation
from ml_engines.behavioral.python.py_parser import parse_python


logger = logging.getLogger("supplyguard.behavioral")

NATIVE_EXTENSIONS = (".so", ".pyd", ".dll", ".dylib", ".exe")

DOC_TARGET = re.compile(r"doc", re.I)

MESSAGE_METHODS = ("warn", "warning", "info", "debug", "error", "exception", "critical", "log", "fatal")

MESSAGE_CLASS = re.compile(r"(?:Error|Warning|Exception)$")

# Calls that would turn documentation text back into code.
DOC_SINKS = ("exec", "eval", "compile")

DOC_DECODER_SUFFIXES = ("loads", "decode", "decompress", "b64decode", "fromhex", "unhexlify")


def target_name(node) -> str | None:

    if isinstance(node, ast.Name):
        return node.id

    if isinstance(node, ast.Attribute):
        return node.attr

    if isinstance(node, ast.Subscript):
        return target_name(node.value)

    return None


def callee_name(node) -> str | None:

    if isinstance(node, ast.Name):
        return node.id

    if isinstance(node, ast.Attribute):
        return node.attr

    return None


def string_constants(node):

    for child in ast.walk(node):
        if isinstance(child, ast.Constant) and isinstance(child.value, str):
            yield child


def text_contexts(tree) -> dict:
    """
    {id(Constant node): "documentation" | "message"} for the string
    literals of one module that are documentation or message text.
    """

    contexts = {}
    doc_names = {"__doc__"}

    for node in ast.walk(tree):

        if isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
            # Docstrings and other bare string statements.
            contexts[id(node.value)] = "documentation"

        elif isinstance(node, (ast.Assign, ast.AnnAssign, ast.AugAssign)) and node.value is not None:
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            names = [name for name in map(target_name, targets) if name and DOC_TARGET.search(name)]

            if names:
                doc_names.update(names)

                for constant in string_constants(node.value):
                    contexts[id(constant)] = "documentation"

    for node in ast.walk(tree):

        if not isinstance(node, ast.Call):
            continue

        name = callee_name(node.func)

        if name in DOC_SINKS or (name or "").endswith(DOC_DECODER_SUFFIXES):
            for argument in node.args + [keyword.value for keyword in node.keywords]:
                for child in ast.walk(argument):
                    if target_name(child) in doc_names:
                        # The file executes or decodes its documentation:
                        # treat all of its text as code.
                        return {}

        is_message = (
            (isinstance(node.func, ast.Attribute) and node.func.attr in MESSAGE_METHODS)
            or name == "warn"
            or bool(name and MESSAGE_CLASS.search(name))
        )

        if is_message:
            for argument in node.args:
                for constant in string_constants(argument):
                    contexts.setdefault(id(constant), "message")

    return contexts


class PyFileExtractor(ast.NodeVisitor):

    def __init__(self, path: str, lines: list, contexts: dict | None = None):

        self.path = path
        self.lines = lines
        self.contexts = contexts or {}
        self.aliases = {}
        self.events = []
        self.literals = []
        self.flow = {"obf.char_code_chain": [], "obf.decode_then_execute": [], "obf.string_assembly_import": []}
        self.flow_hits = []
        self.function_depth = 0
        self.scopes = [{}]
        self.imported = {}
        # Names assigned from home-directory / system paths (file-wide).
        self.sensitive_names = set()

    # --------------------------------------------------------
    # HELPERS
    # --------------------------------------------------------

    def position(self, node) -> tuple:
        return getattr(node, "lineno", None), (getattr(node, "col_offset", -1) + 1) or None

    def event(self, event_type, node, **values):

        line, column = self.position(node)
        self.events.append({
            "type": event_type, "line": line, "column": column,
            "module_level": self.function_depth == 0, **values,
        })

    def flow_hit(self, rule_id, node, api, data):

        line, column = self.position(node)
        self.flow[rule_id].append(line)
        rule = rules.rule(rule_id)
        self.flow_hits.append(CapabilityHit(
            rule_id=rule_id, category=rule.category, api=api, file=self.path, line=line, column=column,
            snippet=snippet_at(self.lines, line), source="ast", confidence=0.85,
            data={**data, "module_level": self.function_depth == 0},
        ))

    def qualify(self, node, depth: int = 0) -> str | None:

        if node is None or depth > 12:
            return None

        if isinstance(node, ast.Name):
            return self.aliases.get(node.id, node.id)

        if isinstance(node, ast.Attribute):
            value = self.qualify(node.value, depth + 1)
            return f"{value}.{node.attr}" if value else None

        if isinstance(node, ast.Call):

            callee = self.qualify(node.func, depth + 1)

            if callee in py_rules.IMPORTERS and node.args:
                literal = self.literal_or_assembled(node.args[0])
                return literal

            if callee == "getattr" and len(node.args) >= 2:
                target = self.qualify(node.args[0], depth + 1)
                attribute = self.literal_or_assembled(node.args[1])
                return f"{target}.{attribute}" if target and attribute else None

            # Path methods (joinpath, resolve, with_name, ...) return
            # paths, so Path.home().joinpath("x").unlink() resolves.
            if callee in py_rules.PATH_CONSTRUCTORS or (callee or "").startswith("pathlib.Path()."):
                return "pathlib.Path()"

            return None

        return None

    def literal_or_assembled(self, node) -> str | None:

        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            return node.value

        return py_obfuscation.assembled_string(node)

    def arg_info(self, node) -> dict:

        info = {"kind": "other", "value": None, "qualified": None, "sensitive_path": False,
                "contains_decode": self.contains_decode(node), "mode": None}

        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            info.update(kind="string", value=node.value)
        elif isinstance(node, ast.Constant) and isinstance(node.value, bytes):
            info.update(kind="bytes", value=node.value[:4000].decode("latin-1"))
        elif isinstance(node, ast.Constant):
            info["kind"] = "number"
        elif isinstance(node, (ast.Name, ast.Attribute)):
            info.update(kind="identifier", qualified=self.qualify(node))

        return info

    def is_decoder_call(self, node) -> str | None:

        if not isinstance(node, ast.Call):
            return None

        name = self.qualify(node.func)

        if name in py_rules.PY_DECODERS:
            return name

        # "...".decode("base64") (Python 2 codecs) and
        # codecs.decode(x, "rot13").
        if isinstance(node.func, ast.Attribute) and node.func.attr == "decode" and node.args:
            codec = node.args[0]

            if isinstance(codec, ast.Constant) and isinstance(codec.value, str) and codec.value.lower() in py_rules.LEGACY_CODECS:
                return f"decode({codec.value})"

        return None

    def contains_decode(self, node) -> str | None:

        for child in ast.walk(node):
            decoder = self.is_decoder_call(child)

            if decoder:
                return decoder

        return None

    def tainted_reference(self, node) -> str | None:

        names = {}

        for scope in (self.scopes[0], self.scopes[-1]):
            names.update(scope)

        if not names:
            return None

        for child in ast.walk(node):
            if isinstance(child, ast.Name) and child.id in names:
                return names[child.id]

        return None

    def sensitive_path(self, node) -> bool:

        for child in ast.walk(node):

            if isinstance(child, ast.Name) and child.id in self.sensitive_names:
                return True

            if isinstance(child, ast.Constant) and isinstance(child.value, str):
                if rules.sensitive_path_literal(child.value):
                    return True

            elif isinstance(child, ast.Call):
                name = self.qualify(child.func)

                if name in py_rules.HOME_CALLS:
                    return True

                if name in py_rules.ENV_GETTERS and child.args:
                    value = child.args[0]

                    if isinstance(value, ast.Constant) and value.value in py_rules.HOME_ENV:
                        return True

            elif isinstance(child, ast.Subscript) and self.qualify(child.value) == "os.environ":
                key = child.slice

                if isinstance(key, ast.Constant) and key.value in py_rules.HOME_ENV:
                    return True

        return False

    def open_mode(self, node: ast.Call) -> str | None:

        if len(node.args) >= 2 and isinstance(node.args[1], ast.Constant) and isinstance(node.args[1].value, str):
            return node.args[1].value

        for keyword in node.keywords:
            if keyword.arg == "mode" and isinstance(keyword.value, ast.Constant):
                return str(keyword.value.value)

        return None

    # --------------------------------------------------------
    # SCOPES
    # --------------------------------------------------------

    def visit_function(self, node):

        for decorator in getattr(node, "decorator_list", []):
            self.visit(decorator)

        if not isinstance(node, ast.Lambda):
            for default in node.args.defaults + [d for d in node.args.kw_defaults if d is not None]:
                self.visit(default)

        self.function_depth += 1
        self.scopes.append({})

        body = node.body if isinstance(node.body, list) else [node.body]

        for statement in body:
            self.visit(statement)

        self.scopes.pop()
        self.function_depth -= 1

    visit_FunctionDef = visit_function
    visit_AsyncFunctionDef = visit_function
    visit_Lambda = visit_function

    # --------------------------------------------------------
    # IMPORTS
    # --------------------------------------------------------

    def visit_Import(self, node):

        for alias in node.names:

            if alias.asname:
                self.aliases[alias.asname] = alias.name
            else:
                root = alias.name.split(".")[0]
                self.aliases.pop(root, None)

            self.imported.setdefault(alias.name, (self.path, node.lineno))
            self.event("import", node, name=alias.name)

    def visit_ImportFrom(self, node):

        if node.level or not node.module:
            # Relative imports are the package's own modules.
            for alias in node.names:
                self.aliases.pop(alias.asname or alias.name, None)
            return

        for alias in node.names:

            qualified = f"{node.module}.{alias.name}"

            if alias.name != "*":
                self.aliases[alias.asname or alias.name] = qualified

            self.imported.setdefault(node.module, (self.path, node.lineno))
            self.event("import", node, name=qualified if alias.name != "*" else node.module)

    # --------------------------------------------------------
    # ASSIGNMENTS (aliases and taint)
    # --------------------------------------------------------

    def visit_Assign(self, node):

        self.visit(node.value)
        self.bind(node.targets, node.value)

        for target in node.targets:
            self.visit(target)

    def visit_AnnAssign(self, node):

        if node.value is not None:
            self.visit(node.value)
            self.bind([node.target], node.value)

    def visit_NamedExpr(self, node):

        self.visit(node.value)
        self.bind([node.target], node.value)

    def bind(self, targets, value):

        qualified = self.qualify(value) if isinstance(value, (ast.Name, ast.Attribute, ast.Call)) else None
        decoder = self.contains_decode(value) or self.tainted_reference(value)
        sensitive = self.sensitive_path(value)

        for target in targets:

            if not isinstance(target, ast.Name):
                continue

            if sensitive:
                self.sensitive_names.add(target.id)
            else:
                self.sensitive_names.discard(target.id)

            if qualified and qualified != target.id and (
                "." in qualified or qualified in ("exec", "eval", "compile", "__import__", "getattr", "open")
            ):
                self.aliases[target.id] = qualified
            else:
                self.aliases.pop(target.id, None)

            if decoder:
                self.scopes[-1][target.id] = decoder

    # --------------------------------------------------------
    # CALLS
    # --------------------------------------------------------

    def visit_Call(self, node):

        name = self.qualify(node.func)
        args = [self.arg_info(arg) for arg in node.args if not isinstance(arg, ast.Starred)]

        if isinstance(node.func, ast.Name) and node.func.id in ("__import__", "getattr") or name in py_rules.IMPORTERS:
            index = 1 if name == "getattr" else 0

            if len(node.args) > index:
                assembled = py_obfuscation.assembled_string(node.args[index])

                if assembled is not None:
                    self.flow_hit("obf.string_assembly_import", node, f"{name}({assembled!r})", {"assembled": assembled[:60]})

        if name in py_rules.IMPORTERS and node.args:
            literal = self.literal_or_assembled(node.args[0])

            if literal is not None:
                self.event("import", node, name=literal)

        if py_obfuscation.is_chr_join(node):
            self.flow["obf.char_code_chain"].append(node.lineno)

        if name:
            if name in rules.PY_FS_WRITES:
                if node.args:
                    args[0]["sensitive_path"] = self.sensitive_path(node.args[0])

                mode = self.open_mode(node) if name in ("open", "io.open", "codecs.open", "pathlib.Path().open") else "w"

                for arg in args:
                    arg["mode"] = mode

            elif name in rules.PY_FS_DESTRUCTIVE:
                if node.args:
                    args[0]["sensitive_path"] = self.sensitive_path(node.args[0])

                elif isinstance(node.func, ast.Attribute):
                    # Path(...).unlink(): the path is the receiver.
                    args.insert(0, {"kind": "other", "value": None, "qualified": None, "contains_decode": None,
                                    "mode": None, "sensitive_path": self.sensitive_path(node.func.value)})

            self.env_call(node, name)

            if name in py_rules.PY_EXEC_SINKS:
                decoder = None

                for arg in node.args:
                    decoder = self.contains_decode(arg) or self.tainted_reference(arg)

                    if decoder:
                        break

                if decoder:
                    self.flow_hit("obf.decode_then_execute", node, f"{decoder} -> {name}",
                                  {"decoder": decoder, "sink": name})

            self.event("call", node, name=name, args=args)

        self.generic_visit(node)

    def env_call(self, node, name):

        if name in py_rules.ENV_GETTERS:
            key = node.args[0] if node.args else None
            variable = key.value if isinstance(key, ast.Constant) and isinstance(key.value, str) else None
            self.event("env", node, name=variable, bulk=False, api=f"{name}({variable or 'computed'})")
            return

        if name in py_rules.ENV_BULK_CALLS and name.startswith("os.environ."):
            self.event("env", node, name=None, bulk=True, api=f"{name}()")
            return

        if any(self.qualify(arg) == "os.environ" for arg in node.args):
            self.event("env", node, name=None, bulk=True, api=f"os.environ passed to {name}")

    # --------------------------------------------------------
    # OTHER NODES
    # --------------------------------------------------------

    def visit_Subscript(self, node):

        if self.qualify(node.value) == "os.environ" and isinstance(node.ctx, ast.Load):
            key = node.slice
            variable = key.value if isinstance(key, ast.Constant) and isinstance(key.value, str) else None
            self.event("env", node, name=variable, bulk=False, api=f"os.environ[{variable or 'computed'}]")

        self.generic_visit(node)

    def visit_Dict(self, node):

        for key, value in zip(node.keys, node.values):
            if key is None and self.qualify(value) == "os.environ":
                self.event("env", node, name=None, bulk=True, api="{**os.environ}")

        self.generic_visit(node)

    def visit_For(self, node):

        if self.qualify(node.iter) == "os.environ":
            self.event("env", node, name=None, bulk=True, api="for ... in os.environ")

        self.generic_visit(node)

    visit_AsyncFor = visit_For

    def visit_comprehension(self, node):

        if self.qualify(node.iter) == "os.environ":
            self.event("env", node.iter, name=None, bulk=True, api="comprehension over os.environ")

        self.generic_visit(node)

    def visit_BinOp(self, node):

        if py_obfuscation.is_chr_concatenation(node):
            self.flow["obf.char_code_chain"].append(node.lineno)
            # Nested BinOps of the same chain are not counted again.
            return

        self.generic_visit(node)

    def visit_Constant(self, node):

        value = node.value

        if isinstance(value, bytes):
            value = value[:200000].decode("latin-1")

        if isinstance(value, str):
            context = self.contexts.get(id(node))
            self.literals.append((value, node.lineno, context))
            self.event("string", node, value=value, text_context=context)


def analyze_python_file(path: str, text: str) -> tuple:
    """
    (hits, FileMetrics, used_fallback, imported_modules) for one file.
    """

    parsed = parse_python(path, text)
    lines = text.splitlines()

    if parsed is None:
        hits = fallback_scanner.scan(path, text, "pypi")
        literals = []
        metrics, metric_hits = analyze_file(path, text, "python", literals, parse_error_ratio=1.0, parser="regex")
        return hits + metric_hits, metrics, True, {}

    extractor = PyFileExtractor(path, lines, text_contexts(parsed.tree))
    extractor.visit(parsed.tree)

    hits, _ = hits_from_events(extractor.events, path, lines, "pypi", 0.9)
    hits.extend(extractor.flow_hits)

    metrics, metric_hits = analyze_file(
        path, text, "python", extractor.literals, flow_lines=extractor.flow,
        parse_error_ratio=0.0, parser=parsed.mode,
    )

    for line in sorted(set(extractor.flow["obf.char_code_chain"]))[:3]:
        metric_hits.append(CapabilityHit(
            rule_id="obf.char_code_chain", category="obfuscation", api="chr()", file=path, line=line,
            snippet=snippet_at(lines, line), source="ast", confidence=0.8,
        ))

    return hits + metric_hits, metrics, False, extractor.imported


# ============================================================
# PACKAGE PROFILE
# ============================================================

def artifact_of(snapshot, path) -> str:
    return snapshot.files[path].get("artifact") or snapshot.artifact or ""


def is_pure_artifact(artifact: str) -> bool:
    """
    True for sdists and pure (none-any) wheels, where a native binary
    or bytecode is not expected.
    """

    lower = artifact.lower()

    if not lower.endswith(".whl"):
        return True

    return lower[:-4].endswith("-none-any")


def extract_python(snapshot) -> PackageCapabilityProfile:

    profile = PackageCapabilityProfile(ecosystem="pypi")
    stats = new_stats()
    stats["stub_files"] = 0
    imported = {}

    for path in sorted(snapshot.files):

        entry = snapshot.files[path]
        lower = path.lower()

        if lower.endswith(".pyi"):
            stats["stub_files"] += 1
            continue

        if not lower.endswith(".py") and entry.get("kind") != "py":
            continue

        stats["files_total"] += 1

        if entry.get("size", 0) > MAX_FILE_BYTES:
            skip(stats, profile.limitations, "skipped_large_file")
            continue

        text = snapshot.text.get(path)

        if text is None:
            skip(stats, profile.limitations, "not_text")
            continue

        size = len(text.encode("utf-8", errors="replace"))

        if stats["bytes_parsed"] + size > MAX_PACKAGE_PARSE_BYTES:
            skip(stats, profile.limitations, "package_byte_budget")
            continue

        try:
            hits, metrics, used_fallback, file_imports = analyze_python_file(path, text)
        except (RecursionError, MemoryError) as exc:
            logger.warning("Python analysis failed (%s); using the regex fallback", type(exc).__name__)
            hits = fallback_scanner.scan(path, text, "pypi")
            metrics = FileMetrics(path=path, language="python", size=size, parser="regex", parse_error_ratio=1.0)
            used_fallback, file_imports = True, {}

        for module, location in file_imports.items():
            imported.setdefault(module, location)

        stats["files_parsed"] += 1
        stats["files_fallback"] += int(used_fallback)
        stats["bytes_parsed"] += size
        profile.hits.extend(hits)
        profile.file_metrics[path] = metrics

    if stats["files_fallback"]:
        profile.limitations.append(
            "regex fallback: some Python files did not parse (often Python 2 code) and were scanned with conservative regular expressions"
        )

    parsed_bytes = stats["bytes_parsed"]
    fallback_bytes = sum(metrics.size for metrics in profile.file_metrics.values() if metrics.parser == "regex")
    stats["parse_error_ratio"] = round(fallback_bytes / parsed_bytes, 4) if parsed_bytes else 0.0

    for path in sorted(snapshot.files):

        entry = snapshot.files[path]
        lower = path.lower()
        artifact = artifact_of(snapshot, path)
        pure = is_pure_artifact(artifact)

        if entry.get("kind") == "binary" or lower.endswith(NATIVE_EXTENSIONS):
            profile.hits.append(CapabilityHit(
                rule_id="native.binary_file", category="native_binary", api=posixpath.splitext(lower)[1] or "binary",
                file=path, source="archive", confidence=0.95,
                data={"size": entry.get("size"), "artifact": artifact, "pure_artifact": pure,
                      "sha256_prefix": (entry.get("sha256") or "")[:16]},
            ))

        elif entry.get("kind") == "pyc" and pure:
            profile.hits.append(CapabilityHit(
                rule_id="py.bytecode", category="compiled_bytecode", api=".pyc", file=path, source="archive",
                confidence=0.9, data={"artifact": artifact},
            ))

    profile.hits.extend(anomaly_hits(snapshot))
    profile.hits.extend(py_obfuscation.commercial_obfuscator_hits(snapshot.files, imported))

    vector_hits, install_targets, entry_points = py_install_vectors.analyze(snapshot, profile.hits)
    profile.hits.extend(vector_hits)
    profile.install_targets = install_targets
    profile.entry_points = entry_points
    profile.stats = stats

    return profile


__all__ = ["PyFileExtractor", "analyze_python_file", "extract_python", "MAX_HITS_PER_RULE_PER_FILE"]
