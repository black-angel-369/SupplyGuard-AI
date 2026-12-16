"""
Capability extraction: snapshot -> PackageCapabilityProfile.

extract(snapshot, ecosystem) walks every analyzable file of one
package snapshot, parses it (tree-sitter for JavaScript/TypeScript,
the stdlib ast module for Python), turns the syntax tree into
normalized events, matches them against capability_rules.RULES and
adds the file-level obfuscation metrics, archive anomalies, native
binaries and install-time vectors.

JavaScript events come from tree-sitter queries (S-expression
patterns, evaluated in C) over call, new, member, string, import and
declaration nodes; alias tracking is a targeted walk over the
declarations of the file:

    const cp = require('child_process'); cp.exec(...)        -> child_process.exec
    const { exec: run } = require('node:child_process'); run() -> child_process.exec
    import * as cp from 'child_process'; import { spawn } ...
    const execAsync = util.promisify(cp.exec)                -> child_process.exec

Aliases are tracked per file (not per scope): a later local variable
with the same name as an alias is treated as the alias. Data flow
across files is not tracked.

Nothing is executed or imported: the parsers only read bytes.
"""

import logging
import posixpath
import re

from ml_engines.behavioral import capability_rules as rules
from ml_engines.behavioral import fallback_scanner, install_scripts, js_parser
from ml_engines.behavioral.models import (
    CapabilityHit,
    FileMetrics,
    PackageCapabilityProfile,
    snippet_at,
)
from ml_engines.behavioral.obfuscation import analyze_file


logger = logging.getLogger("supplyguard.behavioral")

MAX_HITS_PER_RULE_PER_FILE = 25

JS_QUERY_SOURCE = """
(call_expression) @call
(new_expression) @new
(member_expression) @member
(subscript_expression) @subscript
(string) @string
(template_string) @template
(import_statement) @import
(export_statement source: (_)) @export
(variable_declarator) @declarator
(assignment_expression) @assignment
(for_in_statement) @for_in
"""

_queries = {}

FUNCTION_NODES = {
    "function_declaration", "function_expression", "function", "arrow_function", "method_definition",
    "generator_function_declaration", "generator_function", "class_static_block",
}

TRANSPARENT_NODES = {
    "parenthesized_expression", "await_expression", "as_expression", "non_null_expression",
    "satisfies_expression", "type_assertion",
}

GLOBAL_PREFIXES = ("globalThis.", "global.", "window.", "self.")

MODULE_ALIASES = {
    "fs/promises": "fs.promises",
    "fs-extra": "fs",
    "graceful-fs": "fs",
    "original-fs": "fs",
    "mz/fs": "fs",
    "mz/child_process": "child_process",
    "child-process-promise": "child_process",
    "dns/promises": "dns",
}

ENV_BULK_CALLEES = {
    "Object.keys", "Object.entries", "Object.values", "Object.assign", "Object.getOwnPropertyNames",
    "JSON.stringify", "structuredClone", "Object.fromEntries", "Reflect.ownKeys",
}

DECODE_ENCODINGS = {"base64", "hex", "base64url", "binary", "latin1"}

JS_ESCAPE = re.compile(r"\\(x[0-9a-fA-F]{2}|u[0-9a-fA-F]{4}|u\{[0-9a-fA-F]{1,6}\}|.)", re.S)

SIMPLE_ESCAPES = {"n": "\n", "t": "\t", "r": "\r", "b": "\b", "f": "\f", "v": "\v", "0": "\0"}

SENSITIVE_ENV_PATHS = {f"process.env.{name}" for name in rules.SENSITIVE_PATH_ENV}


def js_unescape(raw: str) -> str:
    """
    Decode JavaScript string escapes (\\x63hild_process -> child_process).
    """

    def replace(match):

        token = match.group(1)

        if token.startswith("x"):
            return chr(int(token[1:], 16))

        if token.startswith("u{"):
            return chr(min(int(token[2:-1], 16), 0x10FFFF))

        if token.startswith("u") and len(token) == 5:
            return chr(int(token[1:], 16))

        return SIMPLE_ESCAPES.get(token, token)

    return JS_ESCAPE.sub(replace, raw) if "\\" in raw else raw


def normalize_module(name: str) -> str:

    if name.startswith("node:"):
        name = name[5:]

    return MODULE_ALIASES.get(name, name)


def js_query(language_name: str):

    if language_name not in _queries:
        language = js_parser.get_language(language_name)
        _queries[language_name] = js_parser.tree_sitter.Query(language, JS_QUERY_SOURCE)

    return _queries[language_name]


# ============================================================
# JAVASCRIPT FILE EXTRACTION
# ============================================================

class JsFileExtractor:
    """
    Events, literals and flow indicators of one parsed JS/TS file.
    """

    def __init__(self, parsed: js_parser.ParsedSource):

        self.parsed = parsed
        self.aliases = {}
        self.events = []
        self.literals = []
        self.flow = {"obf.char_code_chain": [], "obf.decode_then_execute": []}
        self.flow_hits = []
        captures = js_parser.tree_sitter.QueryCursor(js_query(parsed.language)).captures(parsed.root)
        self.captures = {name: sorted(nodes, key=lambda node: node.start_byte) for name, nodes in captures.items()}

    # --------------------------------------------------------
    # HELPERS
    # --------------------------------------------------------

    def text(self, node, limit=None) -> str:
        return self.parsed.node_text(node, limit)

    def string_value(self, node) -> str | None:
        """
        Value of a string literal or a substitution-free template.
        """

        if node is None:
            return None

        if node.type == "string":
            return js_unescape(self.text(node)[1:-1])

        if node.type == "template_string":

            if any(child.type == "template_substitution" for child in node.named_children):
                return None

            return js_unescape(self.text(node)[1:-1])

        return None

    def position(self, node) -> tuple:
        return node.start_point[0] + 1, node.start_point[1] + 1

    def qualify(self, node, depth: int = 0) -> str | None:
        """
        Dotted name of an expression after alias resolution
        (cp.exec -> child_process.exec), or None.
        """

        if node is None or depth > 12:
            return None

        kind = node.type

        if kind == "identifier":
            name = self.text(node)
            return self.aliases.get(name, name)

        if kind in ("member_expression",):

            obj = self.qualify(node.child_by_field_name("object"), depth + 1)
            prop = node.child_by_field_name("property")

            if obj is None or prop is None:
                return None

            qualified = f"{obj}.{self.text(prop)}"

        elif kind == "subscript_expression":

            obj = self.qualify(node.child_by_field_name("object"), depth + 1)
            index = self.string_value(node.child_by_field_name("index"))

            if obj is None or index is None:
                return None

            qualified = f"{obj}.{index}"

        elif kind == "call_expression":

            module = self.required_module(node)

            if module is not None:
                return module

            # util.promisify(cp.exec) keeps the wrapped API's name.
            callee = self.qualify(node.child_by_field_name("function"), depth + 1)

            if callee in ("util.promisify", "promisify"):
                args = self.arguments(node)
                return self.qualify(args[0], depth + 1) if args else None

            return None

        elif kind in TRANSPARENT_NODES:
            children = node.named_children
            return self.qualify(children[0], depth + 1) if children else None

        elif kind == "sequence_expression":
            children = node.named_children
            return self.qualify(children[-1], depth + 1) if children else None

        else:
            return None

        for prefix in GLOBAL_PREFIXES:
            if qualified.startswith(prefix):
                return qualified[len(prefix):]

        return qualified

    def arguments(self, call) -> list:

        args = call.child_by_field_name("arguments")

        if args is None or args.type != "arguments":
            return []

        return [child for child in args.named_children if child.type != "comment"]

    def required_module(self, call) -> str | None:
        """
        Module of require('x') / import('x') with a literal argument.
        """

        function = call.child_by_field_name("function")

        if function is None:
            return None

        if function.type == "import" or (function.type == "identifier" and self.text(function) == "require"
                                          and "require" not in self.aliases):
            args = self.arguments(call)
            value = self.string_value(args[0]) if args else None
            return normalize_module(value) if value is not None else None

        return None

    def arg_info(self, node) -> dict:

        info = {"kind": "other", "value": None, "qualified": None, "sensitive_path": False, "contains_decode": False}

        if node.type == "string":
            info["kind"] = "string"
            info["value"] = self.string_value(node)
        elif node.type == "template_string":
            value = self.string_value(node)
            info["kind"] = "template_plain" if value is not None else "template"
            info["value"] = value if value is not None else self.text(node, 400)[1:-1]
        elif node.type == "number":
            info["kind"] = "number"
        elif node.type in ("identifier", "member_expression", "subscript_expression"):
            info["kind"] = "identifier"
            info["qualified"] = self.qualify(node)

        return info

    def sensitive_path(self, node) -> bool:
        """
        True if a path expression involves the home directory, an
        environment home variable, /etc, C:\\ or "..".
        """

        stack = [node]
        seen = 0

        while stack and seen < 300:

            current = stack.pop()
            seen += 1
            kind = current.type

            if kind in ("string", "template_string"):
                value = self.string_value(current)

                if value is None:
                    value = self.text(current, 400)[1:-1]

                if rules.sensitive_path_literal(value):
                    return True

            elif kind == "call_expression":
                if self.qualify(current.child_by_field_name("function")) == "os.homedir":
                    return True

            elif kind in ("member_expression", "subscript_expression"):
                if self.qualify(current) in SENSITIVE_ENV_PATHS:
                    return True

            stack.extend(current.named_children)

        return False

    def scope_of(self, node):
        """
        The nearest enclosing function node (or the program).
        """

        current = node.parent

        while current is not None:

            if current.type in FUNCTION_NODES:
                return current

            current = current.parent

        return self.parsed.root

    # --------------------------------------------------------
    # PASSES
    # --------------------------------------------------------

    def collect_aliases(self):
        """
        Document-order walk over declarations and imports, twice, so
        aliases of aliases resolve.
        """

        for _ in range(2):

            for node in self.captures.get("declarator", []):

                value = node.child_by_field_name("value")
                name = node.child_by_field_name("name")

                if value is None or name is None:
                    continue

                qualified = self.qualify(value)

                if qualified is None:
                    continue

                self.bind_pattern(name, qualified)

            for node in self.captures.get("import", []):
                self.bind_import(node)

    def bind_pattern(self, pattern, qualified: str):

        if pattern.type == "identifier":
            name = self.text(pattern)

            if name != qualified:
                self.aliases[name] = qualified
            return

        if pattern.type != "object_pattern":
            return

        for child in pattern.named_children:

            if child.type == "shorthand_property_identifier_pattern":
                name = self.text(child)
                self.aliases[name] = f"{qualified}.{name}"

            elif child.type == "pair_pattern":
                key = child.child_by_field_name("key")
                value = child.child_by_field_name("value")

                if key is None or value is None:
                    continue

                key_text = self.string_value(key) if key.type == "string" else self.text(key)

                if value.type == "assignment_pattern":
                    value = value.child_by_field_name("left")

                if value is not None:
                    self.bind_pattern(value, f"{qualified}.{key_text}")

            elif child.type == "object_assignment_pattern":
                left = child.child_by_field_name("left")

                if left is not None and left.type == "shorthand_property_identifier_pattern":
                    name = self.text(left)
                    self.aliases[name] = f"{qualified}.{name}"

    def bind_import(self, node):

        source = node.child_by_field_name("source")
        module = self.string_value(source)

        if module is None:
            return

        module = normalize_module(module)

        for clause in node.named_children:

            if clause.type != "import_clause":
                continue

            for item in clause.named_children:

                if item.type == "identifier":
                    self.aliases[self.text(item)] = module

                elif item.type == "namespace_import":
                    for name in item.named_children:
                        if name.type == "identifier":
                            self.aliases[self.text(name)] = module

                elif item.type == "named_imports":
                    for specifier in item.named_children:

                        if specifier.type != "import_specifier":
                            continue

                        imported = specifier.child_by_field_name("name")
                        alias = specifier.child_by_field_name("alias") or imported

                        if imported is not None:
                            imported_name = (
                                self.string_value(imported) if imported.type == "string" else self.text(imported)
                            )
                            self.aliases[self.text(alias)] = f"{module}.{imported_name}"

    def event(self, event_type, node, **values):

        line, column = self.position(node)
        self.events.append({"type": event_type, "line": line, "column": column, **values})

    def extract(self):

        self.collect_aliases()

        for node in self.captures.get("import", []) + self.captures.get("export", []):
            module = self.string_value(node.child_by_field_name("source"))

            if module is not None:
                self.event("import", node, name=normalize_module(module))

        env_aliases = {name for name, value in self.aliases.items() if value == "process.env"}
        decode_calls = []
        sink_calls = []
        char_code_calls = 0

        for node in self.captures.get("call", []) + self.captures.get("new", []):

            is_new = node.type == "new_expression"
            function = node.child_by_field_name("constructor" if is_new else "function")

            if function is None:
                continue

            if not is_new:
                module = self.required_module(node)

                if module is not None:
                    self.event("import", node, name=module)
                    continue

                if function.type == "import" or (
                    function.type == "identifier" and self.text(function) == "require" and "require" not in self.aliases
                ):
                    self.event("dynamic_import", node, name="import()" if function.type == "import" else "require()")
                    continue

            name = self.qualify(function)

            if name is None:
                continue

            arg_nodes = self.arguments(node)
            args = [self.arg_info(arg) for arg in arg_nodes]
            if name in ("Buffer.from", "Buffer.alloc") and len(arg_nodes) >= 2:
                encoding = self.string_value(arg_nodes[1])

                if encoding and encoding.lower() in DECODE_ENCODINGS:
                    decode_calls.append((node, name))

            elif name in ("atob", "Buffer.atob"):
                decode_calls.append((node, name))

            if name == "String.fromCharCode" or name.startswith("String.fromCharCode."):
                char_code_calls += 1

                if len(arg_nodes) >= 8 or any(arg.type == "spread_element" for arg in arg_nodes) or name.endswith(".apply"):
                    self.flow["obf.char_code_chain"].append(self.position(node)[0])

            if name in rules.JS_FS_DESTRUCTIVE or name in rules.JS_FS_WRITES:
                if arg_nodes and self.sensitive_path(arg_nodes[0]):
                    args[0]["sensitive_path"] = True

            if name in ENV_BULK_CALLEES and any(arg.get("qualified") == "process.env" for arg in args):
                self.event("env", node, name=None, bulk=True, api=f"{name}(process.env)")

            if name in rules.JS_EXEC_SINKS or (is_new and name == "Function"):
                sink_calls.append((node, name, arg_nodes))

            self.event("call", node, name=name, args=args, new=is_new)

        if char_code_calls >= 10 and not self.flow["obf.char_code_chain"]:
            self.flow["obf.char_code_chain"].append(self.position(self.captures["call"][0])[0])

        self.env_events(env_aliases)
        self.decode_flows(decode_calls, sink_calls)

        for node in self.captures.get("string", []) + self.captures.get("template", []):

            value = self.string_value(node)

            if value is None:
                if node.type != "template_string":
                    continue
                value = self.text(node, 4000)[1:-1]

            line = self.position(node)[0]
            self.literals.append((value, line))
            self.event("string", node, value=value)

        for node in self.captures.get("for_in", []):
            right = node.child_by_field_name("right")

            if right is not None and self.qualify(right) == "process.env":
                self.event("env", node, name=None, bulk=True, api="for...in process.env")

        return self

    def env_events(self, env_aliases):

        for node in self.captures.get("member", []) + self.captures.get("subscript", []):

            obj = node.child_by_field_name("object")

            if obj is None:
                continue

            if node.type == "member_expression":
                prop = node.child_by_field_name("property")
                prop_text = self.text(prop) if prop is not None else ""
            else:
                prop_text = None

            # process.env itself (or an alias of it) used as a value.
            if node.type == "member_expression" and prop_text == "env" and self.qualify(node) == "process.env":
                self.bare_env(node)
                continue

            obj_name = self.qualify(obj)

            if obj_name != "process.env" and not (obj.type == "identifier" and self.text(obj) in env_aliases):
                continue

            if node.type == "member_expression":
                variable = prop_text
            else:
                variable = self.string_value(node.child_by_field_name("index"))

            self.event("env", node, name=variable, bulk=False,
                       api=f"process.env.{variable}" if variable else "process.env[computed]")

    def bare_env(self, node):

        parent = node.parent

        if parent is None:
            return

        if parent.type in ("member_expression", "subscript_expression") and parent.child_by_field_name("object") == node:
            return

        if parent.type == "spread_element":
            self.event("env", node, name=None, bulk=True, api="...process.env")

        elif parent.type == "arguments":
            call = parent.parent
            callee = self.qualify(call.child_by_field_name("function")) if call is not None else None

            if callee not in ENV_BULK_CALLEES:
                self.event("env", node, name=None, bulk=True, api=f"process.env passed to {callee or 'a call'}")

    def decode_flows(self, decode_calls, sink_calls):
        """
        Decoded data reaching an execution sink, either inside the
        sink's arguments or through a variable assigned (in the same
        function or at module level) from a decode expression.
        """

        if not decode_calls or not sink_calls:
            return

        tainted = {}

        for _ in range(2):
            for node in self.captures.get("declarator", []) + self.captures.get("assignment", []):

                value = node.child_by_field_name("value" if node.type == "variable_declarator" else "right")
                target = node.child_by_field_name("name" if node.type == "variable_declarator" else "left")

                if value is None or target is None or target.type != "identifier":
                    continue

                scope = self.scope_of(node).id

                if self.contains_decode(value, decode_calls) or self.references(value, tainted, node):
                    tainted.setdefault(scope, set()).add(self.text(target))

        decode_ranges = [(call.start_byte, call.end_byte, name) for call, name in decode_calls]

        for node, sink, arg_nodes in sink_calls:

            decoder = None

            for arg in arg_nodes:
                for start, end, name in decode_ranges:
                    if arg.start_byte <= start and end <= arg.end_byte:
                        decoder = name
                        break

                if decoder is None and self.references(arg, tainted, node):
                    decoder = "decoded variable"

                if decoder:
                    break

            if decoder is None:
                continue

            line, column = self.position(node)
            self.flow["obf.decode_then_execute"].append(line)
            self.flow_hits.append(CapabilityHit(
                rule_id="obf.decode_then_execute",
                category="obfuscation",
                api=f"{decoder} -> {sink}",
                file=self.parsed.path,
                line=line,
                column=column,
                snippet=snippet_at(self.parsed.lines, line),
                source="ast",
                confidence=0.85,
                data={"decoder": decoder, "sink": sink},
            ))

    def contains_decode(self, node, decode_calls) -> bool:
        return any(node.start_byte <= call.start_byte and call.end_byte <= node.end_byte for call, _ in decode_calls)

    def references(self, node, tainted, at) -> bool:

        names = tainted.get(self.scope_of(at).id, set()) | tainted.get(self.parsed.root.id, set())

        if not names:
            return False

        stack = [node]
        seen = 0

        while stack and seen < 500:
            current = stack.pop()
            seen += 1

            if current.type == "identifier" and self.text(current) in names:
                return True

            stack.extend(current.named_children)

        return False


# ============================================================
# EVENTS -> HITS
# ============================================================

def hits_from_events(events, path, lines, ecosystem, confidence, source="ast") -> list:

    hits = []
    counts = {}

    for event in events:

        for rule, api, data in rules.match_event(event, ecosystem):

            key = rule.id
            counts[key] = counts.get(key, 0) + 1

            if counts[key] > MAX_HITS_PER_RULE_PER_FILE:
                continue

            payload = dict(data)

            if "module_level" in event:
                payload["module_level"] = event["module_level"]

            if event.get("text_context"):
                payload["text_context"] = event["text_context"]

            hits.append(CapabilityHit(
                rule_id=rule.id,
                category=rule.category,
                api=api,
                file=path,
                line=event.get("line"),
                column=event.get("column"),
                snippet=snippet_at(lines, event.get("line")),
                source=source,
                confidence=confidence,
                data=payload,
            ))

    truncated = {key: count - MAX_HITS_PER_RULE_PER_FILE for key, count in counts.items() if count > MAX_HITS_PER_RULE_PER_FILE}

    return hits, truncated


def analyze_js_file(path: str, text: str) -> tuple:
    """
    (hits, FileMetrics, used_fallback) for one JS/TS file.
    """

    parsed = js_parser.parse_source(path, text)
    extractor = JsFileExtractor(parsed).extract()

    confidence = 0.9 if parsed.error_ratio <= js_parser.FALLBACK_ERROR_RATIO else 0.6
    hits, truncated = hits_from_events(extractor.events, path, parsed.lines, "npm", confidence)
    hits.extend(extractor.flow_hits)

    used_fallback = parsed.error_ratio > js_parser.FALLBACK_ERROR_RATIO

    if used_fallback:
        hits.extend(fallback_scanner.scan(path, text, "npm", existing=hits))

    metrics, metric_hits = analyze_file(
        path,
        text,
        parsed.language,
        extractor.literals,
        flow_lines=extractor.flow,
        parse_error_ratio=parsed.error_ratio,
        parser="tree-sitter+regex" if used_fallback else "tree-sitter",
    )

    for line in sorted(set(extractor.flow["obf.char_code_chain"]))[:3]:
        metric_hits.append(CapabilityHit(
            rule_id="obf.char_code_chain", category="obfuscation", api="String.fromCharCode",
            file=path, line=line, snippet=snippet_at(parsed.lines, line), source="ast", confidence=0.8,
        ))

    if truncated:
        metrics.indicators = sorted(set(metrics.indicators) | {"hits_truncated"})

    return hits + metric_hits, metrics, used_fallback


# ============================================================
# PACKAGE PROFILE
# ============================================================

def is_binary_path(path: str, entry: dict) -> bool:
    return entry.get("kind") == "binary" or path.lower().endswith(".node")


ANOMALY_SEVERITY = {
    "unsafe_path": "medium", "symlink": "medium", "hardlink": "medium", "device": "medium", "fifo": "medium",
    "special_member": "medium", "encrypted_member": "medium", "duplicate_member": "low",
}


def anomaly_hits(snapshot) -> list:

    hits = []

    for anomaly in snapshot.anomalies:

        kind = anomaly.get("kind", "anomaly")

        hits.append(CapabilityHit(
            rule_id="archive.anomaly",
            category="archive_anomaly",
            api=kind,
            file=anomaly.get("path") or "(archive)",
            source="archive",
            confidence=0.9,
            data={"anomaly": kind, "detail": anomaly.get("detail"), "severity": ANOMALY_SEVERITY.get(kind, "info")},
        ))

    return hits


def binary_hits(snapshot) -> list:

    return [
        CapabilityHit(
            rule_id="native.binary_file",
            category="native_binary",
            api=posixpath.splitext(path)[1].lower() or "binary",
            file=path,
            source="archive",
            confidence=0.95,
            data={"size": entry.get("size"), "sha256_prefix": (entry.get("sha256") or "")[:16]},
        )
        for path, entry in sorted(snapshot.files.items())
        if is_binary_path(path, entry)
    ]


def new_stats() -> dict:

    return {
        "files_total": 0,
        "files_parsed": 0,
        "files_fallback": 0,
        "declaration_files": 0,
        "files_skipped": {},
        "bytes_parsed": 0,
        "parse_error_ratio": 0.0,
    }


def skip(stats, limitations, reason, path=None):

    stats["files_skipped"][reason] = stats["files_skipped"].get(reason, 0) + 1

    if reason == "skipped_large_file":
        note = "skipped_large_file: files over 2 MB are not analyzed"
    elif reason == "package_byte_budget":
        note = "package_byte_budget: analysis stopped after 20 MB of source"
    else:
        note = f"{reason}: some files were not analyzed"

    if note not in limitations:
        limitations.append(note)


def extract(snapshot, ecosystem: str = "npm") -> PackageCapabilityProfile:
    """
    PackageCapabilityProfile of one SnapshotView (models.SnapshotView).
    """

    if ecosystem == "pypi":
        from ml_engines.behavioral.python.py_capability_extractor import extract_python
        return extract_python(snapshot)

    profile = PackageCapabilityProfile(ecosystem="npm")
    stats = new_stats()
    weighted_errors = 0.0

    for path in sorted(snapshot.files):

        entry = snapshot.files[path]

        if js_parser.is_declaration_file(path):
            stats["declaration_files"] += 1
            continue

        if js_parser.language_for(path) is None:
            continue

        stats["files_total"] += 1

        if entry.get("size", 0) > js_parser.MAX_FILE_BYTES:
            skip(stats, profile.limitations, "skipped_large_file", path)
            continue

        text = snapshot.text.get(path)

        if text is None:
            skip(stats, profile.limitations, "not_text")
            continue

        size = len(text.encode("utf-8", errors="replace"))

        if stats["bytes_parsed"] + size > js_parser.MAX_PACKAGE_PARSE_BYTES:
            skip(stats, profile.limitations, "package_byte_budget")
            continue

        try:
            hits, metrics, used_fallback = analyze_js_file(path, text)
        except (RecursionError, ValueError, MemoryError) as exc:
            logger.warning("JavaScript analysis failed (%s); using the regex fallback", type(exc).__name__)
            hits = fallback_scanner.scan(path, text, "npm")
            metrics = FileMetrics(path=path, language="javascript", size=size, parser="regex", parse_error_ratio=1.0)
            used_fallback = True

        stats["files_parsed"] += 1
        stats["files_fallback"] += int(used_fallback)
        stats["bytes_parsed"] += size
        weighted_errors += metrics.parse_error_ratio * size
        profile.hits.extend(hits)
        profile.file_metrics[path] = metrics

    if stats["files_fallback"] and "regex fallback" not in profile.limitations:
        profile.limitations.append("regex fallback: some files had too many parse errors and were also scanned with conservative regular expressions")

    stats["parse_error_ratio"] = round(weighted_errors / stats["bytes_parsed"], 4) if stats["bytes_parsed"] else 0.0

    profile.hits.extend(binary_hits(snapshot))
    profile.hits.extend(anomaly_hits(snapshot))

    obfuscated = {path for path, metrics in profile.file_metrics.items() if metrics.obfuscated}
    script_hits, targets = install_scripts.analyze(snapshot, obfuscated)
    profile.hits.extend(script_hits)
    profile.install_targets = targets
    profile.entry_points = install_scripts.npm_entry_points(snapshot)
    profile.stats = stats

    return profile
