"""
Python install-time and import-time execution vectors, the analogues
of npm lifecycle scripts:

    setup.py                 runs when an sdist is built or installed
      py.setup.top_level_code      module-level code other than imports,
                                   constants, definitions and setup()
      py.setup.cmdclass_override   install/develop/egg_info/build_py/
                                   build_ext/sdist command overrides
      (network, process and env calls in setup.py are the normal rule
       hits; context_filter.py treats setup.py as install-time code)
    pyproject.toml
      py.build.in_tree_backend     [build-system] backend-path
      py.build.unlisted_backend    backend not on the reviewed list (info)
    *.pth                    lines starting with "import" run at EVERY
      py.pth.exec_line             interpreter start
    sitecustomize.py / usercustomize.py
      py.sitecustomize             run at interpreter start
    __init__.py              network, process or bulk/sensitive env
      py.import_time_side_effect   access at module level runs on import

Entry points (console_scripts / gui_scripts in entry_points.txt) are
resolved to files, so package_diff.py can report entry points that
point to a newly added module.

setup.py and pyproject.toml are parsed (ast / tomllib), never run.
"""

import ast
import configparser
import posixpath
import tomllib

from ml_engines.behavioral.models import CapabilityHit, snippet_at
from ml_engines.behavioral.python import py_capability_rules as py_rules
from ml_engines.behavioral.python.py_parser import parse_python


IMPORT_TIME_RULES = {
    "py.net.request", "py.proc.exec", "py.proc.shell_download", "env.bulk_enumeration", "env.read_sensitive",
    "py.dyn.exec", "obf.decode_then_execute", "py.dyn.marshal", "cred.path_literal",
}

SETUP_CALLS = {"setup", "setuptools.setup", "distutils.core.setup", "skbuild.setup"}


def constant_like(node) -> bool:

    if isinstance(node, ast.Constant):
        return True

    if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
        return all(constant_like(item) for item in node.elts)

    if isinstance(node, ast.Dict):
        return all(key is None or constant_like(key) for key in node.keys) and all(
            constant_like(value) for value in node.values
        )

    if isinstance(node, ast.Name):
        return True

    if isinstance(node, ast.JoinedStr):
        return True

    return False


def import_aliases(tree) -> dict:

    aliases = {}

    for node in ast.walk(tree):

        if isinstance(node, ast.ImportFrom) and node.module:
            for alias in node.names:
                aliases[alias.asname or alias.name] = f"{node.module}.{alias.name}"

        elif isinstance(node, ast.Import):
            for alias in node.names:
                aliases[alias.asname or alias.name.split(".")[0]] = alias.name if alias.asname else alias.name.split(".")[0]

    return aliases


def dotted(node, aliases) -> str | None:

    if isinstance(node, ast.Name):
        return aliases.get(node.id, node.id)

    if isinstance(node, ast.Attribute):
        value = dotted(node.value, aliases)
        return f"{value}.{node.attr}" if value else None

    return None


def is_setup_call(node, aliases) -> bool:
    return isinstance(node, ast.Call) and dotted(node.func, aliases) in SETUP_CALLS


def command_base(name: str | None) -> str | None:
    """
    "install" for setuptools.command.install.install and friends.
    """

    if not name:
        return None

    parts = name.split(".")

    if len(parts) >= 2 and "command" in parts and parts[-1] in py_rules.INSTALL_COMMANDS:
        return parts[-1]

    return None


def setup_py_hits(path: str, text: str) -> list:

    parsed = parse_python(path, text)

    if parsed is None:
        return []

    lines = parsed.lines
    aliases = import_aliases(parsed.tree)
    hits = []
    other_statements = []

    for statement in parsed.tree.body:

        if isinstance(statement, (ast.Import, ast.ImportFrom, ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Pass)):
            continue

        if isinstance(statement, ast.Expr) and (
            isinstance(statement.value, ast.Constant) or is_setup_call(statement.value, aliases)
        ):
            continue

        if isinstance(statement, (ast.Assign, ast.AnnAssign)) and statement.value is not None and constant_like(statement.value):
            continue

        if (
            isinstance(statement, ast.If)
            and "__name__" in ast.dump(statement.test)
            and all(isinstance(item, ast.Expr) and is_setup_call(item.value, aliases) for item in statement.body)
        ):
            continue

        other_statements.append(statement)

    if other_statements:
        first = other_statements[0].lineno
        hits.append(CapabilityHit(
            rule_id="py.setup.top_level_code", category="install_script", api="setup.py", file=path, line=first,
            snippet=snippet_at(lines, first), source="ast", confidence=0.9,
            data={"statements": len(other_statements),
                  "kinds": sorted({type(statement).__name__ for statement in other_statements})},
        ))

    reported = set()

    for node in ast.walk(parsed.tree):

        if isinstance(node, ast.ClassDef):
            for base in node.bases:
                command = command_base(dotted(base, aliases))

                if command and command not in reported:
                    reported.add(command)
                    hits.append(CapabilityHit(
                        rule_id="py.setup.cmdclass_override", category="install_script", api=f"cmdclass[{command}]",
                        file=path, line=node.lineno, snippet=snippet_at(lines, node.lineno), source="ast",
                        confidence=0.9, data={"command": command, "class": node.name},
                    ))

        elif is_setup_call(node, aliases):
            for keyword in node.keywords:
                if keyword.arg == "cmdclass" and isinstance(keyword.value, ast.Dict):
                    for key in keyword.value.keys:
                        if isinstance(key, ast.Constant) and key.value in py_rules.INSTALL_COMMANDS and key.value not in reported:
                            reported.add(key.value)
                            hits.append(CapabilityHit(
                                rule_id="py.setup.cmdclass_override", category="install_script",
                                api=f"cmdclass[{key.value}]", file=path, line=key.lineno,
                                snippet=snippet_at(lines, key.lineno), source="ast", confidence=0.9,
                                data={"command": key.value},
                            ))

    return hits


def pyproject_hits(path: str, text: str) -> list:

    try:
        data = tomllib.loads(text)
    except (tomllib.TOMLDecodeError, ValueError):
        return []

    build = data.get("build-system")

    if not isinstance(build, dict):
        return []

    lines = text.splitlines()
    line = next((number for number, value in enumerate(lines, 1) if "build-backend" in value), None)
    backend = build.get("build-backend")
    hits = []

    if build.get("backend-path"):
        hits.append(CapabilityHit(
            rule_id="py.build.in_tree_backend", category="install_script", api="backend-path", file=path, line=line,
            snippet=snippet_at(lines, line), source="manifest", confidence=0.9,
            data={"backend": backend if isinstance(backend, str) else None},
        ))

    if isinstance(backend, str) and backend not in py_rules.REVIEWED_BACKENDS:
        hits.append(CapabilityHit(
            rule_id="py.build.unlisted_backend", category="install_script", api=backend[:80], file=path, line=line,
            snippet=snippet_at(lines, line), source="manifest", confidence=0.9, data={"backend": backend[:80]},
        ))

    return hits


def pth_hits(path: str, text: str) -> list:

    lines = text.splitlines()
    executable = [number for number, line in enumerate(lines, 1) if line.lstrip().startswith(("import ", "import\t"))]

    if not executable:
        return []

    return [CapabilityHit(
        rule_id="py.pth.exec_line", category="import_time_execution", api=".pth import line", file=path,
        line=executable[0], snippet=snippet_at(lines, executable[0]), source="manifest", confidence=0.95,
        data={"executable_lines": len(executable)},
    )]


def import_time_hits(hits) -> list:
    """
    One py.import_time_side_effect hit per __init__.py with
    module-level network, process or sensitive/bulk env access.
    """

    by_file = {}

    for hit in hits:
        if (
            posixpath.basename(hit.file) == "__init__.py"
            and hit.data.get("module_level")
            and hit.rule_id in IMPORT_TIME_RULES
        ):
            by_file.setdefault(hit.file, []).append(hit)

    results = []

    for path, file_hits in sorted(by_file.items()):
        first = min(file_hits, key=lambda hit: hit.line or 0)
        results.append(CapabilityHit(
            rule_id="py.import_time_side_effect", category="import_time_execution", api="module-level code",
            file=path, line=first.line, column=first.column, snippet=first.snippet, source="ast", confidence=0.85,
            data={"apis": sorted({hit.api for hit in file_hits})[:10],
                  "categories": sorted({hit.category for hit in file_hits})},
        ))

    return results


def module_files(snapshot, module: str) -> list:

    base = module.replace(".", "/")
    found = []

    for prefix in ("", "src/"):
        for candidate in (f"{prefix}{base}.py", f"{prefix}{base}/__init__.py"):
            if candidate in snapshot.files:
                found.append(candidate)

    return found


def entry_point_files(snapshot) -> list:

    found = set()

    for path in snapshot.files:

        if not path.endswith("entry_points.txt") or path not in snapshot.text:
            continue

        parser = configparser.RawConfigParser(strict=False, interpolation=None)
        parser.optionxform = str

        try:
            parser.read_string(snapshot.text[path])
        except configparser.Error:
            continue

        for section in ("console_scripts", "gui_scripts"):
            if not parser.has_section(section):
                continue

            for _, value in parser.items(section):
                module = value.split(":", 1)[0].strip().split("[", 1)[0].strip()

                if module:
                    found.update(module_files(snapshot, module))

    return sorted(found)


def analyze(snapshot, hits) -> tuple:
    """
    (hits, install_targets, entry_points) for a Python snapshot.
    """

    results = []
    targets = []

    for path in sorted(snapshot.files):

        text = snapshot.text.get(path)
        basename = posixpath.basename(path)

        if path == "setup.py" and text is not None:
            results.extend(setup_py_hits(path, text))
            targets.append(path)

        elif path == "pyproject.toml" and text is not None:
            results.extend(pyproject_hits(path, text))

        elif basename.endswith(".pth") and text is not None:
            found = pth_hits(path, text)
            results.extend(found)

            if found:
                targets.append(path)

        elif basename in ("sitecustomize.py", "usercustomize.py"):
            first = 1 if text else None
            results.append(CapabilityHit(
                rule_id="py.sitecustomize", category="import_time_execution", api=basename, file=path, line=first,
                snippet=snippet_at(text.splitlines(), first) if text else None, source="archive", confidence=0.9,
            ))
            targets.append(path)

    results.extend(import_time_hits(hits))

    return results, targets, entry_point_files(snapshot)
