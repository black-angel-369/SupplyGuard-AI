"""
JavaScript / TypeScript parsing with tree-sitter.

tree-sitter is an error-tolerant incremental parser with prebuilt
grammars, so modern and minified JavaScript is parsed without Node.js
and without executing anything: the parser only reads bytes.

Pinned (backend/requirements.txt), prebuilt win_amd64 wheels for
Python 3.12 verified on 2026-10-28:

    tree-sitter==0.26.0
    tree-sitter-javascript==0.25.0   (also parses JSX)
    tree-sitter-typescript==0.23.2   (typescript + tsx grammars)

Resource limits: tree-sitter 0.26 removed the per-parse timeout, and
its progress_callback (the replacement cancellation hook) crashed the
interpreter on Windows in our tests, so it is not used. Parsing is
bounded instead by the per-file and per-package byte caps below and by
the per-package process timeout in behavioral_engine.py.
"""

import posixpath
import threading


MAX_FILE_BYTES = 2 * 1024 * 1024

MAX_PACKAGE_PARSE_BYTES = 20 * 1024 * 1024

# Above this share of ERROR bytes the regex fallback also runs.
FALLBACK_ERROR_RATIO = 0.30

JS_EXTENSIONS = {
    ".js": "javascript", ".cjs": "javascript", ".mjs": "javascript", ".jsx": "javascript",
    ".ts": "typescript", ".mts": "typescript", ".cts": "typescript", ".tsx": "tsx",
}

DECLARATION_SUFFIXES = (".d.ts", ".d.mts", ".d.cts")

_languages = {}
_lock = threading.Lock()
_import_error = None

try:
    import tree_sitter
    import tree_sitter_javascript
    import tree_sitter_typescript
except ImportError as exc:  # pragma: no cover - depends on the install
    tree_sitter = None
    _import_error = type(exc).__name__


def parser_available() -> bool:
    """
    True if tree-sitter and both grammars can be loaded.
    """

    if tree_sitter is None:
        return False

    try:
        get_language("javascript")
        get_language("typescript")
    except Exception:
        return False

    return True


def get_language(name: str):

    with _lock:

        if name not in _languages:

            if name == "javascript":
                capsule = tree_sitter_javascript.language()
            elif name == "typescript":
                capsule = tree_sitter_typescript.language_typescript()
            elif name == "tsx":
                capsule = tree_sitter_typescript.language_tsx()
            else:
                raise ValueError(f"unknown grammar {name!r}")

            _languages[name] = tree_sitter.Language(capsule)

        return _languages[name]


def is_declaration_file(path: str) -> bool:
    return path.lower().endswith(DECLARATION_SUFFIXES)


def language_for(path: str) -> str | None:
    """
    Grammar name for an analyzable source path, or None (declaration
    files return None; callers count them separately).
    """

    lower = path.lower()

    if is_declaration_file(lower):
        return None

    return JS_EXTENSIONS.get(posixpath.splitext(lower)[1])


class ParsedSource:
    """
    A parsed file: tree, source bytes, line list and the share of
    bytes covered by ERROR (or MISSING) nodes.
    """

    def __init__(self, path: str, text: str, language: str):

        self.path = path
        self.text = text
        self.language = language
        self.source = text.encode("utf-8", errors="replace")
        self.lines = text.splitlines()

        parser = tree_sitter.Parser(get_language(language))
        self.tree = parser.parse(self.source)
        self.root = self.tree.root_node
        self.error_ratio = error_ratio(self.root, len(self.source))

    def node_text(self, node, limit: int | None = None) -> str:

        data = self.source[node.start_byte: node.end_byte if limit is None else min(node.end_byte, node.start_byte + limit)]

        return data.decode("utf-8", errors="replace")


def error_ratio(root, total_bytes: int) -> float:
    """
    Share of the file covered by ERROR nodes (overlapping ranges
    merged). MISSING nodes count as one byte each.
    """

    if total_bytes == 0 or not root.has_error:
        return 0.0

    ranges = []
    missing = 0
    stack = [root]

    while stack:

        node = stack.pop()

        if not node.has_error and not node.is_missing:
            continue

        if node.is_error:
            ranges.append((node.start_byte, node.end_byte))
            # Nested errors are inside this range already.
            continue

        if node.is_missing:
            missing += 1

        stack.extend(node.children)

    covered = 0
    end = -1

    for start, stop in sorted(ranges):

        if stop <= end:
            continue

        covered += stop - max(start, end)
        end = stop

    return min((covered + missing) / total_bytes, 1.0)


def parse_source(path: str, text: str) -> ParsedSource | None:
    """
    ParsedSource, or None if the extension is not analyzable.
    """

    language = language_for(path)

    if language is None:
        return None

    return ParsedSource(path, text, language)
