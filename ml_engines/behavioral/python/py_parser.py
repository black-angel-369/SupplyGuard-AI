"""
Python source parsing with the standard library ast module.

ast.parse only builds a syntax tree: internally it calls compile()
with the PyCF_ONLY_AST flag, which never produces a code object, so
nothing from the package runs. exec, eval, compile(..., "exec"),
importlib and runpy are never used on package content (a sentinel
test asserts this).

Order of attempts:
    1. ast.parse(source)                       current grammar
    2. ast.parse(source, feature_version=(3, 8))
    3. None -> the caller uses the regex fallback (typically Python 2
       code: print statements, "except X, e", backticks)
"""

import ast
import warnings
from dataclasses import dataclass


@dataclass
class ParsedPython:

    path: str
    text: str
    tree: ast.AST
    mode: str
    lines: list


def parse_python(path: str, text: str) -> ParsedPython | None:
    """
    ParsedPython, or None if the source does not parse.
    """

    for mode, options in (("ast", {}), ("ast-3.8", {"feature_version": (3, 8)})):

        try:
            with warnings.catch_warnings():
                # Invalid escape sequences etc. in package code are not
                # our warnings to show.
                warnings.simplefilter("ignore")
                tree = ast.parse(text, filename=path, **options)
        except (SyntaxError, ValueError, RecursionError, MemoryError, OverflowError):
            continue

        return ParsedPython(path=path, text=text, tree=tree, mode=mode, lines=text.splitlines())

    return None
