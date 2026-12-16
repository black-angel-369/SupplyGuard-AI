"""
Python obfuscation indicators that need the syntax tree, plus the
commercial-obfuscator check. The literal entropy, encoded blob, escape
density, long line and Trojan Source metrics are shared with
JavaScript (ml_engines/behavioral/obfuscation.py, language "python").

    obf.char_code_chain        "".join(chr(c) for c in ...), map(chr, ...),
                               chr(1) + chr(2) + ... (4 or more chr calls);
                               a join whose only loops run over range(),
                               with no indexing and no integer table
                               ("".join(chr(ord("a") + i % 26) for i in
                               range(n)), test data) is not counted
    obf.string_assembly_import __import__("o" + "s"), getattr(x, "sy" + "stem")
    obf.decode_then_execute    detected by the extractor's taint tracking
    obf.commercial_obfuscator  a PyArmor / pytransform runtime module or
                               an import of one
"""

import ast
import posixpath

from ml_engines.behavioral.capability_rules import PYARMOR_MODULE
from ml_engines.behavioral.models import CapabilityHit


def count_chr_calls(node: ast.AST, limit: int = 64) -> int:

    count = 0

    for child in ast.walk(node):

        if isinstance(child, ast.Call) and isinstance(child.func, ast.Name) and child.func.id == "chr":
            count += 1

        elif isinstance(child, ast.Name) and child.id == "chr" and isinstance(getattr(child, "ctx", None), ast.Load):
            # map(chr, ...) passes chr itself.
            count += 1

        if count >= limit:
            break

    return count


INTEGER_TABLE_MIN = 4


def has_integer_table(node: ast.AST) -> bool:
    """
    A list / tuple / set of at least 4 integer constants (an encoded
    string such as [111, 115, 46, 115, ...]).
    """

    for child in ast.walk(node):
        if isinstance(child, (ast.List, ast.Tuple, ast.Set)):
            integers = [item for item in child.elts if isinstance(item, ast.Constant) and type(item.value) is int]

            if len(integers) >= INTEGER_TABLE_MIN:
                return True

    return False


def only_counts_over_range(node: ast.AST) -> bool:
    """
    True when every comprehension loop of node iterates over range()
    and nothing is indexed: characters computed from a counter
    (generated text), not decoded from data (codes[i]).
    """

    children = list(ast.walk(node))
    loops = [child for child in children if isinstance(child, ast.comprehension)]

    if any(isinstance(child, ast.Subscript) for child in children):
        return False

    return bool(loops) and all(
        isinstance(loop.iter, ast.Call) and isinstance(loop.iter.func, ast.Name) and loop.iter.func.id == "range"
        for loop in loops
    )


def is_chr_join(call: ast.Call) -> bool:
    """
    "".join(<something built from chr>), unless it only turns a range()
    counter into characters.
    """

    if not (
        isinstance(call.func, ast.Attribute)
        and call.func.attr == "join"
        and isinstance(call.func.value, ast.Constant)
        and isinstance(call.func.value.value, str)
        and len(call.args) == 1
        and count_chr_calls(call.args[0]) >= 1
    ):
        return False

    argument = call.args[0]

    return has_integer_table(argument) or not only_counts_over_range(argument)


def is_chr_concatenation(node: ast.BinOp) -> bool:
    return isinstance(node.op, ast.Add) and count_chr_calls(node) >= 4


def assembled_string(node: ast.AST) -> str | None:
    """
    Value of "a" + "b" (+ ...) or "".join(["a", "b"]) made only of
    string constants, or None.
    """

    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left = assembled_string(node.left) if not isinstance(node.left, ast.Constant) else node.left.value
        right = assembled_string(node.right) if not isinstance(node.right, ast.Constant) else node.right.value

        if isinstance(left, str) and isinstance(right, str):
            return left + right

        return None

    if (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "join"
        and isinstance(node.func.value, ast.Constant)
        and isinstance(node.func.value.value, str)
        and len(node.args) == 1
        and isinstance(node.args[0], (ast.List, ast.Tuple))
        and all(isinstance(item, ast.Constant) and isinstance(item.value, str) for item in node.args[0].elts)
    ):
        return node.func.value.value.join(item.value for item in node.args[0].elts)

    return None


def commercial_obfuscator_hits(files: dict, imported_modules: dict) -> list:
    """
    files: {path: entry}; imported_modules: {module: (path, line)}.
    """

    hits = []
    seen = set()

    for path in sorted(files):

        parts = path.split("/")

        for part in parts[:-1] + [posixpath.splitext(parts[-1])[0]]:
            if PYARMOR_MODULE.match(part) and part not in seen:
                seen.add(part)
                hits.append(CapabilityHit(
                    rule_id="obf.commercial_obfuscator", category="obfuscation", api=part, file=path,
                    source="archive", confidence=0.9,
                    data={"runtime": part, "note": "commercial obfuscation hinders review; it is not inherently malicious"},
                ))

    for module, (path, line) in sorted(imported_modules.items()):
        root = module.split(".")[0]

        if PYARMOR_MODULE.match(root) and root not in seen:
            seen.add(root)
            hits.append(CapabilityHit(
                rule_id="obf.commercial_obfuscator", category="obfuscation", api=root, file=path, line=line,
                source="ast", confidence=0.9,
                data={"runtime": root, "note": "commercial obfuscation hinders review; it is not inherently malicious"},
            ))

    return hits
