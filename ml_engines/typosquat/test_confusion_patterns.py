"""
Attack-type taxonomy, OSA alignment and keyboard adjacency (pure
functions; no model needed).
"""

import pytest

from ml_engines.typosquat import confusion_patterns as patterns
from ml_engines.typosquat.keyboard_layout import is_adjacent


def types_of(candidate, reference, ecosystem="npm"):
    return patterns.classify_edit(candidate, reference, ecosystem)[0]


# ------------------------------------------------------------
# OSA ALIGNMENT
# ------------------------------------------------------------

@pytest.mark.parametrize("candidate, reference, distance", [
    ("lodash", "lodash", 0),
    ("lodahs", "lodash", 1),
    ("expresss", "express", 1),
    ("expres", "express", 1),
    ("axioa", "axios", 1),
    ("rnoment", "moment", 2),
    ("", "abc", 3),
])
def test_osa_distance(candidate, reference, distance):

    assert patterns.osa_alignment(candidate, reference)[0] == distance


def test_backtrace_operations():

    _, transposed = patterns.osa_alignment("lodahs", "lodash")
    _, inserted = patterns.osa_alignment("expresss", "express")
    _, omitted = patterns.osa_alignment("expres", "express")
    _, substituted = patterns.osa_alignment("axioa", "axios")

    assert transposed == [{"op": "transpose", "position": 4, "from": "sh", "to": "hs"}]
    assert inserted[0]["op"] == "insert" and inserted[0]["to"] == "s"
    # Either "s" of "express" could be the missing one; the backtrace
    # deterministically reports the first.
    assert omitted == [{"op": "delete", "position": 5, "from": "s", "to": ""}]
    assert substituted == [{"op": "substitute", "position": 4, "from": "s", "to": "a"}]


def test_names_are_capped_at_214_characters():

    distance, _ = patterns.osa_alignment("a" * 1000, "b" * 1000)

    assert distance == patterns.MAX_NAME_LENGTH


# ------------------------------------------------------------
# CLASSIFICATION (examples from the Phase 5 brief)
# ------------------------------------------------------------

def test_transposition():
    assert types_of("lodahs", "lodash") == ["transposition"]
    assert types_of("reqeust", "request") == ["transposition"]
    assert types_of("axois", "axios") == ["transposition"]


def test_repetition():
    assert types_of("expresss", "express") == ["insertion", "repetition"]


def test_omission_and_insertion():
    assert types_of("expres", "express") == ["omission"]
    assert types_of("expressx", "express") == ["insertion"]


def test_delimiter_confusion_npm():
    assert types_of("crossenv", "cross-env") == ["delimiter_confusion"]
    assert types_of("cross_env", "cross-env") == ["delimiter_confusion"]


def test_delimiter_confusion_is_disabled_for_pypi():
    # python-dateutil and python_dateutil are the same PyPI project.
    attack_types, evidence = patterns.classify_edit("python_dateutil", "python-dateutil", "pypi")

    assert attack_types == []
    assert evidence["distance"] == 0


def test_multi_character_lookalike():

    attack_types, evidence = patterns.classify_edit("rnoment", "moment")

    assert attack_types == ["ascii_lookalike"]
    assert evidence["lookalikes"] == [{"shown": "rn", "imitates": "m"}]
    assert types_of("vvebpack", "webpack") == ["ascii_lookalike"]
    assert types_of("clebug", "debug") == ["ascii_lookalike"]


def test_single_character_lookalike_and_keyboard():

    assert types_of("djang0", "django", "pypi") == ["substitution", "ascii_lookalike"]
    assert types_of("l0dash", "lodash") == ["substitution", "ascii_lookalike"]
    assert types_of("axioa", "axios") == ["substitution", "keyboard_adjacent"]
    # Not adjacent, not confusable: plain substitution.
    assert types_of("axiom", "axios") == ["substitution"]


def test_scope_confusion_types():

    assert "scope_confusion" in types_of("@typess/node", "@types/node")
    assert "scope_confusion" in types_of("types-node", "@types/node")
    # Same-scope family members are never scope confusion.
    assert "scope_confusion" not in types_of("@babel/preset-env", "@babel/core")


def test_non_ascii_name_is_flagged():

    assert "non_ascii_name" in types_of("lodаsh", "lodash")
    assert patterns.ascii_fold("lödash") == "lodash"


def test_keyboard_layout():

    assert is_adjacent("s", "a") and is_adjacent("s", "d") and is_adjacent("s", "w")
    assert is_adjacent("g", "b") and is_adjacent("1", "q")
    assert not is_adjacent("s", "p")
    assert not is_adjacent("s", "s")


# ------------------------------------------------------------
# COMBOSQUAT / SCOPE
# ------------------------------------------------------------

def test_combosquat_split():

    assert patterns.combosquat_split("lodash-utils", "lodash", "npm") == {
        "before": [], "after": ["utils"], "affixes": ["utils"],
    }
    assert patterns.combosquat_split("node-axios-cli", "axios", "npm")["affixes"] == ["node", "cli"]
    assert patterns.combosquat_split("python-requests-utils", "requests", "pypi")["affixes"] == ["python", "utils"]
    assert patterns.combosquat_split("requests3", "requests", "pypi")["affixes"] == ["3"]


def test_combosquat_requires_affix_tokens():

    # react-dom: "dom" is not an affix; lodash.merge is a sub-package.
    assert patterns.combosquat_split("react-dom", "react", "npm") is None
    assert patterns.combosquat_split("lodash-merge", "lodash", "npm") is None
    # Scoped names are handled by the scope rules.
    assert patterns.combosquat_split("@x/lodash-utils", "lodash", "npm") is None
    # The reference must be whole tokens: "lodashutils" is not a combosquat.
    assert patterns.combosquat_split("lodashutils", "lodash", "npm") is None


def test_pattern_confidence_formulas():

    assert patterns.pattern_confidence("ascii_lookalike", 0.5, 0.5) == round(0.75 + 0.075 + 0.05, 4)
    assert patterns.pattern_confidence("combosquat", 0.5, 1.0, rank=1, top_n=1000) == 0.85
    assert patterns.pattern_confidence("combosquat", 0.5, 0.0, rank=1000, top_n=1000) == round(0.45 + 0.15 * 0.001, 4)
    assert patterns.pattern_confidence("scope_confusion", 1.0, 1.0) == 1.0

    with pytest.raises(ValueError):
        patterns.pattern_confidence("legacy", 1, 1)
