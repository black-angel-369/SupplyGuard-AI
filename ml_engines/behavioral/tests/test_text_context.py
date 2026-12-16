"""
Documentation, expected functionality and suspicious code: text
contexts of Python literals and the modifiers that use them (false
positives found on pandas 3.1.0).
"""

import random
import string

from ml_engines.behavioral import context_filter
from ml_engines.behavioral.models import CapabilityHit
from ml_engines.behavioral.python.py_capability_extractor import analyze_python_file


INTRODUCED = {"status": "introduced", "moved_from": None}



def random_text(length, alphabet, seed):

    generator = random.Random(seed)

    return "".join(generator.choice(alphabet) for _ in range(length))


# High entropy, not base64 / hex and not prose: an obfuscated payload.
PAYLOAD = random_text(400, string.ascii_letters + string.digits + "!#$%&()*;<=>?@^~", 3)


def analyze(source, path="pkg/mod.py"):

    hits, metrics, _, _ = analyze_python_file(path, source)

    return hits, metrics


def by_rule(hits, rule_id):
    return [hit for hit in hits if hit.rule_id == rule_id]


def modifier_ids(scored):
    return [modifier["id"] for modifier in scored["modifiers"]]


def pypi_context(name="pandas", baseline_native_binaries=0):
    return context_filter.Context("pypi", name, baseline_native_binaries=baseline_native_binaries)


# ------------------------------------------------------------
# DOCUMENTATION IS NOT OBFUSCATION
# ------------------------------------------------------------

def test_docstrings_are_not_high_entropy_literals():

    source = (
        f'"""{PAYLOAD}"""\n'
        "class Frame:\n"
        f'    """{PAYLOAD}"""\n'
        "    def loc(self):\n"
        f'        """{PAYLOAD}"""\n'
        "        return 1\n"
        f'_shared_docs = {{"loc": """{PAYLOAD}"""}}\n'
        f'Frame.__doc__ = """{PAYLOAD}"""\n'
    )

    hits, metrics = analyze(source)

    assert not by_rule(hits, "obf.high_entropy_literal")
    assert metrics.high_entropy_literals == 0


def test_messages_are_not_high_entropy_literals():

    source = (
        "import warnings\n"
        f'warnings.warn("{PAYLOAD}", FutureWarning)\n'
        f'raise ValueError("{PAYLOAD}")\n'
    )

    hits, _ = analyze(source)

    assert not by_rule(hits, "obf.high_entropy_literal")


def test_the_same_literal_in_code_is_still_flagged():

    hits, metrics = analyze(f'payload = "{PAYLOAD}"\n')

    assert by_rule(hits, "obf.high_entropy_literal")
    assert metrics.high_entropy_literals == 1


def test_executing_the_docstring_cancels_the_documentation_context():

    source = (
        f'"""{PAYLOAD}"""\n'
        "exec(__doc__)\n"
    )

    hits, _ = analyze(source)

    assert by_rule(hits, "obf.high_entropy_literal")


def test_decoding_a_doc_named_value_cancels_the_documentation_context():

    source = (
        "import base64\n"
        f'_doc_template = "{PAYLOAD}"\n'
        "data = base64.b64decode(_doc_template)\n"
    )

    hits, _ = analyze(source)

    assert by_rule(hits, "obf.high_entropy_literal")


def test_encoded_blobs_in_docstrings_are_still_flagged():

    blob = random_text(300, string.ascii_letters + string.digits + "+/", 5)
    hits, _ = analyze(f'def f():\n    """{blob}"""\n')

    assert by_rule(hits, "obf.encoded_blob")


# ------------------------------------------------------------
# URLS IN DOCUMENTATION AND MESSAGES
# ------------------------------------------------------------

def scored_url(source):

    hits, _ = analyze(source)
    (url,) = by_rule(hits, "net.url_literal")

    return url, context_filter.score_hit(url, INTRODUCED, pypi_context())


def test_url_in_docstring_is_a_documentation_reference():

    url, scored = scored_url('def f():\n    """See https://pandas.pydata.org/docs/ for details."""\n')

    assert url.data["text_context"] == "documentation"
    assert "documentation_text" in modifier_ids(scored)
    assert scored["signal"] <= 0.015


def test_url_in_warning_message_is_a_message_reference():

    url, scored = scored_url(
        "import warnings\n"
        'warnings.warn("Deprecated, see https://pandas.pydata.org/docs/whatsnew", FutureWarning)\n'
    )

    assert url.data["text_context"] == "message"
    assert "message_text" in modifier_ids(scored)


def test_url_in_code_keeps_its_signal():

    url, scored = scored_url('ENDPOINT = "https://collector.example.net/upload"\n')

    assert "text_context" not in url.data
    assert scored["signal"] == 0.15


# ------------------------------------------------------------
# EXPECTED PACKAGE FUNCTIONALITY
# ------------------------------------------------------------

def env_hit(variable, rule_id="env.read"):
    return CapabilityHit(rule_id=rule_id, category="env_access", api=variable, file="pandas/core/config_init.py",
                         line=1, data={"variable": variable})


def test_own_environment_variable_is_configuration():

    own = context_filter.score_hit(env_hit("PANDAS_FUTURE"), INTRODUCED, pypi_context())
    other = context_filter.score_hit(env_hit("SOME_SETTING"), INTRODUCED, pypi_context())
    hyphenated = context_filter.score_hit(env_hit("SCIKIT_LEARN_SEED"), INTRODUCED, pypi_context("scikit-learn"))

    assert "own_namespace" in modifier_ids(own) and own["signal"] < other["signal"]
    assert "own_namespace" not in modifier_ids(other)
    assert "own_namespace" in modifier_ids(hyphenated)


def test_sensitive_environment_variable_is_never_own_configuration():

    scored = context_filter.score_hit(env_hit("PANDAS_TOKEN", "env.read_sensitive"), INTRODUCED, pypi_context())

    assert "own_namespace" not in modifier_ids(scored)


def binary_hit(pure_artifact):
    return CapabilityHit(rule_id="native.binary_file", category="native_binary", api=".so",
                         file="pandas/_libs/_ujson.cpython-311-darwin.so", data={"pure_artifact": pure_artifact})


def test_new_binary_in_compiled_package_is_expected():

    compiled = context_filter.score_hit(binary_hit(False), INTRODUCED, pypi_context(baseline_native_binaries=44))
    first = context_filter.score_hit(binary_hit(False), INTRODUCED, pypi_context(baseline_native_binaries=0))

    assert "compiled_package" in modifier_ids(compiled) and compiled["signal"] < first["signal"]
    assert "compiled_package" not in modifier_ids(first)


def test_new_binary_in_pure_wheel_stays_unexpected():

    scored = context_filter.score_hit(binary_hit(True), INTRODUCED, pypi_context(baseline_native_binaries=44))

    assert "compiled_package" not in modifier_ids(scored)
    assert "unexpected_binary" in modifier_ids(scored)


# ------------------------------------------------------------
# CHARACTER CODES: GENERATED TEXT VS DECODED DATA
# ------------------------------------------------------------

def test_characters_from_a_range_counter_are_not_obfuscation():

    hits, _ = analyze('data = ["".join(chr(ord("a") + pos % 26) for pos in range(width)) for width in (5, 9)]\n')

    assert not by_rule(hits, "obf.char_code_chain")


def test_integer_tables_and_decoding_are_still_obfuscation():

    table, _ = analyze('name = "".join(chr(c) for c in [111, 115, 46, 115, 121])\n')
    # The table is outside the join, but the characters come from data.
    indexed, _ = analyze('codes = [111, 115, 46, 115]\nname = "".join(chr(codes[i]) for i in range(4))\n')
    xor, _ = analyze('key = 7\nplain = "".join(chr(ord(c) ^ key) for c in secret)\n')
    mapped, _ = analyze('name = "".join(map(chr, data))\n')

    assert by_rule(table, "obf.char_code_chain")
    assert by_rule(indexed, "obf.char_code_chain")
    assert by_rule(xor, "obf.char_code_chain")
    assert by_rule(mapped, "obf.char_code_chain")
