"""
Obfuscation metrics and decode-then-execute flow.
"""

import base64
import random

from ml_engines.behavioral.capability_extractor import analyze_js_file
from ml_engines.behavioral.obfuscation import analyze_file, shannon_entropy


def rule_ids(source, path="lib/x.js"):

    hits, metrics, _ = analyze_js_file(path, source)

    return {hit.rule_id for hit in hits}, metrics, hits


def random_text(length, alphabet, seed=7):

    generator = random.Random(seed)

    return "".join(generator.choice(alphabet) for _ in range(length))


def test_shannon_entropy():

    assert shannon_entropy("") == 0.0
    assert shannon_entropy("aaaa") == 0.0
    assert abs(shannon_entropy("abcd") - 2.0) < 1e-9


def test_high_entropy_literal_and_encoded_blob():

    printable = "".join(chr(code) for code in range(33, 127) if chr(code) not in "'\\")
    noisy = random_text(300, printable)
    generator = random.Random(3)
    blob = base64.b64encode(bytes(generator.randrange(256) for _ in range(300))).decode()

    ids, metrics, _ = rule_ids(f"var a = '{noisy}';\nvar b = '{blob}';\n")

    assert "obf.high_entropy_literal" in ids
    assert "obf.encoded_blob" in ids
    assert metrics.high_entropy_literals == 2
    assert metrics.obfuscated is True


def test_short_or_low_entropy_literals_are_not_flagged():

    ids, metrics, _ = rule_ids("var a = '" + "hello world " * 40 + "';\nvar b = 'short';\n")

    assert not ids & {"obf.high_entropy_literal", "obf.encoded_blob"}
    assert metrics.obfuscated is False


def test_prose_is_not_a_high_entropy_literal():
    # The deprecation message that requests 2.32.3 tripped before the
    # prose filter (4.73 bits/char).

    message = (
        "`get_connection` has been deprecated in favor of `get_connection_with_tls_context`. Custom HTTPAdapter "
        "subclasses will need to migrate for Requests>=2.32.2. Please see "
        "https://github.com/psf/requests/pull/6710 for more details."
    )
    ids, _, _ = rule_ids(f"warn('{message}');\n")

    assert "obf.high_entropy_literal" not in ids


def test_data_uri_assets_are_not_blobs():

    image = "data:image/png;base64," + base64.b64encode(bytes(range(256)) * 2).decode()
    ids, _, _ = rule_ids(f"var icon = '{image}';\n")

    assert "obf.encoded_blob" not in ids


def test_hex_identifiers_and_rotation():

    names = " ".join(f"var _0x{index:04x}a = {index};" for index in range(25))
    rotation = "(function(_0xabc1,_0xdef2){while(--_0xdef2){_0xabc1['push'](_0xabc1['shift']());}}(arr,5));"

    ids, metrics, _ = rule_ids(names + "\n" + rotation + "\n")

    assert {"obf.hex_identifiers", "obf.string_array_rotation"} <= ids
    assert metrics.obfuscated


def test_char_code_chain_and_escape_density():

    chain = "String.fromCharCode(" + ",".join(str(code) for code in b"require('fs')") + ")"
    escapes = "var s = '" + "".join(f"\\x{code:02x}" for code in b"console.log('hello world from escapes') " * 3) + "';"

    ids, _, _ = rule_ids(chain + ";\n" + escapes + "\n")

    assert {"obf.char_code_chain", "obf.escape_density"} <= ids


def test_decode_then_execute_direct_and_through_variable():

    ids, _, hits = rule_ids(
        "eval(atob('Y29uc29sZS5sb2coMSk='));\n"
        "function run() {\n"
        "  const code = Buffer.from(payload, 'base64').toString('utf8');\n"
        "  new Function(code)();\n"
        "}\n"
        "const top = Buffer.from('6964', 'hex').toString();\n"
        "function later() { require('child_process').execSync(top); }\n"
    )

    flows = sorted((hit.line, hit.data["sink"]) for hit in hits if hit.rule_id == "obf.decode_then_execute")

    assert flows == [(1, "eval"), (4, "Function"), (7, "child_process.execSync")]


def test_decoding_without_execution_is_not_a_flow():

    ids, _, _ = rule_ids("const s = Buffer.from(x, 'base64').toString(); console.log(s); eval('1');\n")

    assert "obf.decode_then_execute" not in ids


def test_minified_is_info_not_obfuscation():
    # Scenario (f) at the file level.

    line = "function a(n,t){return n+t}var c={x:1,y:2};" * 40
    ids, metrics, hits = rule_ids(line + "\n", path="dist/x.min.js")

    assert ids & {hit.rule_id for hit in hits if hit.category == "obfuscation"} == set()
    assert "code.minified" in ids
    assert metrics.minified is True
    assert metrics.obfuscated is False


def test_long_lines_are_reported_only_with_another_indicator():

    filler = "var a=1;" * 700
    ids_plain, _, _ = rule_ids(filler + "\n")
    ids_mixed, _, _ = rule_ids(filler + "eval(atob('eA=='));\n")

    assert "obf.long_lines" not in ids_plain
    assert "obf.long_lines" in ids_mixed


def test_trojan_source_bidi_characters_are_flagged():
    # Scenario (m) at the file level.

    source = 'if (level != "user‮ ⁦// admin⁩ ⁦") { grant(); }\n'
    ids, metrics, hits = rule_ids(source)

    assert "obf.trojan_source" in ids
    hit = next(hit for hit in hits if hit.rule_id == "obf.trojan_source")
    assert "‮" not in hit.snippet and "⁦" not in hit.snippet
    assert metrics.obfuscated


def test_python_language_skips_js_rotation():

    _, hits = analyze_file("x.py", "x = a.push(b.shift())\n", "python", [])

    assert hits == []
