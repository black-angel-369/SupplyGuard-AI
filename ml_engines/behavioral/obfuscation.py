"""
File-level obfuscation metrics (JavaScript and Python share them).

Indicators (rule ids in capability_rules.py):

    obf.high_entropy_literal   literal >= 200 chars, entropy >= 4.5 bits/char
    obf.encoded_blob           base64 / hex literal >= 200 chars
    obf.hex_identifiers        >= 20 _0x[0-9a-f]{4,} identifiers
    obf.char_code_chain        String.fromCharCode / chr() chains
                               (reported by the language extractor)
    obf.escape_density         >= 40 \\x / \\u escapes covering >= 10% of the file
    obf.string_array_rotation  push(shift()) string-table rotation
    obf.long_lines             lines > 5,000 chars, only with another indicator
    obf.decode_then_execute    reported by the language extractor
    obf.trojan_source          bidi control characters

Minified code also has long lines, but short identifiers, low literal
entropy and no decode-then-execute. A file with long lines and none of
the other indicators is reported once as "code.minified" (info), never
as obfuscation.

Data-URI assets (data:image/..., data:font/...) are encoded on purpose
and are not counted as encoded blobs.

Literals may carry a text context (Python only, see
python/py_capability_extractor.py): "documentation" (docstrings,
doc-named values) and "message" (warning / log / exception text) are
never executed, so they are not checked for high entropy. They are
still checked for encoded blobs and bidi characters.
"""

import math
import re
from collections import Counter

from ml_engines.behavioral.models import BIDI_CHARACTERS, CapabilityHit, FileMetrics, snippet_at


LITERAL_MIN_LENGTH = 200

ENTROPY_THRESHOLD = 4.5

PROSE_MIN_TOKENS = 10

PROSE_WORD_SHARE = 0.6

PROSE_WORD = re.compile(r"[\"'(`]?[A-Za-z][A-Za-z'\-]*[.,;:!?)\"'`]?")

LONG_LINE = 5000

MINIFIED_LINE = 1000

HEX_IDENTIFIER = re.compile(r"\b_0x[0-9a-fA-F]{4,}\b")

HEX_IDENTIFIER_MIN = 20

ESCAPE = re.compile(r"\\x[0-9a-fA-F]{2}|\\u[0-9a-fA-F]{4}|\\u\{[0-9a-fA-F]{1,6}\}")

ESCAPE_MIN = 40

ESCAPE_SHARE = 0.10

BASE64_BLOB = re.compile(r"^[A-Za-z0-9+/_-]{200,}={0,2}$")

HEX_BLOB = re.compile(r"^(?:[0-9a-fA-F]{2}){100,}$")

# Encoded random data is close to the alphabet's maximum (6 bits for
# base64, 4 for hex); long identifiers or repeated words are not.
BASE64_MIN_ENTROPY = 4.0

HEX_MIN_ENTROPY = 3.0

DATA_URI_ASSET = re.compile(r"^data:(?:image|font|audio|video|application/(?:font|x-font|octet-stream))[\w/+.-]*;base64,", re.I)

# javascript-obfuscator's string table rotation: arr.push(arr.shift())
# (also in bracket form arr['push'](arr['shift']())).
ROTATION = re.compile(
    r"""\.push\(\s*[\w$]+\.shift\(\)\s*\)|\[\s*['"]push['"]\s*\]\(\s*[\w$]+\[\s*['"]shift['"]\s*\]\(\)\s*\)"""
)

STRONG_INDICATORS = (
    "obf.high_entropy_literal", "obf.hex_identifiers", "obf.char_code_chain", "obf.escape_density",
    "obf.string_array_rotation", "obf.decode_then_execute", "obf.trojan_source",
)

MAX_HITS_PER_INDICATOR = 3

METRIC_LABELS = {
    "obf.high_entropy_literal": "high-entropy string literal",
    "obf.encoded_blob": "encoded data blob",
    "obf.hex_identifiers": "_0x generated identifiers",
    "obf.escape_density": "dense \\x/\\u escapes",
    "obf.string_array_rotation": "string array rotation",
    "obf.trojan_source": "bidirectional control characters",
    "obf.long_lines": "very long lines",
    "code.minified": "minified file",
}


def shannon_entropy(value: str) -> float:
    """
    Shannon entropy in bits per character (math.log2).
    """

    if not value:
        return 0.0

    counts = Counter(value)
    total = len(value)

    return -sum((count / total) * math.log2(count / total) for count in counts.values())


def is_prose(value: str) -> bool:
    """
    Natural-language text (docstrings, error messages) can reach 4.5
    bits/char. It is mostly plain words separated by spaces, while
    encoded or packed payloads have no spaces and code has few plain
    words. Found on requests 2.32.3 and flask 3.1.0 (see
    BEHAVIORAL_ENGINE.md).
    """

    tokens = value.split()

    if len(tokens) < PROSE_MIN_TOKENS:
        return False

    words = sum(1 for token in tokens if PROSE_WORD.fullmatch(token))

    return words / len(tokens) >= PROSE_WORD_SHARE


def line_of_offset(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


def analyze_file(
    path: str,
    text: str,
    language: str,
    literals: list,
    flow_lines: dict | None = None,
    parse_error_ratio: float = 0.0,
    parser: str = "ast",
) -> tuple:
    """
    (FileMetrics, [CapabilityHit]) for one file.

    literals: [(value, line)] or [(value, line, text_context)] string
    literals from the parser.
    flow_lines: {"obf.char_code_chain": [lines], "obf.decode_then_execute":
    [lines], ...} from the language extractor; they count as indicators
    here (the extractor reports the hits itself).
    """

    flow_lines = flow_lines or {}
    lines = text.splitlines()
    lengths = [len(line) for line in lines] or [0]
    hits = []
    indicators = set(key for key, value in flow_lines.items() if value)

    def add(rule_id, line, data):

        hits.append(CapabilityHit(
            rule_id=rule_id,
            category="minified_code" if rule_id == "code.minified" else "obfuscation",
            api=METRIC_LABELS[rule_id],
            file=path,
            line=line,
            snippet=snippet_at(lines, line),
            source="metric",
            confidence=0.8,
            data=data,
        ))
        indicators.add(rule_id)

    # String literals: entropy and encoded blobs.
    max_entropy = 0.0
    high_entropy = 0
    flagged_entropy = flagged_blob = 0

    for value, line, *rest in literals:

        text_context = rest[0] if rest else None

        if len(value) < LITERAL_MIN_LENGTH:
            continue

        if DATA_URI_ASSET.match(value):
            continue

        entropy = shannon_entropy(value)
        max_entropy = max(max_entropy, entropy)
        # Encoders wrap lines; spaces between words are not encoding.
        compact = re.sub(r"[\r\n]+", "", value)
        is_hex = bool(HEX_BLOB.match(compact)) and entropy >= HEX_MIN_ENTROPY
        is_base64 = bool(BASE64_BLOB.match(compact)) and entropy >= BASE64_MIN_ENTROPY

        if is_hex or is_base64:

            if flagged_blob < MAX_HITS_PER_INDICATOR:
                add("obf.encoded_blob", line, {
                    "length": len(value),
                    "entropy": round(entropy, 2),
                    "encoding": "hex" if is_hex else "base64",
                })
                flagged_blob += 1

            if entropy >= ENTROPY_THRESHOLD:
                high_entropy += 1
            continue

        if entropy >= ENTROPY_THRESHOLD and text_context is None and not is_prose(value):
            high_entropy += 1

            if flagged_entropy < MAX_HITS_PER_INDICATOR:
                add("obf.high_entropy_literal", line, {"length": len(value), "entropy": round(entropy, 2)})
                flagged_entropy += 1

    # Generated _0x identifiers.
    hex_identifiers = HEX_IDENTIFIER.findall(text)

    if len(hex_identifiers) >= HEX_IDENTIFIER_MIN:
        first = HEX_IDENTIFIER.search(text)
        add("obf.hex_identifiers", line_of_offset(text, first.start()), {
            "count": len(hex_identifiers),
            "distinct": len(set(hex_identifiers)),
        })

    # Escape density.
    escapes = ESCAPE.findall(text)
    escape_chars = sum(len(item) for item in escapes)

    if len(escapes) >= ESCAPE_MIN and text and escape_chars / len(text) >= ESCAPE_SHARE:
        first = ESCAPE.search(text)
        add("obf.escape_density", line_of_offset(text, first.start()), {
            "escapes": len(escapes),
            "share": round(escape_chars / len(text), 3),
        })

    # String-table rotation (JavaScript only).
    if language != "python":
        rotation = ROTATION.search(text)

        if rotation:
            add("obf.string_array_rotation", line_of_offset(text, rotation.start()), {})

    # Trojan Source: bidi controls anywhere (literals or comments).
    bidi_lines = [number for number, line in enumerate(lines, 1) if BIDI_CHARACTERS.search(line)]

    for number in bidi_lines[:MAX_HITS_PER_INDICATOR]:
        add("obf.trojan_source", number, {"lines_with_bidi": len(bidi_lines)})

    long_lines = [number for number, length in enumerate(lengths, 1) if length > LONG_LINE]
    strong = indicators & set(STRONG_INDICATORS)

    if long_lines and strong:
        add("obf.long_lines", long_lines[0], {"count": len(long_lines), "max_length": max(lengths)})

    minified = max(lengths) > MINIFIED_LINE and not strong

    if minified:
        add("code.minified", None, {"max_line_length": max(lengths), "lines": len(lines)})

    metrics = FileMetrics(
        path=path,
        language=language,
        size=len(text.encode("utf-8", errors="replace")),
        lines=len(lines),
        max_line_length=max(lengths),
        string_literals=len(literals),
        high_entropy_literals=high_entropy,
        max_literal_entropy=max_entropy,
        parse_error_ratio=parse_error_ratio,
        parser=parser,
        minified=minified,
        obfuscated=bool(strong),
        indicators=sorted(indicators),
    )

    return metrics, hits
