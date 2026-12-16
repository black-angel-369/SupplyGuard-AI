"""
Attack-type taxonomy for typosquat candidates (pure functions).

classify_edit(candidate, reference, ecosystem) explains HOW a name
differs from the popular name it resembles:

    substitution        one character replaced            raect -> react? (no: transposition)
    insertion           an extra character                expresss
    omission            a missing character               expres
    transposition       two adjacent characters swapped   lodahs
    repetition          an inserted character doubles its neighbor (expresss)
    delimiter_confusion only "-", "_", "." differ          crossenv vs cross-env (npm only;
                        on PyPI these names are the same project, PEP 503)
    ascii_lookalike     confusable characters             rnoment (rn->m), djang0 (0->o)
    keyboard_adjacent   a substitution between neighboring QWERTY keys (axios -> axioa)
    combosquat          the popular name as a whole token plus affix tokens (lodash-utils)
    scope_confusion     a scope that imitates a popular scope (@typess/node) or an
                        unscoped name mirroring a scoped package (types-node, babel-core-x)
    non_ascii_name      characters outside ASCII (npm forbids them in new names; they
                        only appear in legacy or corrupted entries)

The edit operations come from an optimal-string-alignment
(restricted Damerau-Levenshtein) dynamic program with a backtrace,
O(n*m) time and memory, names capped at MAX_NAME_LENGTH (npm's 214).
Operations describe how the reference was changed into the candidate:
"position" is the index in the candidate (for "delete", the index
where the missing character would be).

Unicode homoglyphs (Cyrillic "а" for "a", ...) are out of scope for
npm: the registry rejects new names with upper-case or non-URL-safe
characters. Non-ASCII names in a lockfile are flagged as
non_ascii_name.

pattern_confidence() is the confidence formula of the new detection
pathways (combosquat, scope confusion, lookalike, non-ASCII); the
original detector pathways keep TyposquatDetector._calculate_confidence.
"""

import re
import unicodedata

from ml_engines.typosquat.keyboard_layout import is_adjacent


MAX_NAME_LENGTH = 214

SUBSTITUTION = "substitution"
INSERTION = "insertion"
OMISSION = "omission"
TRANSPOSITION = "transposition"
REPETITION = "repetition"
DELIMITER_CONFUSION = "delimiter_confusion"
ASCII_LOOKALIKE = "ascii_lookalike"
KEYBOARD_ADJACENT = "keyboard_adjacent"
COMBOSQUAT = "combosquat"
SCOPE_CONFUSION = "scope_confusion"
NON_ASCII_NAME = "non_ascii_name"

ATTACK_TYPES = (
    SUBSTITUTION, INSERTION, OMISSION, TRANSPOSITION, REPETITION, DELIMITER_CONFUSION,
    ASCII_LOOKALIKE, KEYBOARD_ADJACENT, COMBOSQUAT, SCOPE_CONFUSION, NON_ASCII_NAME,
)

# Characters that look alike in common fonts. Single characters are
# grouped; every pair inside a group is confusable.
SINGLE_CONFUSABLES = (
    frozenset("l1i"),
    frozenset("o0"),
    frozenset("s5"),
    frozenset("e3"),
    frozenset("a4"),
    frozenset("g9"),
    frozenset("b6"),
)

# Multi-character look-alikes, checked on the original strings before
# any edit distance is computed (rn -> m is two edits otherwise).
MULTI_CONFUSABLES = (
    ("rn", "m"),
    ("vv", "w"),
    ("cl", "d"),
    ("nn", "m"),
)

# Digit -> letter it imitates (used to "de-confuse" a candidate).
DECONFUSE = {"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "9": "g", "6": "b"}

DELIMITERS = re.compile(r"[-_.]")

AFFIXES = {
    "npm": frozenset({
        "js", "node", "cli", "utils", "util", "lib", "sdk", "api", "core", "dev", "plugin",
        "helper", "tool", "official", "secure", "update",
    }),
    "pypi": frozenset({
        "python", "py", "sdk", "client", "api", "lib", "utils", "tools", "dev",
    }),
}

NUMERIC_SUFFIX = re.compile(r"^\d{1,2}$")


def is_confusable_pair(first: str, second: str) -> bool:

    return first != second and any(first in group and second in group for group in SINGLE_CONFUSABLES)


# ============================================================
# OPTIMAL STRING ALIGNMENT WITH BACKTRACE
# ============================================================

def osa_alignment(candidate: str, reference: str) -> tuple:
    """
    (distance, operations) turning reference into candidate with
    insertions, deletions, substitutions and adjacent transpositions.
    """

    candidate = candidate[:MAX_NAME_LENGTH]
    reference = reference[:MAX_NAME_LENGTH]
    rows, columns = len(reference), len(candidate)

    table = [[0] * (columns + 1) for _ in range(rows + 1)]

    for i in range(rows + 1):
        table[i][0] = i

    for j in range(columns + 1):
        table[0][j] = j

    for i in range(1, rows + 1):
        for j in range(1, columns + 1):

            cost = 0 if reference[i - 1] == candidate[j - 1] else 1
            best = min(
                table[i - 1][j] + 1,          # delete reference[i-1]
                table[i][j - 1] + 1,          # insert candidate[j-1]
                table[i - 1][j - 1] + cost,   # match / substitute
            )

            if (
                i > 1 and j > 1
                and reference[i - 1] == candidate[j - 2]
                and reference[i - 2] == candidate[j - 1]
            ):
                best = min(best, table[i - 2][j - 2] + 1)

            table[i][j] = best

    operations = []
    i, j = rows, columns

    while i > 0 or j > 0:

        if (
            i > 1 and j > 1
            and reference[i - 1] == candidate[j - 2]
            and reference[i - 2] == candidate[j - 1]
            and reference[i - 1] != reference[i - 2]
            and table[i][j] == table[i - 2][j - 2] + 1
        ):
            operations.append({"op": "transpose", "position": j - 2,
                               "from": reference[i - 2: i], "to": candidate[j - 2: j]})
            i, j = i - 2, j - 2
            continue

        if i > 0 and j > 0 and table[i][j] == table[i - 1][j - 1] + (reference[i - 1] != candidate[j - 1]):
            if reference[i - 1] != candidate[j - 1]:
                operations.append({"op": "substitute", "position": j - 1,
                                   "from": reference[i - 1], "to": candidate[j - 1]})
            i, j = i - 1, j - 1
            continue

        if j > 0 and table[i][j] == table[i][j - 1] + 1:
            operations.append({"op": "insert", "position": j - 1, "from": "", "to": candidate[j - 1]})
            j -= 1
            continue

        operations.append({"op": "delete", "position": j, "from": reference[i - 1], "to": ""})
        i -= 1

    operations.reverse()

    return table[rows][columns], operations


# ============================================================
# CLASSIFICATION
# ============================================================

def multi_lookalike(candidate: str, reference: str) -> list:
    """
    [(candidate part, reference part)] if replacing ONE multi-character
    look-alike in the candidate yields the reference (rnoment -> moment).
    """

    found = []

    for first, second in MULTI_CONFUSABLES:
        for shown, real in ((first, second), (second, first)):

            start = candidate.find(shown)

            while start != -1:
                if candidate[:start] + real + candidate[start + len(shown):] == reference:
                    found.append((shown, real))
                    break
                start = candidate.find(shown, start + 1)

    return found


def deconfused(name: str) -> str:
    """
    The name with look-alike digits replaced by the letters they imitate.
    """

    return "".join(DECONFUSE.get(character, character) for character in name)


def has_non_ascii(name: str) -> bool:
    return any(ord(character) > 127 for character in name)


def ascii_fold(name: str) -> str:
    """
    NFKD-decomposed name without combining marks or other non-ASCII.
    """

    decomposed = unicodedata.normalize("NFKD", name)

    return "".join(character for character in decomposed if ord(character) < 128)


def pep503(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def classify_edit(candidate: str, reference: str, ecosystem: str = "npm") -> tuple:
    """
    (attack types, evidence) explaining how candidate differs from
    reference. evidence: {"distance", "operations", "lookalikes",
    "keyboard_pairs"}.
    """

    candidate = (candidate or "").lower().strip()[:MAX_NAME_LENGTH]
    reference = (reference or "").lower().strip()[:MAX_NAME_LENGTH]

    if ecosystem == "pypi":
        candidate, reference = pep503(candidate), pep503(reference)

    types = []
    lookalikes = []
    keyboard_pairs = []

    if has_non_ascii(candidate):
        types.append(NON_ASCII_NAME)

    multi = multi_lookalike(candidate, reference)

    for shown, real in multi:
        lookalikes.append({"shown": shown, "imitates": real})

    if multi:
        types.append(ASCII_LOOKALIKE)

    distance, operations = osa_alignment(candidate, reference)

    delimiter_only = (
        ecosystem != "pypi"
        and candidate != reference
        and DELIMITERS.sub("", candidate) == DELIMITERS.sub("", reference)
    )

    if delimiter_only:
        types.append(DELIMITER_CONFUSION)

    elif not multi:

        for operation in operations:

            kind = operation["op"]

            if kind == "transpose":
                types.append(TRANSPOSITION)

            elif kind == "insert":
                types.append(INSERTION)
                position, character = operation["position"], operation["to"]

                if (
                    (position > 0 and candidate[position - 1] == character)
                    or (position + 1 < len(candidate) and candidate[position + 1] == character)
                ):
                    types.append(REPETITION)

            elif kind == "delete":
                types.append(OMISSION)

            elif kind == "substitute":
                types.append(SUBSTITUTION)

                if is_confusable_pair(operation["from"], operation["to"]):
                    types.append(ASCII_LOOKALIKE)
                    lookalikes.append({"shown": operation["to"], "imitates": operation["from"]})

                elif is_adjacent(operation["from"], operation["to"]):
                    types.append(KEYBOARD_ADJACENT)
                    keyboard_pairs.append({"intended": operation["from"], "typed": operation["to"]})

    if is_scope_confusion(candidate, reference):
        types.append(SCOPE_CONFUSION)

    ordered = [kind for kind in ATTACK_TYPES if kind in types]

    return ordered, {
        "distance": distance,
        "operations": operations[:20],
        "lookalikes": lookalikes,
        "keyboard_pairs": keyboard_pairs,
    }


# ============================================================
# COMBOSQUAT / SCOPE CONFUSION
# ============================================================

def name_tokens(name: str) -> list:
    return [token for token in re.split(r"[-_.]+", name.lower()) if token]


def combosquat_split(candidate: str, reference: str, ecosystem: str) -> dict | None:
    """
    {"before": [...], "after": [...], "affixes": [...]} if candidate is
    reference (as whole, contiguous tokens) plus only affix tokens, else
    None. Scoped candidates are not combosquats (see scope confusion).
    """

    if candidate.startswith("@") or reference.startswith("@"):
        return None

    affixes = AFFIXES[ecosystem]
    tokens = name_tokens(candidate)
    target = name_tokens(reference)

    if not target or len(tokens) <= len(target):
        # PyPI numeric suffix glued to the name: requests3.
        if ecosystem == "pypi" and len(tokens) == len(target) and tokens[:-1] == target[:-1]:
            last, wanted = tokens[-1], target[-1]
            if last.startswith(wanted) and NUMERIC_SUFFIX.match(last[len(wanted):] or "x"):
                return {"before": [], "after": [last[len(wanted):]], "affixes": [last[len(wanted):]]}
        return None

    for start in range(len(tokens) - len(target) + 1):

        if tokens[start: start + len(target)] != target:
            continue

        extra = tokens[:start] + tokens[start + len(target):]

        if extra and all(
            token in affixes or (ecosystem == "pypi" and NUMERIC_SUFFIX.match(token))
            for token in extra
        ):
            return {"before": tokens[:start], "after": tokens[start + len(target):], "affixes": extra}

    return None


def split_scope(name: str) -> tuple:
    """
    ("scope", "base") for "@scope/base", else (None, name).
    """

    if name.startswith("@") and "/" in name:
        scope, base = name[1:].split("/", 1)
        return scope, base

    return None, name


def is_scope_confusion(candidate: str, reference: str) -> bool:
    """
    True if a scoped reference is imitated by another scope with the
    same package base (@typess/node vs @types/node), or by an
    unscoped name that spells out scope and base (types-node,
    babel-core-x vs @babel/core). Same-scope members never qualify.
    """

    candidate_scope, candidate_base = split_scope(candidate)
    reference_scope, reference_base = split_scope(reference)

    if reference_scope is None:
        return False

    if candidate_scope is not None:
        return candidate_scope != reference_scope and candidate_base == reference_base

    mirror = name_tokens(reference_scope) + name_tokens(reference_base)

    return name_tokens(candidate)[:len(mirror)] == mirror


# ============================================================
# CONFIDENCE OF THE NEW PATHWAYS
# ============================================================

def rank_factor(rank: int | None, top_n: int) -> float:
    """
    1.0 for the most popular reference, ~0 at the edge of the top N.
    """

    if not rank or rank > top_n:
        return 0.0

    return 1.0 - (rank - 1) / top_n


def pattern_confidence(pathway: str, lexical: float, ai: float, rank: int | None = None, top_n: int = 1000) -> float:
    """
    Confidence of a detection found by a new pathway:

        ascii_lookalike  0.75 + 0.15 lexical + 0.10 ai
                         (one visual confusion away from a popular name)
        scope_confusion  0.65 + 0.20 lexical + 0.15 ai
        combosquat       min(0.85, 0.45 + 0.25 ai + 0.15 rank_factor)
                         (weaker: legitimate add-ons look the same;
                         never above 0.85)
        non_ascii_name   0.70 + 0.30 lexical of the ASCII-folded name

    lexical is the existing normalized edit similarity, ai the
    sentence-transformer cosine similarity. Clamped to [0, 1], 4
    decimals.
    """

    lexical, ai = float(lexical), float(ai)

    if pathway == ASCII_LOOKALIKE:
        value = 0.75 + 0.15 * lexical + 0.10 * ai
    elif pathway == SCOPE_CONFUSION:
        value = 0.65 + 0.20 * lexical + 0.15 * ai
    elif pathway == COMBOSQUAT:
        value = min(0.85, 0.45 + 0.25 * ai + 0.15 * rank_factor(rank, top_n))
    elif pathway == NON_ASCII_NAME:
        value = 0.70 + 0.30 * lexical
    else:
        raise ValueError(f"unknown pathway {pathway!r}")

    return round(max(0.0, min(value, 1.0)), 4)
