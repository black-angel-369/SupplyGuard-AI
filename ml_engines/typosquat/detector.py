from pathlib import Path
import json
import logging
import re

import numpy as np
from sentence_transformers import SentenceTransformer

try:
    from ml_engines.typosquat import confusion_patterns as patterns
    from ml_engines.typosquat.typosquat_context import apply_context
except ImportError:  # sibling-import style (scripts run from this folder)
    import confusion_patterns as patterns
    from typosquat_context import apply_context


logger = logging.getLogger("supplyguard.typosquat")

BASE_DIR = Path(__file__).resolve().parent

# Reference set: names/ecosystems as JSON and an aligned float32
# matrix (row i embeds packages[i]). Built by build_embeddings.py.
# Loaded with np.load(allow_pickle=False); never unpickled.
REFERENCE_NAMES_FILE = BASE_DIR / "reference_names.json"

EMBEDDINGS_FILE = BASE_DIR / "embeddings.npy"

REFERENCE_FORMAT_VERSION = 1

SUPPORTED_ECOSYSTEMS = ("npm", "pypi")

DEFAULT_ECOSYSTEM = "npm"

MODEL_NAME = "all-MiniLM-L6-v2"

# Hugging Face commit of sentence-transformers/all-MiniLM-L6-v2 the
# reference embeddings were built with. The detector only loads this
# exact revision from the local cache and never downloads it.
MODEL_REVISION = "1110a243fdf4706b3f48f1d95db1a4f5529b4d41"

# Minimum AI similarity required before lexical analysis.
SIMILARITY_THRESHOLD = 0.85

# Strong AI similarity threshold.
HIGH_SIMILARITY_THRESHOLD = 0.90

# Phase 5: combosquat / scope-confusion targets must be among the N
# most popular names of the ecosystem (file order of top5000_*.txt is
# the popularity rank).
COMBOSQUAT_TOP_N = 1000

FAMILY_FILES = {
    "npm": BASE_DIR / "npm_families.json",
    "pypi": BASE_DIR / "pypi_families.json",
}

# Keys of a detection in the /api/v1/scan contract (backend/schemas.py
# TyposquatDetection). Phase 5 keys are added after these and stripped
# from v1 responses (backend/services/scan_pipeline.py v1_typosquat_view).
V1_DETECTION_KEYS = (
    "package",
    "similar_to",
    "ecosystem",
    "similarity",
    "lexical_similarity",
    "edit_distance",
    "transposition",
    "confidence",
    "reason",
    "suspicious",
)

PATHWAY_REASONS = {
    patterns.ASCII_LOOKALIKE: "Look-alike characters imitating a popular package name.",
    patterns.COMBOSQUAT: "Popular package name combined with a generic affix (possible combosquat).",
    patterns.SCOPE_CONFUSION: "Scope or scoped-name imitation of a popular scoped package.",
    patterns.NON_ASCII_NAME: "Non-ASCII characters imitating a popular package name.",
}


class ModelNotAvailableError(RuntimeError):
    """
    The pinned sentence-transformer revision is not in the local
    Hugging Face cache.
    """


def load_reference_data(
    names_file=REFERENCE_NAMES_FILE,
    embeddings_file=EMBEDDINGS_FILE,
):
    """
    Load and validate the reference set.

    Returns (metadata, packages, embeddings) where packages is a
    list of {"name", "ecosystem"} dicts aligned with the rows of
    the float32 embeddings matrix.
    """

    names_file = Path(names_file)
    embeddings_file = Path(embeddings_file)

    for path in (names_file, embeddings_file):
        if not path.exists():
            raise FileNotFoundError(
                f"Typosquat reference data not found: {path}. "
                "Build it with ml_engines/typosquat/build_embeddings.py."
            )

    with names_file.open("r", encoding="utf-8") as file:
        metadata = json.load(file)

    if metadata.get("format_version") != REFERENCE_FORMAT_VERSION:
        raise ValueError(
            f"Unsupported reference data format in {names_file}: "
            f"{metadata.get('format_version')!r}."
        )

    packages = metadata.get("packages")

    if not isinstance(packages, list) or not all(
        isinstance(package, dict)
        and isinstance(package.get("name"), str)
        and package.get("ecosystem") in SUPPORTED_ECOSYSTEMS
        for package in packages
    ):
        raise ValueError(
            f"Invalid package list in {names_file}."
        )

    # allow_pickle=False: refuse object arrays, load raw numbers only.
    embeddings = np.load(embeddings_file, allow_pickle=False)

    if embeddings.ndim != 2 or embeddings.dtype != np.float32:
        raise ValueError(
            f"{embeddings_file} must be a 2-D float32 array, "
            f"got {embeddings.ndim}-D {embeddings.dtype}."
        )

    if len(packages) != len(embeddings):
        raise ValueError(
            "Package list and embedding count do not match: "
            f"{len(packages)} names, {len(embeddings)} embeddings."
        )

    return metadata, packages, embeddings


def save_reference_data(
    packages,
    embeddings,
    model_name,
    model_revision,
    names_file=REFERENCE_NAMES_FILE,
    embeddings_file=EMBEDDINGS_FILE,
):
    """
    Write the reference set in the format load_reference_data reads.
    Both files are written to temporary paths first and then moved
    into place, so an interrupted run leaves the old files intact.
    """

    names_file = Path(names_file)
    embeddings_file = Path(embeddings_file)

    embeddings = np.ascontiguousarray(embeddings, dtype=np.float32)

    if embeddings.ndim != 2 or len(packages) != len(embeddings):
        raise ValueError(
            "Embeddings must be a 2-D array with one row per package."
        )

    metadata = {
        "format_version": REFERENCE_FORMAT_VERSION,
        "model_name": model_name,
        "model_revision": model_revision,
        "embedding_dim": int(embeddings.shape[1]),
        "count": len(packages),
        "ecosystem_counts": {
            ecosystem: sum(
                1 for package in packages
                if package["ecosystem"] == ecosystem
            )
            for ecosystem in SUPPORTED_ECOSYSTEMS
        },
        "packages": [
            {"name": package["name"], "ecosystem": package["ecosystem"]}
            for package in packages
        ],
    }

    names_tmp = names_file.with_name(names_file.name + ".tmp")
    embeddings_tmp = embeddings_file.with_name(embeddings_file.name + ".tmp")

    with names_tmp.open("w", encoding="utf-8") as file:
        json.dump(metadata, file, indent=1)
        file.write("\n")

    # np.save appends ".npy" unless given an open file.
    with embeddings_tmp.open("wb") as file:
        np.save(file, embeddings, allow_pickle=False)

    names_tmp.replace(names_file)
    embeddings_tmp.replace(embeddings_file)


def load_pinned_model(model_name=MODEL_NAME, revision=MODEL_REVISION):
    """
    Load the pinned model revision from the local Hugging Face
    cache only. Raises ModelNotAvailableError instead of silently
    downloading.
    """

    try:
        return SentenceTransformer(
            model_name,
            revision=revision,
            local_files_only=True,
        )
    except Exception as exc:
        raise ModelNotAvailableError(
            f"Sentence-transformer model '{model_name}' at revision "
            f"{revision} is not in the local Hugging Face cache. "
            "Download it once with: "
            "python ml_engines/typosquat/build_embeddings.py "
            "--download-model"
        ) from exc



def within_edit_distance(first, second, limit):
    """
    True if the Levenshtein distance of the two strings is at most
    limit (exactly the same answer as computing the full distance).
    Phase 10: only the diagonal band of width 2 * limit + 1 is
    computed, and it stops as soon as every cell in a row exceeds limit.
    """

    if abs(len(first) - len(second)) > limit:
        return False

    if first == second:
        return True

    outside = limit + 1
    previous = [column if column <= limit else outside for column in range(len(second) + 1)]

    for row, first_char in enumerate(first, start=1):

        low = max(1, row - limit)
        high = min(len(second), row + limit)
        current = [outside] * (len(second) + 1)
        current[0] = row if row <= limit else outside
        best = current[0]

        for column in range(low, high + 1):
            cost = 0 if first_char == second[column - 1] else 1
            value = min(previous[column] + 1, current[column - 1] + 1, previous[column - 1] + cost)
            current[column] = value if value <= limit else outside
            best = min(best, current[column])

        if best > limit:
            return False

        previous = current

    return previous[len(second)] <= limit

class TyposquatDetector:
    """
    Hybrid AI + lexical typosquat detector.

    Detection uses multiple signals:

    1. Sentence-transformer semantic similarity
    2. Normalized package-name comparison
    3. Levenshtein edit distance
    4. Adjacent-character transposition detection
    5. Package-family filtering
    6. Trusted reference-package filtering
    7. Combined confidence scoring

    The goal is to reduce false positives while preserving
    detection of realistic package-name typos.
    """

    def __init__(
        self,
        ecosystem=DEFAULT_ECOSYSTEM,
        names_file=REFERENCE_NAMES_FILE,
        embeddings_file=EMBEDDINGS_FILE,
        model_name=MODEL_NAME,
        model_revision=MODEL_REVISION,
        threshold=SIMILARITY_THRESHOLD,
        model=None,
        reference_data=None,
        top_n=COMBOSQUAT_TOP_N,
    ):
        """
        model / reference_data: an already-loaded SentenceTransformer
        and the (metadata, packages, embeddings) tuple of
        load_reference_data, so a second ecosystem instance does not
        load them again (see sibling()).
        """

        if ecosystem not in SUPPORTED_ECOSYSTEMS:
            raise ValueError(
                f"Unsupported ecosystem {ecosystem!r}; expected one "
                f"of {', '.join(SUPPORTED_ECOSYSTEMS)}."
            )

        self.ecosystem = ecosystem
        self.model_name = model_name
        self.model_revision = model_revision
        self.threshold = threshold

        if reference_data is None:
            logger.info("Loading reference data: %s", names_file)

            reference_data = load_reference_data(
                names_file,
                embeddings_file,
            )

        self.reference_data = reference_data
        metadata, packages, embeddings = reference_data

        # Query and reference embeddings must come from the same
        # model weights, or the similarity scores are meaningless.
        built_with = (
            metadata.get("model_name"),
            metadata.get("model_revision"),
        )

        if built_with != (model_name, model_revision):
            raise ValueError(
                "Reference embeddings were built with model "
                f"{built_with[0]!r} at revision {built_with[1]!r}, "
                f"but the detector uses {model_name!r} at revision "
                f"{model_revision!r}. Rebuild them with "
                "ml_engines/typosquat/build_embeddings.py."
            )

        # Compare only against reference names from the same
        # ecosystem (npm lockfiles -> npm names).
        selected = [
            index
            for index, package in enumerate(packages)
            if package["ecosystem"] == ecosystem
        ]

        if not selected:
            raise ValueError(
                f"Reference data contains no {ecosystem} packages."
            )

        self.packages = [packages[index] for index in selected]
        self.embeddings = embeddings[selected]

        logger.info(
            "Loaded %d %s reference packages (of %d)",
            len(self.packages),
            ecosystem,
            len(packages),
        )

        if model is None:
            logger.info(
                "Loading model: %s @ %s", model_name, model_revision
            )

            model = load_pinned_model(model_name, model_revision)

        self.model = model

        # Build exact lookup set and normalized index map.
        self.reference_name_set = set()
        self.normalized_to_indices = {}

        for index, package in enumerate(self.packages):
            if isinstance(package, dict):
                name = package.get("name")

                if isinstance(name, str) and name.strip():
                    clean_name = name.lower().strip()
                    self.reference_name_set.add(clean_name)

                    norm = self._normalize_name(name)
                    if norm:
                        if norm not in self.normalized_to_indices:
                            self.normalized_to_indices[norm] = []
                        self.normalized_to_indices[norm].append(index)

        self._build_pattern_indices(top_n)

        logger.info("Typosquat detector ready")

    # ==========================================================
    # PHASE 5: SHARED MODEL, CANONICAL NAMES, PATTERN INDICES
    # ==========================================================

    def sibling(self, ecosystem):
        """
        A detector for another ecosystem that reuses this instance's
        model and reference matrix (the model is loaded once).
        """

        return TyposquatDetector(
            ecosystem=ecosystem,
            model_name=self.model_name,
            model_revision=self.model_revision,
            threshold=self.threshold,
            model=self.model,
            reference_data=self.reference_data,
            top_n=self.top_n,
        )

    def _canonical(self, package_name):
        """
        Comparison form of a name: PEP 503 for PyPI (case-insensitive,
        runs of "-", "_", "." are one separator), lower-case for npm.
        """

        if self.ecosystem == "pypi":
            return patterns.pep503(package_name.strip())

        return package_name.lower().strip()

    def _delimiter_match(self, package_name, reference_name):
        """
        Same name except for "-", "_", ".". Never true for PyPI, where
        such names are the same project (PEP 503).
        """

        if self.ecosystem == "pypi":
            return False

        return (
            self._normalize_name(package_name) == self._normalize_name(reference_name)
            and package_name.lower().strip() != reference_name.lower().strip()
        )

    def _build_pattern_indices(self, top_n):
        """
        Indices for the Phase 5 pathways, built once:
        canonical name -> index, the top-N names for combosquats,
        scope -> {base: index} and unscoped mirrors of popular scoped
        names for scope confusion, and the family conventions.
        """

        self.top_n = top_n
        self.canonical_to_index = {}
        self.top_names = {}
        self.scoped_bases = {}
        self.scoped_mirrors = {}

        for index, package in enumerate(self.packages):

            canonical = self._canonical(package["name"])
            self.canonical_to_index.setdefault(canonical, index)

            if index < top_n:
                self.top_names.setdefault(canonical, index)

            scope, base = patterns.split_scope(canonical)

            if scope is not None:
                self.scoped_bases.setdefault(scope, {}).setdefault(base, index)

                if index < top_n:
                    mirror = tuple(patterns.name_tokens(scope) + patterns.name_tokens(base))
                    self.scoped_mirrors.setdefault(mirror, index)

        with FAMILY_FILES[self.ecosystem].open(encoding="utf-8") as handle:
            self.family_prefixes = tuple(json.load(handle)["prefixes"])

    def target_rank(self, reference_index):
        """
        Popularity rank (1 = most downloaded) of a reference name: the
        file order of top5000_<ecosystem>.txt.
        """

        return reference_index + 1

    def _is_convention_family(self, package_name):

        canonical = self._canonical(package_name)

        return any(canonical.startswith(prefix) for prefix in self.family_prefixes)

    def _family_member_dismissal(self, package_name, reference_name):
        """
        v2 false-positive filter: two different members of the same
        naming family (eslint-plugin-foo vs eslint-plugin-es, or
        @scope/a vs @scope/b) whose own names differ by 2+ edits are
        not a typo of each other. A one-edit difference inside a family
        (eslint-plugin-reacct) is still reported. Returns the reason,
        or None.
        """

        candidate = self._canonical(package_name)
        reference = self._canonical(reference_name)
        candidate_scope, candidate_base = patterns.split_scope(candidate)
        reference_scope, reference_base = patterns.split_scope(reference)

        if candidate_scope is not None and candidate_scope == reference_scope:
            family, first, second = f"@{candidate_scope}/", candidate_base, reference_base
        else:
            family = next(
                (prefix for prefix in self.family_prefixes
                 if candidate.startswith(prefix) and reference.startswith(prefix)),
                None,
            )

            if family is None:
                return None

            first, second = candidate[len(family):], reference[len(family):]

        distance, _ = patterns.osa_alignment(first, second)

        if distance >= 2 and self._similarity_ratio(first, second) < 0.6:
            return (
                f"'{package_name}' and '{reference_name}' are different members of the '{family}' family "
                f"('{first}' vs '{second}')."
            )

        return None

    # ==========================================================
    # NORMALIZATION
    # ==========================================================

    def _normalize_name(self, package_name):
        """
        Normalize package names for lexical comparison.

        Examples:

            safe-buffer   -> safebuffer
            safe_buffer   -> safebuffer
            Safe.Buffer   -> safebuffer
            SAFE-BUFFER   -> safebuffer
        """

        if not isinstance(package_name, str):
            return ""

        return re.sub(
            r"[^a-z0-9]",
            "",
            package_name.lower().strip(),
        )

    # ==========================================================
    # LEVENSHTEIN DISTANCE
    # ==========================================================

    def _levenshtein_distance(
        self,
        first,
        second,
    ):
        """
        Calculate Levenshtein edit distance.

        Measures the minimum number of:

            insertion
            deletion
            substitution

        operations required to transform one name
        into another.
        """

        if not isinstance(first, str) or not isinstance(second, str):
            return 0

        first = first.lower().strip()
        second = second.lower().strip()

        if first == second:
            return 0

        if not first:
            return len(second)

        if not second:
            return len(first)

        previous_row = list(
            range(len(second) + 1)
        )

        for i, first_char in enumerate(
            first,
            start=1,
        ):
            current_row = [i]

            for j, second_char in enumerate(
                second,
                start=1,
            ):
                insertion = (
                    current_row[j - 1] + 1
                )

                deletion = (
                    previous_row[j] + 1
                )

                substitution = (
                    previous_row[j - 1]
                    + (
                        first_char
                        != second_char
                    )
                )

                current_row.append(
                    min(
                        insertion,
                        deletion,
                        substitution,
                    )
                )

            previous_row = current_row

        return previous_row[-1]

    # ==========================================================
    # NORMALIZED LEXICAL SIMILARITY
    # ==========================================================

    def _similarity_ratio(
        self,
        first,
        second,
    ):
        """
        Convert edit distance into a normalized
        lexical similarity score between 0 and 1.
        """

        first = self._normalize_name(first)
        second = self._normalize_name(second)

        if not first and not second:
            return 1.0

        if not first or not second:
            return 0.0

        distance = self._levenshtein_distance(
            first,
            second,
        )

        maximum_length = max(
            len(first),
            len(second),
        )

        return 1.0 - (
            distance / maximum_length
        )

    # ==========================================================
    # ADJACENT TRANSPOSITION
    # ==========================================================

    def _is_adjacent_transposition(
        self,
        first,
        second,
    ):
        """
        Detect a common human typing error where two
        adjacent characters are swapped.

        Example:

            requests
            requets

        The missing ordering can be identified through
        adjacent character transposition analysis.
        """

        if not isinstance(first, str) or not isinstance(second, str):
            return False

        first = first.lower().strip()
        second = second.lower().strip()

        if len(first) != len(second):
            return False

        differences = []

        for index in range(len(first)):
            if first[index] != second[index]:
                differences.append(index)

        if len(differences) != 2:
            return False

        first_index = differences[0]
        second_index = differences[1]

        if second_index != first_index + 1:
            return False

        return (
            first[first_index]
            == second[second_index]
            and
            first[second_index]
            == second[first_index]
        )

    # ==========================================================
    # TRUSTED PACKAGE CHECK
    # ==========================================================

    def _is_known_reference_package(
        self,
        package_name,
    ):
        """
        Determine whether the package itself exists in
        the reference package dataset.

        A package already present in our trusted reference
        dataset should not automatically be labelled as a
        typosquat merely because another similar package exists.
        """

        if not isinstance(package_name, str):
            return False

        # npm: lower-case; PyPI: PEP 503 (python_dateutil is the
        # python-dateutil project).
        return (
            self._canonical(package_name)
            in self.reference_name_set
        )

    # ==========================================================
    # PACKAGE FAMILY FILTER
    # ==========================================================

    def _is_legitimate_package_family_match(
        self,
        package_name,
        reference_name,
    ):
        """
        Filter legitimate package-family relationships.

        Examples:

            lodash -> lodash.isempty
            lodash -> lodash.merge
            package -> package-helper

        These should not automatically be treated as
        typosquatting.
        """

        package_name = (
            package_name.lower().strip()
        )

        reference_name = (
            reference_name.lower().strip()
        )

        normalized_package = (
            self._normalize_name(package_name)
        )

        normalized_reference = (
            self._normalize_name(reference_name)
        )

        # Exact match (already handled, but guard here)
        if package_name == reference_name:
            return True

        # Sub-package and namespace extensions in either direction
        # Examples: lodash -> lodash.isempty, babel -> babel-core
        for separator in (".", "-", "_"):
            if package_name.startswith(reference_name + separator) or \
               reference_name.startswith(package_name + separator):
                return True

        # Scoped package family.
        if (
            "/" in package_name
            and "/" in reference_name
        ):
            package_scope, package_base = (
                package_name.split("/", 1)
            )

            reference_scope, reference_base = (
                reference_name.split("/", 1)
            )

            if package_scope == reference_scope:

                if (
                    reference_base.startswith(
                        package_base + "-"
                    )
                    or
                    reference_base.startswith(
                        package_base + "."
                    )
                    or
                    reference_base.startswith(
                        package_base + "_"
                    )
                ):
                    return True

        return False

    # ==========================================================
    # COMMON LEGITIMATE NAMING PATTERNS
    # ==========================================================

    def _is_legitimate_name_variant(
        self,
        package_name,
        reference_name,
    ):
        """
        Detect common naming patterns that are more likely
        to represent legitimate related packages than malicious
        typosquatting.

        Examples:

            cookie -> cookies
            safe-buffer -> safer-buffer
            http-proxy-agent -> https-proxy-agent
            parseurl -> parse-url
        """

        normalized_package = (
            self._normalize_name(package_name)
        )

        normalized_reference = (
            self._normalize_name(reference_name)
        )

        if not normalized_package or not normalized_reference:
            return False

        # ------------------------------------------------------
        # Plural / singular variation
        # ------------------------------------------------------

        if (
            not normalized_package.endswith("s")
            and normalized_package + "s" == normalized_reference
            and not normalized_reference.endswith("ss")
        ) or (
            not normalized_reference.endswith("s")
            and normalized_reference + "s" == normalized_package
            and not normalized_package.endswith("ss")
        ):
            return True

        # ------------------------------------------------------
        # Common suffix/prefix additions
        # ------------------------------------------------------

        common_extensions = (
            "er",
            "ers",
            "ing",
            "ed",
            "js",
            "node",
            "py",
            "python",
        )

        for extension in common_extensions:

            if (
                normalized_package + extension
                == normalized_reference
            ):
                return True

            if (
                normalized_reference + extension
                == normalized_package
            ):
                return True

        # ------------------------------------------------------
        # Protocol variants
        # ------------------------------------------------------

        protocol_pairs = [
            ("http", "https"),
            ("https", "http"),
        ]

        for first_prefix, second_prefix in protocol_pairs:

            if (
                normalized_package.startswith(
                    first_prefix
                )
                and normalized_reference.startswith(
                    second_prefix
                )
            ):
                package_rest = (
                    normalized_package[
                        len(first_prefix):
                    ]
                )

                reference_rest = (
                    normalized_reference[
                        len(second_prefix):
                    ]
                )

                if package_rest == reference_rest:
                    return True

        # ------------------------------------------------------
        # Token-based comparison
        # ------------------------------------------------------

        package_tokens = self._split_name_tokens(
            package_name
        )

        reference_tokens = self._split_name_tokens(
            reference_name
        )

        if (
            package_tokens
            and reference_tokens
        ):
            package_set = set(package_tokens)
            reference_set = set(reference_tokens)

            # Names sharing multiple complete tokens are
            # often legitimate related packages.
            common_tokens = (
                package_set
                & reference_set
            )

            if (
                len(common_tokens) >= 2
                and
                (
                    package_set.issubset(
                        reference_set
                    )
                    or
                    reference_set.issubset(
                        package_set
                    )
                )
            ):
                return True

        return False

    # ==========================================================
    # PACKAGE NAME TOKENIZATION
    # ==========================================================

    def _split_name_tokens(
        self,
        package_name,
    ):
        """
        Split package names into meaningful tokens.

        Example:

            https-proxy-agent
            ->
            ['https', 'proxy', 'agent']
        """

        if not isinstance(package_name, str):
            return []

        return [
            token
            for token in re.split(
                r"[-_.\/]+",
                package_name.lower().strip(),
            )
            if token
        ]

    # ==========================================================
    # TYPO PATTERN ANALYSIS
    # ==========================================================

    def _is_likely_typo(
        self,
        package_name,
        reference_name,
        ai_similarity,
    ):
        """
        Combine AI similarity with lexical evidence.

        A potential typosquat requires:
            - Exact normalized collision (delimiter variation), or
            - Adjacent character transposition, or
            - Small edit distance (<= 1 or 2), or
            - High AI semantic similarity with close lexical relationship.
        """
        norm_pkg = self._normalize_name(package_name)
        norm_ref = self._normalize_name(reference_name)
        delimiter_match = self._delimiter_match(package_name, reference_name)

        if delimiter_match:
            return True

        lexical_similarity = self._similarity_ratio(
            package_name,
            reference_name,
        )

        edit_distance = self._levenshtein_distance(
            package_name,
            reference_name,
        )

        transposition = self._is_adjacent_transposition(
            package_name,
            reference_name,
        )

        # ------------------------------------------------------
        # ADJACENT TRANSPOSITION DETECTION
        # ------------------------------------------------------
        #
        # Short package names may have low semantic similarity
        # even when an exact adjacent-character swap exists.
        #
        # Example:
        #     chlak -> chalk
        #     reatc -> react
        #
        # Treat a verified single adjacent swap in names of
        # length >= 5 as sufficient lexical evidence.
        #
        # Preserve the previous rule for shorter names.

        if transposition:

            if len(norm_pkg) >= 5 and len(norm_ref) >= 5:
                return True

            if (
                ai_similarity >= 0.25
                or lexical_similarity >= 0.70
            ):
                return True

        # One-character difference on realistic package name
        pkg_clean = package_name.lower().strip()
        if edit_distance == 1 and len(pkg_clean) >= 4 and (lexical_similarity >= 0.75 or ai_similarity >= 0.30):
            return True

        # Two-character difference with semantic/lexical link
        if edit_distance <= 2 and (ai_similarity >= 0.75 or (lexical_similarity >= 0.80 and ai_similarity >= 0.45)):
            return True

        # High AI similarity with reasonable lexical proximity
        if ai_similarity >= 0.88 and lexical_similarity >= 0.70 and edit_distance <= 3:
            return True

        return False

    # ==========================================================
    # DETECTION REASON
    # ==========================================================

    def _get_detection_reason(
        self,
        package_name,
        reference_name,
        ai_similarity,
        edit_distance,
    ):
        """
        Generate an explainable reason for a detection.
        """
        if self._delimiter_match(package_name, reference_name):
            return (
                "Delimiter variation targeting a popular package (potential typosquat)."
            )

        transposition = self._is_adjacent_transposition(
            package_name,
            reference_name,
        )

        if transposition:
            return (
                "Possible character transposition typo with strong lexical similarity."
            )

        if edit_distance == 1:
            return (
                "One-character package-name variation targeting a popular package."
            )

        lexical_similarity = self._similarity_ratio(
            package_name,
            reference_name,
        )

        if edit_distance <= 2 and lexical_similarity >= 0.80:
            return (
                "Very small package-name difference supported by lexical and semantic similarity."
            )

        return (
            "High semantic similarity combined with lexical evidence."
        )

    # ==========================================================
    # CONFIDENCE
    # ==========================================================

    def _calculate_confidence(
        self,
        ai_similarity,
        lexical_similarity,
        edit_distance,
        transposition=False,
        delimiter_match=False,
    ):
        """
        Calculate combined confidence.
        Strong typographical evidence (transposition, single edit, delimiter mismatch)
        is scored with high priority.
        """
        ai_score = float(ai_similarity)
        lexical_score = float(lexical_similarity)

        if delimiter_match or transposition:
            confidence = max(0.85, lexical_score * 0.50 + ai_score * 0.30 + 0.20)
        elif edit_distance == 1:
            confidence = max(0.80, lexical_score * 0.60 + ai_score * 0.25 + 0.10)
        elif edit_distance <= 2:
            confidence = lexical_score * 0.50 + ai_score * 0.50
        else:
            confidence = ai_score * 0.60 + lexical_score * 0.40

        confidence = max(0.0, min(confidence, 1.0))
        return round(confidence, 4)

    # ==========================================================
    # RESULT BUILDER
    # ==========================================================

    def _build_detection_result(
        self,
        package_name,
        reference_package,
        ai_similarity,
    ):
        reference_name = reference_package["name"]

        delimiter_match = self._delimiter_match(package_name, reference_name)

        lexical_similarity = self._similarity_ratio(
            package_name,
            reference_name,
        )

        edit_distance = self._levenshtein_distance(
            package_name,
            reference_name,
        )

        transposition = self._is_adjacent_transposition(
            package_name,
            reference_name,
        )

        confidence = self._calculate_confidence(
            ai_similarity,
            lexical_similarity,
            edit_distance,
            transposition=transposition,
            delimiter_match=delimiter_match,
        )

        reason = self._get_detection_reason(
            package_name,
            reference_name,
            ai_similarity,
            edit_distance,
        )

        return {
            "package": package_name,
            "similar_to": reference_name,
            "ecosystem": reference_package.get(
                "ecosystem", "npm"
            ),
            "similarity": round(
                float(ai_similarity),
                4,
            ),
            "lexical_similarity": round(
                float(lexical_similarity),
                4,
            ),
            "edit_distance": edit_distance,
            "transposition": transposition,
            "confidence": confidence,
            "reason": reason,
            "suspicious": True,
            # Phase 5 additions (stripped from /api/v1/scan).
            **self._explain(package_name, reference_package, ai_similarity, lexical_similarity),
        }

    def _explain(self, package_name, reference_package, ai_similarity, lexical_similarity, pathway="legacy",
                 extra_types=(), extra_evidence=()):
        """
        attack_types, edit_operations, evidence, target_rank and the
        detection pathway of one detection.
        """

        reference_name = reference_package["name"]
        attack_types, details = patterns.classify_edit(package_name, reference_name, self.ecosystem)

        # Combosquats and scope imitations are explained by their
        # pattern; the character-level insertions are not separate
        # attack types (the operations are still listed).
        if pathway in (patterns.COMBOSQUAT, patterns.SCOPE_CONFUSION):
            attack_types = []

        attack_types = [kind for kind in patterns.ATTACK_TYPES if kind in set(attack_types) | set(extra_types)]
        reference_index = self.canonical_to_index.get(self._canonical(reference_name))
        rank = self.target_rank(reference_index) if reference_index is not None else None

        evidence = [
            f"Resembles {reference_name} (popularity rank {rank} of {len(self.packages)} {self.ecosystem} names)."
            if rank else f"Resembles {reference_name}.",
            f"AI (sentence-transformer) similarity {float(ai_similarity):.2f}; lexical similarity "
            f"{float(lexical_similarity):.2f}; edit distance {details['distance']}.",
        ]

        for operation in details["operations"][:6]:
            if operation["op"] == "transpose":
                evidence.append(f"Swapped '{operation['from']}' -> '{operation['to']}' at position {operation['position']}.")
            elif operation["op"] == "insert":
                evidence.append(f"Inserted '{operation['to']}' at position {operation['position']}.")
            elif operation["op"] == "delete":
                evidence.append(f"Omitted '{operation['from']}' at position {operation['position']}.")
            else:
                evidence.append(
                    f"Replaced '{operation['from']}' with '{operation['to']}' at position {operation['position']}."
                )

        for item in details["lookalikes"]:
            evidence.append(f"'{item['shown']}' looks like '{item['imitates']}'.")

        for item in details["keyboard_pairs"]:
            evidence.append(f"'{item['typed']}' is next to '{item['intended']}' on a QWERTY keyboard.")

        evidence.extend(extra_evidence)

        return {
            "attack_types": attack_types,
            "edit_operations": details["operations"],
            "evidence": evidence,
            "target_rank": rank,
            "pathway": pathway,
        }

    # ==========================================================
    # SINGLE PACKAGE DETECTION
    # ==========================================================

    def _reference_names_by_length(self):
        """
        {length: [(index, lower-cased stripped reference name)]}, built
        on first use for this detector's reference list.
        """

        cached = getattr(self, "_names_by_length", None)

        if cached is None or cached[0] is not self.packages:
            index = {}
            for idx, pkg in enumerate(self.packages):
                r_name = pkg["name"].lower().strip()
                index.setdefault(len(r_name), []).append((idx, r_name))
            cached = (self.packages, index)
            self._names_by_length = cached

        return cached[1]

    def _collect_candidate_indices(
        self,
        package_name,
        similarities,
        top_vector_k=30,
    ):
        """
        Collect candidate reference packages using both lexical
        indexing and semantic vector similarity.
        """
        clean_pkg = package_name.lower().strip()
        norm_pkg = self._normalize_name(package_name)
        pkg_len = len(clean_pkg)
        candidates = set()

        # 1. Delimiter collision candidates (e.g. crossenv vs cross-env)
        if norm_pkg in self.normalized_to_indices:
            for idx in self.normalized_to_indices[norm_pkg]:
                candidates.add(idx)

        # 2. Fast lexical candidates (length within +/- 2 and edit distance <= 2)
        # Phase 10: reference names grouped by length (built once) and a
        # banded distance check with early exit; the candidate set is
        # identical to computing the full Levenshtein distance.
        if pkg_len >= 3:
            by_length = self._reference_names_by_length()
            for length in range(pkg_len - 2, pkg_len + 3):
                for idx, r_name in by_length.get(length, ()):
                    if within_edit_distance(clean_pkg, r_name, 2):
                        candidates.add(idx)

        # 3. Top AI semantic matches
        ranked = np.argsort(similarities)[::-1]
        for idx in ranked[:top_vector_k]:
            candidates.add(int(idx))

        return candidates

    # ==========================================================
    # SINGLE PACKAGE DETECTION
    # ==========================================================

    def detect(
        self,
        package_name,
        top_k=5,
    ):
        """
        Analyze one package name.
        """
        if (
            not package_name
            or not isinstance(
                package_name,
                str,
            )
            or not package_name.strip()
        ):
            raise ValueError(
                "Package name cannot be empty."
            )

        package_name = package_name.strip()

        # ------------------------------------------------------
        # If exact package exists in reference dataset, clean.
        # ------------------------------------------------------
        if self._is_known_reference_package(
            package_name
        ):
            return []

        query_embedding = self.model.encode(
            [package_name],
            normalize_embeddings=True,
        )[0]

        similarities = np.dot(
            self.embeddings,
            query_embedding,
        )

        candidate_indices = self._collect_candidate_indices(
            package_name,
            similarities,
        )

        results = []

        for index in candidate_indices:
            reference_package = self.packages[index]
            reference_name = reference_package["name"]

            # Same package.
            if (
                reference_name.lower().strip()
                == package_name.lower().strip()
            ):
                continue

            # Package family.
            if self._is_legitimate_package_family_match(
                package_name,
                reference_name,
            ):
                continue

            # Legitimate naming variant.
            if self._is_legitimate_name_variant(
                package_name,
                reference_name,
            ):
                continue

            ai_similarity = float(
                similarities[index]
            )

            if not self._is_likely_typo(
                package_name,
                reference_name,
                ai_similarity,
            ):
                continue

            results.append(
                self._build_detection_result(
                    package_name,
                    reference_package,
                    ai_similarity,
                )
            )

        # Rank by confidence descending, then AI similarity descending
        results.sort(
            key=lambda d: (d["confidence"], d["similarity"]),
            reverse=True,
        )

        return results[:top_k]

    # ==========================================================
    # BATCH DETECTION
    # ==========================================================

    def detect_batch(
        self,
        package_names,
        top_k=5,
        context_provider=None,
        extended_patterns=False,
    ):
        """
        Analyze multiple package names efficiently.

        The embedding model is loaded once and all query
        embeddings are generated in a single batch operation.

        With the defaults (no context_provider, extended_patterns
        False) the result is the original {package, suspicious,
        detections} list: the /api/v1/scan path. Detections carry the
        Phase 5 keys (attack_types, edit_operations, evidence,
        target_rank, pathway), which the v1 path strips.

        extended_patterns=True adds the Phase 5 pathways (look-alike,
        combosquat, scope confusion, non-ASCII) and returns, per
        package, the merged detections plus "legacy" (the original
        result, unchanged), "dismissed_detections", "context_status",
        "ecosystem" and "flags". context_provider (see
        typosquat_context.py) adjusts detections with popularity and
        age; dismissed detections are kept, labelled, never dropped.
        """
        if package_names is None:
            raise ValueError(
                "Package names cannot be None."
            )

        if not isinstance(
            package_names,
            (list, tuple),
        ):
            raise TypeError(
                "Package names must be a list or tuple."
            )

        cleaned_packages = []

        for package_name in package_names:
            if not isinstance(
                package_name,
                str,
            ):
                continue

            package_name = package_name.strip()

            if (
                package_name
                and package_name
                not in cleaned_packages
            ):
                cleaned_packages.append(
                    package_name
                )

        if not cleaned_packages:
            return []

        # npm: the name itself; PyPI: its PEP 503 form.
        analysis_names = [
            self._analysis_name(package_name)
            for package_name in cleaned_packages
        ]

        query_embeddings = self.model.encode(
            analysis_names,
            normalize_embeddings=True,
        )

        similarities_matrix = np.dot(
            query_embeddings,
            self.embeddings.T,
        )

        v2_mode = extended_patterns or context_provider is not None
        results = []

        for package_index, package_name in enumerate(
            cleaned_packages
        ):
            analysis_name = analysis_names[package_index]
            similarities = similarities_matrix[package_index]

            # Trusted exact package shortcut
            known = self._is_known_reference_package(analysis_name)

            if known:
                legacy = {
                    "package": package_name,
                    "suspicious": False,
                    "detections": [],
                }
            else:
                detections = self._legacy_detections(
                    analysis_name,
                    similarities,
                    top_k,
                )

                if analysis_name != package_name:
                    for detection in detections:
                        detection["package"] = package_name

                legacy = {
                    "package": package_name,
                    "suspicious": len(detections) > 0,
                    "detections": detections,
                }

            if not v2_mode:
                results.append(legacy)
                continue

            extended = []

            if extended_patterns and not known:
                extended = self._extended_detections(
                    analysis_name,
                    similarities,
                    {detection["similar_to"] for detection in legacy["detections"]},
                    top_k,
                )

                for detection in extended:
                    detection["package"] = package_name

            # Copies: context adjustments must never change the
            # legacy (v1) view.
            merged = sorted(
                [dict(detection) for detection in legacy["detections"]] + extended,
                key=lambda d: (d["confidence"], d["similarity"]),
                reverse=True,
            )

            kept, dismissed = [], []

            for detection in merged:

                reason = self._family_member_dismissal(analysis_name, detection["similar_to"])

                if reason is None:
                    kept.append(detection)
                else:
                    detection["suspicious"] = False
                    detection["dismissal"] = {"kind": "family_members", "reason": reason}
                    dismissed.append(detection)

            results.append({
                "package": package_name,
                "suspicious": len(kept) > 0,
                # suspicious | clean | dismissed (all detections were
                # filtered as family members) | contextually_dismissed
                "status": "suspicious" if kept else ("dismissed" if dismissed else "clean"),
                "detections": kept,
                "dismissed_detections": dismissed,
                "legacy": legacy,
                "ecosystem": self.ecosystem,
                "known_reference": known,
                "flags": (
                    [patterns.NON_ASCII_NAME]
                    if patterns.has_non_ascii(analysis_name) else []
                ),
                "context_status": "not_requested",
            })

        if context_provider is not None:
            apply_context(results, context_provider, self)

        return results

    def _analysis_name(self, package_name):
        """
        The form of a name the detector compares (PyPI: PEP 503).
        """

        if self.ecosystem == "pypi":
            return self._canonical(package_name)

        return package_name

    def _legacy_detections(self, package_name, similarities, top_k):
        """
        The original detection pathway for one name (unchanged logic),
        sorted and trimmed to top_k.
        """

        candidate_indices = self._collect_candidate_indices(
            package_name,
            similarities,
        )

        detections = []

        for reference_index in candidate_indices:
            reference_package = self.packages[
                reference_index
            ]

            reference_name = reference_package[
                "name"
            ]

            # Same package.
            if (
                reference_name.lower().strip()
                == package_name.lower().strip()
            ):
                continue

            # Legitimate package family.
            if self._is_legitimate_package_family_match(
                package_name,
                reference_name,
            ):
                continue

            # Legitimate naming relationship.
            if self._is_legitimate_name_variant(
                package_name,
                reference_name,
            ):
                continue

            ai_similarity = float(
                similarities[
                    reference_index
                ]
            )

            if not self._is_likely_typo(
                package_name,
                reference_name,
                ai_similarity,
            ):
                continue

            detections.append(
                self._build_detection_result(
                    package_name,
                    reference_package,
                    ai_similarity,
                )
            )

        # Sort by confidence descending, then AI similarity descending
        detections.sort(
            key=lambda d: (d["confidence"], d["similarity"]),
            reverse=True,
        )

        return detections[:top_k]

    # ==========================================================
    # PHASE 5 PATHWAYS
    # ==========================================================

    def _extended_detections(self, package_name, similarities, exclude_targets, top_k):
        """
        Look-alike, non-ASCII, combosquat and scope-confusion
        detections for one (analysis) name. Targets already found by
        the original pathway are skipped.
        """

        canonical = self._canonical(package_name)
        found = {}

        def add(index, pathway, evidence, lexical=None):
            if index is None:
                return
            if index not in found or patterns.ATTACK_TYPES.index(pathway) < patterns.ATTACK_TYPES.index(found[index][0]):
                found[index] = (pathway, evidence, lexical)

        # Look-alikes: multi-character pairs (rn -> m) and digits
        # standing in for letters (djang0).
        for first, second in patterns.MULTI_CONFUSABLES:
            for shown, real in ((first, second), (second, first)):
                start = canonical.find(shown)

                while start != -1:
                    variant = canonical[:start] + real + canonical[start + len(shown):]
                    add(self.canonical_to_index.get(variant), patterns.ASCII_LOOKALIKE,
                        [f"'{shown}' looks like '{real}'."])
                    start = canonical.find(shown, start + 1)

        deconfused = patterns.deconfused(canonical)

        if deconfused != canonical:
            add(self.canonical_to_index.get(deconfused), patterns.ASCII_LOOKALIKE,
                ["Digits imitate letters (" + ", ".join(
                    f"'{digit}' for '{letter}'" for digit, letter in patterns.DECONFUSE.items() if digit in canonical
                ) + ")."])

        # Non-ASCII names (legacy or corrupted lockfile entries).
        if patterns.has_non_ascii(canonical):
            folded = patterns.ascii_fold(canonical)

            for variant in (folded, patterns.deconfused(folded)):
                index = self.canonical_to_index.get(variant)

                if index is not None:
                    add(index, patterns.NON_ASCII_NAME,
                        [f"Non-ASCII characters; the ASCII-folded name is '{variant}'."],
                        lexical=1.0)
                    break

        scope, base = patterns.split_scope(canonical)

        # Combosquats: a top-N name as whole tokens plus affixes only.
        if scope is None and not self._is_convention_family(canonical):

            tokens = patterns.name_tokens(canonical)
            windows = {
                "-".join(tokens[start:end])
                for start in range(len(tokens))
                for end in range(start + 1, len(tokens) + 1)
            }

            if self.ecosystem == "pypi" and tokens:
                windows.add(re.sub(r"\d{1,2}$", "", tokens[-1]))

            for window in sorted(windows):

                index = self.top_names.get(window)

                if index is None or window == canonical:
                    continue

                reference = self.packages[index]["name"]

                # lodash.merge-style sub-packages are a family.
                if canonical.startswith(self._canonical(reference) + "."):
                    continue

                split = patterns.combosquat_split(canonical, self._canonical(reference), self.ecosystem)

                if split:
                    add(index, patterns.COMBOSQUAT, [
                        f"Contains the popular name '{reference}' plus affix "
                        f"token(s) {', '.join(repr(token) for token in split['affixes'])}."
                    ])

        # Scope confusion (npm).
        if self.ecosystem == "npm":

            if scope is not None and scope not in self.scoped_bases and len(scope) >= 3:

                for popular_scope, bases in self.scoped_bases.items():

                    index = bases.get(base)

                    if index is None or index >= self.top_n:
                        continue

                    distance, _ = patterns.osa_alignment(scope, popular_scope)

                    if distance == 1 or patterns.deconfused(scope) == popular_scope or patterns.multi_lookalike(
                        scope, popular_scope
                    ):
                        add(index, patterns.SCOPE_CONFUSION,
                            [f"Scope '@{scope}' imitates the popular scope '@{popular_scope}'."])

            elif scope is None:

                tokens = patterns.name_tokens(canonical)

                for mirror, index in self.scoped_mirrors.items():

                    if len(tokens) < len(mirror) or tuple(tokens[:len(mirror)]) != mirror:
                        continue

                    rest = tokens[len(mirror):]

                    if all(token in patterns.AFFIXES["npm"] or len(token) <= 2 for token in rest):
                        reference = self.packages[index]["name"]
                        add(index, patterns.SCOPE_CONFUSION,
                            [f"Unscoped name mirrors the scoped package '{reference}'."])

        detections = []

        for index, (pathway, evidence, lexical) in found.items():

            reference_package = self.packages[index]

            if reference_package["name"] in exclude_targets or self._canonical(reference_package["name"]) == canonical:
                continue

            ai_similarity = float(similarities[index])
            detection = self._build_detection_result(package_name, reference_package, ai_similarity)
            rank = self.target_rank(index)
            lexical_similarity = detection["lexical_similarity"] if lexical is None else lexical

            detection["confidence"] = patterns.pattern_confidence(
                pathway, lexical_similarity, ai_similarity, rank, self.top_n,
            )
            detection["reason"] = PATHWAY_REASONS[pathway]
            detection.update(self._explain(
                package_name, reference_package, ai_similarity, detection["lexical_similarity"],
                pathway=pathway, extra_types=[pathway], extra_evidence=evidence,
            ))
            detections.append(detection)

        detections.sort(key=lambda d: (d["confidence"], d["similarity"]), reverse=True)

        return detections[:top_k]


# ==============================================================
# MANUAL TEST
# ==============================================================

if __name__ == "__main__":

    print("=" * 70)
    print("SupplyGuard - AI Typosquat Detector")
    print("=" * 70)

    detector = TyposquatDetector()

    test_packages = [
        # ------------------------------------------------------
        # Known typo cases
        # ------------------------------------------------------
        "requets",
        "numppy",
        "expres",

        # ------------------------------------------------------
        # Legitimate installed packages
        # ------------------------------------------------------
        "express",
        "axios",
        "lodash",
        "cookie",
        "combined-stream",
        "escape-html",
        "https-proxy-agent",
        "parseurl",
        "safer-buffer",

        # ------------------------------------------------------
        # Additional typo-style examples
        # ------------------------------------------------------
        "reqeusts",
        "axois",
    ]

    print()
    print("[+] Running typosquat test suite...")
    print()

    results = detector.detect_batch(
        test_packages,
        top_k=5,
    )

    for result in results:

        package_name = result["package"]

        if result["suspicious"]:

            print(
                f"[!] {package_name} -> SUSPICIOUS"
            )

            for detection in result[
                "detections"
            ]:

                print(
                    f"    -> "
                    f"{detection['similar_to']} "
                    f"({detection['ecosystem']})"
                )

                print(
                    f"      AI similarity: "
                    f"{detection['similarity']}"
                )

                print(
                    f"      Lexical similarity: "
                    f"{detection['lexical_similarity']}"
                )

                print(
                    f"      Edit distance: "
                    f"{detection['edit_distance']}"
                )

                print(
                    f"      Transposition: "
                    f"{detection['transposition']}"
                )

                print(
                    f"      Confidence: "
                    f"{detection['confidence']}"
                )

                print(
                    f"      Reason: "
                    f"{detection['reason']}"
                )

        else:

            print(
                f"[-] {package_name} -> CLEAN"
            )

    print()
    print("=" * 70)
    print("[+] Detection test completed")
    print("=" * 70)