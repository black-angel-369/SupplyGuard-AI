"""
Shared helpers for the Python dependency parsers.

Every parser returns the same structure as
ml_engines.blast_radius.package_lock_parser.parse_package_lock_data,
plus Python-specific keys (see make_result).

Errors are LockfileError. Its messages never contain file contents
(only file names, counts, limits and line numbers), so they are safe
to log, store and return.
"""

import re
import tomllib
from collections import deque

from ml_engines.common.ecosystem import Ecosystem, normalize_name


# Longest physical line accepted in a text dependency file.
MAX_LINE_BYTES = 64 * 1024

# Phase 10: tomllib and json have no nesting limit of their own, so
# structured lockfiles are checked first (size, bracket depth).
MAX_STRUCTURED_BYTES = 10 * 1024 * 1024

MAX_NESTING_DEPTH = 64

# Strings (TOML multi-line, basic, literal; JSON basic), comments and
# brackets. Brackets inside strings and comments are skipped.
STRUCTURE_TOKENS = re.compile(
    r'"""[\s\S]*?"""|\'\'\'[\s\S]*?\'\'\'|"[^"\\\n]*(?:\\.[^"\\\n]*)*"|\'[^\'\n]*\'|#[^\n]*|[\[\]{}]'
)

SHA256_HASH = re.compile(r"^sha256:([0-9a-fA-F]{64})$")

SOURCE_KINDS = ("registry", "git", "url", "path", "editable")

UNKNOWN_PROJECT = "unknown-project"

DIRECT_UNKNOWN_LIMITATION = (
    "Direct dependencies unknown: upload the project manifest "
    "(pyproject.toml or Pipfile) with the lockfile to tell direct "
    "and transitive dependencies apart."
)


class LockfileError(ValueError):
    """
    Invalid or unsupported Python dependency file. The message is
    safe to show, store and log.
    """

    safe_message = True


def decode_text(content, display_name):
    """
    UTF-8 text (a leading BOM is allowed), with every physical line
    at most MAX_LINE_BYTES long.
    """

    if not isinstance(content, (bytes, bytearray)):
        raise TypeError("content must be bytes.")

    for line_number, line in enumerate(content.splitlines(), start=1):
        if len(line) > MAX_LINE_BYTES:
            raise LockfileError(
                f"{display_name} line {line_number} is longer than the "
                f"maximum of {MAX_LINE_BYTES} bytes."
            )

    try:
        return bytes(content).decode("utf-8-sig")
    except UnicodeDecodeError:
        raise LockfileError(
            f"{display_name} is not valid UTF-8 text."
        ) from None


def check_structure(text, display_name, allow_comments=True):
    """
    LockfileError if the text is larger than MAX_STRUCTURED_BYTES or
    its brackets nest deeper than MAX_NESTING_DEPTH (checked before
    tomllib / json parse it).
    """

    if len(text) > MAX_STRUCTURED_BYTES:
        raise LockfileError(
            f"{display_name} is larger than {MAX_STRUCTURED_BYTES // (1024 * 1024)} MB."
        )

    depth = 0

    for match in STRUCTURE_TOKENS.finditer(text):

        token = match.group()

        if token in ("[", "{"):
            depth += 1

            if depth > MAX_NESTING_DEPTH:
                raise LockfileError(
                    f"{display_name} nests deeper than {MAX_NESTING_DEPTH} levels."
                )
        elif token in ("]", "}"):
            depth = max(depth - 1, 0)


def load_toml(content, display_name):

    text = decode_text(content, display_name)
    check_structure(text, display_name)

    try:
        return tomllib.loads(text)
    except (tomllib.TOMLDecodeError, RecursionError):
        raise LockfileError(
            f"Invalid {display_name}: the file is not valid TOML."
        ) from None


def check_package_count(count, max_packages, display_name):

    if max_packages is not None and count > max_packages:
        raise LockfileError(
            f"{display_name} lists {count} packages, which exceeds "
            f"the limit of {max_packages}."
        )


def pypi_name(name):
    """
    PEP 503 normalized name, or None if name is not a valid
    project name.
    """

    try:
        return normalize_name(Ecosystem.PYPI, name)
    except ValueError:
        return None


def sha256_hashes(values):
    """
    Keep well-formed "sha256:<hex>" strings (lowercased, in order,
    without duplicates).
    """

    hashes = []

    for value in values:

        if not isinstance(value, str):
            continue

        match = SHA256_HASH.match(value.strip())

        if match:
            digest = f"sha256:{match.group(1).lower()}"

            if digest not in hashes:
                hashes.append(digest)

    return hashes


def string_or_empty(value):

    return value if isinstance(value, str) else ""


def new_dependency_entry(package_name):

    return {
        "package_name": package_name,
        "dependencies": [],
        "optional_dependencies": [],
        "peer_dependencies": [],
        "dev_dependencies": [],
    }


def add_edge_name(entry, key, name):

    if name not in entry[key]:
        entry[key].append(name)


def closure(dependencies, starts, keys):
    """
    Node IDs reachable from starts (inclusive) over the given edge
    keys. Names that are not nodes are ignored.
    """

    seen = {start for start in starts if start in dependencies}
    queue = deque(seen)

    while queue:

        current = queue.popleft()

        for key in keys:
            for name in dependencies[current].get(key, []):
                if name in dependencies and name not in seen:
                    seen.add(name)
                    queue.append(name)

    return seen


def classify_from_roots(
    dependencies,
    production,
    optional,
    development,
    required=None,
):
    """
    Per-node (direct, dependency_type, dev, optional) from the
    project's direct dependency sets.

    required: the production dependencies the project declares
              without a marker (default: all of production).
    dev:      reachable only from development dependencies.
    optional: reachable from the project's main dependencies only
              through optional (extra- or marker-gated) edges.
    """

    main_keys = ("dependencies", "optional_dependencies")

    main_reach = closure(
        dependencies, set(production) | set(optional), main_keys
    )
    required_reach = closure(
        dependencies,
        production if required is None else required,
        ("dependencies",),
    )
    dev_reach = closure(dependencies, development, main_keys)

    classification = {}

    for node_id in dependencies:

        if node_id in production:
            direct, dependency_type = True, "production"
        elif node_id in optional:
            direct, dependency_type = True, "optional"
        elif node_id in development:
            direct, dependency_type = True, "development"
        else:
            direct, dependency_type = False, "transitive"

        classification[node_id] = {
            "direct": direct,
            "dependency_type": dependency_type,
            "dev": node_id in dev_reach and node_id not in main_reach,
            "optional": node_id in main_reach and node_id not in required_reach,
        }

    return classification


def make_metadata(
    name,
    version,
    *,
    hashes=(),
    source="registry",
    markers="",
    extras=(),
    dev=False,
    optional=False,
    direct=None,
    dependency_type=None,
):

    if source not in SOURCE_KINDS:
        raise ValueError(f"Unknown source kind {source!r}.")

    if dependency_type is None:
        dependency_type = (
            "unknown"
            if direct is None
            else "transitive"
        )

    return {
        "name": name,
        "version": version,
        "hashes": list(hashes),
        "source": source,
        "markers": markers,
        "extras": sorted(set(extras)),
        "dev": bool(dev),
        "optional": bool(optional),
        "direct": direct,
        "dependency_type": dependency_type,
        "package_path": name,
    }


def apply_direct_classification(
    dependencies,
    package_metadata,
    manifest,
    keep_lock_flags=False,
):
    """
    Set direct / dependency_type (and dev / optional unless
    keep_lock_flags) on package_metadata from a manifest's
    {"production", "optional", "development"} name sets.
    Returns the sorted direct dependency names.
    """

    production = {name for name in manifest["production"] if name in dependencies}
    optional = {
        name for name in manifest["optional"]
        if name in dependencies and name not in production
    }
    development = {
        name for name in manifest["development"]
        if name in dependencies and name not in production | optional
    }

    classification = classify_from_roots(
        dependencies, production, optional, development
    )

    for node_id, values in classification.items():

        metadata = package_metadata[node_id]
        metadata["direct"] = values["direct"]
        metadata["dependency_type"] = values["dependency_type"]

        if not keep_lock_flags:
            metadata["dev"] = values["dev"]
            metadata["optional"] = values["optional"]

    return sorted(production | optional | development)


def make_result(
    *,
    file_format,
    lockfile_version,
    project_name,
    dependencies,
    package_metadata,
    direct_dependencies,
    direct_dependencies_known,
    graph_available,
    limitations,
    unsupported_sources=(),
):
    """
    The shared parsed-lockfile structure.

    Keys shared with the npm parser: project_name, lockfile_version,
    dependencies, package_metadata, direct_dependencies.
    """

    if not dependencies:
        raise LockfileError(
            f"{file_format} does not contain any installed packages."
        )

    return {
        "ecosystem": Ecosystem.PYPI.value,
        "format": file_format,
        "project_name": project_name or UNKNOWN_PROJECT,
        "lockfile_version": lockfile_version,
        "dependencies": dependencies,
        "package_metadata": package_metadata,
        "direct_dependencies": direct_dependencies,
        "direct_dependencies_known": direct_dependencies_known,
        "graph_available": graph_available,
        "limitations": list(limitations),
        "unsupported_sources": list(unsupported_sources),
    }
