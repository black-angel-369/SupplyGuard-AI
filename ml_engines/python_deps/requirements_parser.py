"""
requirements*.txt parser.

Each requirement line is parsed with packaging.requirements.
Requirement. Only an exact "==" pin counts as resolved; anything
else is reported with version "unresolved". --hash=sha256:... options
are collected.

pip-compile writes "# via <parent>" annotations under each pin:

    certifi==2024.2.2 \\
        --hash=sha256:...
        # via requests
    urllib3==2.2.1
        # via
        #   botocore
        #   requests
    requests==2.31.0
        # via -r requirements.in

These become parent -> package edges, so graph_available is True
only when annotations exist. A "via -r <file>" (or another input
file) entry marks a direct dependency.

-r/-c includes, -e editable installs and VCS/URL requirements are
recorded as unsupported sources; they are never followed or fetched.
Environment markers are stored as text and never evaluated.
"""

import re

from packaging.requirements import InvalidRequirement, Requirement

from ml_engines.python_deps.common import (
    DIRECT_UNKNOWN_LIMITATION,
    apply_direct_classification,
    check_package_count,
    decode_text,
    make_metadata,
    make_result,
    new_dependency_entry,
    pypi_name,
    sha256_hashes,
)


FORMAT = "requirements.txt"

# pip treats "#" as a comment at line start or after whitespace.
INLINE_COMMENT = re.compile(r"(^|\s+)#.*$")

# Requirement-level options start at the first " -" or " --".
OPTION_START = re.compile(r"\s+--?[A-Za-z]")

HASH_OPTION = re.compile(r"--hash[=\s]+(\S+)")

VCS_PREFIXES = ("git+", "hg+", "svn+", "bzr+")

URL_PREFIXES = ("http://", "https://", "file:", "ftp://")

PATH_PREFIXES = (".", "/", "\\", "~")

LINE_OPTIONS = {
    "-r": "include",
    "--requirement": "include",
    "-c": "constraint",
    "--constraint": "constraint",
    "-e": "editable",
    "--editable": "editable",
}

# A via entry that names an input file rather than a package.
INPUT_FILE_REFERENCE = re.compile(
    r"^(-r|-c|--requirement|--constraint)\b|\.(in|txt|toml|cfg|py)\b|\(",
)


def logical_lines(text):
    """
    Yield (line_number, kind, value) with kind "requirement"
    (continuations joined, inline comment removed) or "comment"
    (text after "#"). Blank lines yield ("blank", "").
    """

    pending = []
    pending_line = None

    for line_number, raw_line in enumerate(text.splitlines(), start=1):

        stripped = raw_line.strip()

        if stripped.startswith("#"):

            # A comment line ends a continuation.
            if pending:
                yield pending_line, "requirement", " ".join(pending)
                pending, pending_line = [], None

            yield line_number, "comment", stripped[1:].strip()
            continue

        inline_comment = None
        match = INLINE_COMMENT.search(raw_line)

        if match and match.group(0).strip().startswith("#"):
            inline_comment = match.group(0).strip()[1:].strip()
            raw_line = raw_line[: match.start()]

        stripped = raw_line.strip()

        if not stripped and not pending:

            if inline_comment is None:
                yield line_number, "blank", ""
            continue

        if pending_line is None:
            pending_line = line_number

        if stripped.endswith("\\"):
            pending.append(stripped[:-1].strip())
            continue

        pending.append(stripped)
        yield pending_line, "requirement", " ".join(part for part in pending if part)
        pending, pending_line = [], None

        if inline_comment is not None:
            yield line_number, "comment", inline_comment

    if pending:
        yield pending_line, "requirement", " ".join(part for part in pending if part)


def split_options(line):
    """
    (requirement text, option text).
    """

    match = OPTION_START.search(line)

    if match is None:
        return line.strip(), ""

    return line[: match.start()].strip(), line[match.start():].strip()


def url_source(url):

    if url.startswith(VCS_PREFIXES):
        return ("git" if url.startswith("git+") else "url"), "vcs"

    if url.startswith("file:"):
        return "path", "path"

    return "url", "url"


def pinned_version(requirement):

    specifiers = list(requirement.specifier)

    if (
        len(specifiers) == 1
        and specifiers[0].operator == "=="
        and "*" not in specifiers[0].version
    ):
        return specifiers[0].version

    return None


def parse_requirements(
    content,
    max_packages=None,
    manifest=None,
    display_name=FORMAT,
):
    """
    Parse requirements file bytes. manifest is parse_pyproject()
    output; it takes precedence over "# via" annotations for
    direct-dependency classification.
    """

    text = decode_text(content, display_name)

    dependencies = {}
    package_metadata = {}
    unsupported_sources = []
    option_lines = set()
    invalid_lines = []
    unpinned = []
    duplicates = 0

    # node -> list of via entries; None until annotations are seen.
    via_entries = {}
    current = None
    via_open = False

    for line_number, kind, value in logical_lines(text):

        if kind == "blank":
            via_open = False
            continue

        if kind == "comment":

            if value == "via":
                via_open = current is not None
            elif value.startswith("via "):
                if current is not None:
                    via_entries.setdefault(current, []).append(value[4:].strip())
                via_open = False
            elif via_open and value:
                via_entries.setdefault(current, []).append(value)
            else:
                via_open = False

            continue

        via_open = False
        current = None

        requirement_text, option_text = split_options(value)

        # Line-level options (-r, -c, -e, --index-url, ...).
        if requirement_text.startswith("-") or not requirement_text:

            option = (requirement_text or option_text).split()[0]
            flag = option.split("=", 1)[0]

            # "-rfile.txt" is "-r file.txt".
            if not flag.startswith("--") and len(flag) > 2:
                flag = flag[:2]

            if flag in LINE_OPTIONS:
                unsupported_sources.append({
                    "line": line_number,
                    "kind": LINE_OPTIONS[flag],
                })
            else:
                # Only the flag is kept: values such as index URLs
                # can contain credentials.
                option_lines.add(flag)

            continue

        if requirement_text.startswith(VCS_PREFIXES + URL_PREFIXES + PATH_PREFIXES):
            _, kind_name = url_source(requirement_text)
            unsupported_sources.append({
                "line": line_number,
                "kind": "path" if requirement_text.startswith(PATH_PREFIXES) else kind_name,
            })
            continue

        try:
            requirement = Requirement(requirement_text)
        except InvalidRequirement:
            invalid_lines.append(line_number)
            continue

        name = pypi_name(requirement.name)

        if name is None:
            invalid_lines.append(line_number)
            continue

        if name in dependencies:
            # The same name pinned again (usually under different
            # markers); keep the first.
            duplicates += 1
            current = name
            continue

        source = "registry"

        if requirement.url:
            source, url_kind = url_source(requirement.url)
            unsupported_sources.append({"line": line_number, "kind": url_kind})

        version = pinned_version(requirement) if not requirement.url else None

        if version is None:
            version = "unresolved"
            unpinned.append(name)

        dependencies[name] = new_dependency_entry(name)
        package_metadata[name] = make_metadata(
            name,
            version,
            hashes=sha256_hashes(HASH_OPTION.findall(option_text)),
            source=source,
            markers=str(requirement.marker) if requirement.marker else "",
            extras=requirement.extras,
        )

        current = name

    check_package_count(len(dependencies), max_packages, display_name)

    # ---------------------------------------------------------
    # "# via" annotations -> edges and direct flags
    # ---------------------------------------------------------

    graph_available = bool(via_entries)
    via_direct = set()
    via_transitive = set()
    unknown_parents = 0

    for name, entries in via_entries.items():

        has_input_reference = False
        has_parent = False

        for entry in entries:

            if INPUT_FILE_REFERENCE.search(entry):
                has_input_reference = True
                continue

            parent = pypi_name(entry)

            if parent is None or parent not in dependencies:
                unknown_parents += 1
                continue

            has_parent = True
            key = (
                "optional_dependencies"
                if package_metadata[name]["markers"]
                else "dependencies"
            )

            if name not in dependencies[parent][key]:
                dependencies[parent][key].append(name)

        if has_input_reference:
            via_direct.add(name)
        elif has_parent:
            via_transitive.add(name)

    limitations = []

    if manifest is not None:

        direct_dependencies = apply_direct_classification(
            dependencies, package_metadata, manifest
        )
        direct_known = True

    elif graph_available:

        for name, metadata in package_metadata.items():

            if name in via_direct:
                metadata["direct"] = True
                metadata["dependency_type"] = "production"
            elif name in via_transitive:
                metadata["direct"] = False
                metadata["dependency_type"] = "transitive"

        direct_dependencies = sorted(via_direct)
        # Entries with no usable annotation stay direct=None.
        direct_known = len(via_direct) + len(via_transitive) == len(package_metadata)

        if not direct_known:
            limitations.append(
                "Some requirements have no '# via' annotation, so "
                "their direct/transitive status is unknown."
            )

    else:

        direct_dependencies = []
        direct_known = False
        limitations.append(DIRECT_UNKNOWN_LIMITATION)
        limitations.append(
            "The file has no pip-compile '# via' annotations, so no "
            "dependency relationships are known and Blast Radius / "
            "impact values are not meaningful for this file."
        )

    if unpinned:
        limitations.append(
            f"{len(unpinned)} requirements are not pinned with '==' and "
            "are reported with version 'unresolved'."
        )

    if unsupported_sources:
        limitations.append(
            f"{len(unsupported_sources)} lines use includes, constraints, "
            "editable installs or VCS/URL/path sources; they are recorded "
            "but never followed or fetched."
        )

    if option_lines:
        limitations.append(
            "Ignored pip options: " + ", ".join(sorted(option_lines)) + "."
        )

    if invalid_lines:
        limitations.append(
            f"{len(invalid_lines)} lines are not valid requirements and "
            "were skipped (lines "
            + ", ".join(str(number) for number in invalid_lines[:20])
            + ("..." if len(invalid_lines) > 20 else "")
            + ")."
        )

    if duplicates:
        limitations.append(
            f"{duplicates} requirements repeat an earlier name; only the "
            "first entry of each name is analyzed."
        )

    if unknown_parents:
        limitations.append(
            f"{unknown_parents} '# via' entries name packages that are not "
            "in the file; those edges were not created."
        )

    return make_result(
        file_format=FORMAT,
        lockfile_version=None,
        project_name=manifest.get("project_name") if manifest else None,
        dependencies=dependencies,
        package_metadata=package_metadata,
        direct_dependencies=direct_dependencies,
        direct_dependencies_known=direct_known,
        graph_available=graph_available,
        limitations=limitations,
        unsupported_sources=unsupported_sources,
    )
