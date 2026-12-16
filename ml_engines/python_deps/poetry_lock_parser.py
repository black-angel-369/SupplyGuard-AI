"""
poetry.lock parser.

    [[package]]
    name = "requests"
    version = "2.31.0"
    optional = false
    category = "main"            # Poetry 1.x; Poetry 2.x writes groups = ["main"]
    files = [{file = "...", hash = "sha256:..."}]   # lock-version >= 2.0

    [package.dependencies]
    certifi = ">=2017.4.17"
    PySocks = {version = ">=1.5.6", optional = true}
    colorama = {version = "*", markers = "sys_platform == \"win32\""}

    [metadata]
    lock-version = "1.1"
    [metadata.files]             # lock-version < 2.0 keeps hashes here
    requests = [{file = "...", hash = "sha256:..."}]

poetry.lock does not record which packages the project depends on
directly; that needs pyproject.toml. Without it, direct is None.
"""

from ml_engines.python_deps.common import (
    DIRECT_UNKNOWN_LIMITATION,
    LockfileError,
    add_edge_name,
    apply_direct_classification,
    check_package_count,
    load_toml,
    make_metadata,
    make_result,
    new_dependency_entry,
    pypi_name,
    sha256_hashes,
    string_or_empty,
)


FORMAT = "poetry.lock"

# poetry source type -> SupplyGuard source kind.
SOURCE_MAP = {
    "git": "git",
    "url": "url",
    "file": "path",
    "directory": "path",
    "legacy": "registry",
}


def source_kind(source):

    if not isinstance(source, dict):
        return "registry"

    kind = SOURCE_MAP.get(source.get("type"), "registry")

    if source.get("type") == "directory" and source.get("develop") is True:
        return "editable"

    return kind


def dependency_constraints(value):
    """
    A [package.dependencies] value as a list of constraint dicts.
    Poetry writes a version string, a table, or a list of tables
    (one per marker).
    """

    if isinstance(value, str):
        return [{}]

    if isinstance(value, dict):
        return [value]

    if isinstance(value, list):
        return [item for item in value if isinstance(item, dict)] or [{}]

    return []


def is_gated(constraints):
    """
    An edge is optional if every constraint is optional or
    marker-gated (an unconditional constraint makes it required).
    """

    return all(
        constraint.get("optional") is True
        or bool(constraint.get("markers"))
        for constraint in constraints
    )


def format_markers(value):

    if isinstance(value, str):
        return value

    if isinstance(value, dict):
        return "; ".join(
            f"{group}: {marker}"
            for group, marker in sorted(value.items())
            if isinstance(marker, str)
        )

    return ""


def file_hashes(files):

    if not isinstance(files, list):
        return []

    return sha256_hashes(
        item.get("hash") for item in files if isinstance(item, dict)
    )


def is_dev_package(entry):

    # Poetry 1.x
    if entry.get("category") == "dev":
        return True

    # Poetry 2.x
    groups = entry.get("groups")

    if isinstance(groups, list) and groups:
        return "main" not in groups

    return False


def parse_poetry_lock(content, max_packages=None, manifest=None):
    """
    Parse poetry.lock bytes. manifest is parse_pyproject() output;
    without it direct dependencies are unknown.
    """

    data = load_toml(content, FORMAT)

    entries = data.get("package")

    if not isinstance(entries, list):
        raise LockfileError(
            "poetry.lock does not contain any installed packages."
        )

    entries = [entry for entry in entries if isinstance(entry, dict)]

    check_package_count(len(entries), max_packages, FORMAT)

    metadata_table = data.get("metadata")

    if not isinstance(metadata_table, dict):
        metadata_table = {}

    lock_version = metadata_table.get("lock-version")

    if not isinstance(lock_version, str):
        lock_version = None

    # Legacy layout: [metadata.files] name -> [{file, hash}].
    legacy_files = metadata_table.get("files")
    legacy_files = (
        {
            pypi_name(name): files
            for name, files in legacy_files.items()
            if pypi_name(name)
        }
        if isinstance(legacy_files, dict)
        else {}
    )

    dependencies = {}
    package_metadata = {}
    limitations = []
    skipped_names = 0
    alternate_versions = {}

    for entry in entries:

        name = pypi_name(entry.get("name"))

        if name is None:
            skipped_names += 1
            continue

        version = string_or_empty(entry.get("version")) or "unknown"

        if name in dependencies:
            alternate_versions.setdefault(name, []).append(version)
            continue

        record = new_dependency_entry(name)
        extras = set()

        dependency_table = entry.get("dependencies")

        if isinstance(dependency_table, dict):

            for dependency_name, value in dependency_table.items():

                dependency = pypi_name(dependency_name)
                constraints = dependency_constraints(value)

                if dependency is None or not constraints:
                    continue

                key = (
                    "optional_dependencies"
                    if is_gated(constraints)
                    else "dependencies"
                )
                add_edge_name(record, key, dependency)

        package_extras = entry.get("extras")

        if isinstance(package_extras, dict):
            extras.update(
                extra for extra in package_extras if isinstance(extra, str)
            )

        hashes = file_hashes(entry.get("files"))

        if not hashes:
            hashes = file_hashes(legacy_files.get(name))

        dependencies[name] = record
        package_metadata[name] = make_metadata(
            name,
            version,
            hashes=hashes,
            source=source_kind(entry.get("source")),
            markers=format_markers(entry.get("markers")),
            # Extras this package defines (poetry.lock does not record
            # which ones were requested).
            extras=extras,
            dev=is_dev_package(entry),
            optional=entry.get("optional") is True,
        )

    if alternate_versions:
        for name, versions in alternate_versions.items():
            package_metadata[name]["alternate_versions"] = versions

        limitations.append(
            f"{len(alternate_versions)} packages are locked at more than "
            "one version; only the first version of each is analyzed."
        )

    if skipped_names:
        limitations.append(
            f"{skipped_names} entries without a valid package name were "
            "skipped."
        )

    project_name = None

    if manifest is not None:

        project_name = manifest.get("project_name")
        direct_dependencies = apply_direct_classification(
            dependencies,
            package_metadata,
            manifest,
            # poetry.lock's own category/groups/optional flags are
            # more precise than reachability.
            keep_lock_flags=True,
        )
        direct_known = True

    else:

        direct_dependencies = []
        direct_known = False
        limitations.append(DIRECT_UNKNOWN_LIMITATION)

    return make_result(
        file_format=FORMAT,
        lockfile_version=lock_version,
        project_name=project_name,
        dependencies=dependencies,
        package_metadata=package_metadata,
        direct_dependencies=direct_dependencies,
        direct_dependencies_known=direct_known,
        graph_available=True,
        limitations=limitations,
    )
