"""
uv.lock parser.

uv.lock is TOML with one [[package]] table per locked package:

    [[package]]
    name = "requests"
    version = "2.32.3"
    source = { registry = "https://pypi.org/simple" }
    dependencies = [{ name = "certifi" }, { name = "colorama", marker = "..." }]
    sdist = { url = "...", hash = "sha256:..." }
    wheels = [{ url = "...", hash = "sha256:..." }]

    [package.optional-dependencies]
    socks = [{ name = "pysocks" }]

    [package.dev-dependencies]
    dev = [{ name = "pytest" }]

The project itself is the entry whose source is editable or virtual
"."; its dependency lists are the direct dependencies. It is not a
graph node (like the "" root entry of package-lock.json).
"""

from ml_engines.python_deps.common import (
    LockfileError,
    add_edge_name,
    check_package_count,
    classify_from_roots,
    load_toml,
    make_metadata,
    make_result,
    new_dependency_entry,
    pypi_name,
    sha256_hashes,
    string_or_empty,
)


FORMAT = "uv.lock"

SUPPORTED_VERSIONS = (1,)

# uv source key -> SupplyGuard source kind.
SOURCE_MAP = {
    "registry": "registry",
    "git": "git",
    "url": "url",
    "path": "path",
    "directory": "path",
    "editable": "editable",
    "virtual": "path",
}


def source_kind(source):

    if isinstance(source, dict):
        for key in source:
            if key in SOURCE_MAP:
                return SOURCE_MAP[key], key, source[key]

    return "registry", None, None


def dependency_specs(values):
    """
    Valid {name, marker, extra} dicts from a uv dependency list.
    """

    specs = []

    if not isinstance(values, list):
        return specs

    for value in values:

        if not isinstance(value, dict):
            continue

        name = pypi_name(value.get("name"))

        if name is None:
            continue

        extras = value.get("extra")

        specs.append({
            "name": name,
            "marker": string_or_empty(value.get("marker")),
            "extras": [
                extra for extra in extras if isinstance(extra, str)
            ] if isinstance(extras, list) else [],
        })

    return specs


def group_specs(table):
    """
    All dependency specs from a {group: [deps]} table.
    """

    specs = []

    if isinstance(table, dict):
        for values in table.values():
            specs.extend(dependency_specs(values))

    return specs


def find_roots(entries):
    """
    Indexes of the project entries: editable/virtual source ".",
    or, if none, editable/virtual entries no other entry depends on.
    """

    local = []

    for index, entry in enumerate(entries):

        _, key, value = source_kind(entry.get("source"))

        if key in ("editable", "virtual"):
            local.append((index, value))

    roots = [index for index, value in local if value == "."]

    if roots:
        return roots

    referenced = set()

    for entry in entries:
        for spec in dependency_specs(entry.get("dependencies")):
            referenced.add(spec["name"])

    return [
        index
        for index, _ in local
        if pypi_name(entries[index].get("name")) not in referenced
    ]


def parse_uv_lock(content, max_packages=None, manifest=None):
    """
    Parse uv.lock bytes. manifest (from parse_pyproject) is optional:
    uv.lock already records the project's direct dependencies.
    """

    data = load_toml(content, FORMAT)

    lock_version = data.get("version")

    if isinstance(lock_version, bool) or lock_version not in SUPPORTED_VERSIONS:
        raise LockfileError(
            "Unsupported uv.lock version. This parser supports "
            "version 1."
        )

    entries = data.get("package")

    if not isinstance(entries, list):
        raise LockfileError(
            "uv.lock does not contain any installed packages."
        )

    entries = [entry for entry in entries if isinstance(entry, dict)]

    check_package_count(len(entries), max_packages, FORMAT)

    root_indexes = set(find_roots(entries))
    root_names = {
        pypi_name(entries[index].get("name")) for index in root_indexes
    }

    dependencies = {}
    package_metadata = {}
    incoming_markers = {}
    incoming_extras = {}
    limitations = []
    skipped_names = 0
    alternate_versions = {}

    production, optional, development = set(), set(), set()
    # Production dependencies the project declares without a marker.
    required = set()
    project_name = None

    for index, entry in enumerate(entries):

        name = pypi_name(entry.get("name"))

        if name is None:
            skipped_names += 1
            continue

        prod_specs = dependency_specs(entry.get("dependencies"))
        optional_specs = group_specs(entry.get("optional-dependencies"))
        dev_specs = group_specs(entry.get("dev-dependencies"))

        if index in root_indexes:

            project_name = project_name or name
            production |= {spec["name"] for spec in prod_specs}
            required |= {
                spec["name"] for spec in prod_specs if not spec["marker"]
            }
            optional |= {spec["name"] for spec in optional_specs}
            development |= {spec["name"] for spec in dev_specs}

            for spec in prod_specs + optional_specs + dev_specs:
                incoming_markers.setdefault(spec["name"], set()).update(
                    [spec["marker"]] if spec["marker"] else []
                )
                incoming_extras.setdefault(spec["name"], set()).update(spec["extras"])

            continue

        version = string_or_empty(entry.get("version")) or "unknown"

        if name in dependencies:
            # A fork-resolved lock can pin several versions of one
            # name for different environments; one node per name.
            alternate_versions.setdefault(name, []).append(version)
            continue

        entry_record = new_dependency_entry(name)

        for spec in prod_specs:

            if spec["name"] in root_names:
                continue

            key = (
                "optional_dependencies"
                if spec["marker"] or spec["extras"]
                else "dependencies"
            )
            add_edge_name(entry_record, key, spec["name"])

            incoming_markers.setdefault(spec["name"], set()).update(
                [spec["marker"]] if spec["marker"] else []
            )
            incoming_extras.setdefault(spec["name"], set()).update(spec["extras"])

        for spec in optional_specs:
            if spec["name"] not in root_names:
                add_edge_name(entry_record, "optional_dependencies", spec["name"])

        for spec in dev_specs:
            if spec["name"] not in root_names:
                add_edge_name(entry_record, "dev_dependencies", spec["name"])

        hashes = []

        sdist = entry.get("sdist")

        if isinstance(sdist, dict):
            hashes.append(sdist.get("hash"))

        wheels = entry.get("wheels")

        if isinstance(wheels, list):
            hashes.extend(
                wheel.get("hash") for wheel in wheels if isinstance(wheel, dict)
            )

        source, _, _ = source_kind(entry.get("source"))

        dependencies[name] = entry_record
        package_metadata[name] = make_metadata(
            name,
            version,
            hashes=sha256_hashes(hashes),
            source=source,
        )

    for name, metadata in package_metadata.items():

        metadata["markers"] = " or ".join(
            f"({marker})" for marker in sorted(incoming_markers.get(name, ()))
        )
        metadata["extras"] = sorted(incoming_extras.get(name, ()))

        if name in alternate_versions:
            metadata["alternate_versions"] = alternate_versions[name]

    if alternate_versions:
        limitations.append(
            f"{len(alternate_versions)} packages are locked at more than "
            "one version for different environments; only the first "
            "version of each is analyzed."
        )

    if skipped_names:
        limitations.append(
            f"{skipped_names} entries without a valid package name were "
            "skipped."
        )

    direct_known = bool(root_indexes)

    if direct_known:

        classification = classify_from_roots(
            dependencies,
            production & dependencies.keys(),
            (optional - production) & dependencies.keys(),
            (development - production - optional) & dependencies.keys(),
            required=required & dependencies.keys(),
        )

        for node_id, values in classification.items():
            package_metadata[node_id].update(values)

        direct_dependencies = sorted(
            (production | optional | development) & dependencies.keys()
        )

    else:

        limitations.append(
            "uv.lock has no editable or virtual project entry, so "
            "direct dependencies are unknown."
        )
        direct_dependencies = []

    if manifest is not None and manifest.get("project_name") and not project_name:
        project_name = manifest["project_name"]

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
