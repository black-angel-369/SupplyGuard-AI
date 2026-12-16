"""
Pipfile.lock parser.

    {
      "_meta": {"pipfile-spec": 6, ...},
      "default": {"requests": {"version": "==2.31.0", "hashes": [...],
                               "markers": "...", "index": "pypi"}},
      "develop": {"pytest": {...}}
    }

"default" holds production packages and "develop" development
packages. Pipfile.lock is a flat list of resolved packages: it
records no package -> dependency relationships, so
graph_available is False and the graph has no edges. Direct
dependencies need the Pipfile.
"""

import json

from ml_engines.python_deps.common import (
    DIRECT_UNKNOWN_LIMITATION,
    LockfileError,
    apply_direct_classification,
    check_package_count,
    check_structure,
    decode_text,
    make_metadata,
    make_result,
    new_dependency_entry,
    pypi_name,
    sha256_hashes,
    string_or_empty,
)


FORMAT = "Pipfile.lock"

SECTIONS = (("default", False), ("develop", True))


def entry_version(entry):
    """
    "==1.2.3" -> "1.2.3"; anything else (VCS, path) is "unresolved".
    """

    version = string_or_empty(entry.get("version"))

    if version.startswith("==") and "*" not in version and len(version) > 2:
        return version[2:].strip()

    return "unresolved"


def entry_source(entry):

    if entry.get("editable") is True:
        return "editable"

    if entry.get("git"):
        return "git"

    location = entry.get("file") or entry.get("path")

    if isinstance(location, str) and location:
        return "url" if location.startswith(("http://", "https://")) else "path"

    return "registry"


def parse_pipfile_lock(content, max_packages=None, manifest=None):
    """
    Parse Pipfile.lock bytes. manifest is parse_pipfile() output;
    without it direct dependencies are unknown.
    """

    text = decode_text(content, FORMAT)
    check_structure(text, FORMAT)

    try:
        data = json.loads(text)
    except (json.JSONDecodeError, RecursionError):
        raise LockfileError(
            "Invalid Pipfile.lock: the file is not valid JSON."
        ) from None

    if not isinstance(data, dict):
        raise LockfileError("Pipfile.lock must contain a JSON object.")

    meta = data.get("_meta") if isinstance(data.get("_meta"), dict) else {}
    spec = meta.get("pipfile-spec")
    lock_version = spec if isinstance(spec, int) and not isinstance(spec, bool) else None

    sections = {
        section: data.get(section) if isinstance(data.get(section), dict) else {}
        for section, _ in SECTIONS
    }

    check_package_count(
        sum(len(entries) for entries in sections.values()),
        max_packages,
        FORMAT,
    )

    dependencies = {}
    package_metadata = {}
    limitations = []
    unresolved = 0
    skipped_names = 0

    for section, is_dev in SECTIONS:

        for raw_name, entry in sections[section].items():

            name = pypi_name(raw_name)

            if name is None or not isinstance(entry, dict):
                skipped_names += 1
                continue

            if name in package_metadata:
                # Listed in both sections: it is installed for
                # production.
                if not is_dev:
                    package_metadata[name]["dev"] = False
                continue

            version = entry_version(entry)

            if version == "unresolved":
                unresolved += 1

            extras = entry.get("extras")

            dependencies[name] = new_dependency_entry(name)
            package_metadata[name] = make_metadata(
                name,
                version,
                hashes=sha256_hashes(entry.get("hashes") or []),
                source=entry_source(entry),
                markers=string_or_empty(entry.get("markers")),
                extras=[
                    extra for extra in extras if isinstance(extra, str)
                ] if isinstance(extras, list) else [],
                dev=is_dev,
            )

    limitations.append(
        "Pipfile.lock records no dependency relationships, so the graph "
        "has no edges and Blast Radius / impact values are not "
        "meaningful for this file."
    )

    if unresolved:
        limitations.append(
            f"{unresolved} packages have no '==' pinned version (VCS, "
            "path or file sources) and are reported as 'unresolved'."
        )

    if skipped_names:
        limitations.append(
            f"{skipped_names} entries without a valid package name were "
            "skipped."
        )

    if manifest is not None:

        direct_dependencies = apply_direct_classification(
            dependencies,
            package_metadata,
            manifest,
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
        project_name=None,
        dependencies=dependencies,
        package_metadata=package_metadata,
        direct_dependencies=direct_dependencies,
        direct_dependencies_known=direct_known,
        graph_available=False,
        limitations=limitations,
    )
