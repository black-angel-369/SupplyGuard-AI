"""
Direct-dependency extraction from Python project manifests
(pyproject.toml and Pipfile). These are never analyzed on their own;
they only tell the lockfile parsers which packages are direct.

Requirement strings are parsed with packaging.requirements; markers
are kept as text and never evaluated.
"""

from packaging.requirements import InvalidRequirement, Requirement

from ml_engines.python_deps.common import load_toml, pypi_name


def empty_manifest(kind):

    return {
        "kind": kind,
        "project_name": None,
        "production": set(),
        "optional": set(),
        "development": set(),
        "invalid_entries": 0,
    }


def requirement_name(text):
    """
    Normalized name of a PEP 508 requirement string, or None.
    """

    if not isinstance(text, str):
        return None

    try:
        return pypi_name(Requirement(text).name)
    except InvalidRequirement:
        return None


def add_requirement_strings(manifest, target, values):

    if not isinstance(values, list):
        return

    for value in values:

        # PEP 735 {include-group = "..."} entries name no package.
        if isinstance(value, dict):
            continue

        name = requirement_name(value)

        if name is None:
            manifest["invalid_entries"] += 1
        elif name != manifest["project_name"]:
            # Skip self-references such as "myproject[extra]".
            manifest[target].add(name)


def add_table_names(manifest, target, table, skip=("python",)):

    if not isinstance(table, dict):
        return

    for key, value in table.items():

        if key.lower() in skip:
            continue

        name = pypi_name(key)

        if name is None:
            manifest["invalid_entries"] += 1
            continue

        is_optional = isinstance(value, dict) and value.get("optional") is True

        manifest["optional" if is_optional and target == "production" else target].add(name)


def parse_pyproject(content):
    """
    Direct dependencies declared in pyproject.toml: PEP 621
    [project], PEP 735 [dependency-groups], [tool.poetry] and
    [tool.uv] dev-dependencies.
    """

    data = load_toml(content, "pyproject.toml")
    manifest = empty_manifest("pyproject.toml")

    project = data.get("project") if isinstance(data.get("project"), dict) else {}
    tool = data.get("tool") if isinstance(data.get("tool"), dict) else {}
    poetry = tool.get("poetry") if isinstance(tool.get("poetry"), dict) else {}
    uv = tool.get("uv") if isinstance(tool.get("uv"), dict) else {}

    name = project.get("name") or poetry.get("name")
    manifest["project_name"] = pypi_name(name) if isinstance(name, str) else None

    add_requirement_strings(manifest, "production", project.get("dependencies"))

    optional_groups = project.get("optional-dependencies")

    if isinstance(optional_groups, dict):
        for values in optional_groups.values():
            add_requirement_strings(manifest, "optional", values)

    dependency_groups = data.get("dependency-groups")

    if isinstance(dependency_groups, dict):
        for values in dependency_groups.values():
            add_requirement_strings(manifest, "development", values)

    add_table_names(manifest, "production", poetry.get("dependencies"))
    add_table_names(manifest, "development", poetry.get("dev-dependencies"))

    groups = poetry.get("group")

    if isinstance(groups, dict):
        for group in groups.values():
            if isinstance(group, dict):
                add_table_names(manifest, "development", group.get("dependencies"))

    add_requirement_strings(manifest, "development", uv.get("dev-dependencies"))

    return manifest


def parse_pipfile(content):
    """
    Direct dependencies declared in a Pipfile: [packages] and
    [dev-packages].
    """

    data = load_toml(content, "Pipfile")
    manifest = empty_manifest("Pipfile")

    add_table_names(manifest, "production", data.get("packages"), skip=())
    add_table_names(manifest, "development", data.get("dev-packages"), skip=())

    # Pipfile has no optional dependencies; optional=true is not a
    # Pipfile key, so anything add_table_names marked optional is a
    # production dependency.
    manifest["production"] |= manifest["optional"]
    manifest["optional"] = set()

    return manifest
