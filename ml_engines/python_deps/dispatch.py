"""
Pick the parser for a Python dependency file and pair it with the
project manifest that tells it which dependencies are direct.
"""

from ml_engines.python_deps.manifests import parse_pipfile, parse_pyproject
from ml_engines.python_deps.pipfile_lock_parser import parse_pipfile_lock
from ml_engines.python_deps.poetry_lock_parser import parse_poetry_lock
from ml_engines.python_deps.requirements_parser import parse_requirements
from ml_engines.python_deps.uv_lock_parser import parse_uv_lock


LOCKFILE_FORMATS = ("uv.lock", "poetry.lock", "Pipfile.lock", "requirements.txt")

MANIFEST_FORMATS = ("pyproject.toml", "Pipfile")

# Lockfile format -> the manifest format it can use.
MANIFEST_FOR = {
    "uv.lock": "pyproject.toml",
    "poetry.lock": "pyproject.toml",
    "requirements.txt": "pyproject.toml",
    "Pipfile.lock": "Pipfile",
}

MANIFEST_PARSERS = {
    "pyproject.toml": parse_pyproject,
    "Pipfile": parse_pipfile,
}


def parse_python_lockfile(
    file_format,
    content,
    max_packages=None,
    manifests=None,
    display_name=None,
):
    """
    Parse one Python lockfile. manifests maps manifest format ->
    bytes; only the one MANIFEST_FOR[file_format] names is used, and
    a limitation is recorded for any other.
    """

    if file_format not in LOCKFILE_FORMATS:
        raise ValueError(f"Unsupported Python lockfile format {file_format!r}.")

    manifests = manifests or {}
    wanted = MANIFEST_FOR[file_format]

    manifest = (
        MANIFEST_PARSERS[wanted](manifests[wanted])
        if wanted in manifests
        else None
    )

    if file_format == "uv.lock":
        result = parse_uv_lock(content, max_packages, manifest)
    elif file_format == "poetry.lock":
        result = parse_poetry_lock(content, max_packages, manifest)
    elif file_format == "Pipfile.lock":
        result = parse_pipfile_lock(content, max_packages, manifest)
    else:
        result = parse_requirements(
            content,
            max_packages,
            manifest,
            display_name=display_name or file_format,
        )

    for other in sorted(set(manifests) - {wanted}):
        result["limitations"].append(
            f"{other} was ignored: it does not describe a {file_format} "
            "project."
        )

    if manifest is not None and manifest["invalid_entries"]:
        result["limitations"].append(
            f"{manifest['invalid_entries']} entries in {wanted} are not "
            "valid requirements and were ignored."
        )

    result["manifest"] = wanted if manifest is not None else None

    return result
