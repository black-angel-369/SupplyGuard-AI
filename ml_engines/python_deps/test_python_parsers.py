import json
from pathlib import Path

import pytest

from ml_engines.python_deps.common import MAX_LINE_BYTES, LockfileError
from ml_engines.python_deps.dispatch import parse_python_lockfile
from ml_engines.python_deps.pipfile_lock_parser import parse_pipfile_lock
from ml_engines.python_deps.poetry_lock_parser import parse_poetry_lock
from ml_engines.python_deps.requirements_parser import parse_requirements
from ml_engines.python_deps.uv_lock_parser import parse_uv_lock


FIXTURES = Path(__file__).resolve().parent / "fixtures"

# Keys every parser shares with parse_package_lock_data, plus the
# Python-specific ones.
SHARED_KEYS = {
    "project_name",
    "lockfile_version",
    "dependencies",
    "package_metadata",
    "direct_dependencies",
}

PYTHON_KEYS = {
    "ecosystem",
    "format",
    "graph_available",
    "direct_dependencies_known",
    "limitations",
    "unsupported_sources",
}

METADATA_KEYS = {
    "name",
    "version",
    "hashes",
    "source",
    "markers",
    "extras",
    "dev",
    "optional",
    "direct",
    "dependency_type",
    "package_path",
}

HASH_A = "sha256:" + "a" * 64
HASH_B = "sha256:" + "b" * 64


def fixture(name):
    return (FIXTURES / name).read_bytes()


def assert_shared_structure(result):

    assert SHARED_KEYS | PYTHON_KEYS <= set(result)
    assert result["ecosystem"] == "pypi"

    for node_id, entry in result["dependencies"].items():

        assert set(entry) >= {
            "package_name", "dependencies", "optional_dependencies", "peer_dependencies",
        }
        assert entry["package_name"] == node_id
        assert METADATA_KEYS <= set(result["package_metadata"][node_id])

    # The result must be JSON-serializable (it is stored as JSON).
    json.dumps(result)


# ------------------------------------------------------------
# uv.lock
# ------------------------------------------------------------

@pytest.fixture(scope="module")
def uv_result():
    return parse_uv_lock(fixture("uv.lock"))


def test_uv_structure(uv_result):

    assert_shared_structure(uv_result)
    assert uv_result["format"] == "uv.lock"
    assert uv_result["lockfile_version"] == 1
    assert uv_result["graph_available"] is True
    assert uv_result["direct_dependencies_known"] is True


def test_uv_editable_root_is_the_project_not_a_node(uv_result):

    assert uv_result["project_name"] == "demo-app"
    assert "demo-app" not in uv_result["dependencies"]
    assert uv_result["direct_dependencies"] == [
        "charset-normalizer", "colorama", "pytest", "requests",
    ]


def test_uv_dependency_types_and_flags(uv_result):

    metadata = uv_result["package_metadata"]

    assert metadata["requests"]["dependency_type"] == "production"
    assert metadata["requests"]["direct"] is True
    assert metadata["requests"]["extras"] == ["socks"]

    assert metadata["pytest"]["dependency_type"] == "development"
    assert metadata["pytest"]["dev"] is True

    # Only reachable from the dev group.
    assert metadata["iniconfig"]["dev"] is True
    assert metadata["iniconfig"]["direct"] is False

    # Declared under an optional group but required by requests.
    assert metadata["charset-normalizer"]["dependency_type"] == "optional"
    assert metadata["charset-normalizer"]["optional"] is False

    # Only reachable through the "socks" extra.
    assert metadata["pysocks"]["optional"] is True

    # Direct but gated on sys_platform == 'win32'.
    assert metadata["colorama"]["optional"] is True
    assert metadata["colorama"]["markers"] == "(sys_platform == 'win32')"


def test_uv_edges_sources_and_hashes(uv_result):

    requests = uv_result["dependencies"]["requests"]

    assert requests["dependencies"] == [
        "certifi", "charset-normalizer", "idna", "urllib3", "missing-dep",
    ]
    assert requests["optional_dependencies"] == ["pysocks"]
    assert uv_result["dependencies"]["pytest"]["optional_dependencies"] == ["colorama"]

    metadata = uv_result["package_metadata"]

    assert metadata["certifi"]["hashes"] == [HASH_A, HASH_B]
    assert metadata["urllib3"]["source"] == "git"
    assert metadata["certifi"]["source"] == "registry"


def test_uv_unsupported_version_is_rejected():

    with pytest.raises(LockfileError, match="Unsupported uv.lock version"):
        parse_uv_lock(b'version = 7\n[[package]]\nname = "a"\nversion = "1"\n')


def test_uv_invalid_toml_is_rejected_without_echoing_content():

    with pytest.raises(LockfileError) as exc_info:
        parse_uv_lock(b'version = 1\n[[package]\nname = "SECRET-NAME"\n')

    assert "not valid TOML" in str(exc_info.value)
    assert "SECRET" not in str(exc_info.value)


def test_uv_without_project_entry_has_unknown_direct_dependencies():

    result = parse_uv_lock(
        b'version = 1\n'
        b'[[package]]\nname = "a"\nversion = "1.0"\n'
        b'source = { registry = "https://pypi.org/simple" }\n'
    )

    assert result["direct_dependencies_known"] is False
    assert any("direct dependencies are unknown" in item for item in result["limitations"])


def test_uv_fork_resolved_duplicate_versions_keep_one_node():

    result = parse_uv_lock(
        b'version = 1\n'
        b'[[package]]\nname = "numpy"\nversion = "1.26.4"\n'
        b'[[package]]\nname = "numpy"\nversion = "2.1.0"\n'
    )

    assert list(result["dependencies"]) == ["numpy"]
    assert result["package_metadata"]["numpy"]["version"] == "1.26.4"
    assert result["package_metadata"]["numpy"]["alternate_versions"] == ["2.1.0"]


# ------------------------------------------------------------
# poetry.lock (both file-hash layouts)
# ------------------------------------------------------------

def test_poetry_v2_files_layout_with_pyproject():

    result = parse_python_lockfile(
        "poetry.lock",
        fixture("poetry_v2.lock"),
        manifests={"pyproject.toml": fixture("pyproject.toml")},
    )

    assert_shared_structure(result)
    assert result["lockfile_version"] == "2.1"
    assert result["project_name"] == "demo-service"
    assert result["manifest"] == "pyproject.toml"
    assert result["direct_dependencies_known"] is True
    assert result["direct_dependencies"] == ["pysocks", "pytest", "requests", "toolkit"]

    metadata = result["package_metadata"]

    assert metadata["certifi"]["hashes"] == [HASH_A, HASH_B]
    assert metadata["certifi"]["direct"] is False
    assert metadata["pysocks"]["optional"] is True
    assert metadata["pysocks"]["dependency_type"] == "optional"
    assert metadata["pytest"]["dev"] is True
    assert metadata["pytest"]["dependency_type"] == "development"
    assert metadata["colorama"]["dev"] is True
    assert metadata["colorama"]["markers"] == 'sys_platform == "win32"'
    assert metadata["requests"]["source"] == "registry"  # legacy = private index
    assert metadata["toolkit"]["source"] == "editable"

    requests = result["dependencies"]["requests"]

    assert requests["dependencies"] == ["certifi"]
    assert requests["optional_dependencies"] == ["pysocks"]
    assert result["dependencies"]["pytest"]["optional_dependencies"] == ["colorama"]


def test_poetry_legacy_metadata_files_layout_without_pyproject():

    result = parse_poetry_lock(fixture("poetry_legacy.lock"))

    assert_shared_structure(result)
    assert result["lockfile_version"] == "1.1"

    metadata = result["package_metadata"]

    # Hashes come from [metadata.files]; md5 entries are dropped.
    assert metadata["certifi"]["hashes"] == [HASH_A]
    assert metadata["pytest"]["hashes"] == [HASH_B]
    assert metadata["iniconfig"]["hashes"] == []

    # Legacy "category" decides dev.
    assert metadata["pytest"]["dev"] is True
    assert metadata["iniconfig"]["dev"] is True
    assert metadata["certifi"]["dev"] is False

    assert metadata["requests"]["source"] == "git"

    # Without pyproject.toml nothing is guessed.
    assert result["direct_dependencies_known"] is False
    assert result["direct_dependencies"] == []
    assert {item["direct"] for item in metadata.values()} == {None}
    assert {item["dependency_type"] for item in metadata.values()} == {"unknown"}
    assert any("Direct dependencies unknown" in item for item in result["limitations"])


def test_poetry_missing_dependency_is_kept_for_the_graph():

    result = parse_poetry_lock(fixture("poetry_legacy.lock"))

    # colorama is not locked; the graph builder records it as unresolved.
    assert "colorama" not in result["dependencies"]
    assert result["dependencies"]["pytest"]["optional_dependencies"] == ["colorama"]


# ------------------------------------------------------------
# Pipfile.lock
# ------------------------------------------------------------

def test_pipfile_lock_default_and_develop_sections():

    result = parse_pipfile_lock(fixture("Pipfile.lock"))

    assert_shared_structure(result)
    assert result["lockfile_version"] == 6
    assert result["graph_available"] is False
    assert result["direct_dependencies_known"] is False

    metadata = result["package_metadata"]

    assert metadata["pytest"]["dev"] is True
    # In both sections -> production.
    assert metadata["certifi"]["dev"] is False
    assert metadata["certifi"]["hashes"] == [HASH_A, HASH_B]
    assert metadata["certifi"]["markers"] == "python_version >= '3.6'"
    assert metadata["requests"]["extras"] == ["socks"]
    assert metadata["internal-lib"]["version"] == "unresolved"
    assert metadata["internal-lib"]["source"] == "git"

    assert all(
        not entry["dependencies"] and not entry["optional_dependencies"]
        for entry in result["dependencies"].values()
    )


def test_pipfile_lock_with_pipfile_knows_direct_dependencies():

    result = parse_python_lockfile(
        "Pipfile.lock",
        fixture("Pipfile.lock"),
        manifests={"Pipfile": fixture("Pipfile")},
    )

    metadata = result["package_metadata"]

    assert result["direct_dependencies_known"] is True
    assert result["direct_dependencies"] == ["internal-lib", "pytest", "requests"]
    assert metadata["certifi"]["direct"] is False
    assert metadata["pytest"]["dependency_type"] == "development"


def test_pipfile_lock_invalid_json():

    with pytest.raises(LockfileError, match="not valid JSON"):
        parse_pipfile_lock(b'{"default": ')


# ------------------------------------------------------------
# requirements.txt
# ------------------------------------------------------------

@pytest.fixture(scope="module")
def requirements_result():
    return parse_requirements(fixture("requirements.txt"))


def test_requirements_structure(requirements_result):

    assert_shared_structure(requirements_result)
    assert requirements_result["lockfile_version"] is None
    assert requirements_result["graph_available"] is True


def test_requirements_pins_and_unresolved(requirements_result):

    metadata = requirements_result["package_metadata"]

    assert metadata["certifi"]["version"] == "2024.8.30"
    assert metadata["urllib3"]["version"] == "unresolved"   # >=2.0
    assert metadata["django"]["version"] == "unresolved"    # no specifier
    assert any(
        "not pinned with '=='" in item for item in requirements_result["limitations"]
    )


def test_requirements_hashes_markers_extras(requirements_result):

    metadata = requirements_result["package_metadata"]

    assert metadata["certifi"]["hashes"] == [HASH_A, HASH_B]
    assert metadata["colorama"]["markers"] == 'sys_platform == "win32"'
    assert metadata["requests"]["extras"] == ["socks"]


def test_requirements_via_annotations_become_edges(requirements_result):

    dependencies = requirements_result["dependencies"]

    # via-package -> package
    assert dependencies["requests"]["dependencies"] == [
        "certifi", "charset-normalizer", "urllib3",
    ]

    metadata = requirements_result["package_metadata"]

    assert metadata["requests"]["direct"] is True        # via -r requirements.in
    assert metadata["colorama"]["direct"] is True        # multi-line via with -r
    assert metadata["certifi"]["direct"] is False        # via requests only
    assert metadata["django"]["direct"] is None          # no annotation
    assert requirements_result["direct_dependencies"] == ["colorama", "requests"]


def test_requirements_unsupported_sources_are_recorded_not_followed(requirements_result):

    kinds = [item["kind"] for item in requirements_result["unsupported_sources"]]

    assert kinds == ["editable", "include", "constraint", "vcs", "vcs"]
    assert all(isinstance(item["line"], int) for item in requirements_result["unsupported_sources"])

    metadata = requirements_result["package_metadata"]

    # "name @ url" keeps a node; a bare VCS URL does not.
    assert metadata["internal-tool"]["source"] == "git"
    assert metadata["internal-tool"]["version"] == "unresolved"
    assert "vcs-only" not in metadata


def test_requirements_never_store_option_values(requirements_result):

    text = json.dumps(requirements_result)

    assert "token" not in text
    assert "pypi.internal.example" not in text
    assert "Ignored pip options: --index-url." in requirements_result["limitations"]


def test_requirements_invalid_line_is_reported_by_number(requirements_result):

    assert any(
        "not valid requirements" in item and "lines 30" in item
        for item in requirements_result["limitations"]
    )


def test_requirements_without_annotations_have_no_graph():

    result = parse_requirements(b"requests==2.32.3\nflask==3.0.0\n")

    assert result["graph_available"] is False
    assert result["direct_dependencies_known"] is False
    assert {item["direct"] for item in result["package_metadata"].values()} == {None}


def test_requirements_with_pyproject_uses_manifest_for_direct():

    pyproject = b'[project]\nname = "svc"\ndependencies = ["requests>=2"]\n'

    result = parse_python_lockfile(
        "requirements.txt",
        b"requests==2.32.3\ncertifi==2024.8.30\n",
        manifests={"pyproject.toml": pyproject},
    )

    metadata = result["package_metadata"]

    assert result["direct_dependencies_known"] is True
    assert metadata["requests"]["direct"] is True
    assert metadata["certifi"]["direct"] is False
    assert result["project_name"] == "svc"


def test_requirements_over_long_line_is_rejected():

    content = b"requests==2.32.3\n# " + b"x" * MAX_LINE_BYTES + b"\n"

    with pytest.raises(LockfileError, match="line 2 is longer than the maximum"):
        parse_requirements(content)


def test_requirements_line_at_limit_is_accepted():

    content = b"requests==2.32.3\n#" + b"x" * (MAX_LINE_BYTES - 1) + b"\n"

    assert "requests" in parse_requirements(content)["dependencies"]


def test_requirements_bom_and_crlf_are_accepted():

    result = parse_requirements(b"\xef\xbb\xbfrequests==2.32.3\r\nidna==3.10\r\n")

    assert list(result["dependencies"]) == ["requests", "idna"]


def test_requirements_invalid_utf8():

    with pytest.raises(LockfileError, match="not valid UTF-8"):
        parse_requirements(b"requests==\xff\n")


# ------------------------------------------------------------
# SHARED GUARDS
# ------------------------------------------------------------

@pytest.mark.parametrize("file_format, name", [
    ("uv.lock", "uv.lock"),
    ("poetry.lock", "poetry_v2.lock"),
    ("Pipfile.lock", "Pipfile.lock"),
    ("requirements.txt", "requirements.txt"),
])
def test_max_packages_limit(file_format, name):

    with pytest.raises(LockfileError, match="which exceeds the limit of 2"):
        parse_python_lockfile(file_format, fixture(name), max_packages=2)


@pytest.mark.parametrize("parser, content", [
    (parse_uv_lock, b"version = 1\n"),
    (parse_poetry_lock, b'[metadata]\nlock-version = "2.0"\n'),
    (parse_pipfile_lock, b'{"default": {}, "develop": {}}'),
    (parse_requirements, b"# only comments\n"),
])
def test_empty_files_are_rejected(parser, content):

    with pytest.raises(LockfileError, match="does not contain any installed packages"):
        parser(content)


def test_unrelated_manifest_is_reported_as_ignored():

    result = parse_python_lockfile(
        "uv.lock",
        fixture("uv.lock"),
        manifests={"Pipfile": fixture("Pipfile")},
    )

    assert any("Pipfile was ignored" in item for item in result["limitations"])


def test_markers_are_never_evaluated(monkeypatch):

    import packaging.markers

    def fail(*args, **kwargs):
        raise AssertionError("markers must not be evaluated")

    monkeypatch.setattr(packaging.markers.Marker, "evaluate", fail)

    parse_requirements(fixture("requirements.txt"))
    parse_uv_lock(fixture("uv.lock"))
