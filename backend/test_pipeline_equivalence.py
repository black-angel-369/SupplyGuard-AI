"""
/api/v1/scan must be exactly the composition of the stage functions
in backend/services/scan_pipeline.py (which /api/v2 also uses), on
success and on every error path.
"""

import json
from dataclasses import replace
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

import backend.main as main
from backend.main import app
from backend.services.scan_pipeline import (
    PipelineError,
    aggregation_stage,
    blast_stage,
    build_v1_response,
    enrichment_stage,
    graph_stage,
    parse_stage,
    sanitize_parse_error,
    serialize_graph_stage,
    typosquat_stage,
    validate_upload,
)


PROJECT_ROOT = Path(__file__).resolve().parent.parent

SAMPLE_LOCKFILE = PROJECT_ROOT / "dependency_test" / "package-lock.json"


@pytest.fixture(scope="module")
def client():
    return TestClient(app)


def upload(client, content, filename="package-lock.json"):
    return client.post(
        "/api/v1/scan",
        files={"file": (filename, content, "application/json")},
    )


def compose_stages(filename, content, settings):
    """
    The v1 pipeline written out stage by stage.
    """

    upload_info = validate_upload(filename, content, settings)
    parsed = parse_stage(content, settings.max_packages)
    graph_output = graph_stage(parsed)
    blast = blast_stage(graph_output["graph"])
    enrichment = enrichment_stage(parsed, graph_output["summary"], blast["blast_results"])
    typosquat = typosquat_stage(main.typosquat_detector, enrichment["typosquat_package_names"])
    aggregation = aggregation_stage(
        main.risk_aggregator,
        blast["blast_results"],
        blast["impact_results"],
        typosquat["suspicious"],
    )
    serialized = serialize_graph_stage(
        graph_output["graph"],
        enrichment["package_metadata"],
        blast["blast_results"],
        blast["impact_results"],
        enrichment["total_packages"],
    )

    return build_v1_response(
        upload_info,
        graph_output["summary"],
        enrichment,
        blast,
        typosquat,
        aggregation,
        serialized,
    )


def leaves(value, path="$"):
    """
    {json path: leaf value}, for field-by-field comparison.
    """

    if isinstance(value, dict):
        found = {}
        for key, child in value.items():
            found.update(leaves(child, f"{path}.{key}"))
        return found

    if isinstance(value, list):
        found = {f"{path}.length": len(value)}
        for index, child in enumerate(value):
            found.update(leaves(child, f"{path}[{index}]"))
        return found

    return {path: value}


def test_v1_response_equals_composed_stages_field_for_field(client):

    content = SAMPLE_LOCKFILE.read_bytes()

    served = upload(client, content)
    assert served.status_code == 200

    composed = json.loads(json.dumps(
        compose_stages("package-lock.json", content, main.current_settings())
    ))

    served_leaves = leaves(served.json())
    composed_leaves = leaves(composed)

    assert set(served_leaves) == set(composed_leaves)

    mismatches = {
        path: (served_leaves[path], composed_leaves[path])
        for path in served_leaves
        if served_leaves[path] != composed_leaves[path]
    }

    assert mismatches == {}

    # Key order is part of the contract too.
    assert json.dumps(served.json()) == json.dumps(composed)


def test_sample_scan_is_not_trivial(client):

    body = upload(client, SAMPLE_LOCKFILE.read_bytes()).json()

    assert body["dependency_graph"]["total_packages"] > 50
    assert body["dependency_graph"]["edges"]
    assert body["typosquat"]["packages_checked"] > 0


# ------------------------------------------------------------
# ERROR PATHS
# ------------------------------------------------------------

def lockfile(version):
    return json.dumps({
        "name": "demo",
        "lockfileVersion": version,
        "packages": {"node_modules/a": {"version": "1.0.0"}},
    }).encode()


ERROR_CASES = {
    "wrong_filename": ("requirements.txt", lockfile(3)),
    "empty_file": ("package-lock.json", b""),
    "oversized_file": ("package-lock.json", b" " * (10 * 1024 * 1024 + 1)),
    "invalid_json": ("package-lock.json", b'{"lockfileVersion": 3,'),
    "lockfile_version_2": ("package-lock.json", lockfile(2)),
}


def pipeline_error(filename, content, settings):

    with pytest.raises(PipelineError) as exc_info:
        compose_stages(filename, content, settings)

    return exc_info.value


@pytest.mark.parametrize("case", sorted(ERROR_CASES))
def test_error_paths_return_identical_status_and_detail(client, case):

    filename, content = ERROR_CASES[case]

    response = upload(client, content, filename)
    error = pipeline_error(filename, content, main.current_settings())

    assert response.status_code == error.status_code
    assert response.json()["detail"] == error.detail


def test_error_messages_are_byte_identical_to_v1():

    settings = main.current_settings()

    expected = {
        "wrong_filename": (400, "Please upload a file named package-lock.json."),
        "empty_file": (400, "Uploaded file is empty."),
        "oversized_file": (413, "Uploaded file is too large. The maximum size is 10 MB."),
        "invalid_json": (
            400,
            "Invalid package-lock.json: Expecting property name enclosed in "
            "double quotes: line 1 column 23 (char 22)",
        ),
        "lockfile_version_2": (
            400,
            "Unsupported lockfileVersion: 2. This parser currently supports "
            "version 3 only.",
        ),
    }

    for case, (status, detail) in expected.items():
        error = pipeline_error(*ERROR_CASES[case], settings)
        assert (error.status_code, error.detail) == (status, detail), case


def test_no_filename():

    with pytest.raises(PipelineError) as exc_info:
        validate_upload("", b"{}", main.current_settings())

    assert (exc_info.value.status_code, exc_info.value.detail) == (400, "No file was provided.")


def test_package_limit_comes_from_settings():

    settings = replace(main.current_settings(), max_packages=1)
    content = json.dumps({
        "lockfileVersion": 3,
        "packages": {"node_modules/a": {}, "node_modules/b": {}},
    }).encode()

    error = pipeline_error("package-lock.json", content, settings)

    assert error.detail == "package-lock.json lists 2 packages, which exceeds the limit of 1."


def test_engine_unavailable_matches_v1(client, monkeypatch):

    monkeypatch.setattr(main, "typosquat_detector", None)

    response = upload(client, lockfile(3))
    error = pipeline_error("package-lock.json", lockfile(3), main.current_settings())

    assert response.status_code == error.status_code == 503
    assert response.json()["detail"] == error.detail


# ------------------------------------------------------------
# SAFE DETAILS FOR STORED JOB ERRORS
# ------------------------------------------------------------

@pytest.mark.parametrize("message, safe", [
    (
        "Unsupported lockfileVersion: SECRET. This parser currently supports version 3 only.",
        "Unsupported lockfileVersion. This parser currently supports version 3 only.",
    ),
    (
        "package-lock.json is missing the 'packages' section.",
        "package-lock.json is missing the 'packages' section.",
    ),
    (
        "Invalid package-lock.json: Expecting value: line 1 column 1 (char 0)",
        "Invalid package-lock.json: Expecting value: line 1 column 1 (char 0)",
    ),
    ("Something mentioning SECRET-PACKAGE", "The uploaded dependency file could not be parsed."),
])
def test_sanitize_parse_error(message, safe):

    assert sanitize_parse_error(ValueError(message)) == safe
