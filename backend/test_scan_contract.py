"""
Contract tests: the real /api/v1/scan response must match
backend/schemas.py (SRS Appendix C) exactly.
"""

import io
import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from pydantic import BaseModel
from starlette.datastructures import UploadFile

import backend.main as main
from backend.main import app
from backend.schemas import ScanResponse


PROJECT_ROOT = Path(__file__).resolve().parent.parent

SAMPLE_LOCKFILE = PROJECT_ROOT / "dependency_test" / "package-lock.json"

# SRS Appendix C: required fields, in contract order.
SRS_TOP_LEVEL_FIELDS = [
    "status",
    "message",
    "file",
    "project",
    "dependency_graph",
    "dependency_statistics",
    "blast_radius",
    "impact_analysis",
    "typosquat",
    "risk_summary",
    "scoring_v2",
    "analysis_stage",
]

SRS_SECTION_FIELDS = {
    "dependency_graph": ["total_packages", "total_relationships", "nodes", "edges"],
    "typosquat": ["packages_checked", "suspicious_packages", "total_detections", "findings"],
    "risk_summary": ["overall_score", "risk_level"],
    "scoring_v2": ["baseline", "experimental"],
}


@pytest.fixture(scope="module")
def client():
    return TestClient(app)


def upload(client, content):
    return client.post(
        "/api/v1/scan",
        files={"file": ("package-lock.json", content, "application/json")},
    )


def undeclared_fields(model, path="$"):
    """
    Return the paths of fields present in the data but not declared
    in the schema (kept only because models allow extras).
    """

    found = [f"{path}.{name}" for name in (model.model_extra or {})]

    for name in type(model).model_fields:
        value = getattr(model, name)
        children = value if isinstance(value, list) else [value]

        for index, child in enumerate(children):
            if isinstance(child, BaseModel):
                child_path = (
                    f"{path}.{name}[{index}]"
                    if isinstance(value, list)
                    else f"{path}.{name}"
                )
                found.extend(undeclared_fields(child, child_path))

    return found


def assert_matches_contract(body):
    """
    Validate a response body strictly against ScanResponse.
    """

    model = ScanResponse.model_validate(body)

    assert undeclared_fields(model) == []

    # Serializing through the schema must reproduce the body exactly:
    # no field dropped, renamed or reshaped.
    assert model.model_dump(mode="json") == body

    return model


def raw_pipeline_response(content):
    """
    Run the scan pipeline directly, bypassing response_model.
    """

    upload_file = UploadFile(
        file=io.BytesIO(content),
        filename="package-lock.json",
    )

    return json.loads(json.dumps(main.run_scan(upload_file)))


# ------------------------------------------------------------
# REAL SCAN OF dependency_test/package-lock.json
# ------------------------------------------------------------

@pytest.fixture(scope="module")
def sample_response(client):

    response = upload(client, SAMPLE_LOCKFILE.read_bytes())

    assert response.status_code == 200

    return response.json()


def test_sample_scan_matches_schema(sample_response):

    model = assert_matches_contract(sample_response)

    assert model.status == "success"
    assert model.dependency_graph.total_packages == len(model.dependency_graph.nodes)
    assert model.dependency_graph.total_relationships == len(model.dependency_graph.edges)


def test_sample_scan_has_srs_top_level_fields_in_order(sample_response):

    assert list(sample_response) == SRS_TOP_LEVEL_FIELDS


@pytest.mark.parametrize("section", sorted(SRS_SECTION_FIELDS))
def test_sample_scan_has_srs_section_fields(sample_response, section):

    for field in SRS_SECTION_FIELDS[section]:
        assert field in sample_response[section], f"{section}.{field}"


def test_response_model_does_not_change_the_response(client):

    content = SAMPLE_LOCKFILE.read_bytes()

    raw = raw_pipeline_response(content)
    served = upload(client, content).json()

    assert served == raw


# ------------------------------------------------------------
# OPTIONAL SECTIONS (findings, unresolved, non-prod edges)
# ------------------------------------------------------------

def test_scan_with_findings_and_unresolved_dependencies_matches_schema(client):

    content = json.dumps({
        "name": "contract-demo",
        "lockfileVersion": 3,
        "packages": {
            "": {
                "name": "contract-demo",
                "dependencies": {"expresss": "^1.0.0"},
                "devDependencies": {"lodahs": "^1.0.0"},
            },
            "node_modules/expresss": {
                "version": "1.0.0",
                "dependencies": {"missing-dep": "^1.0.0"},
                "optionalDependencies": {"lodahs": "^1.0.0"},
                "peerDependencies": {"absent-peer": "*"},
            },
            "node_modules/lodahs": {"version": "1.0.0", "dev": True},
        },
    }).encode()

    response = upload(client, content)

    assert response.status_code == 200

    model = assert_matches_contract(response.json())

    assert model.typosquat.findings
    assert model.typosquat.findings[0].detections
    assert model.dependency_statistics.unresolved_dependencies.count == 2
    assert {edge.edge_type for edge in model.dependency_graph.edges} == {"optional"}
    assert {node.dependency_type for node in model.dependency_graph.nodes} == {
        "production",
        "development",
    }

    assert response.json() == raw_pipeline_response(content)


def test_malformed_metadata_values_still_match_schema(client):

    content = json.dumps({
        "name": 42,
        "lockfileVersion": 3,
        "packages": {
            "": {"name": ["not", "a", "string"], "dependencies": {"left-pad": "*"}},
            "node_modules/left-pad": {
                "version": 2,
                "dev": "banana",
                "optional": "false",
            },
        },
    }).encode()

    response = upload(client, content)

    assert response.status_code == 200

    model = assert_matches_contract(response.json())
    node = model.dependency_graph.nodes[0]

    assert model.project.name == "unknown-project"
    assert node.version == "unknown"
    assert node.dev is False
    assert node.optional is False


# ------------------------------------------------------------
# OPENAPI
# ------------------------------------------------------------

def test_openapi_documents_scan_response(client):

    spec = client.get("/openapi.json").json()
    responses = spec["paths"]["/api/v1/scan"]["post"]["responses"]

    assert responses["200"]["content"]["application/json"]["schema"] == {
        "$ref": "#/components/schemas/ScanResponse"
    }

    for status in ("400", "413", "500", "503"):
        assert responses[status]["content"]["application/json"]["schema"] == {
            "$ref": "#/components/schemas/ErrorResponse"
        }

    schema_fields = spec["components"]["schemas"]["ScanResponse"]["properties"]

    assert list(schema_fields) == SRS_TOP_LEVEL_FIELDS
