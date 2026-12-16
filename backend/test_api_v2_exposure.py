"""
Phase 6: the exposure stage, result.graph and the impact endpoint.
"""

from pathlib import Path
from urllib.parse import quote

import pytest

from backend.schemas_v2 import ScanResultV2
from backend.services import exposure_stage
from backend.test_api_v2 import (  # noqa: F401 (fixtures)
    PYTHON_FIXTURES,
    client,
    sample_lockfile,
    services,
    submit,
    undeclared_fields,
    wait_for,
)
from backend.test_api_v2_acquisition import scan_result


FIXTURES = Path(__file__).resolve().parent / "fixtures"


def impact(client, scan_id, node_id, **params):
    return client.get(f"/api/v2/scans/{scan_id}/impact/{quote(node_id, safe='')}", params=params)


# ------------------------------------------------------------
# RESULT
# ------------------------------------------------------------

def test_exposure_engine_reports_and_terminology(client):

    _, body = scan_result(client, sample_lockfile())
    engine = body["engines"]["exposure"]
    coverage = engine["coverage"]
    npm = coverage["ecosystems"]["npm"]

    assert engine["status"] == "completed"
    assert npm["direct_count"] == 3 and npm["total_count"] == 82 and npm["direct_known"] is True
    assert npm["selection_reasons"]["top_exposed"] == 20
    assert "Dependency footprint (forward reach)" in coverage["terminology"]["dependency_footprint"]
    assert "Reverse impact (who depends on it)" in coverage["terminology"]["reverse_impact"]
    assert "not part of it" in coverage["exposure_formula"]

    reports = {report["id"]: report for report in coverage["reports"]}
    es_errors = reports["npm::node_modules/es-errors"]

    assert es_errors["affected_direct_dependencies"] == ["node_modules/axios", "node_modules/express"]
    assert es_errors["reverse_impact"]["impact_radius"] == 19.51
    assert es_errors["exposure_scope"] == "production"
    assert all(report["statement"] == exposure_stage.STATEMENT for report in coverage["reports"])

    # Every deep-scan target has a report (targets can be nested
    # instances, so count by reason).
    targets = body["engines"]["package_acquisition"]["coverage"]["targets"]
    assert sum("deep_scan_target" in report["selection_reasons"] for report in reports.values()) == len(targets)
    assert npm["selection_reasons"]["deep_scan_target"] == len(targets)


def test_v2_graph_overlay_and_unchanged_v1_graph(client):

    _, body = scan_result(client, sample_lockfile())
    graph = body["graph"]
    section = body["ecosystems"]["npm"]["dependency_graph"]

    assert len(graph["nodes"]) == len(section["nodes"]) == 82
    assert graph["edges"] == section["edges"]

    overlay = {node["id"]: node for node in graph["nodes"]}

    for node in section["nodes"]:
        added = overlay[node["id"]]
        assert {key: added[key] for key in node} == node
        assert added["package_name"] == node["name"]
        assert 0 <= added["exposure_signal"] <= 1
        # Phase 7: the package's unified level.
        assert added["unified_level"] in ("low", "medium", "high", "critical", "not_analyzed")

    assert "exposure_signal" not in section["nodes"][0]
    assert overlay["npm::node_modules/express"]["is_entry_point"] is True
    assert graph["adjacency"]["npm"]["graph_available"] is True
    assert len(graph["adjacency"]["npm"]["edges"]) == 143

    model = ScanResultV2.model_validate(body)
    assert undeclared_fields(model) == []
    assert model.model_dump(mode="json") == body


def test_flagged_packages_get_reports(client):

    _, body = scan_result(client, ("package-lock.json", (FIXTURES / "typosquat_lockfile.json").read_bytes()))
    reports = {report["id"]: report for report in body["engines"]["exposure"]["coverage"]["reports"]}

    assert "finding:typosquat" in reports["npm::node_modules/expresss"]["selection_reasons"]
    assert reports["npm::node_modules/expresss"]["affected_direct_dependencies"] == ["node_modules/expresss"]


def test_exposure_failure_is_error_and_scan_continues(client, monkeypatch):

    def broken(self):
        raise RuntimeError("analyzer bug")

    monkeypatch.setattr(exposure_stage.ImpactAnalyzer, "exposure_overview", broken)

    final, body = scan_result(client, sample_lockfile())
    stages = {stage["name"]: stage["status"] for stage in final["stages"]}

    assert stages["exposure"] == "failed"
    assert body["engines"]["exposure"]["status"] == "error"
    assert stages["aggregate"] == "completed"
    assert body["legacy_scan"] is not None
    # The impact endpoint still has the stored graph.
    assert body["graph"]["adjacency"]["npm"]["graph_available"] is True


# ------------------------------------------------------------
# IMPACT ENDPOINT
# ------------------------------------------------------------

def test_impact_endpoint_valid_node(client):

    final, _ = scan_result(client, sample_lockfile())
    response = impact(client, final["scan_id"], "npm::node_modules/es-errors", k=20)

    assert response.status_code == 200

    report = response.json()

    assert report["id"] == "npm::node_modules/es-errors"
    assert report["ecosystem"] == "npm"
    assert report["affected_direct_dependencies"] == ["node_modules/axios", "node_modules/express"]
    assert report["root_paths"][0]["nodes"][0] in ("node_modules/axios", "node_modules/express")
    assert report["root_paths"][0]["nodes"][-1] == "node_modules/es-errors"
    assert report["statement"] == exposure_stage.STATEMENT


@pytest.mark.parametrize("node_id", [
    "npm::node_modules/not-installed",
    "node_modules/es-errors",                 # no ecosystem prefix
    "pypi::node_modules/es-errors",           # wrong ecosystem
    "maven::node_modules/es-errors",          # unknown ecosystem
    "npm::../../etc/passwd",
    "npm::" + "a" * 700,
    "npm::",
])
def test_impact_endpoint_rejects_unknown_and_malicious_ids(client, node_id):

    final, _ = scan_result(client, sample_lockfile())

    assert impact(client, final["scan_id"], node_id).status_code == 404


def test_impact_endpoint_limits_k_and_needs_a_completed_scan(client):

    final, _ = scan_result(client, sample_lockfile())

    assert impact(client, final["scan_id"], "npm::node_modules/express", k=21).status_code == 422
    assert impact(client, "0" * 32, "npm::node_modules/express").status_code == 404


# ------------------------------------------------------------
# PYTHON / MIXED (addendum)
# ------------------------------------------------------------

def test_mixed_npm_and_pypi_graph_is_namespaced(client):

    final, body = scan_result(
        client, sample_lockfile(), ("uv.lock", (PYTHON_FIXTURES / "uv.lock").read_bytes()),
    )
    graph = body["graph"]
    ecosystem_of = {node["id"]: node["ecosystem"] for node in graph["nodes"]}

    assert {node["id"].split("::")[0] for node in graph["nodes"]} == {"npm", "pypi"}
    assert all(ecosystem_of[edge["source"]] == ecosystem_of[edge["target"]] for edge in graph["edges"])
    assert body["engines"]["exposure"]["ecosystems"] == {"npm": "completed", "pypi": "completed"}

    response = impact(client, final["scan_id"], "pypi::urllib3")

    assert response.status_code == 200
    assert response.json()["affected_direct_dependencies"] == ["requests"]
    assert impact(client, final["scan_id"], "npm::urllib3").status_code == 404


def test_requirements_without_via_has_no_exposure(client):

    content = b"requests==2.32.3\ncertifi==2024.8.30\nurllib3==2.2.3\n"
    final, body = scan_result(client, ("requirements.txt", content))
    entry = body["engines"]["exposure"]["coverage"]["ecosystems"]["pypi"]

    assert body["engines"]["exposure"]["status"] == "unavailable"
    assert entry["detail"] == "unavailable: input format has no dependency graph"
    assert "uv.lock or poetry.lock" in entry["recommendation"]
    assert impact(client, final["scan_id"], "pypi::requests").status_code == 409


def test_requirements_with_via_builds_a_graph(client):

    _, body = scan_result(client, ("requirements.txt", (PYTHON_FIXTURES / "requirements.txt").read_bytes()))
    entry = body["engines"]["exposure"]["coverage"]["ecosystems"]["pypi"]

    assert entry["status"] == "completed"
    assert entry["graph_available"] is True
    # Some requirements have no "# via": direct status unknown -> scope unknown.
    assert entry["direct_known"] is False
    assert all(report["exposure_scope"] == "unknown" for report in body["engines"]["exposure"]["coverage"]["reports"])


def test_poetry_without_manifest_reports_unknown_entry_points(client):

    _, body = scan_result(client, ("poetry.lock", (PYTHON_FIXTURES / "poetry_v2.lock").read_bytes()))
    reports = body["engines"]["exposure"]["coverage"]["reports"]

    assert reports and all(report["affected_direct_dependencies"] == "unknown" for report in reports)
    assert body["engines"]["exposure"]["coverage"]["ecosystems"]["pypi"]["direct_count"] is None
