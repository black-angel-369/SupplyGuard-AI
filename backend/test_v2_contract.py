"""
Contract tests for the /api/v2 result (UnifiedScanResult, schema
"3.0"), analogous to backend/test_scan_contract.py: a real result must
validate against backend/schemas_v2.py with no undeclared field at any
depth, and serve unchanged.
"""

import json

import pytest

import backend.main as main
from backend.schemas_v2 import PackageAssessment, ScanResultV2, UnifiedScanResult
from backend.test_api_v2 import (  # noqa: F401 (fixtures)
    client,
    sample_lockfile,
    services,
    submit,
    undeclared_fields,
    wait_for,
)
from backend.test_api_v2_acquisition import lockfile
from backend.test_api_v2_behavioral import fake_registry, publish_scenario  # noqa: F401 (fixture)
from ml_engines.behavioral.testing_packages import sri


# Top-level result fields in contract order.
RESULT_FIELDS = [
    "schema_version", "scan_id", "scan", "inputs", "project", "legacy_scan", "ecosystems", "graph", "engines",
    "packages", "unified", "findings",
]

PACKAGE_FIELDS = [
    "ecosystem", "package", "version", "key", "node_ids", "status", "suspicion", "suspicion_before_corroboration",
    "priority", "level", "level_before_guard", "confidence", "engine_signals", "findings_ids", "corroborations",
    "escalation", "interpretation", "recommended_actions", "exposure", "coverage_gaps", "uncertainty_notes", "summary",
]


def completed_result(client, *files):

    scan_id = submit(client, *files).json()["scan_id"]
    final, _ = wait_for(client, scan_id, statuses=("completed", "completed_partial", "failed", "cancelled"))

    assert final["status"] == "completed", final

    response = client.get(f"/api/v2/scans/{scan_id}/result")

    assert response.status_code == 200

    return final, response.json()


def assert_contract(result):

    model = UnifiedScanResult.model_validate(result)

    assert undeclared_fields(model) == []
    assert model.model_dump(mode="json") == result


@pytest.fixture(scope="module")
def dependency_test_result(tmp_path_factory):
    """
    One real scan of dependency_test/package-lock.json (offline).
    """

    from dataclasses import replace

    from fastapi.testclient import TestClient

    base = tmp_path_factory.mktemp("contract")
    settings = replace(main.current_settings(), data_dir=base / "data", cache_dir=base / "cache")
    fresh = main.build_v2_services(settings)
    previous = main.app.state.v2
    main.app.state.v2 = fresh

    try:
        final, result = completed_result(TestClient(main.app), sample_lockfile())
        v1 = TestClient(main.app).post(
            "/api/v1/scan", files={"file": ("package-lock.json", sample_lockfile()[1], "application/json")},
        ).json()
    finally:
        main.app.state.v2 = previous
        fresh.runner.shutdown(wait=True)
        fresh.store.close()

    return final, result, v1


def test_dependency_test_result_matches_the_schema(dependency_test_result):

    _, result, _ = dependency_test_result

    assert list(result) == RESULT_FIELDS
    assert result["schema_version"] == "3.0"
    assert ScanResultV2 is UnifiedScanResult
    assert_contract(result)


def test_every_package_is_assessed_or_explicitly_not_analyzed(dependency_test_result):

    _, result, _ = dependency_test_result
    packages = result["packages"]

    assert len(packages) == result["unified"]["coverage"]["packages_total"] > 0

    for item in packages:

        assert list(item) == PACKAGE_FIELDS
        PackageAssessment.model_validate(item)

        if item["status"] == "not_analyzed":
            assert item["level"] == "not_analyzed" and item["priority"] is None
        else:
            assert item["level"] in ("low", "medium", "high", "critical")
            assert 0 <= item["suspicion"] <= 1 and 0 <= item["priority"] <= 100 and 0 <= item["confidence"] <= 1

        assert set(item["engine_signals"]) == {"behavioral", "integrity", "maintainer", "typosquat"}

    # Deterministic order: analyzed by priority, then name.
    analyzed = [item for item in packages if item["status"] == "analyzed"]

    assert analyzed == sorted(analyzed, key=lambda item: (-item["priority"], item["ecosystem"], item["package"],
                                                          item["version"]))


def test_scan_metadata_and_project_sections(dependency_test_result):

    final, result, _ = dependency_test_result
    scan = result["scan"]

    assert scan["scan_id"] == result["scan_id"]
    assert scan["created_at"] == final["created_at"]
    assert scan["input_sha256"] == final["input_sha256"]
    assert scan["mode"] == "scan"
    assert scan["tool_version"] == "3.0.0"
    assert set(scan["engine_versions"]) == {"behavioral", "maintainer", "typosquat", "unified"}
    assert scan["budget"]["seconds"] == 150.0 and scan["budget"]["partial"] is False
    assert set(scan["stage_durations"]) >= {"validate", "parse", "unified"}
    assert result["project"]["ecosystems"]["npm"]["manifests"] == ["package-lock.json"]


def test_unified_section_has_coverage_statement_and_methodology(dependency_test_result):

    _, result, _ = dependency_test_result
    unified = result["unified"]

    assert unified["methodology"]["model"] == "unified-v3"
    assert "not CVSS" in unified["disclaimer"] and "not proof of maliciousness" in unified["disclaimer"]
    assert unified["statement"]
    assert set(unified["interpretation"]) == {
        "suspicious_indicator", "corroborated_suspicious_change", "confirmed_malicious"}

    if unified["coverage"]["engines"]["behavioral"]["percent"] < 100:
        assert any(text.startswith("Behavioral code analysis covered") for text in unified["statements"])


def test_legacy_values_are_unchanged(dependency_test_result):

    _, result, v1 = dependency_test_result
    legacy = result["unified"]["legacy"]

    assert legacy["v1"]["npm"] == result["legacy_scan"]["risk_summary"] == v1["risk_summary"]
    assert legacy["v2"]["npm"] == result["legacy_scan"]["scoring_v2"] == v1["scoring_v2"]
    assert legacy["v1"]["npm"] == result["ecosystems"]["npm"]["risk"]["risk_summary"]
    assert result["legacy_scan"] == v1


def test_graph_nodes_carry_the_unified_level(dependency_test_result):

    _, result, _ = dependency_test_result
    levels = {node_id: item["level"] for item in result["packages"] for node_id in item["node_ids"]}

    for node in result["graph"]["nodes"]:
        assert node["unified_level"] == levels[node["id"]]


def test_findings_are_deduplicated(dependency_test_result):

    _, result, _ = dependency_test_result
    ids = [finding["id"] for finding in result["findings"]]

    assert len(ids) == len(set(ids))


@pytest.mark.slow
def test_result_with_findings_matches_the_schema(client, fake_registry):  # noqa: F811

    name, version, body = publish_scenario(fake_registry, "npm_b_exfil")
    _, result = completed_result(client, ("package-lock.json", lockfile({name: (version, sri(body))})))

    assert_contract(result)

    item = next(entry for entry in result["packages"] if entry["package"] == name)

    assert item["engine_signals"]["behavioral"]["status"] == "ran"
    assert item["findings_ids"]
    assert set(item["findings_ids"]) <= {finding["id"] for finding in result["findings"]}
    assert item["recommended_actions"]
    assert all(set(action["finding_ids"]) <= set(item["findings_ids"]) for action in item["recommended_actions"])
    json.dumps(result, allow_nan=False)


# ------------------------------------------------------------
# CONFIGURATION FAILURES DEGRADE, NEVER FAIL
# ------------------------------------------------------------

def bad_weights(tmp_path):

    from ml_engines.risk_aggregation.unified_risk import load_weights

    data = load_weights()
    data["engine_weights"]["blockchain"] = 0.5
    path = tmp_path / "unified_weights.json"
    path.write_text(json.dumps(data), encoding="utf-8")

    return path


def test_invalid_weights_fail_the_health_check_with_a_clear_message(tmp_path, monkeypatch):

    import ml_engines.risk_aggregation.unified_risk as unified_risk
    from fastapi.testclient import TestClient

    monkeypatch.setattr(unified_risk, "WEIGHTS_PATH", bad_weights(tmp_path))
    message = unified_risk.check_configuration()

    assert message == (
        "Unified risk configuration is invalid: engine_weights has unknown key(s): blockchain."
    )

    monkeypatch.setattr(main, "unified_config_error", message)
    health = TestClient(main.app).get("/api/v1/health").json()

    assert health["status"] == "degraded"
    assert health["engines"]["unified_risk"] == "unavailable"
    assert health["unified_risk_detail"] == message


def test_invalid_weights_leave_the_scan_running(client, tmp_path, monkeypatch):

    import ml_engines.risk_aggregation.unified_risk as unified_risk

    monkeypatch.setattr(unified_risk, "WEIGHTS_PATH", bad_weights(tmp_path))
    final, result = completed_result(client, sample_lockfile())
    stages = {stage["name"]: stage for stage in final["stages"]}

    assert stages["unified"]["status"] == "unavailable"
    assert result["engines"]["unified"]["status"] == "unavailable"
    assert "blockchain" in result["engines"]["unified"]["detail"]
    assert result["unified"] is None and result["packages"] == []
    assert result["legacy_scan"] is not None
    assert_contract(result)
