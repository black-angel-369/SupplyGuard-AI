"""
Phase 5 typosquat engine: v1 byte-identity and the v2 results.
"""

import json
from dataclasses import replace
from pathlib import Path

import pytest

import backend.main as main
from backend.schemas_v2 import ScanResultV2
from backend.test_api_v2 import (  # noqa: F401 (fixtures)
    client,
    services,
    submit,
    undeclared_fields,
    wait_for,
)
from backend.test_api_v2_acquisition import REGISTRY, scan_result
from ml_engines.package_acquisition.acquisition_service import AcquisitionService
from ml_engines.package_acquisition.fake_registry import FakeRegistry, session_for


PROJECT_ROOT = Path(__file__).resolve().parent.parent

FIXTURES = Path(__file__).resolve().parent / "fixtures"

TYPO_LOCKFILE = FIXTURES / "typosquat_lockfile.json"


def v1_bytes(client, path):

    response = client.post(
        "/api/v1/scan",
        files={"file": ("package-lock.json", path.read_bytes(), "application/json")},
    )

    assert response.status_code == 200

    return response.content


# ------------------------------------------------------------
# V1 IS BYTE-IDENTICAL
# ------------------------------------------------------------

@pytest.mark.slow
@pytest.mark.parametrize("lockfile, golden", [
    (PROJECT_ROOT / "dependency_test" / "package-lock.json", "v1_golden_dependency_test.json"),
    (TYPO_LOCKFILE, "v1_golden_typosquat_lockfile.json"),
])
def test_v1_response_is_byte_identical_to_pre_phase5(client, lockfile, golden):
    # Golden files were captured with the Phase 4 detector before any
    # Phase 5 change.

    assert v1_bytes(client, lockfile) == (FIXTURES / golden).read_bytes()


def test_v1_strips_phase5_keys(client):

    body = json.loads(v1_bytes(client, TYPO_LOCKFILE))
    keys = {key for finding in body["typosquat"]["findings"] for detection in finding["detections"] for key in detection}

    assert "attack_types" not in keys and "edit_operations" not in keys and "context" not in keys
    # v1 has no combosquat / look-alike pathway.
    assert {finding["package"] for finding in body["typosquat"]["findings"]} == {
        "expresss", "lodahs", "crossenv", "axois", "reqeust",
    }


# ------------------------------------------------------------
# V2
# ------------------------------------------------------------

@pytest.fixture
def downloads_registry(monkeypatch, tmp_path):

    registry = FakeRegistry()

    def factory(job_settings):
        settings = replace(job_settings, offline=False, cache_dir=tmp_path / "acquisition-cache")
        return AcquisitionService(settings, session=session_for(registry), sleep=lambda s: None)

    monkeypatch.setattr(main, "acquisition_factory", factory)

    return registry


def serve_downloads(registry, name, count):
    registry.add_json(f"https://api.npmjs.org/downloads/point/last-week/{name}",
                      {"downloads": count, "package": name, "start": "2026-10-20", "end": "2026-10-27"})


@pytest.mark.slow
def test_v2_typosquat_results_signals_findings_and_context(client, downloads_registry):

    # lodash-utils is (in this test) an established package: dismissed.
    serve_downloads(downloads_registry, "lodash-utils", 5_000_000)
    serve_downloads(downloads_registry, "lodash", 60_000_000)

    final, body = scan_result(client, ("package-lock.json", TYPO_LOCKFILE.read_bytes()))
    engine = body["engines"]["typosquat"]
    coverage = engine["coverage"]
    npm = coverage["ecosystems"]["npm"]

    assert engine["status"] == "completed"
    assert npm["packages_checked"] == 12
    assert npm["suspicious_v1_view"] == 5

    detections = {item["package"]: item for item in coverage["detections"]}

    # New pathways only in v2.
    assert detections["rnoment"]["suspicious"] is True
    assert detections["rnoment"]["detections"][0]["attack_types"] == ["ascii_lookalike"]

    # Dismissed by context, kept and labelled.
    dismissed = detections["lodash-utils"]
    assert dismissed["suspicious"] is False
    assert dismissed["dismissed_detections"][0]["contextually_dismissed"] is True
    assert dismissed["dismissed_detections"][0]["context"]["popularity_ratio"] == round(5_000_000 / 60_000_000, 6)

    for result in coverage["detections"]:
        for detection in result["detections"]:
            assert detection["attack_types"] and detection["edit_operations"] is not None and detection["evidence"]

    signals = {item["package"]: item for item in coverage["package_signals"]}

    assert signals["lodash-utils"]["status"] == "contextually_dismissed"
    assert signals["expresss"]["status"] == "observed" and signals["expresss"]["top_target"] == "express"

    findings = [item for item in body["findings"] if item["engine"] == "typosquat"]

    assert {item["package"] for item in findings} >= {"expresss", "lodahs", "crossenv", "axois", "reqeust", "rnoment"}
    assert "lodash-utils" not in {item["package"] for item in findings}
    assert all(item["version"] == "1.0.0" for item in findings)

    # v1 parts are unchanged: legacy_scan and the per-ecosystem section.
    v1 = json.loads(v1_bytes(client, TYPO_LOCKFILE))

    assert body["legacy_scan"] == v1
    assert body["ecosystems"]["npm"]["typosquat"]["findings"] == v1["typosquat"]["findings"]

    # Typosquat-suspicious packages (v2 view, after context) are
    # deep-scan targets first; the dismissed lodash-utils is not.
    targets = {target["name"]: target["reason"] for target in body["engines"]["package_acquisition"]["coverage"]["targets"]}
    assert targets["rnoment"] == "typosquat_suspicious"
    assert targets["expresss"] == "typosquat_suspicious"
    assert targets["lodash-utils"] != "typosquat_suspicious"

    model = ScanResultV2.model_validate(body)

    assert undeclared_fields(model) == []
    assert model.model_dump(mode="json") == body


def test_health_reports_per_ecosystem_detectors(client):

    engines = client.get("/api/v1/health").json()["engines"]

    assert engines["typosquat_npm"] in ("ready", "unavailable")
    assert engines["typosquat_pypi"] == ("ready" if main.typosquat_detector_pypi is not None else "unavailable")
    assert engines["typosquat"] == engines["typosquat_npm"]
