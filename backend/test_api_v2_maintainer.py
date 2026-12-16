"""
The maintainer stage inside real /api/v2 scans.
"""

import json
import re
from dataclasses import replace

import pytest

import backend.main as main
from backend.schemas_v2 import ScanResultV2
from backend.test_api_v2 import (  # noqa: F401 (fixtures)
    client,
    sample_lockfile,
    services,
    submit,
    undeclared_fields,
    wait_for,
)
from backend.test_api_v2_acquisition import REGISTRY, lockfile, scan_result
from ml_engines.maintainer.testing_histories import load_fixture, npm_packument
from ml_engines.package_acquisition.acquisition_service import AcquisitionService
from ml_engines.package_acquisition.fake_registry import FakeRegistry, session_for


EMAIL_LIKE = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9\-]+(?:\.[A-Za-z0-9\-]+)*\.[A-Za-z]{2,}\b")


@pytest.fixture
def fake_registry(monkeypatch, tmp_path):

    registry = FakeRegistry()

    def factory(job_settings):
        settings = replace(job_settings, offline=False, cache_dir=tmp_path / "acquisition-cache")
        return AcquisitionService(settings, session=session_for(registry), sleep=lambda s: None)

    monkeypatch.setattr(main, "acquisition_factory", factory)

    return registry


def serve(registry, fixture_name):
    """
    Serve a compact fixture's packument (with maintainer emails added,
    to prove they never reach the result).
    """

    packument = npm_packument(load_fixture(fixture_name))

    for data in packument["versions"].values():
        if "_npmUser" in data:
            data["_npmUser"]["email"] = f"{data['_npmUser']['name']}@mail.example.com"

    registry.add_json(f"{REGISTRY}/{packument['name']}", packument)

    return packument["name"], packument["dist-tags"]["latest"]


def test_scan_reports_maintainer_results_and_flags_targets(client, fake_registry):

    risky, risky_version = serve(fake_registry, "npm_new_publisher_dormancy")
    stable, stable_version = serve(fake_registry, "npm_stable")

    content = lockfile({risky: (risky_version, None), stable: (stable_version, None)})
    final, result = scan_result(client, ("package-lock.json", content))

    stages = {stage["name"]: stage for stage in final["stages"]}
    engine = result["engines"]["maintainer"]
    coverage = engine["coverage"]

    assert stages["package_metadata"]["status"] == "completed"
    assert stages["maintainer"]["status"] == "completed"
    assert engine["status"] == "completed"
    assert coverage["requested"] == coverage["analyzed"] == 2
    assert coverage["metadata_unavailable"] == 0
    assert coverage["flagged_for_deep_scan"] == 1
    assert coverage["signals"]["S1"] == {"not_observed": 1, "observed": 1}

    packages = {item["name"]: item for item in coverage["packages"]}

    assert packages[risky]["level"] in ("high", "critical")
    assert packages[stable]["level"] == "low"
    assert set(packages[risky]["finding_ids"]) <= {finding["id"] for finding in result["findings"]}

    targets = {target["name"]: target for target in result["engines"]["package_acquisition"]["coverage"]["targets"]}

    assert targets[risky]["reason"] in ("typosquat_suspicious", "maintainer_flagged")
    assert targets[stable]["reason"] != "maintainer_flagged"

    text = json.dumps(result)

    assert not EMAIL_LIKE.search(text)

    model = ScanResultV2.model_validate(result)

    assert undeclared_fields(model) == []
    assert model.model_dump(mode="json") == result

    v1 = client.post("/api/v1/scan", files={"file": ("package-lock.json", content, "application/json")}).json()

    assert "maintainer_risk" not in json.dumps(v1)


def test_offline_scan_reports_honest_maintainer_coverage(client):

    _, body = scan_result(client, sample_lockfile())
    engine = body["engines"]["maintainer"]
    coverage = engine["coverage"]

    assert engine["status"] == "offline"
    assert coverage["analyzed"] == 0
    assert coverage["metadata_unavailable"] == coverage["requested"] > 50
    assert coverage["metadata_unavailable_by_reason"] == {"offline": coverage["requested"]}
    assert coverage["average_confidence"] is None
    assert all(item["confidence"] == 0.0 for item in coverage["packages"])
    assert ScanResultV2.model_validate(body)


def test_maintainer_failure_does_not_fail_the_scan(client, fake_registry, monkeypatch):

    def broken(job_settings):
        raise RuntimeError("boom")

    monkeypatch.setattr(main, "maintainer_factory", broken)
    name, version = serve(fake_registry, "npm_stable")

    final, result = scan_result(client, ("package-lock.json", lockfile({name: (version, None)})))
    stages = {stage["name"]: stage for stage in final["stages"]}

    assert stages["maintainer"]["status"] == "unavailable"
    assert result["engines"]["maintainer"]["detail"] == "Maintainer analysis is unavailable."
    assert stages["package_acquisition"]["status"] == "completed"
