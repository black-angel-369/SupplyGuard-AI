"""
The behavioral stage inside real /api/v2 scans.
"""

import json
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
from ml_engines.behavioral.behavioral_engine import BehavioralEngine
from ml_engines.behavioral.testing_packages import build_archive, parse_scenario, sri
from ml_engines.package_acquisition.acquisition_service import AcquisitionService
from ml_engines.package_acquisition.cache import AcquisitionCache
from ml_engines.package_acquisition.fake_registry import FakeRegistry, session_for


def publish_scenario(registry, scenario):
    """
    Serve a fixture scenario's baseline and installed tarballs.
    Returns (name, installed version, installed tarball).
    """

    meta, sides = parse_scenario(scenario)
    name = meta["name"]
    versions = [(meta["baseline_version"], sides["baseline"]), (meta["version"], sides["installed"])]
    packument = {"name": name, "dist-tags": {"latest": meta["version"]}, "time": {}, "versions": {}}
    installed = None

    for index, (version, artifacts) in enumerate(versions):

        files = next(iter(artifacts.values()))
        body = build_archive(f"{name}-{version}.tgz", files, meta, version)
        url = f"{REGISTRY}/{name}/-/{name}-{version}.tgz"
        registry.add(url, body)
        manifest = json.loads(files["package.json"])

        packument["time"][version] = f"2024-02-{index + 1:02d}T00:00:00.000Z"
        packument["versions"][version] = {
            "name": name, "version": version, "_npmUser": {"name": "owner"},
            "dist": {"tarball": url, "integrity": sri(body)},
            "scripts": manifest.get("scripts", {}),
        }
        installed = body

    registry.add_json(f"{REGISTRY}/{name}", packument)

    return name, meta["version"], installed


@pytest.fixture
def fake_registry(monkeypatch, tmp_path):

    registry = FakeRegistry()
    cache_dir = tmp_path / "acquisition-cache"

    def acquisition(job_settings):
        settings = replace(job_settings, offline=False, cache_dir=cache_dir)
        return AcquisitionService(settings, session=session_for(registry), sleep=lambda s: None)

    def behavioral(job_settings):
        return BehavioralEngine(cache=AcquisitionCache(cache_dir), timeout_seconds=20, max_workers=2)

    monkeypatch.setattr(main, "acquisition_factory", acquisition)
    monkeypatch.setattr(main, "behavioral_factory", behavioral)

    return registry


@pytest.mark.slow
def test_scan_reports_behavioral_findings_and_coverage(client, fake_registry):

    name, version, body = publish_scenario(fake_registry, "npm_b_exfil")
    benign, benign_version, benign_body = publish_scenario(fake_registry, "npm_a_benign_patch")

    content = lockfile({name: (version, sri(body)), benign: (benign_version, sri(benign_body))})
    final, result = scan_result(client, ("package-lock.json", content))

    stages = {stage["name"]: stage for stage in final["stages"]}
    engine = result["engines"]["behavioral"]
    coverage = engine["coverage"]

    assert stages["behavioral"]["status"] == "completed"
    assert engine["status"] == "completed"
    assert coverage["targets"] == 2
    assert coverage["analyzed"] == 2
    assert coverage["source_unavailable"] == coverage["timed_out"] == coverage["errors"] == 0
    assert coverage["average_package_seconds"] is not None

    packages = {item["name"]: item for item in coverage["packages"]}

    assert packages[name]["package_signal"] > 0.8
    assert packages[benign]["package_signal"] == 0.0

    behavioral = [finding for finding in result["findings"] if finding["engine"] == "behavioral"]
    ids = {finding["id"] for finding in behavioral}

    assert set(packages[name]["finding_ids"]) <= ids
    assert any(finding["category"] == "combination" and finding["introduced"] is True for finding in behavioral)

    model = ScanResultV2.model_validate(result)

    assert undeclared_fields(model) == []
    assert model.model_dump(mode="json") == result

    # v1 is unchanged by the new stage.
    v1 = client.post(
        "/api/v1/scan",
        files={"file": ("package-lock.json", content, "application/json")},
    )

    assert "behavioral" not in json.dumps(v1.json())


def test_behavioral_stage_unavailable_keeps_scan_running(client, fake_registry, monkeypatch):

    def broken(job_settings):
        raise RuntimeError("no parser")

    monkeypatch.setattr(main, "behavioral_factory", broken)
    name, version, body = publish_scenario(fake_registry, "npm_a_benign_patch")

    final, result = scan_result(client, ("package-lock.json", lockfile({name: (version, sri(body))})))
    stages = {stage["name"]: stage for stage in final["stages"]}

    assert stages["behavioral"]["status"] == "unavailable"
    assert result["engines"]["behavioral"]["status"] == "unavailable"
    assert result["engines"]["behavioral"]["detail"] == "Behavioral analysis is unavailable."
    assert result["legacy_scan"] is not None
