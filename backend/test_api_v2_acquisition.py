"""
The package_acquisition stage inside real /api/v2 scans.
"""

import json
from dataclasses import replace
from pathlib import Path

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
from ml_engines.package_acquisition.acquisition_service import AcquisitionService
from ml_engines.package_acquisition.fake_registry import FakeRegistry, session_for
from ml_engines.package_acquisition.test_acquisition_service import publish, sri


PROJECT_ROOT = Path(__file__).resolve().parent.parent

REGISTRY = "https://registry.npmjs.org"


def scan_result(client, *files):

    scan_id = submit(client, *files).json()["scan_id"]
    final, _ = wait_for(client, scan_id)

    assert final["status"] == "completed", final

    return final, client.get(f"/api/v2/scans/{scan_id}/result").json()


def lockfile(packages, integrity_override=None):
    """
    A package-lock.json for {name: version} using registry URLs.
    """

    lock_packages = {"": {"name": "demo-app", "dependencies": {name: "*" for name in packages}}}

    for name, (version, integrity) in packages.items():
        lock_packages[f"node_modules/{name}"] = {
            "version": version,
            "resolved": f"{REGISTRY}/{name}/-/{name}-{version}.tgz",
            "integrity": integrity,
        }

    return json.dumps({"name": "demo-app", "lockfileVersion": 3, "packages": lock_packages}).encode()


# ------------------------------------------------------------
# OFFLINE (the test default)
# ------------------------------------------------------------

def test_offline_scan_reports_coverage_and_keeps_v1(client):

    final, body = scan_result(client, sample_lockfile())
    stages = {stage["name"]: stage for stage in final["stages"]}

    assert stages["package_acquisition"]["status"] == "completed"
    assert "(offline)" in stages["package_acquisition"]["detail"]

    engine = body["engines"]["package_acquisition"]
    coverage = engine["coverage"]

    assert engine["status"] == "offline"
    assert coverage["offline"] is True
    assert coverage["metadata"]["requested"] == coverage["metadata"]["names_total"] > 50
    assert coverage["metadata"]["unavailable_by_reason"] == {"offline": coverage["metadata"]["requested"]}
    assert coverage["sources"]["requested"] == main.settings.deep_scan_limit
    assert coverage["sources"]["not_selected"] > 0
    assert coverage["requests"] == 0
    assert coverage["bytes_downloaded"] == 0
    assert len(coverage["targets"]) == coverage["sources"]["requested"]
    assert body["findings"] == []

    model = ScanResultV2.model_validate(body)

    assert undeclared_fields(model) == []
    assert model.model_dump(mode="json") == body

    v1 = client.post(
        "/api/v1/scan",
        files={"file": ("package-lock.json", sample_lockfile()[1], "application/json")},
    ).json()

    assert body["legacy_scan"] == v1
    assert "package_acquisition" not in json.dumps(v1)


# ------------------------------------------------------------
# ONLINE AGAINST A FAKE REGISTRY
# ------------------------------------------------------------

@pytest.fixture
def fake_registry(monkeypatch, tmp_path):

    registry = FakeRegistry()

    def factory(job_settings):
        settings = replace(job_settings, offline=False, cache_dir=tmp_path / "acquisition-cache")
        return AcquisitionService(settings, session=session_for(registry), sleep=lambda s: None)

    monkeypatch.setattr(main, "acquisition_factory", factory)

    return registry


def test_online_scan_fetches_sources_and_reports_integrity_findings(client, fake_registry):

    good = publish(fake_registry, "good-lib", ["1.0.0", "1.1.0"], install_script_versions=("1.1.0",))
    publish(fake_registry, "tampered-lib", ["2.0.0"])

    content = lockfile({
        "good-lib": ("1.1.0", sri(good["1.1.0"])),
        "tampered-lib": ("2.0.0", sri(b"not the published tarball")),
    })

    _, body = scan_result(client, ("package-lock.json", content))
    engine = body["engines"]["package_acquisition"]
    coverage = engine["coverage"]

    assert engine["status"] == "completed"
    assert coverage["offline"] is False
    assert coverage["metadata"] == {
        "names_total": 2, "names_capped": 0, "requested": 2, "fetched": 2,
        "cached": 0, "unavailable": 0, "unavailable_by_reason": {},
    }
    assert coverage["sources"]["requested"] == 2
    assert coverage["sources"]["installed_available"] == 1
    assert coverage["sources"]["unavailable_by_reason"] == {"integrity_mismatch": 1}
    assert coverage["integrity_findings"] == 1
    assert coverage["bytes_downloaded"] > 0

    targets = {target["name"]: target for target in coverage["targets"]}

    assert targets["good-lib"]["baseline_version"] == "1.0.0"
    assert targets["good-lib"]["baseline_status"] == "ok"
    assert targets["tampered-lib"]["installed_status"] == "integrity_mismatch"
    assert targets["tampered-lib"]["baseline_reason"] == "first_release"

    # Maintainer findings (Phase 4) are also in the list.
    [finding] = [item for item in body["findings"] if item["engine"] == "integrity"]

    assert finding["engine"] == "integrity"
    assert finding["category"] == "lockfile_integrity_mismatch"
    assert finding["package"] == "tampered-lib"

    ScanResultV2.model_validate(body)

    # A second scan is served from the cache.
    fake_registry.calls.clear()
    _, again = scan_result(client, ("package-lock.json", content))

    cache = again["engines"]["package_acquisition"]["coverage"]["cache"]

    assert cache["metadata_hits"] == 2
    assert cache["artifact_hits"] >= 2
    assert not any(call.endswith(".tgz") and "good-lib" in call for call in fake_registry.calls)


def test_acquisition_failure_does_not_fail_the_scan(client, monkeypatch):

    def broken(job_settings):
        raise OSError("disk full")

    monkeypatch.setattr(main, "acquisition_factory", broken)

    final, body = scan_result(client, sample_lockfile())
    stages = {stage["name"]: stage for stage in final["stages"]}

    assert stages["package_acquisition"]["status"] == "unavailable"
    assert stages["package_acquisition"]["detail"] == "Package acquisition is unavailable."
    assert body["engines"]["package_acquisition"]["status"] == "unavailable"
    assert body["engines"]["package_acquisition"]["coverage"] is None
    assert body["legacy_scan"] is not None
