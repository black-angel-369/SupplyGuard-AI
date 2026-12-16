"""
Engine degradation matrix (Phase 10): each engine disabled in turn, per
ecosystem. The scan must still complete, record the engine as a coverage
gap, and report a lower unified confidence than the full scan.
"""

import pytest

import backend.main as main
from backend.tests_integration.conftest import npm_files, python_files, upload, wait

pytestmark = pytest.mark.integration


def fail(*_args, **_kwargs):
    raise RuntimeError("disabled for the degradation test")


def scan(client, files):

    scan_id = upload(client, files)
    job = wait(client, scan_id)

    assert job["status"] in ("completed", "completed_partial"), job

    return client.get(f"/api/v2/scans/{scan_id}/result").json()


def engine_ran(result, engine):

    coverage = result["unified"]["coverage"]["engines"].get(engine) or {}
    return coverage.get("ran", 0)


@pytest.fixture(scope="module")
def baselines():
    return {}


DISABLE = {
    "typosquat": lambda monkeypatch: monkeypatch.setattr(main, "typosquat_detector", None),
    "typosquat_pypi": lambda monkeypatch: monkeypatch.setattr(main, "typosquat_detector_pypi", None),
    "maintainer": lambda monkeypatch: monkeypatch.setattr(main, "maintainer_factory", fail),
    "behavioral": lambda monkeypatch: monkeypatch.setattr(main, "behavioral_factory", fail),
    "package_acquisition": lambda monkeypatch: monkeypatch.setattr(main, "acquisition_factory", fail),
}

# (input, disabled engine, engine status key in result["engines"], unified engine that loses coverage)
MATRIX = [
    ("npm", "typosquat", "typosquat", "typosquat"),
    ("npm", "maintainer", "maintainer", "maintainer"),
    ("npm", "behavioral", "behavioral", "behavioral"),
    ("npm", "package_acquisition", "package_acquisition", "integrity"),
    ("pypi", "typosquat_pypi", "typosquat", "typosquat"),
    ("pypi", "maintainer", "maintainer", "maintainer"),
    ("pypi", "behavioral", "behavioral", "behavioral"),
    ("pypi", "package_acquisition", "package_acquisition", "integrity"),
]


def full_result(offline_app, baselines, ecosystem):

    if ecosystem not in baselines:
        baselines[ecosystem] = scan(offline_app(), npm_files() if ecosystem == "npm" else python_files())

    return baselines[ecosystem]


@pytest.mark.parametrize("ecosystem,disabled,status_key,unified_engine", MATRIX)
def test_engine_degradation(offline_app, baselines, monkeypatch, ecosystem, disabled, status_key, unified_engine):

    full = full_result(offline_app, baselines, ecosystem)

    assert engine_ran(full, unified_engine) > 0

    DISABLE[disabled](monkeypatch)
    degraded = scan(offline_app(), npm_files() if ecosystem == "npm" else python_files())

    status = degraded["engines"][status_key]["status"]

    assert status in ("unavailable", "skipped", "completed"), status
    assert engine_ran(degraded, unified_engine) == 0
    assert degraded["unified"]["coverage"]["engines"][unified_engine]["percent"] == 0.0
    assert degraded["unified"]["confidence"] < full["unified"]["confidence"]
    # Missing engines are gaps, never "clean": no package is reported
    # as analyzed by the disabled engine.
    assert degraded["unified"]["coverage"]["packages_total"] == full["unified"]["coverage"]["packages_total"]


def test_pypi_registry_offline_with_an_empty_cache(offline_app, tmp_path):
    """
    PyPI registry unreachable (offline, nothing cached): the scan
    completes on the structural engines and records the gaps.
    """

    empty = tmp_path / "empty-cache"
    empty.mkdir()
    result = scan(offline_app(cache_dir=empty), python_files())
    coverage = result["engines"]["package_acquisition"]["coverage"]

    assert coverage["metadata"]["cached"] == 0
    assert coverage["metadata"]["unavailable"] == coverage["metadata"]["requested"] > 0
    assert engine_ran(result, "maintainer") == 0 and engine_ran(result, "integrity") == 0
    assert engine_ran(result, "typosquat") > 0
    assert result["unified"]["coverage"]["packages_total"] > 0
