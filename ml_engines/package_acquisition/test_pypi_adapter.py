import hashlib
import json
import tarfile
import zipfile
from dataclasses import replace

import pytest

from backend.config import load_settings
from ml_engines.package_acquisition.acquisition_service import AcquisitionService, SourceRequest
from ml_engines.package_acquisition.adapters.base import EcosystemAdapter, LockEvidence
from ml_engines.package_acquisition.adapters.npm_adapter import NpmAdapter
from ml_engines.package_acquisition.adapters.pypi_adapter import PypiAdapter
from ml_engines.package_acquisition.fake_registry import (
    FakeRegistry,
    load_fixture,
    serve_fixture,
    session_for,
)
from ml_engines.package_acquisition.models import PackageHistory, Unavailable
from ml_engines.package_acquisition.testing_archives import tar_bytes, zip_bytes


FILES = "https://files.pythonhosted.org/packages/aa/bb"


@pytest.fixture(autouse=True)
def no_disk_extraction(monkeypatch):

    def refuse(*args, **kwargs):
        raise AssertionError("archive members must never be written to disk")

    monkeypatch.setattr(tarfile.TarFile, "extract", refuse)
    monkeypatch.setattr(tarfile.TarFile, "extractall", refuse)
    monkeypatch.setattr(zipfile.ZipFile, "extract", refuse)
    monkeypatch.setattr(zipfile.ZipFile, "extractall", refuse)


@pytest.fixture
def registry():
    return FakeRegistry()


@pytest.fixture
def service(registry, tmp_path):

    settings = replace(load_settings(), cache_dir=tmp_path / "cache", offline=False)
    acquisition = AcquisitionService(settings, session=session_for(registry), sleep=lambda s: None)

    yield acquisition

    acquisition.close()


def sha256(data):
    return hashlib.sha256(data).hexdigest()


# ------------------------------------------------------------
# A SYNTHETIC PROJECT (artifacts are built in-test)
# ------------------------------------------------------------

WHEEL_1 = zip_bytes([("demo/__init__.py", b"VERSION = '1.0'\n"), ("demo-1.0.dist-info/METADATA", b"Name: demo\n")])
SDIST_1 = tar_bytes([("demo-1.0/setup.py", b"from setuptools import setup\nsetup()\n"), ("demo-1.0/PKG-INFO", b"Name: demo\n")])
WHEEL_2 = zip_bytes([("demo/__init__.py", b"VERSION = '1.1'\n"), ("demo-1.1.dist-info/METADATA", b"Name: demo\n")])
SDIST_2 = tar_bytes([("odd_root/setup.py", b"setup()\n")])
WHEEL_2_NATIVE = zip_bytes([("demo/_speedups.so", b"\x7fELF" + bytes(64))])


def file_entry(filename, data, uploaded, yanked=False, provenance=None):

    entry = {
        "filename": filename,
        "url": f"{FILES}/{filename}",
        "hashes": {"sha256": sha256(data)},
        "upload-time": uploaded,
        "yanked": yanked,
        "size": len(data),
    }

    if provenance is not False:
        entry["provenance"] = provenance

    return entry


def demo_project(registry, wheel_2=WHEEL_2):

    files = {
        "demo-1.0-py3-none-any.whl": (WHEEL_1, "2024-01-01T00:00:00Z"),
        "demo-1.0.tar.gz": (SDIST_1, "2024-01-01T00:00:05Z"),
        "demo-1.1-cp312-cp312-win_amd64.whl": (WHEEL_2_NATIVE, "2024-02-01T00:00:00Z"),
        "demo-1.1-py3-none-any.whl": (wheel_2, "2024-02-01T00:00:01Z"),
        "demo-1.1.tar.gz": (SDIST_2, "2024-02-01T00:00:02Z"),
        "demo-1.1-py3.12.egg": (b"egg", "2024-02-01T00:00:03Z"),
        "demo-0.9.tar.gz": (SDIST_1, "2023-06-01T00:00:00Z"),
    }

    provenance_url = "https://pypi.org/integrity/demo/1.1/demo-1.1-py3-none-any.whl/provenance"

    simple = {
        "meta": {"api-version": "1.4"},
        "name": "demo",
        "versions": ["0.9", "1.0", "1.1", "2.0rc1"],
        "files": [
            file_entry(
                name,
                data,
                uploaded,
                yanked="broken build" if name.startswith("demo-0.9") else False,
                provenance=provenance_url if name == "demo-1.1-py3-none-any.whl" else None,
            )
            for name, (data, uploaded) in files.items()
        ],
    }

    project = {
        "info": {
            "name": "demo",
            "version": "1.1",
            "author": "Jane Doe <jane@example.com>",
            "author_email": "jane@example.com",
            "maintainer": None,
            "maintainer_email": "ops@example.com",
            "home_page": None,
            "project_urls": {"Documentation": "https://demo.readthedocs.io", "Source": "https://github.com/acme/demo"},
            "requires_dist": ["requests>=2", "colorama; sys_platform == 'win32'"],
            "description": "long text mentioning admin@example.com",
        },
        "ownership": {"organization": "acme", "roles": [{"role": "Owner", "user": "jdoe"}]},
        "releases": None,
    }
    del project["releases"]

    registry.add_json("https://pypi.org/pypi/demo/json", project)
    registry.add_json("https://pypi.org/simple/demo/", simple)
    registry.add_json("https://pypi.org/pypi/demo/1.0/json", {"info": {"version": "1.0", "requires_dist": ["requests>=2"]}})
    registry.add_json("https://pypi.org/pypi/demo/1.1/json", {"info": {"version": "1.1", "requires_dist": ["requests>=2.1"],
                                                                       "project_urls": {"Source": "https://github.com/acme/demo"}}})
    registry.add_json(provenance_url, {
        "version": 1,
        "attestation_bundles": [{
            "publisher": {"kind": "GitHub", "repository": "acme/demo", "workflow": "release.yml",
                          "environment": "pypi", "email": "bot@example.com"},
            "attestations": [{"huge": "x" * 1000}],
        }],
    })

    for name, (data, _) in files.items():
        registry.add(f"{FILES}/{name}", data)

    return files


# ------------------------------------------------------------
# ADAPTER INTERFACE
# ------------------------------------------------------------

def test_both_adapters_implement_the_protocol(service):

    assert isinstance(service.adapters["npm"], EcosystemAdapter)
    assert isinstance(service.adapters["pypi"], EcosystemAdapter)
    assert isinstance(service.adapters["npm"], NpmAdapter)
    assert isinstance(service.adapters["pypi"], PypiAdapter)


# ------------------------------------------------------------
# HISTORY
# ------------------------------------------------------------

def test_history_from_simple_json_without_releases(service, registry):

    demo_project(registry)
    history = service.get_history("pypi", "demo")

    assert isinstance(history, PackageHistory)
    assert set(history.versions) == {"0.9", "1.0", "1.1", "2.0rc1"}

    v11 = history.versions["1.1"]

    # Earliest upload time of the version's files.
    assert v11.published_at.isoformat() == "2024-02-01T00:00:00+00:00"
    assert v11.publisher is None
    assert v11.maintainers == []
    assert v11.has_provenance is True
    assert v11.has_install_scripts is None  # has wheels
    assert history.versions["2.0rc1"].artifacts == []
    assert history.current_maintainers == []
    assert {"publisher", "maintainers", "maintainer_history"} <= set(history.unavailable_signals)
    assert history.registry_ownership == {"organization": "acme", "roles": [{"role": "Owner", "user": "jdoe"}]}


def test_sdist_only_version_has_install_scripts(service, registry):

    demo_project(registry)
    history = service.get_history("pypi", "demo")

    assert history.versions["0.9"].has_install_scripts is True


def test_yanked_version_is_deprecated_with_reason(service, registry):

    demo_project(registry)
    record = service.get_history("pypi", "demo").versions["0.9"]

    assert record.deprecated is True
    assert record.deprecation_message == "broken build"


def test_self_declared_metadata_is_free_text_without_emails(service, registry):

    demo_project(registry)
    history = service.get_history("pypi", "demo")
    text = json.dumps(history.to_dict())

    assert history.self_declared["author"] == "Jane Doe <[email removed]>"
    assert "not a verified identity" in history.self_declared["note"]
    assert "@example.com" not in text


def test_no_emails_in_the_cache(service, registry):

    demo_project(registry)
    service.acquire_sources([SourceRequest("pypi", "demo", "1.1")])

    rows = service.cache._connection.execute("SELECT body_zlib FROM packuments WHERE body_zlib IS NOT NULL").fetchall()

    import zlib

    assert rows
    assert all(b"@example.com" not in zlib.decompress(row[0]) for row in rows)


def test_focus_versions_get_dependencies_and_others_do_not(service, registry):

    demo_project(registry)
    history = service.get_history("pypi", "demo")

    # Latest version's requires_dist comes from the project JSON.
    assert history.versions["1.1"].dependencies == {"requests": "requests>=2", "colorama": "colorama; sys_platform == 'win32'"}
    # Not fetched (no per-version request yet): unknown, not empty.
    assert history.versions["1.0"].dependencies is None


def test_provenance_publisher_identity_is_kept_without_email(service, registry):

    demo_project(registry)
    pair = service.acquire_sources([SourceRequest("pypi", "demo", "1.1")])["pypi::demo@1.1"]
    history = service.get_history("pypi", "demo")

    assert history.versions["1.1"].provenance_publishers == [{
        "kind": "GitHub",
        "repository": "acme/demo",
        "workflow": "release.yml",
        "environment": "pypi",
        "artifact": "demo-1.1-py3-none-any.whl",
    }]
    assert pair.installed.status == "ok"


def test_provenance_unknown_when_simple_api_does_not_report_it(service, registry):

    demo_project(registry)
    simple = json.loads(registry.routes["https://pypi.org/simple/demo/"][1])

    for entry in simple["files"]:
        entry.pop("provenance", None)

    registry.add_json("https://pypi.org/simple/demo/", simple)

    history = service.get_history("pypi", "demo")

    assert history.versions["1.1"].has_provenance is None
    assert "provenance" in history.unavailable_signals


def test_real_shape_fixtures_normalize(service, registry):

    for name in ("pypi_requests_2.32.0.json", "pypi_requests_2.34.2.json", "pypi_flask_3.1.0.json"):
        serve_fixture(registry, load_fixture(name))

    service.adapters["pypi"].ttl_seconds = 0
    requests_history = service.get_history("pypi", "requests")

    assert isinstance(requests_history, PackageHistory)
    assert requests_history.versions["2.34.2"].has_provenance is True

    # repository_url is only known for the latest version and for
    # versions whose per-version JSON was fetched (focus versions).
    flask = service.get_history("pypi", "flask", ("3.1.0",))

    assert flask.versions["3.1.0"].published_at is not None
    assert flask.versions["3.1.0"].repository_url == "https://github.com/pallets/flask"


def test_yanked_fixture():

    registry = FakeRegistry()
    serve_fixture(registry, load_fixture("pypi_requests_2.32.0.json"))

    import tempfile
    from pathlib import Path

    settings = replace(load_settings(), cache_dir=Path(tempfile.mkdtemp()), offline=False)
    acquisition = AcquisitionService(settings, session=session_for(registry))

    try:
        history = acquisition.get_history("pypi", "requests")
        record = history.versions["2.32.0"]

        assert record.deprecated is True
        assert "CVE-2024-35195" in record.deprecation_message
    finally:
        acquisition.close()


def test_missing_project_is_not_found(service):

    assert service.get_history("pypi", "no-such-project") == Unavailable("not_found")


# ------------------------------------------------------------
# ARTIFACTS
# ------------------------------------------------------------

def test_sdist_and_pure_wheel_are_selected(service, registry):

    demo_project(registry)
    pair = service.acquire_sources([SourceRequest("pypi", "demo", "1.1")])["pypi::demo@1.1"]

    artifacts = {item.fetch.filename: item for item in pair.installed.artifacts}

    assert set(artifacts) == {"demo-1.1.tar.gz", "demo-1.1-py3-none-any.whl", "demo-1.1-py3.12.egg"}
    assert artifacts["demo-1.1.tar.gz"].fetch.reason.startswith("sdist")
    assert artifacts["demo-1.1-py3-none-any.whl"].fetch.reason == "pure-Python wheel (py3-none-any)"
    assert artifacts["demo-1.1-py3.12.egg"].status == "unsupported_type"
    assert pair.installed.status == "ok"

    wheel = artifacts["demo-1.1-py3-none-any.whl"].snapshot
    sdist = artifacts["demo-1.1.tar.gz"].snapshot

    assert wheel.root is None and "demo/__init__.py" in wheel.files
    # Non-standard sdist root: detected, stripped and flagged.
    assert sdist.root == "odd_root"
    assert "setup.py" in sdist.files
    assert any(anomaly.kind == "unexpected_root_name" for anomaly in sdist.anomalies)


def test_baseline_is_previous_release(service, registry):

    demo_project(registry)
    pair = service.acquire_sources([SourceRequest("pypi", "demo", "1.1")])["pypi::demo@1.1"]

    assert pair.selection.baseline_version == "1.0"
    assert pair.selection.confidence == "high"
    assert pair.baseline.status == "ok"
    assert pair.baseline_snapshot is not None


def test_first_wheel_used_when_no_pure_wheel(service, registry):

    demo_project(registry)
    history = service.get_history("pypi", "demo")
    history.versions["1.1"].artifacts = [
        artifact for artifact in history.versions["1.1"].artifacts
        if artifact.filename != "demo-1.1-py3-none-any.whl"
    ]

    listed = service.adapters["pypi"].list_artifacts("demo", "1.1", history)

    assert [a.filename for a in listed if a.kind == "wheel"] == ["demo-1.1-cp312-cp312-win_amd64.whl"]
    assert listed[1].selection_reason.startswith("first wheel")


def test_lock_hash_match_is_used_for_verification(service, registry):

    demo_project(registry)
    lock = LockEvidence(hashes=(f"sha256:{sha256(WHEEL_2)}", f"sha256:{sha256(SDIST_2)}"))
    pair = service.acquire_sources([SourceRequest("pypi", "demo", "1.1", lock)])["pypi::demo@1.1"]

    verified = [item.fetch.verification for item in pair.installed.artifacts if item.status == "ok"]

    assert verified and all(v.source == "lockfile" and v.verified for v in verified)
    assert pair.findings == []


def test_lock_hash_mismatch_is_a_finding_and_blocks_analysis(service, registry):

    demo_project(registry)
    lock = LockEvidence(hashes=("sha256:" + "0" * 64,))
    pair = service.acquire_sources([SourceRequest("pypi", "demo", "1.1", lock)])["pypi::demo@1.1"]

    mismatched = [item for item in pair.installed.artifacts if item.status == "integrity_mismatch"]

    assert {item.fetch.filename for item in mismatched} == {"demo-1.1.tar.gz", "demo-1.1-py3-none-any.whl"}
    assert all(item.snapshot is None for item in mismatched)
    assert pair.installed.status == "integrity_mismatch"

    finding = pair.findings[0].to_dict()

    assert finding["ecosystem"] == "pypi"
    assert finding["category"] == "lockfile_integrity_mismatch"
    assert finding["evidence"][0]["data"]["algorithm"] == "sha256"
    assert finding["evidence"][0]["data"]["expected_prefix"] == "0" * 16


def test_registry_digest_mismatch(service, registry):

    demo_project(registry)
    registry.add(f"{FILES}/demo-1.1-py3-none-any.whl", b"tampered bytes")

    pair = service.acquire_sources([SourceRequest("pypi", "demo", "1.1")])["pypi::demo@1.1"]
    wheel = next(item for item in pair.installed.artifacts if item.fetch.filename.endswith("none-any.whl"))

    assert wheel.status == "integrity_mismatch"
    assert any(f.category == "registry_integrity_mismatch" for f in pair.findings)


def test_file_url_outside_files_host_is_not_fetched(service, registry):

    demo_project(registry)
    history = service.get_history("pypi", "demo")
    artifact = next(a for a in history.versions["1.1"].artifacts if a.kind == "wheel")
    artifact.url = "https://evil.example.com/demo-1.1-py3-none-any.whl"

    result = service.adapters["pypi"].fetch_artifact("demo", "1.1", artifact, history)

    assert result.status == "source_unsupported"
    assert "https://evil.example.com/demo-1.1-py3-none-any.whl" not in registry.calls


def test_deleted_release_is_installed_not_in_registry(service, registry):

    demo_project(registry)
    pair = service.acquire_sources([SourceRequest("pypi", "demo", "1.0.5")])["pypi::demo@1.0.5"]

    assert pair.selection.reason == "installed_not_in_registry"
    assert pair.installed.status == "not_found"


def test_pypi_zip_bomb_wheel_is_contained(service, registry):

    bomb = zip_bytes([("demo/zeros.bin", bytes(30 * 1024 * 1024))])
    demo_project(registry, wheel_2=bomb)

    pair = service.acquire_sources([SourceRequest("pypi", "demo", "1.1")])["pypi::demo@1.1"]
    wheel = next(item for item in pair.installed.artifacts if item.fetch.filename.endswith("none-any.whl"))

    assert wheel.status == "archive_limit_exceeded"
    assert wheel.snapshot is None


def test_pypi_downloads_from_pypistats(service, registry):

    registry.add_json("https://pypistats.org/api/packages/demo/recent",
                      {"data": {"last_day": 1, "last_week": 70, "last_month": 300}, "package": "demo"})

    assert service.acquire_downloads(["demo"], "pypi") == {"demo": 70}


def test_pypi_downloads_failure_is_none_not_zero(service, registry):

    registry.add("https://pypistats.org/api/packages/demo/recent", status=429)

    assert service.acquire_downloads(["demo"], "pypi") == {"demo": None}
