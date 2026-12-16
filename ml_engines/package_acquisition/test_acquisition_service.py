import base64
import hashlib
import socket
import tarfile
import threading
import zipfile
from dataclasses import replace

import pytest

from backend.config import load_settings
from ml_engines.package_acquisition.acquisition_service import AcquisitionService, SourceRequest
from ml_engines.package_acquisition.adapters.base import LockEvidence
from ml_engines.package_acquisition.cache import AcquisitionCache
from ml_engines.package_acquisition.fake_registry import FakeRegistry, session_for
from ml_engines.package_acquisition.models import PackageHistory, Unavailable
from ml_engines.package_acquisition.selection import select_deep_scan_targets
from ml_engines.package_acquisition.testing_archives import npm_package


REGISTRY = "https://registry.npmjs.org"


def sri(data):
    return "sha512-" + base64.b64encode(hashlib.sha512(data).digest()).decode()


def tarball(name, version, extra=b""):
    return npm_package({"index.js": f"// {name} {version}\n".encode() + extra},
                       manifest={"name": name, "version": version})


def publish(registry, name, versions, install_script_versions=()):
    """
    Serve a packument plus tarballs for name. versions: list in
    publish order. Returns {version: tarball bytes}.
    """

    basename = name.split("/")[-1]
    path = name.replace("/", "%2F")
    data = {}
    packument = {"name": name, "dist-tags": {"latest": versions[-1]}, "time": {}, "versions": {},
                 "maintainers": [{"name": "owner", "email": "owner@example.com"}]}

    for index, version in enumerate(versions):

        body = tarball(name, version)
        url = f"{REGISTRY}/{name}/-/{basename}-{version}.tgz"
        data[version] = body
        registry.add(url, body)

        packument["time"][version] = f"2024-01-{index + 1:02d}T00:00:00.000Z"
        packument["versions"][version] = {
            "name": name,
            "version": version,
            "_npmUser": {"name": "owner", "email": "owner@example.com"},
            "dist": {"tarball": url, "integrity": sri(body), "shasum": hashlib.sha1(body).hexdigest()},
            "scripts": {"postinstall": "node setup.js"} if version in install_script_versions else {},
        }

    registry.add_json(f"{REGISTRY}/{path}", packument)

    return data


def make_settings(tmp_path, **overrides):

    values = {"cache_dir": tmp_path / "cache", "offline": False, "fetch_concurrency": 4}
    values.update(overrides)

    return replace(load_settings(), **values)


@pytest.fixture
def registry():
    return FakeRegistry()


@pytest.fixture
def make_service(registry, tmp_path):

    created = []

    def factory(**overrides):
        service = AcquisitionService(make_settings(tmp_path, **overrides), session=session_for(registry),
                                     sleep=lambda s: None)
        created.append(service)
        return service

    yield factory

    for service in created:
        service.close()


@pytest.fixture(autouse=True)
def no_disk_extraction(monkeypatch):

    def refuse(*args, **kwargs):
        raise AssertionError("archive members must never be written to disk")

    monkeypatch.setattr(tarfile.TarFile, "extract", refuse)
    monkeypatch.setattr(tarfile.TarFile, "extractall", refuse)
    monkeypatch.setattr(zipfile.ZipFile, "extract", refuse)
    monkeypatch.setattr(zipfile.ZipFile, "extractall", refuse)


# ------------------------------------------------------------
# END TO END (npm)
# ------------------------------------------------------------

def test_source_pair_with_baseline(registry, make_service):

    data = publish(registry, "demo", ["1.0.0", "1.1.0", "1.2.0"])
    service = make_service()

    lock = LockEvidence(resolved_url=f"{REGISTRY}/demo/-/demo-1.2.0.tgz", integrity=sri(data["1.2.0"]))
    pair = service.acquire_sources([SourceRequest("npm", "demo", "1.2.0", lock)])["npm::demo@1.2.0"]

    assert pair.installed.status == "ok"
    assert pair.baseline.status == "ok"
    assert pair.selection.baseline_version == "1.1.0"
    assert pair.installed_snapshot.package_json["version"] == "1.2.0"
    assert pair.baseline_snapshot.package_json["version"] == "1.1.0"
    assert pair.installed.artifacts[0].fetch.verification.source == "lockfile"
    assert pair.baseline.artifacts[0].fetch.verification.source == "registry"
    assert pair.findings == []

    # Artifact bytes are not kept once read.
    assert pair.installed.artifacts[0].fetch.data is None


def test_lockfile_integrity_mismatch_blocks_analysis(registry, make_service):

    publish(registry, "demo", ["1.0.0", "1.1.0"])
    lock = LockEvidence(resolved_url=f"{REGISTRY}/demo/-/demo-1.1.0.tgz", integrity=sri(b"different"))

    pair = make_service().acquire_sources([SourceRequest("npm", "demo", "1.1.0", lock)])["npm::demo@1.1.0"]

    assert pair.installed.status == "integrity_mismatch"
    assert pair.installed_snapshot is None
    assert [f.category for f in pair.findings] == ["lockfile_integrity_mismatch"]
    # The baseline (registry-verified) is still available.
    assert pair.baseline.status == "ok"


def test_git_source_is_unsupported(registry, make_service):

    publish(registry, "demo", ["1.0.0"])
    lock = LockEvidence(resolved_url="git+https://github.com/x/demo.git#abc")

    pair = make_service().acquire_sources([SourceRequest("npm", "demo", "1.0.0", lock)])["npm::demo@1.0.0"]

    assert pair.installed.status == "source_unsupported"
    assert not any("github.com" in call for call in registry.calls)


def test_first_release_has_no_baseline(registry, make_service):

    publish(registry, "demo", ["1.0.0"])

    pair = make_service().acquire_sources([SourceRequest("npm", "demo", "1.0.0")])["npm::demo@1.0.0"]

    assert pair.baseline.status == "no_baseline"
    assert pair.selection.reason == "first_release"


def test_explicit_baseline(registry, make_service):

    publish(registry, "demo", ["1.0.0", "1.1.0", "1.2.0"])

    request = SourceRequest("npm", "demo", "1.2.0", baseline_policy="explicit", explicit_baseline="1.0.0")
    pair = make_service().acquire_sources([request])["npm::demo@1.2.0"]

    assert pair.selection.reason == "user_specified"
    assert pair.baseline.version == "1.0.0"
    assert pair.baseline.status == "ok"


def test_one_failing_package_does_not_affect_others(registry, make_service):

    publish(registry, "good", ["1.0.0", "1.1.0"])
    publish(registry, "flaky", ["1.0.0"])
    registry.add(f"{REGISTRY}/flaky/-/flaky-1.0.0.tgz", status=500)

    pairs = make_service().acquire_sources([
        SourceRequest("npm", "good", "1.1.0"),
        SourceRequest("npm", "flaky", "1.0.0"),
        SourceRequest("npm", "../evil", "1.0.0"),
        SourceRequest("npm", "missing", "1.0.0"),
    ])

    assert pairs["npm::good@1.1.0"].installed.status == "ok"
    assert pairs["npm::flaky@1.0.0"].installed.status == "download_failed"
    assert pairs["npm::../evil@1.0.0"].installed.status == "invalid_name"
    assert pairs["npm::missing@1.0.0"].installed.status == "not_found"


def test_metadata_and_downloads(registry, make_service):

    publish(registry, "demo", ["1.0.0"])
    registry.add_json("https://api.npmjs.org/downloads/point/last-week/demo", {"downloads": 1234, "package": "demo"})
    registry.add("https://api.npmjs.org/downloads/point/last-week/missing", status=404)

    service = make_service()
    metadata = service.acquire_metadata(["demo", "missing", "demo"])

    assert isinstance(metadata["demo"], PackageHistory)
    assert metadata["missing"] == Unavailable("not_found")
    assert service.acquire_downloads(["demo", "missing"]) == {"demo": 1234, "missing": None}


def test_budget_exceeded_is_reported(registry, make_service):

    release = threading.Event()

    def slow(request):
        release.wait(timeout=10)
        return 404, b"", {}

    registry.add_handler(f"{REGISTRY}/slow-a", slow)
    registry.add_handler(f"{REGISTRY}/slow-b", slow)

    try:
        result = make_service().acquire_metadata(["slow-a", "slow-b"], budget_seconds=0.3)
    finally:
        release.set()

    assert result == {"slow-a": Unavailable("budget_exceeded"), "slow-b": Unavailable("budget_exceeded")}


def test_cancel_event_stops_waiting(registry, make_service):

    release = threading.Event()
    cancel = threading.Event()
    cancel.set()

    registry.add_handler(f"{REGISTRY}/slow", lambda request: (release.wait(timeout=10), (404, b"", {}))[1])

    try:
        result = make_service().acquire_metadata(["slow"], cancel_event=cancel)
    finally:
        release.set()

    assert result == {"slow": Unavailable("cancelled")}


def test_stats(registry, make_service):

    data = publish(registry, "demo", ["1.0.0", "1.1.0"])
    service = make_service()

    service.acquire_sources([SourceRequest("npm", "demo", "1.1.0")])
    stats = service.stats()

    assert stats["metadata_cache_misses"] == 1
    assert stats["artifact_cache_misses"] == 2
    assert stats["bytes_downloaded"] >= len(data["1.0.0"]) + len(data["1.1.0"])

    second = make_service()
    second.acquire_sources([SourceRequest("npm", "demo", "1.1.0")])

    assert second.stats()["artifact_cache_hits"] == 2
    assert second.stats()["metadata_cache_hits"] == 1
    assert second.stats()["bytes_downloaded"] == 0


# ------------------------------------------------------------
# OFFLINE FROM A SEEDED CACHE
# ------------------------------------------------------------

def test_offline_mode_from_seeded_cache_never_touches_the_network(registry, make_service, monkeypatch):

    data = publish(registry, "demo", ["1.0.0", "1.1.0"])
    registry.add_json("https://api.npmjs.org/downloads/point/last-week/demo", {"downloads": 9})

    lock = LockEvidence(resolved_url=f"{REGISTRY}/demo/-/demo-1.1.0.tgz", integrity=sri(data["1.1.0"]))
    seeder = make_service()
    seeder.acquire_metadata(["demo"])
    seeder.acquire_downloads(["demo"])
    seeder.acquire_sources([SourceRequest("npm", "demo", "1.1.0", lock)])
    seeder.close()

    def no_sockets(*args, **kwargs):
        raise AssertionError("offline mode opened a socket")

    monkeypatch.setattr(socket, "socket", no_sockets)
    monkeypatch.setattr(socket, "create_connection", no_sockets)
    registry.calls.clear()

    # A plain session: any network attempt would need a socket.
    offline = AcquisitionService(make_settings(registry_tmp(make_service), offline=True))

    try:
        history = offline.acquire_metadata(["demo"])["demo"]
        pair = offline.acquire_sources([SourceRequest("npm", "demo", "1.1.0", lock)])["npm::demo@1.1.0"]

        assert isinstance(history, PackageHistory)
        assert offline.acquire_downloads(["demo"]) == {"demo": 9}
        assert pair.installed.status == "ok"
        assert pair.baseline.status == "ok"
        assert pair.installed.artifacts[0].fetch.from_cache is True
        assert offline.stats()["requests"] == 0
        assert registry.calls == []

        # Something never seeded is reported, not fetched.
        assert offline.acquire_metadata(["unseeded"])["unseeded"] == Unavailable("offline")
    finally:
        offline.close()


def registry_tmp(make_service):
    """
    The tmp_path the make_service fixture uses (its cache's parent).
    """

    service = make_service()
    path = service.settings.cache_dir.parent
    service.close()

    return path


# ------------------------------------------------------------
# CACHE
# ------------------------------------------------------------

def test_cache_paths_stay_under_root(tmp_path):

    cache = AcquisitionCache(tmp_path)

    try:
        with pytest.raises(ValueError):
            cache.artifact_path("../" + "a" * 125, ".tgz")

        with pytest.raises(ValueError):
            cache.artifact_path("a" * 128, ".exe")

        path = cache.artifact_path("ab" + "c" * 126, ".tgz")

        assert path.is_relative_to(tmp_path.resolve())
        assert path.parent.name == "cc" and path.parent.parent.name == "ab"
    finally:
        cache.close()


def test_artifact_store_is_content_addressed_and_atomic(tmp_path):

    cache = AcquisitionCache(tmp_path)

    try:
        data = b"artifact bytes"
        key = cache.store_artifact(data, ".tgz")

        assert key == hashlib.sha512(data).hexdigest()
        assert cache.store_artifact(data, ".tgz") == key
        assert cache.find_artifact("sha256", hashlib.sha256(data).hexdigest()) == data
        assert cache.find_artifact("sha1", hashlib.sha1(data).hexdigest()) == data
        assert not list(tmp_path.rglob(".tmp-*"))
    finally:
        cache.close()


def test_tampered_cache_file_is_a_miss(tmp_path):

    cache = AcquisitionCache(tmp_path)

    try:
        key = cache.store_artifact(b"original", ".tgz")
        cache.artifact_path(key, ".tgz").write_bytes(b"tampered")

        assert cache.find_artifact("sha512", key) is None
    finally:
        cache.close()


def test_prune_removes_least_recently_used(tmp_path):

    cache = AcquisitionCache(tmp_path)

    try:
        old = cache.store_artifact(b"o" * 1000, ".tgz")
        new = cache.store_artifact(b"n" * 1000, ".tgz")

        cache._connection.execute("UPDATE artifacts SET accessed_at = '2000-01-01T00:00:00.000Z' WHERE sha512_hex = ?", (old,))
        cache.find_artifact("sha512", new)

        assert cache.size_report()["artifact_bytes"] == 2000
        assert cache.prune(1500) == 1
        assert not cache.artifact_path(old, ".tgz").exists()
        assert cache.artifact_path(new, ".tgz").exists()
        assert cache.size_report()["artifact_count"] == 1
    finally:
        cache.close()


def test_analysis_table_round_trip(tmp_path):

    cache = AcquisitionCache(tmp_path)

    try:
        key = cache.analysis_key("sha512-abc", "behavioral", "1.0")
        cache.put_analysis(key, "behavioral", "1.0", {"findings": []})

        assert cache.get_analysis(key) == {"findings": []}
        assert cache.get_analysis("missing") is None
    finally:
        cache.close()


def test_closed_cache_is_a_no_op(tmp_path):

    cache = AcquisitionCache(tmp_path)
    cache.close()

    assert cache.get_document("npm", "x", "packument") is None
    cache.put_downloads("npm", "x", "last-week", 1)


# ------------------------------------------------------------
# DEEP-SCAN SELECTION
# ------------------------------------------------------------

def metadata(name, version="1.0.0", **flags):
    return {"name": name, "version": version, **flags}


def test_selection_priority_order_and_dedupe():

    package_metadata = {
        "node_modules/zeta": metadata("zeta"),
        "node_modules/alpha": metadata("alpha"),
        "node_modules/typo": metadata("expresss"),
        "node_modules/native": metadata("native", has_install_script=True),
        "node_modules/direct": metadata("direct-dep", direct=True),
        "node_modules/hub": metadata("hub"),
        "node_modules/reach": metadata("reach"),
        "node_modules/a/node_modules/zeta": metadata("zeta"),
        "node_modules/unknown": metadata("broken", version="unknown"),
    }
    impact = [{"package": "node_modules/hub", "impact_radius": 50.0}, {"package": "node_modules/alpha", "impact_radius": 0}]
    blast = [{"package": "node_modules/reach", "blast_radius": 30.0}]

    selection = select_deep_scan_targets(package_metadata, blast, impact, [{"package": "expresss"}], limit=10)

    assert [(t.name, t.reason) for t in selection.targets] == [
        ("expresss", "typosquat_suspicious"),
        ("native", "install_script"),
        ("direct-dep", "direct_dependency"),
        ("hub", "reverse_impact"),
        ("reach", "forward_reach"),
        ("alpha", "remaining"),
        ("zeta", "remaining"),
    ]
    assert selection.unfetchable == 1
    assert selection.not_selected == 0


def test_selection_limit_reports_not_selected():

    package_metadata = {f"node_modules/p{index}": metadata(f"p{index}") for index in range(10)}

    selection = select_deep_scan_targets(package_metadata, [], [], [], limit=3)

    assert [t.name for t in selection.targets] == ["p0", "p1", "p2"]
    assert selection.not_selected == 7
    assert selection.candidates == 10


def test_selection_is_deterministic():

    package_metadata = {f"node_modules/p{index}": metadata(f"p{index}", direct=index % 2 == 0) for index in range(20)}

    first = select_deep_scan_targets(package_metadata, [], [], [], limit=5)
    second = select_deep_scan_targets(dict(reversed(list(package_metadata.items()))), [], [], [], limit=5)

    assert first.to_dict() == second.to_dict()


def test_cache_is_safe_under_concurrent_reads_and_writes(tmp_path):

    cache = AcquisitionCache(tmp_path)
    errors = []
    keys = [cache.store_artifact(f"artifact-{index}".encode(), ".tgz") for index in range(8)]

    for index in range(8):
        cache.put_document("npm", f"pkg-{index}", "packument", b'{"name": "x"}', etag="e")

    def worker(worker_index):
        try:
            for round_index in range(200):
                index = (worker_index + round_index) % 8
                assert cache.get_document("npm", f"pkg-{index}", "packument").body == b'{"name": "x"}'
                assert cache.find_artifact("sha512", keys[index]) == f"artifact-{index}".encode()
                cache.put_downloads("npm", f"pkg-{index}", "last-week", round_index)
                assert cache.get_downloads("npm", f"pkg-{index}", "last-week") is not None
        except Exception as exc:  # pragma: no cover - reported below
            errors.append(repr(exc))

    threads = [threading.Thread(target=worker, args=(index,)) for index in range(8)]

    for thread in threads:
        thread.start()

    for thread in threads:
        thread.join(timeout=60)

    cache.close()

    assert errors == []


def test_artifact_file_names_are_short_and_legacy_names_migrate(tmp_path):
    """
    Phase 10 (Windows MAX_PATH): artifact files are named by the first
    64 hex characters of their sha512; a cache written with the old
    128-character names is migrated on first access.
    """

    import hashlib
    import os

    cache = AcquisitionCache(tmp_path)
    data = b"archive bytes"
    sha512_hex = cache.store_artifact(data, ".tgz")
    path = cache.artifact_path(sha512_hex, ".tgz")

    assert path.name == f"{sha512_hex[:64]}.tgz"
    assert path.is_file()

    # Simulate a pre-Phase 10 cache: the file under its full-length name.
    legacy = cache.legacy_artifact_path(sha512_hex, ".tgz")
    os.replace(path, legacy)

    assert cache.find_artifact("sha512", hashlib.sha512(data).hexdigest()) == data
    assert path.is_file() and not legacy.exists()
    cache.close()
