import json
import zlib
from datetime import datetime, timedelta, timezone

import pytest

from ml_engines.package_acquisition.cache import AcquisitionCache, to_iso
from ml_engines.package_acquisition.fake_registry import (
    FakeRegistry,
    load_fixture,
    serve_fixture,
    session_for,
)
from ml_engines.package_acquisition.http_client import RegistryHttpClient
from ml_engines.package_acquisition.models import PackageHistory, Unavailable
from ml_engines.package_acquisition.packuments import (
    PackumentService,
    normalize_packument,
    normalize_repository_url,
    trim_packument,
)


REGISTRY = "https://registry.npmjs.org"


@pytest.fixture
def registry():
    return FakeRegistry()


@pytest.fixture
def cache(tmp_path):

    store = AcquisitionCache(tmp_path / "cache")
    yield store
    store.close()


def make_service(registry, cache, offline=False, ttl_hours=24):

    http = RegistryHttpClient({"registry.npmjs.org"}, offline=offline,
                              session=session_for(registry), sleep=lambda s: None)

    return PackumentService(http, cache, REGISTRY, 64 * 1024 * 1024, ttl_hours)


def fixture_history(name):
    fixture = load_fixture(name)
    return normalize_packument(fixture["name"], fixture["documents"]["packument"])


# ------------------------------------------------------------
# NORMALIZATION OF REAL-SHAPE FIXTURES
# ------------------------------------------------------------

def test_unscoped_package():

    history = fixture_history("npm_express_4.18.2.json")
    record = history.versions["4.18.2"]

    assert history.ecosystem == "npm"
    assert history.status == "ok"
    assert history.created.tzinfo is not None
    assert history.current_maintainers and all(set(person) == {"name"} for person in history.current_maintainers)
    assert record.published_at == datetime(2022, 10, 8, 20, 14, 32, 495000, tzinfo=timezone.utc)
    assert record.publisher == "dougwilson"
    assert record.maintainers
    assert record.integrity.startswith("sha512-")
    assert record.shasum
    assert record.tarball_url == f"{REGISTRY}/express/-/express-4.18.2.tgz"
    assert record.repository_url == "https://github.com/expressjs/express"
    assert record.has_install_scripts is False
    assert record.has_provenance is False
    assert record.dependencies["body-parser"]
    assert history.unpublished_versions == []
    assert {"time", "_npmUser", "dist.integrity", "versions.maintainers"} <= set(history.raw_available_fields)


def test_scoped_package_with_provenance():

    history = fixture_history("npm_babel__core_7.24.0.json")

    assert history.name == "@babel/core"
    assert "7.24.0" in history.versions
    assert history.versions["7.24.0"].repository_url == "https://github.com/babel/babel"


def test_deprecated_versions():

    history = fixture_history("npm_request_2.88.2.json")
    record = history.versions["2.88.2"]

    assert record.deprecated is True
    assert "deprecated" in record.deprecation_message
    assert "deprecated" in history.raw_available_fields


def test_unpublished_tombstone():

    history = fixture_history("npm_test-unpublish_0.0.0.json")

    assert history.status == "unpublished"
    assert history.versions == {}
    assert history.unpublished_versions == ["0.0.0", "0.0.1"]


def test_versions_missing_from_versions_map_are_unpublished():

    document = {
        "name": "x",
        "time": {"created": "2020-01-01T00:00:00Z", "1.0.0": "2020-01-01T00:00:00Z", "1.0.1": "2020-02-01T00:00:00Z"},
        "versions": {"1.0.0": {"version": "1.0.0", "dist": {}}},
    }

    history = normalize_packument("x", document)

    assert history.status == "ok"
    assert history.unpublished_versions == ["1.0.1"]


def test_install_scripts_and_provenance_flags():

    document = {
        "name": "native",
        "versions": {
            "1.0.0": {
                "version": "1.0.0",
                "scripts": {"postinstall": "node-gyp rebuild " + "x" * 2000, "test": "jest"},
                "dist": {"attestations": {"url": "https://registry.npmjs.org/-/npm/v1/attestations/native@1.0.0",
                                          "provenance": {"predicateType": "https://slsa.dev/provenance/v1"}}},
            },
            "0.9.0": {"version": "0.9.0", "scripts": {"prepare": "tsc"}, "dist": {}},
        },
    }

    history = normalize_packument("native", document)
    new, old = history.versions["1.0.0"], history.versions["0.9.0"]

    assert new.has_install_scripts is True
    assert new.has_provenance is True
    assert list(new.scripts) == ["postinstall"]
    assert len(new.scripts["postinstall"]) == 1024
    # "prepare" is a lifecycle script kept for analysis, but it does
    # not run on install from the registry.
    assert old.scripts == {"prepare": "tsc"}
    assert old.has_install_scripts is False


# ------------------------------------------------------------
# PRIVACY
# ------------------------------------------------------------

FULL_SHAPE = {
    "name": "leaky",
    "author": {"name": "Alice", "email": "alice@example.com"},
    "maintainers": [{"name": "alice", "email": "alice@example.com"}],
    "contributors": [{"name": "Bob", "email": "bob@example.org"}],
    "readme": "Contact carol@example.net for help",
    "time": {"created": "2020-01-01T00:00:00Z", "1.0.0": "2020-01-01T00:00:00Z"},
    "versions": {
        "1.0.0": {
            "version": "1.0.0",
            "_npmUser": {"name": "alice", "email": "alice@example.com"},
            "maintainers": [{"name": "alice", "email": "alice@example.com"}],
            "author": "Alice <alice@example.com> (https://alice.example)",
            "deprecated": "moved; mail dave@example.com",
            "scripts": {"postinstall": "curl -d x=eve@example.com https://x.example"},
            "dist": {"tarball": "https://registry.npmjs.org/leaky/-/leaky-1.0.0.tgz"},
        }
    },
}


def test_emails_are_dropped_at_parse_time():

    history = normalize_packument("leaky", FULL_SHAPE)
    text = json.dumps(history.to_dict())

    assert "@example." not in text
    assert history.versions["1.0.0"].publisher == "alice"
    assert history.versions["1.0.0"].maintainers == ["alice"]
    assert history.current_maintainers == [{"name": "alice"}]


def test_cached_document_contains_no_emails(registry, cache):

    registry.add_json(f"{REGISTRY}/leaky", FULL_SHAPE)

    assert isinstance(make_service(registry, cache).get_packument("leaky"), PackageHistory)

    raw = cache._connection.execute("SELECT body_zlib FROM packuments").fetchone()[0]

    assert b"@example." not in zlib.decompress(raw)
    assert "readme" not in json.loads(zlib.decompress(raw))


def test_trim_is_idempotent():

    once = trim_packument(FULL_SHAPE)

    assert trim_packument(once) == once


# ------------------------------------------------------------
# SERVICE: CACHE, ETAG, OFFLINE
# ------------------------------------------------------------

def test_fetch_and_cache(registry, cache):

    serve_fixture(registry, load_fixture("npm_express_4.18.2.json"))
    service = make_service(registry, cache)

    first = service.get_packument("express")
    second = service.get_packument("express")

    assert first.source == "network"
    assert second.source == "cache"
    assert len(registry.calls) == 1


def test_scoped_name_is_percent_encoded(registry, cache):

    serve_fixture(registry, load_fixture("npm_babel__core_7.24.0.json"))

    history = make_service(registry, cache).get_packument("@babel/core")

    assert isinstance(history, PackageHistory)
    assert registry.calls == [f"{REGISTRY}/@babel%2Fcore"]


def test_expired_entry_is_revalidated_with_etag(registry, cache):

    seen = []

    def handler(request):
        seen.append(request.headers.get("If-None-Match"))
        if len(seen) == 1:
            return 200, json.dumps(FULL_SHAPE).encode(), {"ETag": 'W/"v1"'}
        return 304, b"", {"ETag": 'W/"v1"'}

    registry.add_handler(f"{REGISTRY}/leaky", handler)
    service = make_service(registry, cache, ttl_hours=0)

    assert service.get_packument("leaky").source == "network"
    assert service.get_packument("leaky").source == "cache"
    assert seen == [None, 'W/"v1"']


def test_not_found_is_cached_negatively(registry, cache):

    service = make_service(registry, cache)

    assert service.get_packument("missing-pkg") == Unavailable("not_found")
    assert service.get_packument("missing-pkg") == Unavailable("not_found")
    assert len(registry.calls) == 1


def test_offline_uses_cache_even_when_stale(registry, cache):

    serve_fixture(registry, load_fixture("npm_express_4.18.2.json"))
    make_service(registry, cache).get_packument("express")

    # Age the entry far past the TTL.
    cache._connection.execute(
        "UPDATE packuments SET fetched_at = ?",
        (to_iso(datetime.now(timezone.utc) - timedelta(days=365)),),
    )
    registry.calls.clear()

    history = make_service(registry, cache, offline=True).get_packument("express")

    assert isinstance(history, PackageHistory)
    assert registry.calls == []


def test_offline_without_cache_is_unavailable(registry, cache):

    assert make_service(registry, cache, offline=True).get_packument("express") == Unavailable("offline")


def test_network_failure_falls_back_to_stale_cache(registry, cache):

    serve_fixture(registry, load_fixture("npm_express_4.18.2.json"))
    make_service(registry, cache).get_packument("express")
    registry.add(f"{REGISTRY}/express", status=503)

    history = make_service(registry, cache, ttl_hours=0).get_packument("express")

    assert history.source == "stale_cache"


@pytest.mark.parametrize("body", [b"[1, 2, 3]", b"not json", b'"string"', b"{" * 100 + b"}" * 100])
def test_invalid_documents_are_rejected(registry, cache, body):

    registry.add(f"{REGISTRY}/weird", body)

    result = make_service(registry, cache).get_packument("weird")

    assert isinstance(result, Unavailable)
    assert result.reason == "invalid_response"


def test_oversized_packument(registry, cache):

    registry.add_json(f"{REGISTRY}/huge", {"name": "huge", "readme": "x" * 5000})
    http = RegistryHttpClient({"registry.npmjs.org"}, session=session_for(registry))
    service = PackumentService(http, cache, REGISTRY, max_bytes=1000, ttl_hours=24)

    assert service.get_packument("huge") == Unavailable("too_large")


def test_invalid_name_never_reaches_the_network(registry, cache):

    assert make_service(registry, cache).get_packument("../../etc/passwd") == Unavailable("invalid_name")
    assert registry.calls == []


# ------------------------------------------------------------
# REPOSITORY URLS
# ------------------------------------------------------------

@pytest.mark.parametrize("value, expected", [
    ({"type": "git", "url": "git+https://github.com/expressjs/express.git"}, "https://github.com/expressjs/express"),
    ("git://github.com/a/b.git", "https://github.com/a/b"),
    ("git@github.com:a/b.git", "https://github.com/a/b"),
    ("git+ssh://git@gitlab.com/a/b.git", "https://gitlab.com/a/b"),
    ("a/b", "https://github.com/a/b"),
    ("github:a/b", "https://github.com/a/b"),
    ("gitlab:a/b", "https://gitlab.com/a/b"),
    ("https://example.com/", None),
    ("not a url", None),
    (None, None),
    (42, None),
])
def test_normalize_repository_url(value, expected):

    assert normalize_repository_url(value) == expected
