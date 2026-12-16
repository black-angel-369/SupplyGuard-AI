import base64
import hashlib

import pytest

from ml_engines.package_acquisition.cache import AcquisitionCache
from ml_engines.package_acquisition.fake_registry import FakeRegistry, session_for
from ml_engines.package_acquisition.http_client import RegistryHttpClient
from ml_engines.package_acquisition.integrity import (
    MalformedIntegrity,
    parse_hex_digest,
    parse_sri,
    sri_of,
    verify,
)
from ml_engines.package_acquisition.models import PackageHistory, VersionRecord
from ml_engines.package_acquisition.tarballs import TarballService
from ml_engines.package_acquisition.testing_archives import npm_package


REGISTRY = "https://registry.npmjs.org"

TARBALL = npm_package({"index.js": b"module.exports = 42;\n"})

URL = f"{REGISTRY}/demo/-/demo-1.0.0.tgz"


def sri(data, algorithm="sha512"):
    return f"{algorithm}-" + base64.b64encode(hashlib.new(algorithm, data).digest()).decode()


@pytest.fixture
def registry():

    fake = FakeRegistry()
    fake.add(URL, TARBALL, headers={"Content-Type": "application/octet-stream"})

    return fake


@pytest.fixture
def service(registry, tmp_path):

    http = RegistryHttpClient({"registry.npmjs.org"}, session=session_for(registry), sleep=lambda s: None)
    cache = AcquisitionCache(tmp_path)

    yield TarballService(http, cache, REGISTRY, max_bytes=10 * 1024 * 1024)

    cache.close()


def packument_history(integrity=None, shasum=None, tarball=URL):

    return PackageHistory(
        ecosystem="npm",
        name="demo",
        versions={"1.0.0": VersionRecord("1.0.0", tarball_url=tarball, integrity=integrity, shasum=shasum)},
    )


# ------------------------------------------------------------
# SRI PARSING
# ------------------------------------------------------------

def test_parse_sri_sha512():

    expected = parse_sri(sri(TARBALL), "lockfile")

    assert expected.algorithm == "sha512"
    assert expected.digest == hashlib.sha512(TARBALL).digest()
    assert verify(TARBALL, expected).verified


def test_parse_sri_picks_the_strongest_algorithm():

    value = f"{sri(TARBALL, 'sha1')} {sri(TARBALL, 'sha512')}"

    assert parse_sri(value, "lockfile").algorithm == "sha512"


@pytest.mark.parametrize("value", [
    "",
    "sha512",
    "sha512-",
    "md5-AAAA",
    "sha512-not*base64",
    "sha512-" + base64.b64encode(b"short").decode(),
    "sha512-AAAA====",
])
def test_malformed_sri_is_rejected(value):

    with pytest.raises(MalformedIntegrity):
        parse_sri(value, "lockfile")


def test_hex_digest():

    expected = parse_hex_digest("sha1", hashlib.sha1(TARBALL).hexdigest(), "registry")

    assert expected.weak
    assert verify(TARBALL, expected).verified

    with pytest.raises(MalformedIntegrity):
        parse_hex_digest("sha256", "abc", "registry")


# ------------------------------------------------------------
# FETCH
# ------------------------------------------------------------

def test_fetch_with_correct_lockfile_integrity(service):

    result = service.fetch("demo", "1.0.0", expected_integrity=sri(TARBALL), source_url=URL)

    assert result.status == "ok"
    assert result.data == TARBALL
    assert result.integrity == sri_of(TARBALL)
    assert result.verification.verified
    assert result.verification.source == "lockfile"
    assert result.verification.weak is False
    assert result.finding is None


def test_wrong_digest_is_a_mismatch_with_finding(service):

    wrong = sri(b"something else")
    result = service.fetch("demo", "1.0.0", expected_integrity=wrong, source_url=URL)

    assert result.status == "integrity_mismatch"
    assert result.data is None

    finding = result.finding.to_dict()

    assert finding["engine"] == "integrity"
    assert finding["category"] == "lockfile_integrity_mismatch"
    assert finding["severity"] == "high"
    assert finding["package"] == "demo"
    assert finding["version"] == "1.0.0"

    data = finding["evidence"][0]["data"]

    assert data["algorithm"] == "sha512"
    assert data["expected_prefix"] == hashlib.sha512(b"something else").hexdigest()[:16]
    assert data["actual_prefix"] == hashlib.sha512(TARBALL).hexdigest()[:16]


def test_mismatching_tarball_is_not_cached(service):

    service.fetch("demo", "1.0.0", expected_integrity=sri(b"other"), source_url=URL)

    assert service.cache.find_artifact("sha512", hashlib.sha512(TARBALL).hexdigest()) is None


def test_registry_integrity_used_without_lockfile(service):

    result = service.fetch("demo", "1.0.0", history=packument_history(integrity=sri(TARBALL)))

    assert result.status == "ok"
    assert result.verification.source == "registry"


def test_registry_mismatch_finding_category(service):

    result = service.fetch("demo", "1.0.0", history=packument_history(integrity=sri(b"x")))

    assert result.status == "integrity_mismatch"
    assert result.finding.category == "registry_integrity_mismatch"


def test_sha1_shasum_fallback_is_flagged_weaker(service):

    history = packument_history(shasum=hashlib.sha1(TARBALL).hexdigest())
    result = service.fetch("demo", "1.0.0", history=history)

    assert result.status == "ok"
    assert result.verification.algorithm == "sha1"
    assert result.verification.weak is True


def test_no_integrity_anywhere_is_not_analyzed(service):

    result = service.fetch("demo", "1.0.0", history=packument_history())

    assert result.status == "integrity_unavailable"
    assert result.data is None


def test_malformed_lockfile_integrity(service):

    result = service.fetch("demo", "1.0.0", expected_integrity="sha512-???", source_url=URL)

    assert result.status == "integrity_malformed"


def test_second_fetch_comes_from_cache(service, registry):

    service.fetch("demo", "1.0.0", expected_integrity=sri(TARBALL), source_url=URL)
    calls = len(registry.calls)

    result = service.fetch("demo", "1.0.0", expected_integrity=sri(TARBALL), source_url=URL)

    assert result.status == "ok"
    assert result.from_cache is True
    assert result.data == TARBALL
    assert len(registry.calls) == calls


def test_scoped_package_url(service, registry):

    scoped_url = f"{REGISTRY}/@scope/demo/-/demo-1.0.0.tgz"
    registry.add(scoped_url, TARBALL)

    result = service.fetch("@scope/demo", "1.0.0", expected_integrity=sri(TARBALL), source_url=scoped_url)

    assert result.status == "ok"


# ------------------------------------------------------------
# SOURCE RULES
# ------------------------------------------------------------

@pytest.mark.parametrize("source", [
    "git+https://github.com/x/demo.git#abc",
    "git+ssh://git@github.com/x/demo.git",
    "file:../demo",
    "link:../demo",
    "http://registry.npmjs.org/demo/-/demo-1.0.0.tgz",
    "https://evil.example.com/demo/-/demo-1.0.0.tgz",
    "https://registry.npmjs.org.evil.com/demo/-/demo-1.0.0.tgz",
])
def test_non_registry_sources_are_unsupported_and_never_fetched(service, registry, source):

    result = service.fetch("demo", "1.0.0", expected_integrity=sri(TARBALL), source_url=source,
                           history=packument_history(integrity=sri(TARBALL)))

    assert result.status == "source_unsupported"
    assert registry.calls == []


@pytest.mark.parametrize("url", [
    f"{REGISTRY}/other/-/other-1.0.0.tgz",
    f"{REGISTRY}/demo/-/demo-2.0.0.tgz",
    f"{REGISTRY}/demo/-/demo-1.0.0.tgz?x=1",
    "https://user:pass@registry.npmjs.org/demo/-/demo-1.0.0.tgz",
    "https://registry.npmjs.org:8443/demo/-/demo-1.0.0.tgz",
])
def test_registry_path_must_match_name_and_version(service, url):

    assert service.is_registry_tarball_url(url, "demo", "1.0.0") is False


def test_registry_host_with_wrong_path_falls_back_to_packument(service):

    history = packument_history(integrity=sri(TARBALL))
    result = service.fetch("demo", "1.0.0", source_url=f"{REGISTRY}/demo/-/renamed.tgz", history=history)

    assert result.status == "ok"
    assert result.url == URL


def test_packument_tarball_outside_registry_is_unsupported(service, registry):

    history = packument_history(integrity=sri(TARBALL), tarball="https://cdn.example.com/demo.tgz")
    result = service.fetch("demo", "1.0.0", history=history)

    assert result.status == "source_unsupported"
    assert registry.calls == []


def test_invalid_name_is_never_fetched(service, registry):

    assert service.fetch("../etc", "1.0.0").status == "invalid_name"
    assert registry.calls == []


def test_oversized_tarball(registry, tmp_path):

    http = RegistryHttpClient({"registry.npmjs.org"}, session=session_for(registry), sleep=lambda s: None)
    cache = AcquisitionCache(tmp_path)
    small = TarballService(http, cache, REGISTRY, max_bytes=50)

    try:
        assert small.fetch("demo", "1.0.0", expected_integrity=sri(TARBALL), source_url=URL).status == "too_large"
    finally:
        cache.close()
