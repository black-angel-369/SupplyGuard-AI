"""
Property-based tests (Phase 10, Hypothesis) for the input validators and
the archive readers, plus a 500-case random tarball-structure fuzz.
All archives are synthetic and built in memory; nothing is extracted.
"""

import base64
import hashlib
import io
import random
import re
import tarfile

import pytest
from hypothesis import HealthCheck, assume, given, settings
from hypothesis import strategies as st
from packaging.utils import canonicalize_name
from packaging.version import InvalidVersion, Version

from ml_engines.common.ecosystem import Ecosystem, normalize_name
from ml_engines.package_acquisition.archive_reader import (
    ArchiveError,
    ArchiveLimits,
    SafeArchiveReader,
    SafeZipReader,
    unsafe_name_reason,
)
from ml_engines.package_acquisition.integrity import MalformedIntegrity, parse_sri, sri_of, verify
from ml_engines.package_acquisition.names import (
    InvalidPackageName,
    validate_npm_name,
    validate_pypi_name,
)
from ml_engines.package_acquisition.testing_archives import zip_bytes
from ml_engines.package_acquisition.version_selector import compare_semver, parse_semver, precedence_key
from ml_engines.python_deps.common import LockfileError
from ml_engines.python_deps.requirements_parser import parse_requirements

PROPERTY_SETTINGS = settings(max_examples=200, deadline=None, suppress_health_check=[HealthCheck.too_slow])

NPM_PART = st.from_regex(r"[a-z0-9][a-z0-9._~-]{0,30}", fullmatch=True)

PEP508_NAME = st.from_regex(r"[A-Za-z0-9]([A-Za-z0-9._-]{0,30}[A-Za-z0-9])?", fullmatch=True)

SEMVER = st.builds(
    lambda a, b, c, pre: f"{a}.{b}.{c}" + (f"-{pre}" if pre else ""),
    st.integers(0, 50), st.integers(0, 50), st.integers(0, 50),
    st.one_of(st.none(), st.from_regex(r"(alpha|beta|rc)(\.(0|[1-9][0-9]?))?", fullmatch=True)),
)


# --- npm names -------------------------------------------------------------------


@PROPERTY_SETTINGS
@given(st.text(max_size=300))
def test_validate_npm_name_accepts_only_safe_names(name):

    try:
        result = validate_npm_name(name)
    except InvalidPackageName:
        return

    assert result == name
    assert 0 < len(name) <= 214
    assert ".." not in name and "\\" not in name
    assert not any(ord(character) < 33 or ord(character) > 126 for character in name)
    assert name.count("/") == (1 if name.startswith("@") else 0)
    assert not name.startswith((".", "_"))


@PROPERTY_SETTINGS
@given(NPM_PART, st.one_of(st.none(), NPM_PART))
def test_valid_npm_names_round_trip(part, scope):

    assume(not part.startswith((".", "_")) and ".." not in part)
    name = f"@{scope}/{part}" if scope else part
    assume(scope is None or ".." not in scope)

    assert validate_npm_name(name) == name


# --- PyPI names (PEP 503 / PEP 508) -------------------------------------------------


@PROPERTY_SETTINGS
@given(PEP508_NAME)
def test_pep503_normalization_is_idempotent_and_matches_packaging(name):

    normalized = normalize_name(Ecosystem.PYPI, name)

    assert normalize_name(Ecosystem.PYPI, normalized) == normalized
    assert normalized == canonicalize_name(name)
    assert validate_pypi_name(name) == normalized


@PROPERTY_SETTINGS
@given(st.text(max_size=60))
def test_pep508_name_validation_rejects_everything_else(name):

    valid = re.fullmatch(r"[A-Za-z0-9]([A-Za-z0-9._-]*[A-Za-z0-9])?", name) is not None

    try:
        validate_pypi_name(name)
        accepted = True
    except InvalidPackageName:
        accepted = False

    assert accepted == valid


# --- SRI ----------------------------------------------------------------------------


@PROPERTY_SETTINGS
@given(st.binary(max_size=2048))
def test_sri_round_trip(data):

    expected = parse_sri(sri_of(data), "test")

    assert verify(data, expected).verified
    assert not verify(data + b"x", expected).verified


@PROPERTY_SETTINGS
@given(st.text(max_size=200))
def test_parse_sri_raises_only_malformed_integrity(value):

    try:
        parse_sri(value, "test")
    except MalformedIntegrity:
        pass


@PROPERTY_SETTINGS
@given(st.binary(min_size=1, max_size=100))
def test_parse_sri_prefers_the_strongest_algorithm(data):

    sha1 = "sha1-" + base64.b64encode(hashlib.sha1(data).digest()).decode()
    sha512 = "sha512-" + base64.b64encode(hashlib.sha512(data).digest()).decode()

    assert parse_sri(f"{sha1} {sha512}", "test").algorithm == "sha512"


# --- versions ------------------------------------------------------------------------


@PROPERTY_SETTINGS
@given(SEMVER, SEMVER, SEMVER)
def test_semver_comparison_is_a_total_order(a, b, c):

    assert parse_semver(a) and parse_semver(b)
    assert compare_semver(a, a) == 0
    assert compare_semver(a, b) == -compare_semver(b, a)

    if compare_semver(a, b) <= 0 and compare_semver(b, c) <= 0:
        assert compare_semver(a, c) <= 0


@PROPERTY_SETTINGS
@given(SEMVER)
def test_prerelease_sorts_before_its_release(version):

    release = version.split("-", 1)[0]

    if version != release:
        assert compare_semver(version, release) < 0


PEP440 = st.builds(
    lambda epoch, parts, suffix: (f"{epoch}!" if epoch else "") + ".".join(map(str, parts)) + suffix,
    st.integers(0, 2),
    st.lists(st.integers(0, 30), min_size=1, max_size=4),
    st.sampled_from(["", "a1", "b2", "rc1", ".post1", ".dev3", "+local.1"]),
)


@PROPERTY_SETTINGS
@given(st.lists(PEP440, min_size=1, max_size=8))
def test_pep440_ordering_follows_packaging(versions):

    key = precedence_key("pypi")

    assert sorted(versions, key=key) == sorted(versions, key=Version)


@PROPERTY_SETTINGS
@given(st.text(max_size=40))
def test_invalid_pep440_versions_have_no_key(value):

    try:
        Version(value)
        valid = True
    except InvalidVersion:
        valid = False

    assert (precedence_key("pypi")(value) is not None) == valid


# --- requirements.txt lines -----------------------------------------------------------


REQUIREMENT_LINE = st.one_of(
    st.builds(lambda n, v: f"{n}=={v}", PEP508_NAME, PEP440),
    st.builds(lambda n: f"{n}>=1.0", PEP508_NAME),
    st.sampled_from([
        "-r other.txt", "-c constraints.txt", "--index-url https://evil.example/simple",
        "--extra-index-url http://evil.example", "-e git+https://evil.example/x.git#egg=x",
        "pkg @ https://evil.example/pkg.whl", "git+https://evil.example/y.git", "# comment",
        "    # via requests", "", "--hash=sha256:" + "0" * 64,
    ]),
    st.text(alphabet=st.characters(blacklist_categories=("Cs",)), max_size=80),
)


@PROPERTY_SETTINGS
@given(st.lists(REQUIREMENT_LINE, max_size=30))
def test_requirements_parser_never_follows_options_and_only_pins_count(lines):

    content = "\n".join(lines).encode("utf-8")

    try:
        result = parse_requirements(content)
    except LockfileError:
        return

    for path, metadata in result["package_metadata"].items():
        assert metadata["version"], path

    # URLs / index options are recorded at most as unsupported sources,
    # never turned into resolved registry packages.
    for path, metadata in result["package_metadata"].items():
        assert "evil.example" not in str(metadata.get("resolved") or "")


# --- archive names ------------------------------------------------------------------------


@PROPERTY_SETTINGS
@given(st.text(max_size=120))
def test_archive_name_sanitizer_never_lets_a_path_escape(name):

    if unsafe_name_reason(name) is not None:
        return

    import posixpath

    normalized = posixpath.normpath(name)

    assert not normalized.startswith(("/", "../")) and normalized != ".."
    assert "\\" not in name and "\x00" not in name
    assert not re.match(r"^[A-Za-z]:", name)


@settings(max_examples=100, deadline=None, suppress_health_check=[HealthCheck.too_slow])
@given(st.lists(st.tuples(st.text(min_size=1, max_size=40), st.binary(max_size=64)), min_size=1, max_size=8))
def test_zip_reader_drops_unsafe_names_and_never_crashes(members):

    names = [name for name, _ in members]
    assume(len(set(names)) == len(names))

    try:
        data = zip_bytes(members)
    except (ValueError, UnicodeEncodeError):
        return

    try:
        snapshot = SafeZipReader().read(data)
    except ArchiveError:
        return

    for path in snapshot.files:
        assert unsafe_name_reason(path) is None


# --- random tarball-structure fuzz ----------------------------------------------------------


FUZZ_NAMES = [
    "package/index.js", "package/package.json", "package/../escape.js", "/abs.js", "package/a\\b.js",
    "C:/win.js", "package/./dot.js", "package/dir/", "package/" + "x" * 300, "package/nul\x00.js",
    "other/root.js", "package/lib/deep/" * 20 + "f.js", "package/\u202ertl.js", "",
]

FUZZ_TYPES = [tarfile.REGTYPE, tarfile.DIRTYPE, tarfile.SYMTYPE, tarfile.LNKTYPE, tarfile.FIFOTYPE,
              tarfile.CHRTYPE, tarfile.REGTYPE, tarfile.REGTYPE]


def random_tarball(rng):

    buffer = io.BytesIO()
    compression = rng.choice(["gz", "bz2", "xz"])

    with tarfile.open(fileobj=buffer, mode=f"w:{compression}", format=rng.choice([tarfile.PAX_FORMAT, tarfile.GNU_FORMAT])) as archive:

        for _ in range(rng.randint(0, 12)):

            name = rng.choice(FUZZ_NAMES)

            try:
                info = tarfile.TarInfo(name)
            except Exception:
                continue

            info.type = rng.choice(FUZZ_TYPES)
            payload = b""

            if info.type == tarfile.REGTYPE:
                size = rng.choice([0, 10, 1000, 5000])
                payload = (b"{}" if name.endswith("package.json") else bytes(rng.getrandbits(8) for _ in range(min(size, 200)))) * max(1, size // 200)

            elif info.type in (tarfile.SYMTYPE, tarfile.LNKTYPE):
                info.linkname = rng.choice(["../../etc/passwd", "index.js", "/abs", "package/index.js"])

            info.size = len(payload)

            try:
                archive.addfile(info, io.BytesIO(payload) if payload else None)
            except (ValueError, tarfile.TarError, UnicodeEncodeError):
                continue

    data = buffer.getvalue()

    # Corrupt a fraction of archives (truncation or flipped bytes).
    mutation = rng.random()

    if mutation < 0.15 and len(data) > 20:
        data = data[: rng.randint(10, len(data) - 1)]
    elif mutation < 0.3 and len(data) > 20:
        corrupted = bytearray(data)
        for _ in range(rng.randint(1, 8)):
            corrupted[rng.randrange(6, len(corrupted))] = rng.getrandbits(8)
        data = bytes(corrupted)

    return data, {"gz": "tgz", "bz2": "tar.bz2", "xz": "tar.xz"}[compression]


@pytest.mark.slow
def test_500_random_tarballs_never_crash_and_respect_limits():

    rng = random.Random(20261030)
    limits = ArchiveLimits(max_extracted_bytes=20_000, max_files=6)
    reader = SafeArchiveReader(limits)
    outcomes = {"read": 0, "rejected": 0}

    for _ in range(500):

        data, archive_format = random_tarball(rng)

        try:
            snapshot = reader.read(data, archive_format)
        except ArchiveError:
            outcomes["rejected"] += 1
            continue

        outcomes["read"] += 1

        assert snapshot.total_size <= limits.max_extracted_bytes
        assert snapshot.file_count <= limits.max_files

        for path in snapshot.files:
            assert unsafe_name_reason(path) is None
            assert not path.startswith(("/", "../"))

    # Both outcomes occur, so the fuzz exercises the reading and the rejection paths.
    assert outcomes["read"] > 50 and outcomes["rejected"] > 50, outcomes
