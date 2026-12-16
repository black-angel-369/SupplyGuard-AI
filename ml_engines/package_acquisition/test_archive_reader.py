import hashlib
import json
import tarfile
import zipfile

import pytest

from ml_engines.package_acquisition.archive_reader import (
    ArchiveFormatError,
    ArchiveLimitExceeded,
    ArchiveLimits,
    SafeArchiveReader,
    SafeZipReader,
    archive_format_for,
    classify,
)
from ml_engines.package_acquisition.testing_archives import (
    compressible_tar_gz,
    device,
    fifo,
    hardlink,
    npm_package,
    plain_gzip,
    symlink,
    tar_bytes,
    zip_bytes,
)


@pytest.fixture(autouse=True)
def no_disk_extraction(monkeypatch):
    """
    Every test fails if any code path tries to extract to disk.
    """

    def refuse(*args, **kwargs):
        raise AssertionError("archive members must never be written to disk")

    for method in ("extract", "extractall", "_extract_member"):
        monkeypatch.setattr(tarfile.TarFile, method, refuse)

    monkeypatch.setattr(zipfile.ZipFile, "extract", refuse)
    monkeypatch.setattr(zipfile.ZipFile, "extractall", refuse)


def kinds(snapshot):
    return {anomaly.kind for anomaly in snapshot.anomalies}


# ------------------------------------------------------------
# NORMAL PACKAGES
# ------------------------------------------------------------

def test_normal_package_root_is_stripped():

    data = npm_package({"index.js": b"module.exports = 1;\n", "lib/util.ts": b"export {}\n"})
    snapshot = SafeArchiveReader().read(data)

    assert snapshot.root == "package"
    assert set(snapshot.files) == {"package.json", "index.js", "lib/util.ts"}
    assert snapshot.files["index.js"].kind == "js"
    assert snapshot.files["lib/util.ts"].kind == "ts"
    assert snapshot.text_contents["index.js"] == "module.exports = 1;\n"
    assert snapshot.package_json == {"name": "demo", "version": "1.0.0"}
    assert snapshot.file_count == 3
    assert snapshot.anomalies == []


def test_non_package_root_directory_is_detected():

    snapshot = SafeArchiveReader().read(npm_package({"index.js": b"x"}, root="node-demo"))

    assert snapshot.root == "node-demo"
    assert "index.js" in snapshot.files
    assert snapshot.package_json is not None


def test_files_without_a_single_root_are_flagged():

    data = tar_bytes([("package/package.json", b"{}"), ("other/x.js", b"1")])
    snapshot = SafeArchiveReader().read(data)

    assert snapshot.root is None
    assert "no_single_root" in kinds(snapshot)
    assert "package/package.json" in snapshot.files


def test_sha256_and_sizes():

    snapshot = SafeArchiveReader().read(npm_package({"a.txt": b"hello"}))

    entry = snapshot.files["a.txt"]

    assert entry.size == 5
    assert entry.sha256 == "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
    assert snapshot.total_size == sum(item.size for item in snapshot.files.values())


def test_bzip2_tar():

    data = tar_bytes([("demo-1.0/setup.py", b"print('x')\n")], compression="bz2")
    snapshot = SafeArchiveReader().read(data, archive_format="tar.bz2", manifest=None,
                                        expected_root="demo-1.0")

    assert snapshot.files["setup.py"].kind == "py"
    assert "unexpected_root_name" not in kinds(snapshot)


def test_xz_tar():
    """
    Phase 9: .tar.xz release tarballs (e.g. XZ Utils) read in memory.
    """

    configure = b"AC_INIT([XZ Utils], [5.4.6])\n"
    data = tar_bytes([("xz-5.4.6/configure.ac", configure), ("xz-5.4.6/m4/x.m4", b"dnl m4\n")], compression="xz")
    snapshot = SafeArchiveReader().read(data, archive_format="tar.xz", manifest=None, expected_root="xz-5.4.6")

    assert set(snapshot.files) == {"configure.ac", "m4/x.m4"}
    assert snapshot.files["configure.ac"].sha256 == hashlib.sha256(configure).hexdigest()


def test_xz_rejects_wrong_magic_and_truncation():

    data = tar_bytes([("a/b.txt", b"x" * 10)], compression="xz")

    with pytest.raises(ArchiveFormatError):
        SafeArchiveReader().read(tar_bytes([("a/b.txt", b"x")], compression="gz"), archive_format="tar.xz")

    with pytest.raises(ArchiveFormatError):
        SafeArchiveReader().read(data[: len(data) // 2], archive_format="tar.xz")


def test_xz_bomb_is_stopped_by_the_same_limits():

    data = tar_bytes([("bomb/zeros.bin", b"\0" * (4 * 1024 * 1024))], compression="xz")

    with pytest.raises(ArchiveLimitExceeded):
        SafeArchiveReader(ArchiveLimits(max_extracted_bytes=1024 * 1024)).read(data, archive_format="tar.xz", manifest=None)


# ------------------------------------------------------------
# TRAVERSAL AND SPECIAL MEMBERS
# ------------------------------------------------------------

@pytest.mark.parametrize("name, reason", [
    ("../evil", "parent directory segment"),
    ("package/../../evil", "parent directory segment"),
    ("/abs/path", "absolute path"),
    ("C:\\x", "backslash in name"),
    ("C:x", "drive letter"),
    ("package/a\\b.js", "backslash in name"),
])
def test_unsafe_names_are_skipped_and_recorded(name, reason):

    data = tar_bytes([("package/package.json", b"{}"), (name, b"evil")])
    snapshot = SafeArchiveReader().read(data)

    unsafe = [anomaly for anomaly in snapshot.anomalies if anomaly.kind == "unsafe_path"]

    assert [anomaly.detail for anomaly in unsafe] == [reason]
    assert all("evil" != text for text in snapshot.text_contents.values())
    assert set(snapshot.files) == {"package.json"}


def test_nul_byte_in_name_is_rejected():

    # tarfile cuts names at NUL in USTAR; a PAX header can carry one.
    def customize(info):
        info.pax_headers = {"path": "package/evil\x00.js"}
        info.size = 0

    data = tar_bytes([("package/package.json", b"{}"), ("placeholder", customize)])
    snapshot = SafeArchiveReader().read(data)

    assert set(snapshot.files) == {"package.json"}
    assert [(a.kind, a.detail, a.path) for a in snapshot.anomalies] == [
        ("unsafe_path", "NUL byte in name", "package/evil\\x00.js"),
    ]


@pytest.mark.parametrize("customizer, kind", [
    (symlink("/etc/passwd"), "symlink"),
    (hardlink("package/package.json"), "hardlink"),
    (fifo, "fifo"),
    (device, "device"),
])
def test_links_and_special_files_are_skipped(customizer, kind):

    data = tar_bytes([("package/package.json", b"{}"), ("package/link", customizer)])
    snapshot = SafeArchiveReader().read(data)

    assert kind in kinds(snapshot)
    assert "link" not in snapshot.files


# ------------------------------------------------------------
# LIMITS
# ------------------------------------------------------------

def test_member_count_limit():

    members = [(f"package/f{index}.js", b"") for index in range(10_001)]
    data = tar_bytes(members)

    # Empty members compress so well that the ratio limit would trip
    # first; raise it to test the count limit on its own.
    limits = ArchiveLimits(max_files=10_000, max_ratio=1_000_000)

    with pytest.raises(ArchiveLimitExceeded, match="more than 10000 members"):
        SafeArchiveReader(limits).read(data, manifest=None)


def test_many_empty_members_trip_the_ratio_limit_with_defaults():

    data = tar_bytes([(f"package/f{index}.js", b"") for index in range(10_001)])

    with pytest.raises(ArchiveLimitExceeded):
        SafeArchiveReader(ArchiveLimits(max_files=10_000)).read(data, manifest=None)


@pytest.mark.slow
def test_highly_compressible_200mb_stream_hits_ratio_limit():

    data = compressible_tar_gz(200 * 1024 * 1024)

    # Under 1 MB compressed: a pure ratio bomb.
    assert len(data) < 1024 * 1024

    with pytest.raises(ArchiveLimitExceeded):
        SafeArchiveReader(ArchiveLimits(max_extracted_bytes=500 * 1024 * 1024)).read(data)


def test_total_extracted_size_limit():

    data = npm_package({"big.bin": bytes(3 * 1024 * 1024)})

    with pytest.raises(ArchiveLimitExceeded, match="expands past"):
        SafeArchiveReader(ArchiveLimits(max_extracted_bytes=2 * 1024 * 1024, max_ratio=10_000)).read(data)


def test_small_archive_with_tar_padding_is_not_a_ratio_bomb():

    # A tiny file pads to a 10 KB tar record that compresses to ~100 bytes.
    snapshot = SafeArchiveReader().read(npm_package({"a.js": b"1"}))

    assert "a.js" in snapshot.files


def test_not_gzip_is_a_format_error():

    with pytest.raises(ArchiveFormatError):
        SafeArchiveReader().read(b"PK\x03\x04 not a tarball")


def test_truncated_gzip_is_a_format_error():

    data = npm_package({"a.js": b"x" * 5000})

    with pytest.raises(ArchiveFormatError):
        SafeArchiveReader().read(data[: len(data) // 2])


def test_gzip_of_garbage_is_a_format_error():

    with pytest.raises(ArchiveFormatError):
        SafeArchiveReader().read(plain_gzip(b"this is not a tar archive" * 100))


# ------------------------------------------------------------
# CONTENT KINDS
# ------------------------------------------------------------

def test_elf_binary_is_detected_by_content():

    snapshot = SafeArchiveReader().read(
        npm_package({"lib/helper.js": b"\x7fELF\x02\x01\x01" + bytes(100)})
    )

    assert snapshot.files["lib/helper.js"].kind == "binary"
    assert "lib/helper.js" not in snapshot.text_contents


@pytest.mark.parametrize("path, head, kind", [
    ("x.mjs", b"export default 1", "js"),
    ("types.d.ts", b"declare const x: number;", "ts"),
    ("run.sh", b"#!/bin/sh\necho hi", "shell"),
    ("bin/cli", b"#!/usr/bin/env node\n", "js"),
    ("bin/tool", b"#!/bin/bash\n", "shell"),
    ("setup.py", b"from setuptools import setup", "py"),
    ("pkg.pth", b"import os", "pth"),
    ("pyproject.toml", b"[project]", "toml"),
    ("setup.cfg", b"[metadata]", "cfg"),
    ("mod.pyc", b"\x55\x0d\x0d\x0a" + bytes(4), "binary"),
    ("native.so", b"\x7fELF", "binary"),
    ("win.pyd", b"MZ\x90\x00", "binary"),
    ("README.md", b"# hi", "other"),
    ("data.json", b"{}", "json"),
])
def test_kind_classification(path, head, kind):

    assert classify(path, head) == kind


def test_malformed_package_json_is_an_anomaly():

    data = tar_bytes([("package/package.json", b"{not json"), ("package/index.js", b"1")])
    snapshot = SafeArchiveReader().read(data)

    assert snapshot.package_json is None
    assert "malformed_manifest" in kinds(snapshot)


def test_non_object_package_json_is_an_anomaly():

    data = tar_bytes([("package/package.json", b"[1, 2]")])
    snapshot = SafeArchiveReader().read(data)

    assert snapshot.package_json is None
    assert "malformed_manifest" in kinds(snapshot)


def test_package_json_emails_are_removed():

    manifest = {"name": "demo", "author": {"name": "A", "email": "a@example.com"},
                "description": "contact b@example.org"}
    snapshot = SafeArchiveReader().read(npm_package({}, manifest=manifest))

    assert "email" not in snapshot.package_json["author"]
    assert "@example" not in json.dumps(snapshot.package_json)


def test_non_utf8_text_is_decoded_with_replacement():

    snapshot = SafeArchiveReader().read(npm_package({"latin.js": "var s = 'caf\xe9';".encode("latin-1")}))

    assert snapshot.text_contents["latin.js"] == "var s = 'caf\ufffd';"
    assert "non_utf8_text" in kinds(snapshot)


def test_large_text_file_is_hashed_but_not_kept():

    big = b"a" * (2 * 1024 * 1024 + 1)
    snapshot = SafeArchiveReader(ArchiveLimits(max_ratio=100_000)).read(npm_package({"big.js": big}))

    assert snapshot.files["big.js"].size == len(big)
    assert "big.js" not in snapshot.text_contents


def test_duplicate_member_is_recorded():

    data = tar_bytes([("package/a.js", b"1"), ("package/a.js", b"2")])
    snapshot = SafeArchiveReader().read(data, manifest=None)

    assert snapshot.text_contents["a.js"] == "2"
    assert "duplicate_member" in kinds(snapshot)


def test_errors_do_not_contain_file_contents():

    data = npm_package({"secret.js": b"SECRET-CONTENT-123" * 1000})

    with pytest.raises(ArchiveLimitExceeded) as exc_info:
        SafeArchiveReader(ArchiveLimits(max_extracted_bytes=100, max_ratio=10_000)).read(data)

    assert "SECRET" not in str(exc_info.value)


# ------------------------------------------------------------
# ZIP (.whl / .zip sdist)
# ------------------------------------------------------------

def test_wheel_is_read_without_root_stripping():

    data = zip_bytes([
        ("demo/__init__.py", b"VALUE = 1\n"),
        ("demo-1.0.dist-info/METADATA", b"Name: demo\n"),
        ("demo/", b""),
    ])
    snapshot = SafeZipReader().read(data, archive_format="whl")

    assert snapshot.root is None
    assert set(snapshot.files) == {"demo/__init__.py", "demo-1.0.dist-info/METADATA"}
    assert snapshot.files["demo/__init__.py"].kind == "py"


def test_zip_sdist_root_is_detected():

    data = zip_bytes([("Demo_Pkg-2.0/setup.py", b"x=1"), ("Demo_Pkg-2.0/PKG-INFO", b"Name: Demo_Pkg")])
    snapshot = SafeZipReader().read(data, archive_format="zip", strip_root=True, expected_root="demo-pkg-2.0")

    assert snapshot.root == "Demo_Pkg-2.0"
    assert "setup.py" in snapshot.files
    assert "unexpected_root_name" not in kinds(snapshot)


def test_sdist_with_non_standard_root_is_flagged():

    data = tar_bytes([("weird-folder/setup.py", b"x=1")])
    snapshot = SafeArchiveReader().read(data, archive_format="tar.gz", manifest=None, expected_root="demo-1.0")

    assert snapshot.root == "weird-folder"
    assert "setup.py" in snapshot.files
    assert "unexpected_root_name" in kinds(snapshot)


@pytest.mark.parametrize("name", ["../evil.py", "/abs.py", "C:/x.py", "a\\b.py", "pkg/../../x.py"])
def test_zip_traversal_names_are_rejected(name):

    data = zip_bytes([("demo/__init__.py", b""), (name, b"evil")])
    snapshot = SafeZipReader().read(data)

    assert "unsafe_path" in kinds(snapshot)
    assert set(snapshot.files) == {"demo/__init__.py"}


def test_zip_symlink_is_detected_and_skipped():

    data = zip_bytes([("demo/__init__.py", b""), ("demo/link", b"/etc/passwd")], symlinks=("demo/link",))
    snapshot = SafeZipReader().read(data)

    assert "symlink" in kinds(snapshot)
    assert "demo/link" not in snapshot.files


def test_zip_bomb_by_declared_size():

    data = zip_bytes([("demo/zeros.bin", bytes(20 * 1024 * 1024))])

    with pytest.raises(ArchiveLimitExceeded, match="ratio"):
        SafeZipReader().read(data)


def test_zip_member_count_limit():

    data = zip_bytes([(f"demo/f{index}.py", b"") for index in range(30)])

    with pytest.raises(ArchiveLimitExceeded, match="more than 20 members"):
        SafeZipReader(ArchiveLimits(max_files=20)).read(data)


def test_zip_lying_header_is_caught_while_reading():

    data = bytearray(zip_bytes([("demo/a.py", b"x" * 5000)], compression=zipfile.ZIP_STORED))

    # Shrink the declared uncompressed size in the central directory.
    central = data.rfind(b"PK\x01\x02")
    data[central + 24: central + 28] = (10).to_bytes(4, "little")

    snapshot_or_error = None

    try:
        snapshot_or_error = SafeZipReader().read(bytes(data))
    except (ArchiveLimitExceeded, ArchiveFormatError) as exc:
        snapshot_or_error = exc

    # Either refused outright or recorded as unreadable; never more
    # than the declared 10 bytes are accepted.
    if hasattr(snapshot_or_error, "files"):
        entry = snapshot_or_error.files.get("demo/a.py")
        assert entry is None or entry.size <= 10


def test_not_a_zip():

    with pytest.raises(ArchiveFormatError):
        SafeZipReader().read(b"not a zip")


@pytest.mark.parametrize("filename, expected", [
    ("lodash-4.17.21.tgz", "tgz"),
    ("requests-2.32.3.tar.gz", "tar.gz"),
    ("old-1.0.tar.bz2", "tar.bz2"),
    ("pkg-1.0-py3-none-any.whl", "whl"),
    ("pkg-1.0.zip", "zip"),
    ("pkg-1.0-py2.7.egg", None),
    ("pkg-1.0.win32.exe", None),
    ("pkg-1.0.msi", None),
])
def test_archive_format_for(filename, expected):

    assert archive_format_for(filename) == expected
