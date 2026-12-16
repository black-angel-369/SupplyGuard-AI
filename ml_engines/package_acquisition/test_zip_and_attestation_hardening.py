"""
Phase 10 security review: zip-specific threats (overlapping entries,
duplicate names) and PEP 740 attestation data as untrusted input.
Synthetic, in-memory data only.
"""

import io
import struct
import zipfile

import pytest

from ml_engines.package_acquisition.adapters.pypi_adapter import MAX_PROVENANCE_FIELD, trim_provenance
from ml_engines.package_acquisition.archive_reader import ArchiveError, ArchiveLimits, SafeZipReader

CENTRAL_SIGNATURE = b"PK\x01\x02"


def overlapping_zip():
    """
    Two central-directory entries whose local headers are the same
    bytes ("overlapping entries", the building block of non-recursive
    zip bombs).
    """

    buffer = io.BytesIO()

    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("a.py", b"x = 1\n" * 1000)
        archive.writestr("b.py", b"y = 2\n" * 1000)

    data = bytearray(buffer.getvalue())
    second = data.index(CENTRAL_SIGNATURE, data.index(CENTRAL_SIGNATURE) + 4)
    # Local header offset is at byte 42 of a central directory record.
    struct.pack_into("<I", data, second + 42, 0)
    return bytes(data)


def test_overlapping_zip_entries_are_rejected_or_bounded():

    limits = ArchiveLimits(max_extracted_bytes=50_000)

    try:
        snapshot = SafeZipReader(limits).read(overlapping_zip())
    except ArchiveError:
        return

    # If the reader accepts it, the limits still hold and the overlapping
    # entry is not read (CPython 3.12 zipfile flags "Overlapped entries";
    # the reader records it as an unreadable member).
    assert snapshot.total_size <= limits.max_extracted_bytes
    assert "b.py" not in snapshot.files
    assert any(anomaly.kind == "unreadable_member" for anomaly in snapshot.anomalies)


def test_duplicate_zip_names_are_recorded_once():

    buffer = io.BytesIO()

    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr("pkg/__init__.py", b"first\n")
        with pytest.warns(UserWarning):
            archive.writestr("pkg/__init__.py", b"second\n")

    try:
        snapshot = SafeZipReader().read(buffer.getvalue())
    except ArchiveError:
        return

    assert list(snapshot.files).count("pkg/__init__.py") == 1
    assert any(anomaly.kind == "duplicate_member" for anomaly in snapshot.anomalies) or len(snapshot.files) == 1


@pytest.mark.parametrize("document", [
    {},
    {"attestation_bundles": "not a list"},
    {"attestation_bundles": [None, 3, "x", [], {"publisher": "string"}]},
    {"attestation_bundles": [{"publisher": {"kind": 5, "repository": ["a"], "workflow": None}}]},
    {"publishers": [{"kind": {"nested": True}}]},
])
def test_malformed_attestation_data_never_raises(document):

    result = trim_provenance(document)

    assert isinstance(result["publishers"], list)
    assert all(isinstance(value, str) for entry in result["publishers"] for value in entry.values())


def test_attestation_strings_are_cleaned_and_bounded():

    hostile = {
        "attestation_bundles": [{
            "publisher": {
                "kind": "GitHub",
                "repository": "owner/repo\nFAKE LOG LINE‮",
                "workflow": "w" * 10_000,
                "environment": "admin@example.com",
                "unexpected": "ignored",
            },
            "attestations": [{"envelope": "x" * 1000}],
        }],
    }

    [publisher] = trim_provenance(hostile)["publishers"]

    assert set(publisher) == {"kind", "repository", "workflow", "environment"}
    assert "\n" not in publisher["repository"] and "‮" not in publisher["repository"]
    assert len(publisher["workflow"]) == MAX_PROVENANCE_FIELD
    assert "@example.com" not in publisher["environment"]


def test_provenance_is_fetched_for_a_bounded_deterministic_set_of_files():
    """
    Phase 10 performance fix: at most MAX_PROVENANCE_FILES provenance
    documents per version (sdist, pure wheels, then other wheels).
    """

    from types import SimpleNamespace

    from ml_engines.package_acquisition.adapters.pypi_adapter import MAX_PROVENANCE_FILES, provenance_candidates

    def artifact(filename, kind, url=True):
        return SimpleNamespace(filename=filename, kind=kind,
                               provenance_url=f"https://pypi.org/integrity/x/1/{filename}/provenance" if url else None)

    artifacts = [artifact(f"pkg-1.0-cp3{index}-cp3{index}-win_amd64.whl", "wheel") for index in range(90)]
    artifacts += [artifact("pkg-1.0-py3-none-any.whl", "wheel"), artifact("pkg-1.0.tar.gz", "sdist"),
                  artifact("pkg-1.0-nourl.whl", "wheel", url=False)]

    chosen = [item.filename for item in provenance_candidates(artifacts)]

    assert len(chosen) == MAX_PROVENANCE_FILES == 3
    assert chosen[:2] == ["pkg-1.0.tar.gz", "pkg-1.0-py3-none-any.whl"]
    assert chosen == [item.filename for item in provenance_candidates(list(reversed(artifacts)))]
