"""
EXPERIMENTAL (Phase 9, evaluation only; not part of the scan pipeline).

Release-vs-repository comparison: what a published release artifact
(autotools tarball, PyPI sdist or wheel) contains that the repository
snapshot of the same tag does not, or contains with different bytes.
For the XZ Utils backdoor (CVE-2024-3094) and the ultralytics PyPI
compromise (PYSEC-2024-154) this divergence is the central signal: the
malicious code was in the release artifacts, not in the repository.

Archives are read in memory with the Phase 2 SafeArchiveReader /
SafeZipReader (all limits apply; .tar.xz supported). Nothing is
extracted, executed, built or imported.
"""

import io
import math
import posixpath
import tarfile
import zipfile

from ml_engines.package_acquisition.archive_reader import (
    READ_CHUNK,
    XZ_MAGIC,
    ArchiveFormatError,
    ArchiveLimitExceeded,
    ArchiveLimits,
    BoundedStream,
    SafeArchiveReader,
    SafeZipReader,
    bz2_chunks,
    gzip_chunks,
    unsafe_name_reason,
    xz_chunks,
)


LABEL = "experimental adapter, retrospective"

# Release-only paths that are normal for generated release artifacts and
# are not reported unless highlighted (wheel / sdist metadata).
METADATA_PATTERNS = (".dist-info/", ".egg-info/", "PKG-INFO")


def archive_format(data: bytes, filename: str = "") -> str:

    lower = filename.lower()

    if data.startswith(b"PK"):
        return "whl" if lower.endswith(".whl") else "zip"

    if data.startswith(XZ_MAGIC):
        return "tar.xz"

    if data.startswith(b"BZh"):
        return "tar.bz2"

    if data.startswith(b"\x1f\x8b"):
        return "tar.gz"

    raise ArchiveFormatError("unsupported archive format")


def read_archive(data: bytes, filename: str = "", limits: ArchiveLimits | None = None):
    """
    ArchiveSnapshot (single top-level directory stripped; wheels kept as is).
    """

    limits = limits or ArchiveLimits()
    fmt = archive_format(data, filename)

    if fmt in ("whl", "zip"):
        return SafeZipReader(limits).read(data, archive_format=fmt, strip_root=fmt == "zip")

    return SafeArchiveReader(limits).read(data, archive_format=fmt, manifest=None, strip_root=True)


def shannon_entropy(data: bytes) -> float:
    """
    Bits per byte (0-8).
    """

    if not data:
        return 0.0

    counts = [0] * 256

    for byte in data:
        counts[byte] += 1

    total = len(data)

    return -sum((count / total) * math.log2(count / total) for count in counts if count)


def file_entropies(data: bytes, filename: str = "", limits: ArchiveLimits | None = None, only=None) -> dict:
    """
    {path (top-level directory stripped): entropy} of regular files,
    read with the same bounded decompression and limits as
    SafeArchiveReader. `only(path) -> bool` restricts which files are read.
    """

    limits = limits or ArchiveLimits()
    fmt = archive_format(data, filename)
    raw = {}

    if fmt in ("whl", "zip"):
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            infos = archive.infolist()

            if len(infos) > limits.max_files:
                raise ArchiveLimitExceeded(f"archive has more than {limits.max_files} members")

            total = 0

            for info in infos:
                if info.is_dir() or unsafe_name_reason(info.filename) is not None:
                    continue

                total += info.file_size

                if total > limits.max_extracted_bytes:
                    raise ArchiveLimitExceeded(f"archive expands past {limits.max_extracted_bytes} bytes")

                if only is None or only(info.filename):
                    raw[info.filename] = shannon_entropy(archive.read(info))
    else:
        chunks = {"tar.xz": xz_chunks, "tar.bz2": bz2_chunks, "tar.gz": gzip_chunks}[fmt](data)
        stream = BoundedStream(chunks, len(data), limits)
        members = 0

        try:
            with tarfile.open(fileobj=io.BufferedReader(stream, READ_CHUNK), mode="r|") as archive:
                for member in archive:
                    members += 1

                    if members > limits.max_files:
                        raise ArchiveLimitExceeded(f"archive has more than {limits.max_files} members")

                    if not member.isreg() or unsafe_name_reason(member.name) is not None:
                        continue

                    if only is not None and not only(posixpath.normpath(member.name)):
                        continue

                    handle = archive.extractfile(member)
                    raw[posixpath.normpath(member.name)] = shannon_entropy(handle.read(limits.max_extracted_bytes))
        except tarfile.TarError:
            raise ArchiveFormatError("not a valid tar archive") from None

    roots = {path.split("/", 1)[0] for path in raw}

    if fmt != "whl" and len(roots) == 1 and all("/" in path for path in raw):
        return {path.split("/", 1)[1]: value for path, value in raw.items()}

    return raw


def is_metadata(path: str) -> bool:
    return any(pattern in path for pattern in METADATA_PATTERNS)


def compare(release, repository, highlight=None, include=None):
    """
    {"release_only": [paths], "differing": [paths], "repository_only":
    [paths], "highlighted": [paths]} between two ArchiveSnapshots.
    include(path) limits the compared release paths; highlight(path)
    marks the paths that matter most (m4 / build scripts / package code).
    """

    include = include or (lambda path: not is_metadata(path))
    highlight = highlight or (lambda path: False)
    release_paths = {path for path in release.files if include(path)}
    repo_paths = set(repository.files)

    release_only = sorted(release_paths - repo_paths)
    differing = sorted(
        path for path in release_paths & repo_paths
        if release.files[path].sha256 != repository.files[path].sha256
    )

    return {
        "release_only": release_only,
        "differing": differing,
        "repository_only": sorted(path for path in repo_paths - release_paths if include(path))[:200],
        "highlighted": sorted(path for path in release_only + differing if highlight(path)),
    }


def divergence_findings(package, version, comparison, highlight_only=True, reason=""):
    """
    Adapter findings for the highlighted (or all) divergent paths.
    """

    findings = []
    paths = comparison["highlighted"] if highlight_only else comparison["release_only"] + comparison["differing"]

    for path in paths:
        category = "release_only_file" if path in comparison["release_only"] else "release_differs_from_repo"
        findings.append({
            "engine": "release_adapter",
            "category": category,
            "package": package,
            "version": version,
            "file": path,
            "line": None,
            "rule_id": category,
            "title": (
                f"{path} is in the release artifact but not in the repository snapshot"
                if category == "release_only_file"
                else f"{path} differs between the release artifact and the repository snapshot"
            ) + (f" ({reason})" if reason else ""),
            "snippet": None,
        })

    return findings


def python_package_paths(path: str) -> bool:
    """
    Paths compared for PyPI wheels / sdists: Python source outside
    packaging metadata.
    """

    return path.endswith(".py") and not is_metadata(path)


def compare_python_release(package, version, release_files, repository_snapshot):
    """
    PyPI (ultralytics-style) comparison: every .py file of each release
    artifact (wheel, sdist) against the repository snapshot of the tag.
    release_files: [(filename, ArchiveSnapshot)].
    """

    findings, summaries = [], []

    for filename, snapshot in release_files:
        comparison = compare(snapshot, repository_snapshot, highlight=python_package_paths, include=python_package_paths)
        summaries.append({
            "artifact": filename,
            "release_only": len(comparison["release_only"]),
            "differing": len(comparison["differing"]),
            "highlighted": comparison["highlighted"][:50],
        })
        findings.extend(divergence_findings(package, version, comparison, reason=filename))

    return {"label": LABEL, "comparisons": summaries, "findings": findings}
