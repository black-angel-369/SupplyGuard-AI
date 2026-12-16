"""
The interface every ecosystem adapter implements. AcquisitionService
only talks to adapters through it, so a new registry is one new
adapter.
"""

from dataclasses import dataclass, field
from typing import Protocol, runtime_checkable

from ml_engines.package_acquisition.archive_reader import ArchiveLimits
from ml_engines.package_acquisition.models import (
    ArtifactInfo,
    PackageHistory,
    Unavailable,
)
from ml_engines.package_acquisition.tarballs import ArtifactResult


@dataclass(frozen=True)
class LockEvidence:
    """
    What the lockfile recorded for the installed version: the npm
    resolved URL and SRI integrity, or PyPI sha256 hashes
    ("sha256:<hex>").
    """

    resolved_url: str | None = None
    integrity: str | None = None
    hashes: tuple = field(default_factory=tuple)


@dataclass(frozen=True)
class ReaderPlan:
    """
    How to read one artifact: reader class name, archive format and
    reader options.
    """

    reader: str            # "tar" | "zip"
    archive_format: str
    manifest: str | None = None
    strip_root: bool = True
    expected_root: str | None = None


@runtime_checkable
class EcosystemAdapter(Protocol):

    ecosystem: str

    def validate_name(self, name: str) -> str:
        """
        The canonical name, or InvalidPackageName.
        """

    def get_history(self, name: str, focus_versions=()) -> PackageHistory | Unavailable:
        """
        Registry history. focus_versions get the detailed per-version
        data where that costs extra requests.
        """

    def enrich(self, history: PackageHistory, versions, include_recent: bool = False) -> None:
        """
        Fetch detail for more versions (e.g. a baseline chosen after
        get_history); include_recent also covers the most recent
        versions. A no-op where get_history is already complete.
        """

    def get_downloads(self, name: str) -> int | None:
        """
        Weekly downloads, or None if unknown.
        """

    def list_artifacts(
        self,
        name: str,
        version: str,
        history: PackageHistory | None,
        lock: LockEvidence | None = None,
    ) -> list[ArtifactInfo] | Unavailable:
        """
        The artifacts to analyze for name@version, each with a
        selection_reason. kind "unsupported" entries are recorded and
        skipped.
        """

    def fetch_artifact(
        self,
        name: str,
        version: str,
        artifact: ArtifactInfo,
        history: PackageHistory | None,
        lock: LockEvidence | None = None,
    ) -> ArtifactResult:
        """
        Download (or load from cache) and verify one artifact.
        """

    def artifact_reader_for(self, filename: str, name: str, version: str) -> ReaderPlan | None:
        """
        How to read the artifact, or None for unsupported types.
        """


def default_limits(settings) -> ArchiveLimits:

    return ArchiveLimits(
        max_extracted_bytes=settings.max_extracted_bytes,
        max_files=settings.max_archive_files,
    )
