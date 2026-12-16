"""
npm adapter: a thin wrapper over PackumentService, DownloadsService
and TarballService (their behavior is unchanged).
"""

from ml_engines.package_acquisition.adapters.base import LockEvidence, ReaderPlan
from ml_engines.package_acquisition.downloads import DownloadsService
from ml_engines.package_acquisition.models import ArtifactInfo, PackageHistory, Unavailable
from ml_engines.package_acquisition.names import (
    InvalidPackageName,
    tarball_basename,
    validate_npm_name,
)
from ml_engines.package_acquisition.packuments import PackumentService
from ml_engines.package_acquisition.tarballs import ArtifactResult, TarballService


class NpmAdapter:

    ecosystem = "npm"

    def __init__(self, http, cache, settings, stats=None, downloads=None):

        self.packuments = PackumentService(
            http,
            cache,
            settings.registry_url,
            settings.max_packument_bytes,
            settings.packument_ttl_hours,
            stats=stats,
        )
        self.tarballs = TarballService(
            http,
            cache,
            settings.registry_url,
            settings.max_tarball_bytes,
            stats=stats,
        )
        self.downloads = downloads or DownloadsService(http, cache, stats=stats)

    def validate_name(self, name: str) -> str:
        return validate_npm_name(name, legacy=True)

    def get_history(self, name: str, focus_versions=()) -> PackageHistory | Unavailable:
        return self.packuments.get_packument(name)

    def enrich(self, history: PackageHistory, versions, include_recent: bool = False) -> None:
        # The full packument already holds every version.
        return None

    def get_downloads(self, name: str) -> int | None:
        return self.downloads.get_weekly_downloads(name, "npm")

    def list_artifacts(self, name, version, history, lock=None):

        try:
            filename = f"{tarball_basename(name)}-{version}.tgz"
        except InvalidPackageName:
            return Unavailable("invalid_name")

        record = history.versions.get(version) if isinstance(history, PackageHistory) else None
        url = (lock.resolved_url if lock else None) or (record.tarball_url if record else None)

        if record is None and not (lock and lock.resolved_url):
            return Unavailable("not_found", "the version is not in the registry and the lockfile has no resolved URL")

        return [
            ArtifactInfo(
                filename=filename,
                url=url or "",
                kind="tarball",
                integrity=record.integrity if record else None,
                shasum=record.shasum if record else None,
                selection_reason="npm publishes one tarball per version",
            )
        ]

    def fetch_artifact(self, name, version, artifact, history, lock: LockEvidence | None = None) -> ArtifactResult:

        result = self.tarballs.fetch(
            name,
            version,
            expected_integrity=lock.integrity if lock else None,
            source_url=lock.resolved_url if lock else None,
            history=history if isinstance(history, PackageHistory) else None,
        )
        result.reason = artifact.selection_reason

        return result

    def artifact_reader_for(self, filename: str, name: str, version: str) -> ReaderPlan | None:

        if not filename.endswith(".tgz"):
            return None

        return ReaderPlan("tar", "tgz", manifest="package.json", strip_root=True)
