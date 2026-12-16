"""
npm tarball acquisition.

fetch():
  1. Decide the URL. The lockfile "resolved" URL is used only if it is
     https on the allowlisted registry host and its path is
     /<name>/-/<basename>-<version>.tgz; otherwise the packument's
     dist.tarball under the same rule. git+, file:, link:, http: and
     other hosts are SourceUnsupported and never fetched.
  2. Look the artifact up in the cache by its expected digest.
  3. Download with the MAX_TARBALL_BYTES limit.
  4. Verify integrity (lockfile SRI first, else registry SRI, else the
     legacy sha1 shasum, marked weak). A mismatch returns
     integrity_mismatch with a Finding; that tarball is not analyzed.
  5. Store it in the cache.
"""

import logging
from dataclasses import dataclass, field
from urllib.parse import unquote, urlsplit

from ml_engines.package_acquisition.http_client import Ok
from ml_engines.package_acquisition.integrity import (
    MalformedIntegrity,
    integrity_finding,
    parse_hex_digest,
    parse_sri,
    sri_of,
    verify,
)
from ml_engines.package_acquisition.models import PackageHistory
from ml_engines.package_acquisition.names import (
    InvalidPackageName,
    tarball_basename,
    validate_npm_name,
)


logger = logging.getLogger("supplyguard.acquisition.npm")


@dataclass
class ArtifactResult:
    """
    Outcome of fetching one artifact (npm tarball or PyPI file).

    status: ok | source_unsupported | integrity_mismatch |
    integrity_unavailable | integrity_malformed | invalid_name |
    not_found | offline | too_large | download_failed | unsupported_type
    data is held in memory only and never serialized.
    """

    status: str
    filename: str | None = None
    url: str | None = None
    data: bytes | None = field(default=None, repr=False)
    integrity: str | None = None
    verification: object = None
    from_cache: bool = False
    finding: object = None
    detail: str | None = None
    kind: str | None = None
    reason: str | None = None

    @property
    def ok(self) -> bool:
        return self.status == "ok"

    def to_dict(self) -> dict:

        return {
            "status": self.status,
            "filename": self.filename,
            "kind": self.kind,
            "reason": self.reason,
            "url": self.url,
            "integrity": self.integrity,
            "verification": self.verification.to_dict() if self.verification else None,
            "from_cache": self.from_cache,
            "size": len(self.data) if self.data is not None else None,
            "detail": self.detail,
        }


FAILURE_STATUS = {
    "not_found": "not_found",
    "gone": "not_found",
    "offline": "offline",
    "too_large": "too_large",
    "blocked": "source_unsupported",
}


class TarballService:

    def __init__(self, http, cache, registry_url: str, max_bytes: int, stats=None):

        self.http = http
        self.cache = cache
        parts = urlsplit(registry_url.rstrip("/"))
        self.registry_host = (parts.hostname or "").lower()
        self.base_path = parts.path.rstrip("/")
        self.max_bytes = max_bytes
        self.stats = stats

    def is_registry_tarball_url(self, url, name: str, version: str) -> bool:
        """
        True if url is https on the registry host with the path
        <base>/<name>/-/<basename>-<version>.tgz.
        """

        if not isinstance(url, str):
            return False

        try:
            parts = urlsplit(url)
            port = parts.port
        except ValueError:
            return False

        if (
            parts.scheme != "https"
            or (parts.hostname or "").lower() != self.registry_host
            or parts.username
            or parts.password
            or port not in (None, 443)
            or parts.query
            or parts.fragment
        ):
            return False

        expected = f"{self.base_path}/{name}/-/{tarball_basename(name)}-{version}.tgz"

        # Scoped names may appear as @scope%2fname.
        return unquote(parts.path) == expected

    def resolve_url(self, name: str, version: str, source_url=None, history=None):
        """
        (url, None) or (None, ArtifactResult describing why not).
        """

        if source_url:

            if self.is_registry_tarball_url(source_url, name, version):
                return source_url, None

            scheme = urlsplit(source_url).scheme if isinstance(source_url, str) else ""
            host = (urlsplit(source_url).hostname or "").lower() if isinstance(source_url, str) else ""

            # The lockfile points somewhere other than the registry:
            # that is what was installed, so it is not replaced by the
            # registry copy.
            if scheme != "https" or host != self.registry_host:
                return None, ArtifactResult(
                    "source_unsupported",
                    detail=f"lockfile source uses {scheme or 'an unknown scheme'}"
                    + (f" on {host}" if host and scheme == "https" else "")
                    + "; only the registry is supported",
                )

        record = (
            history.versions.get(version)
            if isinstance(history, PackageHistory)
            else None
        )

        if record is not None and self.is_registry_tarball_url(record.tarball_url, name, version):
            return record.tarball_url, None

        if record is not None and record.tarball_url:
            return None, ArtifactResult(
                "source_unsupported",
                detail="the registry lists a tarball URL outside the allowlisted registry path",
            )

        return None, ArtifactResult(
            "not_found",
            detail="no tarball URL is known for this version",
        )

    def expected_digest(self, version: str, expected_integrity=None, history=None):
        """
        The digest to verify against, or an ArtifactResult on failure.
        """

        if expected_integrity:
            try:
                return parse_sri(expected_integrity, "lockfile")
            except MalformedIntegrity as exc:
                return ArtifactResult("integrity_malformed", detail=str(exc))

        record = history.versions.get(version) if isinstance(history, PackageHistory) else None

        if record is not None and record.integrity:
            try:
                return parse_sri(record.integrity, "registry")
            except MalformedIntegrity as exc:
                return ArtifactResult("integrity_malformed", detail=str(exc))

        if record is not None and record.shasum:
            try:
                return parse_hex_digest("sha1", record.shasum, "registry")
            except MalformedIntegrity as exc:
                return ArtifactResult("integrity_malformed", detail=str(exc))

        return ArtifactResult("integrity_unavailable", detail="no integrity value to verify against")

    def fetch(
        self,
        name: str,
        version: str,
        expected_integrity: str | None = None,
        source_url: str | None = None,
        history: PackageHistory | None = None,
    ) -> ArtifactResult:
        """
        Fetch and verify the tarball of name@version.
        """

        try:
            validate_npm_name(name, legacy=True)
        except InvalidPackageName:
            return ArtifactResult("invalid_name")

        filename = f"{tarball_basename(name)}-{version}.tgz"
        url, problem = self.resolve_url(name, version, source_url, history)

        if problem is not None:
            problem.filename = filename
            return problem

        expected = self.expected_digest(version, expected_integrity, history)

        if isinstance(expected, ArtifactResult):
            expected.filename, expected.url = filename, url
            return expected

        cached = self.cache.find_artifact(expected.algorithm, expected.hex)

        if cached is not None:

            if self.stats is not None:
                self.stats.count("artifact_cache_hits")

            return ArtifactResult(
                "ok",
                filename=filename,
                url=url,
                data=cached,
                integrity=sri_of(cached),
                verification=verify(cached, expected),
                from_cache=True,
                kind="tarball",
            )

        if self.stats is not None:
            self.stats.count("artifact_cache_misses")

        logger.debug("Downloading tarball %s@%s", name, version)

        result = self.http.get(url, max_bytes=self.max_bytes, allowed_hosts={self.registry_host})

        if not isinstance(result, Ok):
            return ArtifactResult(
                FAILURE_STATUS.get(result.kind, "download_failed"),
                filename=filename,
                url=url,
                detail=result.kind,
            )

        verification = verify(result.body, expected)

        if not verification.verified:

            logger.warning("Tarball integrity mismatch (%s)", verification.algorithm)

            return ArtifactResult(
                "integrity_mismatch",
                filename=filename,
                url=url,
                integrity=sri_of(result.body),
                verification=verification,
                finding=integrity_finding(
                    "npm", name, version, verification, filename, self.registry_host
                ),
                kind="tarball",
            )

        self.cache.store_artifact(result.body, ".tgz")

        return ArtifactResult(
            "ok",
            filename=filename,
            url=url,
            data=result.body,
            integrity=sri_of(result.body),
            verification=verification,
            kind="tarball",
        )
