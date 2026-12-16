"""
Ecosystem-neutral results of the acquisition layer.

PackageHistory / VersionRecord describe a package's registry history
(npm packument or PyPI project data). A signal the registry does not
provide is None (unknown) or listed in unavailable_signals; it is
never filled with a guess. No email addresses are kept: maintainer
and publisher fields hold usernames only.
"""

from dataclasses import dataclass, field
from datetime import datetime


def iso(value: datetime | None) -> str | None:
    """
    ISO-8601 UTC string for a datetime, or None.
    """

    return None if value is None else value.isoformat().replace("+00:00", "Z")


@dataclass
class ArtifactInfo:
    """
    One downloadable file of a version (npm: the tarball; PyPI: an
    sdist or wheel).
    """

    filename: str
    url: str
    kind: str                       # tarball | sdist | wheel | unsupported
    sha256: str | None = None       # hex, from the registry
    integrity: str | None = None    # npm SRI string
    shasum: str | None = None       # npm legacy sha1 hex
    size: int | None = None
    uploaded_at: datetime | None = None
    yanked: bool = False
    provenance_url: str | None = None
    selection_reason: str | None = None

    def to_dict(self) -> dict:

        return {
            "selection_reason": self.selection_reason,
            "filename": self.filename,
            "url": self.url,
            "kind": self.kind,
            "sha256": self.sha256,
            "integrity": self.integrity,
            "shasum": self.shasum,
            "size": self.size,
            "uploaded_at": iso(self.uploaded_at),
            "yanked": self.yanked,
            "provenance_url": self.provenance_url,
        }


@dataclass
class VersionRecord:
    """
    One published version.

    has_install_scripts: True / False when known, None when it can
    only be decided by content analysis (PyPI wheels).
    has_provenance: None when the registry does not say.
    dependencies: None when not fetched (PyPI per-version data is only
    fetched for a bounded set of versions).
    """

    version: str
    published_at: datetime | None = None
    publisher: str | None = None
    maintainers: list = field(default_factory=list)
    deprecated: bool = False
    deprecation_message: str | None = None
    tarball_url: str | None = None
    integrity: str | None = None
    shasum: str | None = None
    has_install_scripts: bool | None = None
    scripts: dict = field(default_factory=dict)
    repository_url: str | None = None
    has_provenance: bool | None = None
    provenance_publishers: list = field(default_factory=list)
    dependencies: dict | None = field(default_factory=dict)
    artifacts: list = field(default_factory=list)
    # PyPI only: names the publisher typed into this version's metadata
    # (author, maintainer, display names from *_email). Free text,
    # never addresses; {} when not fetched.
    self_declared: dict = field(default_factory=dict)

    def to_dict(self) -> dict:

        return {
            "version": self.version,
            "published_at": iso(self.published_at),
            "publisher": self.publisher,
            "maintainers": list(self.maintainers),
            "deprecated": self.deprecated,
            "deprecation_message": self.deprecation_message,
            "tarball_url": self.tarball_url,
            "integrity": self.integrity,
            "shasum": self.shasum,
            "has_install_scripts": self.has_install_scripts,
            "scripts": dict(self.scripts),
            "repository_url": self.repository_url,
            "has_provenance": self.has_provenance,
            "provenance_publishers": list(self.provenance_publishers),
            "dependencies": None if self.dependencies is None else dict(self.dependencies),
            "artifacts": [artifact.to_dict() for artifact in self.artifacts],
            "self_declared": dict(self.self_declared),
        }


@dataclass
class PackageHistory:
    """
    Normalized registry history of one package.

    status: "ok" or "unpublished" (npm tombstone).
    source: "network", "cache" (fresh or revalidated) or
    "stale_cache" (the registry could not be reached).
    self_declared: free-text metadata the publisher typed in (PyPI
    author/maintainer); not verified identities.
    """

    ecosystem: str
    name: str
    status: str = "ok"
    dist_tags: dict = field(default_factory=dict)
    created: datetime | None = None
    modified: datetime | None = None
    current_maintainers: list = field(default_factory=list)
    versions: dict = field(default_factory=dict)
    unpublished_versions: list = field(default_factory=list)
    raw_available_fields: list = field(default_factory=list)
    unavailable_signals: list = field(default_factory=list)
    self_declared: dict = field(default_factory=dict)
    registry_ownership: dict | None = None
    source: str = "network"

    def to_dict(self) -> dict:

        return {
            "ecosystem": self.ecosystem,
            "name": self.name,
            "status": self.status,
            "dist_tags": dict(self.dist_tags),
            "created": iso(self.created),
            "modified": iso(self.modified),
            "current_maintainers": list(self.current_maintainers),
            "versions": {key: value.to_dict() for key, value in self.versions.items()},
            "unpublished_versions": list(self.unpublished_versions),
            "raw_available_fields": list(self.raw_available_fields),
            "unavailable_signals": list(self.unavailable_signals),
            "self_declared": dict(self.self_declared),
            "registry_ownership": self.registry_ownership,
            "source": self.source,
        }


@dataclass(frozen=True)
class Unavailable:
    """
    A typed "could not get it" outcome.

    reason: offline | not_found | gone | invalid_name | too_large |
    blocked | timeout | error | invalid_response | budget_exceeded |
    source_unsupported | cancelled
    """

    reason: str
    detail: str | None = None

    def to_dict(self) -> dict:

        return {"status": "unavailable", "reason": self.reason, "detail": self.detail}


class Counters:
    """
    Thread-safe named counters for acquisition statistics.
    """

    def __init__(self):

        import threading

        self._lock = threading.Lock()
        self._values = {}

    def count(self, name: str, amount: int = 1) -> None:

        with self._lock:
            self._values[name] = self._values.get(name, 0) + amount

    def get(self, name: str) -> int:

        with self._lock:
            return self._values.get(name, 0)

    def to_dict(self) -> dict:

        with self._lock:
            return dict(sorted(self._values.items()))
