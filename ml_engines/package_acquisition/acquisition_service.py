"""
AcquisitionService: the facade later engines use.

    acquire_metadata(names, ecosystem)  -> {name: PackageHistory | Unavailable}
    acquire_downloads(names, ecosystem) -> {name: int | None}
    acquire_sources(requests)           -> {key: SourcePair}

Work runs on a ThreadPoolExecutor(FETCH_CONCURRENCY) under a
wall-clock budget; anything unfinished when it runs out is reported
as "budget_exceeded" (and a cancel event stops waiting early). Every
per-package failure becomes a typed status: one package never fails
the scan.

Create one service per scan (stats are per instance) and close() it.
"""

import logging
import threading
import time
from concurrent.futures import ThreadPoolExecutor, wait, FIRST_COMPLETED
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from ml_engines.package_acquisition.adapters.base import LockEvidence, default_limits
from ml_engines.package_acquisition.adapters.npm_adapter import NpmAdapter
from ml_engines.package_acquisition.adapters.pypi_adapter import FILES_HOST, PYPI_HOST, PypiAdapter
from ml_engines.package_acquisition.archive_reader import (
    ArchiveFormatError,
    ArchiveLimitExceeded,
    SafeArchiveReader,
    SafeZipReader,
)
from ml_engines.package_acquisition.cache import AcquisitionCache
from ml_engines.package_acquisition.downloads import (
    NPM_DOWNLOADS_HOST,
    PYPISTATS_HOST,
    DownloadsService,
)
from ml_engines.package_acquisition.http_client import RegistryHttpClient
from ml_engines.package_acquisition.models import Counters, PackageHistory, Unavailable
from ml_engines.package_acquisition.names import InvalidPackageName
from ml_engines.package_acquisition.version_selector import BaselineSelection, select_baseline


logger = logging.getLogger("supplyguard.acquisition")

DEFAULT_BUDGET_SECONDS = 40.0


@dataclass(frozen=True)
class SourceRequest:
    """
    One package version to fetch sources for. lock holds what the
    lockfile recorded (used only for the installed side).
    """

    ecosystem: str
    name: str
    version: str
    lock: LockEvidence | None = None
    baseline_policy: str = "previous_published"
    explicit_baseline: str | None = None

    @property
    def key(self) -> str:
        return f"{self.ecosystem}::{self.name}@{self.version}"


@dataclass
class AnalyzedArtifact:
    """
    One artifact of one side: how it was fetched and, if it could be
    read, its snapshot.
    """

    fetch: object
    snapshot: object = None
    status: str = "ok"
    detail: str | None = None

    def to_dict(self) -> dict:

        return {
            **self.fetch.to_dict(),
            "status": self.status,
            "detail": self.detail or self.fetch.detail,
            "snapshot": self.snapshot.to_dict() if self.snapshot is not None else None,
        }


@dataclass
class SourceSide:
    """
    Installed or baseline sources. status is "ok" if at least one
    artifact was read; otherwise the first failure.
    """

    version: str | None
    status: str
    artifacts: list = field(default_factory=list)
    detail: str | None = None

    @property
    def snapshot(self):
        """
        The first readable snapshot (npm: the tarball).
        """

        for artifact in self.artifacts:
            if artifact.snapshot is not None:
                return artifact.snapshot

        return None

    def to_dict(self) -> dict:

        return {
            "version": self.version,
            "status": self.status,
            "detail": self.detail,
            "artifacts": [artifact.to_dict() for artifact in self.artifacts],
        }


@dataclass
class SourcePair:
    """
    Installed and baseline sources of one package version, for the
    behavioral (diff) engine.
    """

    key: str
    ecosystem: str
    name: str
    version: str
    installed: SourceSide
    baseline: SourceSide
    selection: BaselineSelection | None
    findings: list = field(default_factory=list)

    @property
    def installed_snapshot(self):
        return self.installed.snapshot

    @property
    def baseline_snapshot(self):
        return self.baseline.snapshot

    def to_dict(self) -> dict:

        return {
            "key": self.key,
            "ecosystem": self.ecosystem,
            "name": self.name,
            "version": self.version,
            "installed": self.installed.to_dict(),
            "baseline": self.baseline.to_dict(),
            "selection": self.selection.to_dict() if self.selection else None,
            "findings": [finding.to_dict() for finding in self.findings],
        }


def side_unavailable(version, status, detail=None) -> SourceSide:
    return SourceSide(version=version, status=status, detail=detail)


class AcquisitionService:

    def __init__(self, settings, session=None, sleep=time.sleep, cache=None):
        """
        settings: backend.config.Settings. session: optional
        requests.Session (tests mount a fake transport on it).
        """

        self.settings = settings
        registry_host = (urlsplit(settings.registry_url).hostname or "").lower()

        self.http = RegistryHttpClient(
            allowed_hosts={registry_host, NPM_DOWNLOADS_HOST, PYPI_HOST, FILES_HOST, PYPISTATS_HOST},
            timeout_seconds=settings.http_timeout_seconds,
            offline=settings.offline,
            session=session,
            sleep=sleep,
        )
        self.cache = cache or AcquisitionCache(settings.cache_dir)
        self.counters = Counters()
        self.limits = default_limits(settings)

        downloads = DownloadsService(self.http, self.cache, stats=self.counters)

        self.adapters = {
            "npm": NpmAdapter(self.http, self.cache, settings, stats=self.counters, downloads=downloads),
            "pypi": PypiAdapter(self.http, self.cache, settings, stats=self.counters, downloads=downloads),
        }
        self._histories = {}
        self._history_lock = threading.Lock()

    # --------------------------------------------------------
    # LIFECYCLE / STATS
    # --------------------------------------------------------

    @property
    def offline(self) -> bool:
        return self.settings.offline

    def close(self) -> None:
        self.cache.close()
        self.http.session.close()

    def stats(self) -> dict:
        """
        Cache hits/misses, bytes downloaded and failures by type.
        """

        counters = self.counters.to_dict()
        http = self.http.stats.to_dict()

        return {
            "metadata_cache_hits": counters.get("metadata_cache_hits", 0),
            "metadata_cache_misses": counters.get("metadata_cache_misses", 0),
            "artifact_cache_hits": counters.get("artifact_cache_hits", 0),
            "artifact_cache_misses": counters.get("artifact_cache_misses", 0),
            "requests": http["requests"],
            "bytes_downloaded": http["bytes_downloaded"],
            "failures_by_type": http["failures"],
        }

    # --------------------------------------------------------
    # BUDGETED PARALLEL EXECUTION
    # --------------------------------------------------------

    def _run_all(self, items, work, budget_seconds, cancel_event, on_timeout):
        """
        {key: result} for (key, argument) items, run in parallel.
        """

        results = {}

        if not items:
            return results

        deadline = time.monotonic() + budget_seconds
        executor = ThreadPoolExecutor(
            max_workers=self.settings.fetch_concurrency,
            thread_name_prefix="supplyguard-fetch",
        )

        try:
            futures = {executor.submit(work, argument): key for key, argument in items}
            pending = set(futures)

            while pending:

                remaining = deadline - time.monotonic()

                if remaining <= 0 or (cancel_event is not None and cancel_event.is_set()):
                    break

                done, pending = wait(pending, timeout=min(remaining, 0.5), return_when=FIRST_COMPLETED)

                for future in done:
                    key = futures[future]
                    try:
                        results[key] = future.result()
                    except Exception as exc:
                        # A bug in one item must not fail the scan.
                        logger.error("Acquisition worker failed: %s", type(exc).__name__)
                        results[key] = on_timeout(key, "error")

            reason = "cancelled" if cancel_event is not None and cancel_event.is_set() else "budget_exceeded"

            for future in pending:
                results[futures[future]] = on_timeout(futures[future], reason)
                self.counters.count(reason)
        finally:
            executor.shutdown(wait=False, cancel_futures=True)

        return results

    # --------------------------------------------------------
    # METADATA
    # --------------------------------------------------------

    def get_history(self, ecosystem: str, name: str, focus_versions=()):
        """
        History from the adapter, memoized for this service.
        """

        key = (ecosystem, name)

        with self._history_lock:
            if key in self._histories:
                return self._histories[key]

        adapter = self.adapters.get(ecosystem)

        if adapter is None:
            return Unavailable("unsupported_ecosystem")

        history = adapter.get_history(name, focus_versions=focus_versions)

        with self._history_lock:
            self._histories[key] = history

        return history

    def acquire_metadata(
        self,
        names,
        ecosystem: str = "npm",
        budget_seconds: float = DEFAULT_BUDGET_SECONDS,
        cancel_event=None,
        focus_versions: dict | None = None,
    ) -> dict:
        """
        {name: PackageHistory | Unavailable}. focus_versions maps a
        name to the versions that need per-version detail (PyPI).
        """

        focus_versions = focus_versions or {}
        unique = list(dict.fromkeys(names))

        return self._run_all(
            [(name, name) for name in unique],
            lambda name: self.get_history(ecosystem, name, tuple(focus_versions.get(name, ()))),
            budget_seconds,
            cancel_event,
            lambda key, reason: Unavailable(reason),
        )

    def prime_histories(self, ecosystem: str, histories: dict) -> None:
        """
        Reuse histories fetched by another service of the same scan
        (the metadata and sources stages run separately).
        """

        with self._history_lock:
            for name, history in histories.items():
                self._histories.setdefault((ecosystem, name), history)

    def enrich_versions(
        self,
        ecosystem: str,
        focus: dict,
        budget_seconds: float = DEFAULT_BUDGET_SECONDS,
        cancel_event=None,
    ) -> dict:
        """
        Per-version detail ({name: [versions]}, e.g. installed and
        baseline) for histories already fetched; for PyPI this is the
        per-version JSON and PEP 740 publisher identities. npm
        packuments already hold every version. Returns {name: status}.
        """

        adapter = self.adapters[ecosystem]

        def work(item):

            name, versions = item
            history = self.get_history(ecosystem, name)

            if not isinstance(history, PackageHistory):
                return "unavailable"

            adapter.enrich(history, list(versions), include_recent=False)

            return "ok"

        return self._run_all(
            [(name, (name, tuple(versions))) for name, versions in focus.items()],
            work,
            budget_seconds,
            cancel_event,
            lambda key, reason: reason,
        )

    def acquire_downloads(
        self,
        names,
        ecosystem: str = "npm",
        budget_seconds: float = DEFAULT_BUDGET_SECONDS,
        cancel_event=None,
    ) -> dict:
        """
        {name: weekly downloads or None}.
        """

        adapter = self.adapters[ecosystem]
        unique = list(dict.fromkeys(names))

        return self._run_all(
            [(name, name) for name in unique],
            adapter.get_downloads,
            budget_seconds,
            cancel_event,
            lambda key, reason: None,
        )

    # --------------------------------------------------------
    # SOURCES
    # --------------------------------------------------------

    def _read(self, adapter, name, version, fetched) -> tuple:
        """
        (snapshot, status, detail) for a fetched artifact.
        """

        plan = adapter.artifact_reader_for(fetched.filename or "", name, version)

        if plan is None:
            return None, "unsupported_type", "no safe reader for this artifact type"

        reader = SafeZipReader(self.limits) if plan.reader == "zip" else SafeArchiveReader(self.limits)

        try:
            snapshot = reader.read(
                fetched.data,
                archive_format=plan.archive_format,
                manifest=plan.manifest,
                strip_root=plan.strip_root,
                expected_root=plan.expected_root,
            )
        except ArchiveLimitExceeded as exc:
            return None, "archive_limit_exceeded", str(exc)
        except ArchiveFormatError as exc:
            return None, "archive_invalid", str(exc)

        return snapshot, "ok", None

    def _side(self, request: SourceRequest, version: str, history, lock, findings) -> SourceSide:

        adapter = self.adapters[request.ecosystem]
        listed = adapter.list_artifacts(request.name, version, history, lock)

        if isinstance(listed, Unavailable):
            return side_unavailable(version, listed.reason, listed.detail)

        artifacts = []

        for artifact in listed:

            fetched = adapter.fetch_artifact(request.name, version, artifact, history, lock)

            if fetched.finding is not None:
                findings.append(fetched.finding)

            if not fetched.ok:
                artifacts.append(AnalyzedArtifact(fetched, status=fetched.status))
                continue

            snapshot, status, detail = self._read(adapter, request.name, version, fetched)
            artifacts.append(AnalyzedArtifact(fetched, snapshot, status, detail))
            # The bytes are not needed once read.
            fetched.data = None

        ok = [artifact for artifact in artifacts if artifact.status == "ok"]
        failures = [artifact for artifact in artifacts if artifact.status not in ("ok", "unsupported_type")]

        if ok:
            status = "ok"
        elif failures:
            status = failures[0].status
        else:
            status = "unsupported_type"

        return SourceSide(version=version, status=status, artifacts=artifacts)

    def _source_pair(self, request: SourceRequest) -> SourcePair:

        adapter = self.adapters.get(request.ecosystem)

        if adapter is None:
            missing = side_unavailable(request.version, "unsupported_ecosystem")
            return SourcePair(request.key, request.ecosystem, request.name, request.version,
                              missing, missing, None)

        try:
            adapter.validate_name(request.name)
        except InvalidPackageName:
            invalid = side_unavailable(request.version, "invalid_name")
            return SourcePair(request.key, request.ecosystem, request.name, request.version,
                              invalid, side_unavailable(None, "invalid_name"), None)

        history = self.get_history(request.ecosystem, request.name, (request.version,))
        known = history if isinstance(history, PackageHistory) else None

        selection = select_baseline(
            known,
            request.version,
            policy=request.baseline_policy,
            explicit_baseline=request.explicit_baseline,
        )

        if known is not None:
            focus = [request.version] + ([selection.baseline_version] if selection.baseline_version else [])
            adapter.enrich(known, focus, include_recent=True)

        findings = []
        installed = self._side(request, request.version, known, request.lock, findings)

        if selection.baseline_version:
            baseline = self._side(request, selection.baseline_version, known, None, findings)
        else:
            baseline = side_unavailable(None, "no_baseline", selection.reason)

        return SourcePair(
            key=request.key,
            ecosystem=request.ecosystem,
            name=request.name,
            version=request.version,
            installed=installed,
            baseline=baseline,
            selection=selection,
            findings=findings,
        )

    def acquire_sources(
        self,
        requests,
        budget_seconds: float = DEFAULT_BUDGET_SECONDS,
        cancel_event=None,
    ) -> dict:
        """
        {request.key: SourcePair}.
        """

        unique = {request.key: request for request in requests}

        def timed_out(key, reason):
            request = unique[key]
            side = side_unavailable(request.version, reason)
            return SourcePair(key, request.ecosystem, request.name, request.version,
                              side, side_unavailable(None, reason), None)

        return self._run_all(
            list(unique.items()),
            self._source_pair,
            budget_seconds,
            cancel_event,
            timed_out,
        )
