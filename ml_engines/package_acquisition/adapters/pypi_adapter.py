"""
PyPI adapter.

Endpoints (https only; shapes verified on 2026-10-28, see
docs/upgrade/ACQUISITION.md):

    project JSON      https://pypi.org/pypi/<name>/json
                      info{author, maintainer, project_urls, home_page,
                      requires_dist, version}, ownership{organization,
                      roles}, releases{version: [file]} (deprecated by
                      PyPI but still served; used to map files to
                      versions)
    per-version JSON  https://pypi.org/pypi/<name>/<version>/json
                      info.requires_dist, info.yanked_reason
    Simple JSON       https://pypi.org/simple/<name>/
                      (Accept: application/vnd.pypi.simple.v1+json)
                      files[{filename, url, hashes{sha256},
                      upload-time (PEP 700), yanked, provenance (PEP 740
                      URL or null)}], versions[]
    provenance        the URL in the Simple JSON "provenance" key, i.e.
                      https://pypi.org/integrity/<name>/<version>/<file>/provenance
                      -> attestation_bundles[{publisher, attestations}]
    files             https://files.pythonhosted.org/...

Signals PyPI does not provide are left unavailable, never inferred:
the uploader of a release (publisher = None), maintainer lists and
their history (maintainers = [], current_maintainers = []).
info.author / info.maintainer are free text and kept only in
history.self_declared.

Per-version JSON is fetched only for the focus versions (installed,
baseline) and the RECENT_VERSIONS most recent ones.
"""

import logging
import re
from datetime import datetime
from email.utils import getaddresses
from urllib.parse import quote, urlsplit

from packaging.requirements import InvalidRequirement, Requirement
from packaging.utils import (
    InvalidSdistFilename,
    InvalidWheelFilename,
    canonicalize_name,
    parse_sdist_filename,
    parse_wheel_filename,
)
from packaging.version import InvalidVersion, Version

from ml_engines.package_acquisition.adapters.base import LockEvidence, ReaderPlan
from ml_engines.package_acquisition.documents import (
    EMAIL,
    FetchedDocument,
    fetch_document,
    scrub_emails,
    truncate,
)
from ml_engines.package_acquisition.downloads import DownloadsService
from ml_engines.package_acquisition.http_client import Ok
from ml_engines.package_acquisition.integrity import (
    MalformedIntegrity,
    integrity_finding,
    parse_hex_digest,
    sri_of,
    verify,
)
from ml_engines.package_acquisition.models import (
    ArtifactInfo,
    PackageHistory,
    Unavailable,
    VersionRecord,
)
from ml_engines.package_acquisition.names import (
    InvalidPackageName,
    pypi_path,
    validate_pypi_name,
)
from ml_engines.package_acquisition.packuments import normalize_repository_url, parse_time
from ml_engines.package_acquisition.tarballs import FAILURE_STATUS, ArtifactResult


logger = logging.getLogger("supplyguard.acquisition.pypi")

PYPI_HOST = "pypi.org"

FILES_HOST = "files.pythonhosted.org"

SIMPLE_ACCEPT = "application/vnd.pypi.simple.v1+json"

RECENT_VERSIONS = 20

MAX_PROVENANCE_BYTES = 2 * 1024 * 1024

MAX_YANKED_REASON = 300

SAFE_VERSION = re.compile(r"^[A-Za-z0-9.+!_-]{1,128}$")

SDIST_SUFFIXES = (".tar.gz", ".zip", ".tar.bz2", ".tgz")

UNSUPPORTED_SUFFIXES = (".egg", ".exe", ".msi", ".rpm", ".dmg", ".deb")

# Trusted-publisher identity fields kept from provenance (no emails).
PUBLISHER_FIELDS = ("kind", "repository", "workflow", "workflow_filepath", "environment")

MAX_PROVENANCE_FIELD = 300

# Provenance documents fetched per version (Phase 10). Releases with
# many platform wheels (charset-normalizer has about 90 per version)
# otherwise cost one request per file and exhausted the acquisition
# budget before any source was fetched. A release's trusted publisher
# is normally the same for every file; see provenance_candidates.
MAX_PROVENANCE_FILES = 3

PROVENANCE_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f  ‪-‮⁦-⁩]")

REPOSITORY_KEYS = re.compile(r"source|repo|code|github|gitlab|bitbucket", re.IGNORECASE)

CODE_HOSTS = ("github.com", "gitlab.com", "bitbucket.org", "codeberg.org")

SELF_DECLARED_NOTE = "free-text metadata typed by the publisher; not a verified identity"

MAX_DECLARED_NAME = 120

ANGLE_ADDRESS = re.compile(r"<[^>]*>")


# ============================================================
# TRIMMING
# ============================================================

def declared_name(value) -> str | None:
    """
    A self-declared name with any e-mail address removed.
    """

    if not isinstance(value, str):
        return None

    cleaned = EMAIL.sub("", ANGLE_ADDRESS.sub("", value)).strip(" ,;<>\t\n")

    return truncate(cleaned, MAX_DECLARED_NAME) if cleaned else None


def declared_identity(info: dict) -> dict:
    """
    Names from info.author / info.maintainer and the display names in
    info.author_email / info.maintainer_email ("Name <address>"). The
    addresses themselves are dropped here, before anything is stored.
    """

    names = {}

    for key in ("author", "maintainer"):

        name = declared_name(info.get(key))

        if name:
            names[key] = name

        contact = info.get(f"{key}_email")

        if isinstance(contact, str) and contact:
            found = [
                cleaned
                for display, _ in getaddresses([contact])
                if (cleaned := declared_name(display))
            ]

            if found:
                names[f"{key}_names"] = found[:10]

    return names


def clean_declared(value) -> dict:
    """
    A cached "declared" mapping, re-validated (strings only).
    """

    if not isinstance(value, dict):
        return {}

    cleaned = {}

    for key, item in value.items():
        if isinstance(item, str) and declared_name(item):
            cleaned[key] = declared_name(item)
        elif isinstance(item, list):
            names = [declared_name(entry) for entry in item if declared_name(entry)]
            if names:
                cleaned[key] = names[:10]

    return cleaned


def trim_file(entry: dict) -> dict:

    digests = entry.get("digests") if isinstance(entry.get("digests"), dict) else {}

    return {
        "filename": entry.get("filename"),
        "packagetype": entry.get("packagetype"),
        "upload_time_iso_8601": entry.get("upload_time_iso_8601"),
        # Accepts its own output too (fixtures are stored trimmed).
        "sha256": digests.get("sha256") or entry.get("sha256"),
        "url": entry.get("url"),
        "size": entry.get("size") if isinstance(entry.get("size"), int) else None,
        "yanked": entry.get("yanked") is True,
        "yanked_reason": truncate(entry.get("yanked_reason"), MAX_YANKED_REASON),
    }


def trim_project(document: dict) -> dict:

    info = document.get("info") if isinstance(document.get("info"), dict) else {}
    ownership = document.get("ownership") if isinstance(document.get("ownership"), dict) else None
    releases = document.get("releases") if isinstance(document.get("releases"), dict) else None

    trimmed = {
        "info": {
            **{
                key: info.get(key)
                for key in ("name", "version", "author", "maintainer", "home_page",
                            "project_urls", "requires_dist", "yanked", "yanked_reason")
            },
            "declared": declared_identity(info),
        },
        "ownership": None if ownership is None else {
            "organization": ownership.get("organization") if isinstance(ownership.get("organization"), str) else None,
            "roles": [
                {"role": role.get("role"), "user": role.get("user")}
                for role in ownership.get("roles", [])
                if isinstance(role, dict)
            ] if isinstance(ownership.get("roles"), list) else [],
        },
        "releases": None if releases is None else {
            version: [trim_file(entry) for entry in files if isinstance(entry, dict)]
            for version, files in releases.items()
            if isinstance(version, str) and isinstance(files, list)
        },
    }

    return scrub_emails(trimmed)


def trim_simple(document: dict) -> dict:

    meta = document.get("meta") if isinstance(document.get("meta"), dict) else {}
    files = []

    for entry in document.get("files", []) if isinstance(document.get("files"), list) else []:

        if not isinstance(entry, dict):
            continue

        hashes = entry.get("hashes") if isinstance(entry.get("hashes"), dict) else {}
        trimmed = {
            "filename": entry.get("filename"),
            "url": entry.get("url"),
            "sha256": hashes.get("sha256") or entry.get("sha256"),
            "upload-time": entry.get("upload-time"),
            "yanked": entry.get("yanked"),
            "size": entry.get("size") if isinstance(entry.get("size"), int) else None,
        }

        # Absent key = the server does not report provenance (unknown);
        # null = no provenance.
        if "provenance" in entry:
            trimmed["provenance"] = entry["provenance"] if isinstance(entry["provenance"], str) else None

        files.append(trimmed)

    return scrub_emails({
        "api_version": meta.get("api-version") or document.get("api_version"),
        "versions": [v for v in document.get("versions", []) if isinstance(v, str)]
        if isinstance(document.get("versions"), list) else None,
        "files": files,
    })


def trim_version_document(document: dict) -> dict:

    info = document.get("info") if isinstance(document.get("info"), dict) else {}

    return scrub_emails({
        "info": {
            "version": info.get("version"),
            "requires_dist": info.get("requires_dist") if isinstance(info.get("requires_dist"), list) else None,
            "project_urls": info.get("project_urls") if isinstance(info.get("project_urls"), dict) else None,
            "home_page": info.get("home_page") if isinstance(info.get("home_page"), str) else None,
            "yanked": info.get("yanked") is True,
            "yanked_reason": truncate(info.get("yanked_reason"), MAX_YANKED_REASON),
            "declared": declared_identity(info),
        }
    })


def provenance_candidates(artifacts) -> list:
    """
    At most MAX_PROVENANCE_FILES artifacts with a provenance URL, in a
    deterministic order: the sdist, pure-Python wheels, then the other
    wheels by file name. Installed and baseline versions use the same
    rule, so publisher comparisons stay like for like; a publisher that
    differs only on an unchecked platform wheel is not seen.
    """

    def rank(artifact):
        filename = artifact.filename or ""
        if artifact.kind == "sdist":
            return (0, filename)
        if filename.endswith("-none-any.whl"):
            return (1, filename)
        return (2, filename)

    with_url = [artifact for artifact in artifacts if artifact.provenance_url]

    return sorted(with_url, key=rank)[:MAX_PROVENANCE_FILES]


def trim_provenance(document: dict) -> dict:

    publishers = []
    bundles = document.get("attestation_bundles")

    # Trimmed form (fixtures): {"publishers": [...]}.
    if not isinstance(bundles, list) and isinstance(document.get("publishers"), list):
        bundles = [{"publisher": publisher} for publisher in document["publishers"]]

    for bundle in bundles if isinstance(bundles, list) else []:

        publisher = bundle.get("publisher") if isinstance(bundle, dict) else None

        if isinstance(publisher, dict):
            # PEP 740 data is untrusted input: only known string fields,
            # control characters replaced, length bounded (Phase 10).
            publishers.append({
                key: PROVENANCE_CONTROL.sub("?", publisher[key])[:MAX_PROVENANCE_FIELD]
                for key in PUBLISHER_FIELDS
                if isinstance(publisher.get(key), str)
            })

    return scrub_emails({"publishers": publishers})


# ============================================================
# HELPERS
# ============================================================

def artifact_kind(filename: str) -> str:

    lower = filename.lower()

    if lower.endswith(".whl"):
        return "wheel"

    if lower.endswith(SDIST_SUFFIXES):
        return "sdist"

    return "unsupported"


def version_of_filename(filename: str, project: str | None = None) -> str | None:
    """
    Version from a wheel or sdist file name (packaging.utils); for
    other types ("<name>-<version>-....egg") the second "-" part when
    the first is the project name. None if unknown.
    """

    try:
        if filename.endswith(".whl"):
            return str(parse_wheel_filename(filename)[1])

        return str(parse_sdist_filename(filename)[1])
    except (InvalidWheelFilename, InvalidSdistFilename, InvalidVersion):
        pass

    parts = filename.split("-")

    if project and len(parts) >= 3 and canonicalize_name(parts[0]) == project:
        try:
            return str(Version(parts[1]))
        except InvalidVersion:
            return None

    return None


def requirements_map(requires_dist) -> dict | None:
    """
    {normalized name: requirement string} from requires_dist, or None.
    """

    if not isinstance(requires_dist, list):
        return None

    dependencies = {}

    for entry in requires_dist:

        if not isinstance(entry, str):
            continue

        try:
            requirement = Requirement(entry)
        except InvalidRequirement:
            continue

        dependencies.setdefault(canonicalize_name(requirement.name), entry)

    return dependencies


def repository_from(project_urls, home_page) -> str | None:

    if isinstance(project_urls, dict):
        for key, value in project_urls.items():
            if isinstance(key, str) and REPOSITORY_KEYS.search(key):
                url = normalize_repository_url(value)
                if url:
                    return url

        for value in project_urls.values():
            url = normalize_repository_url(value)
            if url and urlsplit(url).hostname in CODE_HOSTS:
                return url

    url = normalize_repository_url(home_page)

    return url if url and urlsplit(url).hostname in CODE_HOSTS else None


def yank_state(value) -> tuple[bool, str | None]:
    """
    Simple JSON "yanked" is false, true or a reason string.
    """

    if isinstance(value, str):
        return True, truncate(value, MAX_YANKED_REASON) or None

    return value is True, None


def version_sort_key(version: str):

    try:
        return (1, Version(version))
    except InvalidVersion:
        return (0, Version("0"))


# ============================================================
# ADAPTER
# ============================================================

class PypiAdapter:

    ecosystem = "pypi"

    def __init__(self, http, cache, settings, stats=None, downloads=None):

        self.http = http
        self.cache = cache
        self.max_document_bytes = settings.max_packument_bytes
        self.max_artifact_bytes = settings.max_tarball_bytes
        self.ttl_seconds = settings.packument_ttl_hours * 3600
        self.stats = stats
        self.downloads = downloads or DownloadsService(http, cache, stats=stats)

    # --------------------------------------------------------
    # NAMES AND DOCUMENTS
    # --------------------------------------------------------

    def validate_name(self, name: str) -> str:
        return validate_pypi_name(name)

    def _document(self, name: str, kind: str, url: str, transform, headers=None, max_bytes=None):

        return fetch_document(
            self.http,
            self.cache,
            ecosystem="pypi",
            name=name,
            kind=kind,
            url=url,
            max_bytes=max_bytes or self.max_document_bytes,
            ttl_seconds=self.ttl_seconds,
            allowed_hosts={PYPI_HOST},
            transform=transform,
            headers=headers,
            stats=self.stats,
        )

    # --------------------------------------------------------
    # HISTORY
    # --------------------------------------------------------

    def get_history(self, name: str, focus_versions=()) -> PackageHistory | Unavailable:
        """
        History from the project and Simple JSON, with per-version
        detail for focus_versions and the most recent versions.
        """

        try:
            normalized = validate_pypi_name(name)
        except InvalidPackageName:
            return Unavailable("invalid_name")

        logger.debug("Fetching PyPI history for %s", normalized)

        path = pypi_path(normalized)
        project = self._document(normalized, "project", f"https://{PYPI_HOST}/pypi/{path}/json", trim_project)

        if not isinstance(project, FetchedDocument):
            return project

        simple = self._document(
            normalized,
            "simple",
            f"https://{PYPI_HOST}/simple/{path}/",
            trim_simple,
            headers={"Accept": SIMPLE_ACCEPT},
        )
        simple_data = simple.data if isinstance(simple, FetchedDocument) else None

        history = self._build_history(normalized, project.data, simple_data, project.source)

        if focus_versions:
            self.enrich(history, focus_versions, include_recent=True)

        return history

    def _build_history(self, name: str, project: dict, simple: dict | None, source: str) -> PackageHistory:

        info = project["info"]
        simple_files = {
            entry["filename"]: entry
            for entry in (simple or {}).get("files", [])
            if isinstance(entry.get("filename"), str)
        }

        # Files per version: releases when PyPI still serves it, else
        # the Simple JSON files grouped by their file-name version.
        grouped = {}

        if project.get("releases") is not None:
            for version, files in project["releases"].items():
                grouped[version] = [entry["filename"] for entry in files if isinstance(entry.get("filename"), str)]
            release_files = {
                entry["filename"]: entry
                for files in project["releases"].values()
                for entry in files
                if isinstance(entry.get("filename"), str)
            }
        else:
            release_files = {}
            for filename in simple_files:
                version = version_of_filename(filename, name)
                if version is not None:
                    grouped.setdefault(version, []).append(filename)

        for version in (simple or {}).get("versions") or []:
            grouped.setdefault(version, [])

        provenance_reported = any("provenance" in entry for entry in simple_files.values())
        available = {"releases"} if project.get("releases") is not None else set()
        versions = {}

        for version, filenames in grouped.items():

            artifacts = []
            reasons = []

            for filename in filenames:

                release = release_files.get(filename, {})
                listed = simple_files.get(filename, {})
                yanked, reason = yank_state(listed.get("yanked") if listed else release.get("yanked"))

                uploaded = parse_time(listed.get("upload-time")) or parse_time(release.get("upload_time_iso_8601"))

                if listed.get("upload-time"):
                    available.add("upload-time")

                sha256 = listed.get("sha256") or release.get("sha256")

                if sha256:
                    available.add("hashes")

                artifacts.append(ArtifactInfo(
                    filename=filename,
                    url=listed.get("url") or release.get("url") or "",
                    kind=artifact_kind(filename),
                    sha256=sha256,
                    size=listed.get("size") or release.get("size"),
                    uploaded_at=uploaded,
                    yanked=yanked or release.get("yanked") is True,
                    provenance_url=listed.get("provenance"),
                ))

                reasons.append(reason or release.get("yanked_reason"))

                if yanked:
                    available.add("yanked")

            supported = [artifact for artifact in artifacts if artifact.kind != "unsupported"]
            times = [artifact.uploaded_at for artifact in artifacts if artifact.uploaded_at]
            reason_text = next((value for value in reasons if isinstance(value, str) and value), None)

            if provenance_reported and artifacts:
                has_provenance = any(artifact.provenance_url for artifact in artifacts)
            else:
                has_provenance = None

            versions[version] = VersionRecord(
                version=version,
                published_at=min(times) if times else None,
                publisher=None,
                maintainers=[],
                deprecated=bool(artifacts) and all(artifact.yanked for artifact in artifacts),
                deprecation_message=truncate(reason_text, MAX_YANKED_REASON) if reason_text else None,
                # Only an sdist: pip must build it, which runs setup.py
                # or a build backend. With a wheel, Phase 3 decides.
                has_install_scripts=(
                    True if supported and all(a.kind == "sdist" for a in supported)
                    else None
                ),
                has_provenance=has_provenance,
                dependencies=None,
                artifacts=artifacts,
            )

        latest = info.get("version")

        if isinstance(latest, str) and latest in versions:
            versions[latest].dependencies = requirements_map(info.get("requires_dist"))
            versions[latest].repository_url = repository_from(info.get("project_urls"), info.get("home_page"))
            versions[latest].self_declared = clean_declared(info.get("declared"))

        if info.get("project_urls"):
            available.add("project_urls")

        if provenance_reported:
            available.add("provenance")

        if project.get("ownership") is not None:
            available.add("ownership")

        published = [record.published_at for record in versions.values() if record.published_at]
        unavailable = ["publisher", "maintainers", "maintainer_history"]

        if simple is None:
            unavailable.append("simple_api")

        if not provenance_reported:
            unavailable.append("provenance")

        self_declared = {
            key: info[key]
            for key in ("author", "maintainer")
            if isinstance(info.get(key), str) and info[key]
        }

        if self_declared:
            self_declared["note"] = SELF_DECLARED_NOTE

        return PackageHistory(
            ecosystem="pypi",
            name=name,
            status="ok",
            dist_tags={"latest": latest} if isinstance(latest, str) else {},
            created=min(published) if published else None,
            modified=max(published) if published else None,
            current_maintainers=[],
            versions=versions,
            unpublished_versions=[],
            raw_available_fields=sorted(available),
            unavailable_signals=unavailable,
            self_declared=self_declared,
            registry_ownership=project.get("ownership"),
            source=source,
        )

    def enrich(self, history: PackageHistory, versions, include_recent: bool = False) -> None:
        """
        Per-version JSON (requires_dist, project URLs) and PEP 740
        publisher identities for `versions`; with include_recent, also
        per-version JSON (no provenance) for the RECENT_VERSIONS most
        recent versions.
        """

        if not isinstance(history, PackageHistory):
            return

        if include_recent:
            recent = sorted(history.versions, key=version_sort_key, reverse=True)[:RECENT_VERSIONS]
            self._enrich(history, [v for v in recent if v not in versions], with_provenance=False)

        self._enrich(history, versions, with_provenance=True)

    def _enrich(self, history: PackageHistory, versions, with_provenance: bool) -> None:

        path = pypi_path(history.name)

        for version in versions:

            record = history.versions.get(version)

            if record is None or not SAFE_VERSION.match(version):
                continue

            if record.dependencies is None:

                document = self._document(
                    history.name,
                    f"version:{version}",
                    f"https://{PYPI_HOST}/pypi/{path}/{quote(version, safe='')}/json",
                    trim_version_document,
                )

                if isinstance(document, FetchedDocument):
                    info = document.data["info"]
                    record.dependencies = requirements_map(info.get("requires_dist"))
                    record.repository_url = record.repository_url or repository_from(
                        info.get("project_urls"), info.get("home_page")
                    )
                    record.self_declared = record.self_declared or clean_declared(info.get("declared"))

                    if record.dependencies is not None and "requires_dist" not in history.raw_available_fields:
                        history.raw_available_fields = sorted({*history.raw_available_fields, "requires_dist"})

            if with_provenance and record.has_provenance and not record.provenance_publishers:
                record.provenance_publishers = self._publishers(history.name, record)

    def _publishers(self, name: str, record: VersionRecord) -> list:

        publishers = []

        for artifact in provenance_candidates(record.artifacts):

            url = artifact.provenance_url

            if not url:
                continue

            parts = urlsplit(url)

            if parts.scheme != "https" or parts.hostname != PYPI_HOST or not parts.path.startswith("/integrity/"):
                continue

            document = self._document(
                name,
                f"provenance:{artifact.filename}",
                url,
                trim_provenance,
                max_bytes=MAX_PROVENANCE_BYTES,
            )

            if isinstance(document, FetchedDocument):
                for publisher in document.data["publishers"]:
                    entry = {**publisher, "artifact": artifact.filename}
                    if entry not in publishers:
                        publishers.append(entry)

        return publishers

    def get_downloads(self, name: str) -> int | None:
        return self.downloads.get_weekly_downloads(name, "pypi")

    # --------------------------------------------------------
    # ARTIFACTS
    # --------------------------------------------------------

    def list_artifacts(self, name, version, history, lock=None):
        """
        The sdist (install-time build code) and one wheel (a pure
        py3-none-any one if possible). Other types are returned as
        kind "unsupported" so they are recorded.
        """

        record = history.versions.get(version) if isinstance(history, PackageHistory) else None

        if record is None:
            return Unavailable("not_found", "the version is not in the registry")

        selected = []
        sdists = [a for a in record.artifacts if a.kind == "sdist"]
        wheels = [a for a in record.artifacts if a.kind == "wheel"]

        if sdists:
            sdist = sorted(sdists, key=lambda a: (not a.filename.endswith(".tar.gz"), a.filename))[0]
            sdist.selection_reason = "sdist: carries the install-time build code"
            selected.append(sdist)

        if wheels:
            pure = [w for w in wheels if w.filename.endswith("-py3-none-any.whl")]
            universal = [w for w in wheels if w.filename.endswith("-none-any.whl")]

            if pure:
                wheel, reason = pure[0], "pure-Python wheel (py3-none-any)"
            elif universal:
                wheel, reason = universal[0], "pure-Python wheel (none-any)"
            else:
                wheel, reason = wheels[0], "first wheel (no pure-Python wheel is published)"

            wheel.selection_reason = reason
            selected.append(wheel)

        for artifact in record.artifacts:
            if artifact.kind == "unsupported":
                artifact.selection_reason = "unsupported artifact type; recorded and skipped"
                selected.append(artifact)

        if not selected:
            return Unavailable("not_found", "the version has no downloadable files")

        return selected

    def fetch_artifact(self, name, version, artifact, history, lock: LockEvidence | None = None) -> ArtifactResult:
        """
        Download and verify a file against the PyPI sha256 and, when
        the lockfile has hashes, against those too.
        """

        base = dict(filename=artifact.filename, url=artifact.url, kind=artifact.kind, reason=artifact.selection_reason)

        if artifact.kind == "unsupported":
            return ArtifactResult("unsupported_type", **base)

        parts = urlsplit(artifact.url or "")

        if parts.scheme != "https" or parts.hostname != FILES_HOST or not parts.path.endswith("/" + artifact.filename):
            return ArtifactResult("source_unsupported", detail="file URL is not on files.pythonhosted.org", **base)

        lock_hashes = {
            value.split(":", 1)[1].lower()
            for value in (lock.hashes if lock else ())
            if isinstance(value, str) and value.startswith("sha256:")
        }

        try:
            expected = parse_hex_digest("sha256", artifact.sha256, "registry") if artifact.sha256 else None
        except MalformedIntegrity as exc:
            return ArtifactResult("integrity_malformed", detail=str(exc), **base)

        if expected is None and not lock_hashes:
            return ArtifactResult("integrity_unavailable", detail="no sha256 to verify against", **base)

        data, from_cache = None, False

        if expected is not None:
            data = self.cache.find_artifact("sha256", expected.hex)
            from_cache = data is not None

        if data is None and lock_hashes and expected is None:
            for digest in sorted(lock_hashes):
                data = self.cache.find_artifact("sha256", digest)
                if data is not None:
                    from_cache = True
                    break

        if self.stats is not None:
            self.stats.count("artifact_cache_hits" if from_cache else "artifact_cache_misses")

        if data is None:

            result = self.http.get(artifact.url, max_bytes=self.max_artifact_bytes, allowed_hosts={FILES_HOST})

            if not isinstance(result, Ok):
                return ArtifactResult(FAILURE_STATUS.get(result.kind, "download_failed"), detail=result.kind, **base)

            data = result.body

        verification = verify(data, expected) if expected is not None else None

        if verification is not None and not verification.verified:
            return ArtifactResult(
                "integrity_mismatch",
                verification=verification,
                finding=integrity_finding("pypi", name, version, verification, artifact.filename, FILES_HOST),
                **base,
            )

        if lock_hashes:

            lock_check = None

            for digest in sorted(lock_hashes):
                candidate = verify(data, parse_hex_digest("sha256", digest, "lockfile"))
                if candidate.verified:
                    lock_check = candidate
                    break

            if lock_check is None:
                # Report the lock digest that should have matched.
                mismatch = verify(data, parse_hex_digest("sha256", sorted(lock_hashes)[0], "lockfile"))
                return ArtifactResult(
                    "integrity_mismatch",
                    verification=mismatch,
                    finding=integrity_finding("pypi", name, version, mismatch, artifact.filename, FILES_HOST),
                    **base,
                )

            verification = lock_check

        if not from_cache:
            extension = next(
                (suffix for suffix in (".whl", ".tar.gz", ".tar.bz2", ".zip", ".tgz") if artifact.filename.lower().endswith(suffix)),
                None,
            )
            if extension:
                self.cache.store_artifact(data, extension)

        return ArtifactResult(
            "ok",
            data=data,
            integrity=sri_of(data),
            verification=verification,
            from_cache=from_cache,
            **base,
        )

    def artifact_reader_for(self, filename: str, name: str, version: str) -> ReaderPlan | None:

        lower = filename.lower()

        if lower.endswith(".whl"):
            return ReaderPlan("zip", "whl", manifest=None, strip_root=False)

        expected_root = f"{name}-{version}"

        if lower.endswith(".zip"):
            return ReaderPlan("zip", "zip", manifest=None, strip_root=True, expected_root=expected_root)

        if lower.endswith((".tar.gz", ".tgz")):
            return ReaderPlan("tar", "tar.gz", manifest=None, strip_root=True, expected_root=expected_root)

        if lower.endswith(".tar.bz2"):
            return ReaderPlan("tar", "tar.bz2", manifest=None, strip_root=True, expected_root=expected_root)

        return None
