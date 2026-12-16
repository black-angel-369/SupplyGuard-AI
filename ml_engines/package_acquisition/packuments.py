"""
npm registry metadata ("packuments").

The full document (not the abbreviated install format) is fetched,
because maintainer analysis needs versions[v]._npmUser,
versions[v].maintainers, time, repository and dist.attestations.

Before caching, the packument is trimmed to the fields SupplyGuard
uses (readme and other large free text are dropped) and every email
address is removed; trim_packument() is also what
evaluation/tools/seed_cache.py exports as test fixtures.
"""

import logging
import re
from datetime import datetime, timezone
from urllib.parse import urlsplit

from ml_engines.package_acquisition.documents import (
    FetchedDocument,
    fetch_document,
    scrub_emails,
    truncate,
)
from ml_engines.package_acquisition.models import (
    PackageHistory,
    Unavailable,
    VersionRecord,
)
from ml_engines.package_acquisition.names import (
    InvalidPackageName,
    registry_path,
    validate_npm_name,
)


logger = logging.getLogger("supplyguard.acquisition.npm")

LIFECYCLE_SCRIPTS = ("preinstall", "install", "postinstall", "prepare")

INSTALL_SCRIPTS = ("preinstall", "install", "postinstall")

MAX_SCRIPT_LENGTH = 1024

MAX_DEPRECATION_LENGTH = 500

TIME_META_KEYS = ("created", "modified", "unpublished")


# ============================================================
# SHARED HELPERS
# ============================================================

def parse_time(value) -> datetime | None:
    """
    Timezone-aware UTC datetime from an ISO-8601 string, or None.
    """

    if not isinstance(value, str) or not value:
        return None

    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None

    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)

    return parsed.astimezone(timezone.utc)


GITHUB_SHORTHAND = re.compile(r"^(?:(github|gitlab|bitbucket):)?([\w.-]+)/([\w.-]+)$")

SCP_STYLE = re.compile(r"^(?:[\w.-]+@)?([\w.-]+):([\w./-]+)$")

SHORTHAND_HOSTS = {
    "github": "github.com",
    "gitlab": "gitlab.com",
    "bitbucket": "bitbucket.org",
    None: "github.com",
}


def normalize_repository_url(value) -> str | None:
    """
    "https://<host>/<path>" for the repository forms npm and PyPI
    use (git+https://, git://, ssh, git@host:path, "user/repo",
    "github:user/repo", {"url": ...}); None if unrecognizable.
    """

    if isinstance(value, dict):
        value = value.get("url")

    if not isinstance(value, str):
        return None

    url = value.strip()

    if not url or len(url) > 2048:
        return None

    shorthand = GITHUB_SHORTHAND.match(url)

    if shorthand:
        host = SHORTHAND_HOSTS[shorthand.group(1)]
        return f"https://{host}/{shorthand.group(2)}/{shorthand.group(3).removesuffix('.git')}"

    if url.startswith("git+"):
        url = url[4:]

    scp = SCP_STYLE.match(url) if "://" not in url else None

    if scp:
        host, path = scp.group(1), scp.group(2)
    else:
        try:
            parts = urlsplit(url)
        except ValueError:
            return None

        if parts.scheme not in ("https", "http", "git", "ssh", "git+ssh") or not parts.hostname:
            return None

        host, path = parts.hostname, parts.path

    path = path.strip("/").removesuffix(".git")

    if not path:
        return None

    return f"https://{host.lower()}/{path}"


# ============================================================
# TRIMMING (what is cached / exported)
# ============================================================

def trim_person(value) -> dict | None:

    if isinstance(value, dict) and isinstance(value.get("name"), str):
        return {"name": value["name"]}

    return None


def trim_people(values) -> list:

    if not isinstance(values, list):
        return []

    return [person for person in (trim_person(value) for value in values) if person]


def trim_scripts(scripts) -> dict:

    if not isinstance(scripts, dict):
        return {}

    return {
        key: truncate(scripts[key], MAX_SCRIPT_LENGTH)
        for key in LIFECYCLE_SCRIPTS
        if isinstance(scripts.get(key), str)
    }


def string_map(value) -> dict:

    if not isinstance(value, dict):
        return {}

    return {
        key: item
        for key, item in value.items()
        if isinstance(key, str) and isinstance(item, str)
    }


def trim_version(document: dict) -> dict:

    dist = document.get("dist") if isinstance(document.get("dist"), dict) else {}
    attestations = dist.get("attestations")

    trimmed = {
        "version": document.get("version"),
        "_npmUser": trim_person(document.get("_npmUser")),
        "maintainers": trim_people(document.get("maintainers")),
        "dist": {
            key: dist[key]
            for key in ("tarball", "integrity", "shasum")
            if isinstance(dist.get(key), str)
        },
        "scripts": trim_scripts(document.get("scripts")),
        "repository": document.get("repository") if isinstance(document.get("repository"), (str, dict)) else None,
        "dependencies": string_map(document.get("dependencies")),
        "optionalDependencies": string_map(document.get("optionalDependencies")),
        "peerDependencies": string_map(document.get("peerDependencies")),
    }

    if isinstance(attestations, dict):
        trimmed["dist"]["attestations"] = {
            "url": attestations.get("url") if isinstance(attestations.get("url"), str) else None,
            "provenance": attestations.get("provenance") if isinstance(attestations.get("provenance"), dict) else None,
        }

    deprecated = document.get("deprecated")

    if isinstance(deprecated, str) and deprecated:
        trimmed["deprecated"] = truncate(deprecated, MAX_DEPRECATION_LENGTH)

    if isinstance(trimmed["repository"], dict):
        trimmed["repository"] = {
            key: value
            for key, value in trimmed["repository"].items()
            if key in ("type", "url", "directory") and isinstance(value, str)
        }

    return trimmed


def trim_time(time_map) -> dict:

    if not isinstance(time_map, dict):
        return {}

    trimmed = {
        key: value
        for key, value in time_map.items()
        if isinstance(key, str) and isinstance(value, str)
    }

    unpublished = time_map.get("unpublished")

    if isinstance(unpublished, dict):
        trimmed["unpublished"] = {
            "time": unpublished.get("time") if isinstance(unpublished.get("time"), str) else None,
            "versions": [
                version for version in unpublished.get("versions", [])
                if isinstance(version, str)
            ] if isinstance(unpublished.get("versions"), list) else [],
        }

    return trimmed


def trim_packument(document: dict) -> dict:
    """
    The fields of a full packument SupplyGuard uses, with every email
    address removed.
    """

    versions = document.get("versions") if isinstance(document.get("versions"), dict) else {}

    trimmed = {
        "name": document.get("name") if isinstance(document.get("name"), str) else None,
        "dist-tags": string_map(document.get("dist-tags")),
        "time": trim_time(document.get("time")),
        "maintainers": trim_people(document.get("maintainers")),
        "repository": document.get("repository") if isinstance(document.get("repository"), (str, dict)) else None,
        "versions": {
            version: trim_version(data)
            for version, data in versions.items()
            if isinstance(version, str) and isinstance(data, dict)
        },
    }

    return scrub_emails(trimmed)


# ============================================================
# NORMALIZATION
# ============================================================

def normalize_packument(name: str, document: dict, source: str = "network") -> PackageHistory:
    """
    PackageHistory from a (trimmed or full) packument.
    """

    document = trim_packument(document)
    time_map = document["time"]
    available = set()

    if time_map:
        available.add("time")

    if document["maintainers"]:
        available.add("maintainers")

    versions = {}

    for version, data in document["versions"].items():

        dist = data["dist"]
        scripts = data["scripts"]
        publisher = data["_npmUser"]["name"] if data["_npmUser"] else None

        for signal, present in (
            ("_npmUser", publisher is not None),
            ("versions.maintainers", bool(data["maintainers"])),
            ("dist.integrity", "integrity" in dist),
            ("dist.shasum", "shasum" in dist),
            ("dist.attestations", "attestations" in dist),
            ("scripts", bool(scripts)),
            ("repository", data["repository"] is not None),
            ("deprecated", "deprecated" in data),
            ("dependencies", bool(data["dependencies"])),
        ):
            if present:
                available.add(signal)

        versions[version] = VersionRecord(
            version=version,
            published_at=parse_time(time_map.get(version)),
            publisher=publisher,
            maintainers=[person["name"] for person in data["maintainers"]],
            deprecated="deprecated" in data,
            deprecation_message=data.get("deprecated"),
            tarball_url=dist.get("tarball"),
            integrity=dist.get("integrity"),
            shasum=dist.get("shasum"),
            has_install_scripts=any(key in scripts for key in INSTALL_SCRIPTS),
            scripts=scripts,
            repository_url=normalize_repository_url(data["repository"] or document["repository"]),
            has_provenance=bool(dist.get("attestations")),
            dependencies=data["dependencies"],
        )

    unpublished = time_map.get("unpublished") if isinstance(time_map.get("unpublished"), dict) else None

    listed_in_time = [
        key for key in time_map
        if key not in TIME_META_KEYS and key not in versions
    ]
    tombstone_versions = unpublished["versions"] if unpublished else []

    return PackageHistory(
        ecosystem="npm",
        name=name,
        status="unpublished" if unpublished and not versions else "ok",
        dist_tags=document["dist-tags"],
        created=parse_time(time_map.get("created")),
        modified=parse_time(time_map.get("modified")),
        current_maintainers=document["maintainers"],
        versions=versions,
        unpublished_versions=sorted(set(listed_in_time) | set(tombstone_versions)),
        raw_available_fields=sorted(available),
        unavailable_signals=[],
        source=source,
    )


# ============================================================
# SERVICE
# ============================================================

class PackumentService:

    def __init__(self, http, cache, registry_url: str, max_bytes: int, ttl_hours: float, stats=None):
        """
        registry_url: e.g. https://registry.npmjs.org (no trailing /).
        """

        self.http = http
        self.cache = cache
        self.registry_url = registry_url.rstrip("/")
        self.registry_host = urlsplit(self.registry_url).hostname
        self.max_bytes = max_bytes
        self.ttl_seconds = ttl_hours * 3600
        self.stats = stats

    def packument_url(self, name: str) -> str:
        return f"{self.registry_url}/{registry_path(name)}"

    def get_packument(self, name: str) -> PackageHistory | Unavailable:
        """
        Normalized history of an npm package, or Unavailable(reason).
        """

        try:
            validate_npm_name(name, legacy=True)
        except InvalidPackageName:
            return Unavailable("invalid_name")

        logger.debug("Fetching packument for %s", name)

        fetched = fetch_document(
            self.http,
            self.cache,
            ecosystem="npm",
            name=name,
            kind="packument",
            url=self.packument_url(name),
            max_bytes=self.max_bytes,
            ttl_seconds=self.ttl_seconds,
            allowed_hosts={self.registry_host},
            transform=trim_packument,
            # Full document: the abbreviated install format lacks the
            # maintainer and time fields.
            headers={"Accept": "application/json"},
            stats=self.stats,
        )

        if not isinstance(fetched, FetchedDocument):
            return fetched

        return normalize_packument(name, fetched.data, fetched.source)
