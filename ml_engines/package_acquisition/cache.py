"""
On-disk acquisition cache rooted at SUPPLYGUARD_CACHE_DIR.

    tarballs/<h[0:2]>/<h[2:4]>/<h[0:64]><ext>   content-addressed,
                                               immutable artifacts
    metadata.db  (sqlite3, WAL)
        packuments  registry documents (npm packuments, PyPI project /
                    simple / per-version / provenance JSON), stored
                    trimmed, email-free and zlib-compressed
        downloads   weekly download counts
        artifacts   digest -> sha512 path index and LRU access time
        analysis    reserved for engine results (Phases 3-5), keyed by
                    artifact integrity + analyzer version

Artifacts are written atomically (temporary file in the same folder,
then os.replace), which also works on Windows. Every path is checked
to resolve under the cache root. Loading an artifact re-hashes it, so
a tampered cache file is treated as a miss.

File names use the first 64 hex characters of the sha512 (Phase 10):
the full 128-character name made paths about 240 characters long in a
typical Windows checkout, close to MAX_PATH (260). The database keeps
the full digest and every load re-hashes the file, so the shorter name
loses no integrity. Files stored under the old full-length name are
moved to the short name the first time they are read or stored.
"""

import hashlib
import json
import logging
import os
import re
import sqlite3
import tempfile
import threading
import zlib
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path


logger = logging.getLogger("supplyguard.acquisition.cache")

# Hex characters of the sha512 used as the artifact file name (Phase 10).
ARTIFACT_NAME_HEX = 64

ARTIFACT_EXTENSIONS = (".tgz", ".tar.gz", ".tar.bz2", ".zip", ".whl")

HEX = re.compile(r"^[0-9a-f]+$")

DIGEST_LENGTHS = {"sha512": 128, "sha384": 96, "sha256": 64, "sha1": 40}

SCHEMA = (
    """CREATE TABLE IF NOT EXISTS packuments (
        ecosystem TEXT NOT NULL,
        name TEXT NOT NULL,
        kind TEXT NOT NULL,
        fetched_at TEXT NOT NULL,
        etag TEXT,
        status TEXT NOT NULL,
        body_zlib BLOB,
        size INTEGER NOT NULL,
        PRIMARY KEY (ecosystem, name, kind)
    )""",
    """CREATE TABLE IF NOT EXISTS downloads (
        ecosystem TEXT NOT NULL,
        name TEXT NOT NULL,
        period TEXT NOT NULL,
        fetched_at TEXT NOT NULL,
        count INTEGER,
        PRIMARY KEY (ecosystem, name, period)
    )""",
    """CREATE TABLE IF NOT EXISTS artifacts (
        digest TEXT PRIMARY KEY,
        sha512_hex TEXT NOT NULL,
        extension TEXT NOT NULL,
        size INTEGER NOT NULL,
        stored_at TEXT NOT NULL,
        accessed_at TEXT NOT NULL
    )""",
    "CREATE INDEX IF NOT EXISTS artifacts_sha512 ON artifacts (sha512_hex)",
    """CREATE TABLE IF NOT EXISTS analysis (
        key TEXT PRIMARY KEY,
        analyzer TEXT NOT NULL,
        analyzer_version TEXT NOT NULL,
        created_at TEXT NOT NULL,
        body_zlib BLOB NOT NULL
    )""",
)


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def to_iso(value: datetime) -> str:
    return value.isoformat(timespec="milliseconds").replace("+00:00", "Z")


def from_iso(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


@dataclass(frozen=True)
class CachedDocument:

    body: bytes | None
    etag: str | None
    fetched_at: datetime
    status: str
    size: int

    def age_seconds(self, now: datetime | None = None) -> float:
        return ((now or utc_now()) - self.fetched_at).total_seconds()


class AcquisitionCache:

    def __init__(self, root):
        """
        Open (creating if needed) the cache under root.
        """

        self.root = Path(root).resolve()
        self.root.mkdir(parents=True, exist_ok=True)
        self.tarball_root = self._inside(self.root / "tarballs")
        self.tarball_root.mkdir(exist_ok=True)

        self._lock = threading.Lock()
        self._closed = False
        self._connection = sqlite3.connect(
            str(self._inside(self.root / "metadata.db")),
            check_same_thread=False,
            isolation_level=None,
            timeout=30,
        )

        with self._lock:
            self._connection.execute("PRAGMA journal_mode=WAL")
            self._connection.execute("PRAGMA synchronous=NORMAL")

            for statement in SCHEMA:
                self._connection.execute(statement)

    # --------------------------------------------------------
    # HELPERS
    # --------------------------------------------------------

    def _inside(self, path: Path) -> Path:
        """
        path resolved; RuntimeError if it is not under the cache root.
        """

        resolved = Path(path).resolve()

        if not resolved.is_relative_to(self.root):
            raise RuntimeError("Cache path is outside the cache directory.")

        return resolved

    def _execute(self, sql: str, parameters=()):
        """
        Run one write statement under the lock; returns the row count
        (0 once closed).
        """

        with self._lock:

            if self._closed:
                return 0

            return self._connection.execute(sql, parameters).rowcount

    def _fetch(self, sql: str, parameters=(), one: bool = True):
        """
        Run a query and fetch its rows under the lock (the connection
        is shared between threads, so a cursor must never be read
        outside it). None / [] once closed.
        """

        with self._lock:

            if self._closed:
                return None if one else []

            cursor = self._connection.execute(sql, parameters)

            return cursor.fetchone() if one else cursor.fetchall()

    def close(self) -> None:
        """
        Close the database. Later calls become no-ops, so background
        fetches that outlive a scan cannot fail on a closed handle.
        """

        with self._lock:

            if not self._closed:
                self._closed = True
                self._connection.close()

    # --------------------------------------------------------
    # REGISTRY DOCUMENTS
    # --------------------------------------------------------

    def get_document(self, ecosystem: str, name: str, kind: str) -> CachedDocument | None:

        row = self._fetch(
            "SELECT fetched_at, etag, status, body_zlib, size FROM packuments "
            "WHERE ecosystem = ? AND name = ? AND kind = ?",
            (ecosystem, name, kind),
        )

        if row is None:
            return None

        body = zlib.decompress(row[3]) if row[3] is not None else None

        return CachedDocument(
            body=body,
            etag=row[1],
            fetched_at=from_iso(row[0]),
            status=row[2],
            size=row[4],
        )

    def put_document(
        self,
        ecosystem: str,
        name: str,
        kind: str,
        body: bytes | None,
        status: str = "ok",
        etag: str | None = None,
    ) -> None:
        """
        Store a (trimmed, email-free) registry document, or a negative
        entry (status "not_found"/"gone", body None).
        """

        self._execute(
            "INSERT OR REPLACE INTO packuments (ecosystem, name, kind, fetched_at, "
            "etag, status, body_zlib, size) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (
                ecosystem,
                name,
                kind,
                to_iso(utc_now()),
                etag,
                status,
                zlib.compress(body) if body is not None else None,
                len(body) if body is not None else 0,
            ),
        )

    def touch_document(self, ecosystem: str, name: str, kind: str) -> None:
        """
        Mark a document as freshly revalidated (HTTP 304).
        """

        self._execute(
            "UPDATE packuments SET fetched_at = ? WHERE ecosystem = ? AND name = ? AND kind = ?",
            (to_iso(utc_now()), ecosystem, name, kind),
        )

    # --------------------------------------------------------
    # DOWNLOADS
    # --------------------------------------------------------

    def get_downloads(self, ecosystem: str, name: str, period: str):
        """
        (count or None, fetched_at) or None if not cached.
        """

        row = self._fetch(
            "SELECT count, fetched_at FROM downloads WHERE ecosystem = ? AND name = ? AND period = ?",
            (ecosystem, name, period),
        )

        return None if row is None else (row[0], from_iso(row[1]))

    def put_downloads(self, ecosystem: str, name: str, period: str, count: int | None) -> None:

        self._execute(
            "INSERT OR REPLACE INTO downloads (ecosystem, name, period, fetched_at, count) "
            "VALUES (?, ?, ?, ?, ?)",
            (ecosystem, name, period, to_iso(utc_now()), count),
        )

    # --------------------------------------------------------
    # ARTIFACTS
    # --------------------------------------------------------

    def artifact_path(self, sha512_hex: str, extension: str) -> Path:

        if len(sha512_hex) != 128 or not HEX.match(sha512_hex):
            raise ValueError("Artifact key must be a sha512 hex digest.")

        if extension not in ARTIFACT_EXTENSIONS:
            raise ValueError("Unsupported artifact extension.")

        return self._inside(
            self.tarball_root / sha512_hex[:2] / sha512_hex[2:4] / f"{sha512_hex[:ARTIFACT_NAME_HEX]}{extension}"
        )

    def legacy_artifact_path(self, sha512_hex: str, extension: str) -> Path:
        """
        Where caches written before Phase 10 kept the artifact (full
        128-character name).
        """

        path = self.artifact_path(sha512_hex, extension)

        return self._inside(path.with_name(f"{sha512_hex}{extension}"))

    def _migrate_legacy(self, sha512_hex: str, extension: str) -> Path:
        """
        The artifact path, after moving a legacy full-length file there.
        """

        path = self.artifact_path(sha512_hex, extension)

        if not path.exists():
            legacy = self.legacy_artifact_path(sha512_hex, extension)

            try:
                os.replace(legacy, path)
            except OSError:
                pass

        return path

    def store_artifact(self, data: bytes, extension: str) -> str:
        """
        Store data content-addressed; return its sha512 hex. Every
        digest (sha512, sha384, sha256, sha1) is indexed for lookup.
        """

        digests = {algorithm: hashlib.new(algorithm, data).hexdigest() for algorithm in DIGEST_LENGTHS}
        sha512_hex = digests["sha512"]
        path = self._migrate_legacy(sha512_hex, extension)

        if not path.exists():

            path.parent.mkdir(parents=True, exist_ok=True)
            handle = tempfile.NamedTemporaryFile(
                dir=path.parent, prefix=".tmp-", suffix=".part", delete=False
            )

            try:
                with handle:
                    handle.write(data)
                    handle.flush()
                    os.fsync(handle.fileno())

                os.replace(handle.name, path)
            except BaseException:
                Path(handle.name).unlink(missing_ok=True)
                raise

        now = to_iso(utc_now())

        for algorithm, value in digests.items():
            self._execute(
                "INSERT OR REPLACE INTO artifacts (digest, sha512_hex, extension, size, "
                "stored_at, accessed_at) VALUES (?, ?, ?, ?, ?, ?)",
                (f"{algorithm}:{value}", sha512_hex, extension, len(data), now, now),
            )

        return sha512_hex

    def find_artifact(self, algorithm: str, hex_digest: str) -> bytes | None:
        """
        The cached artifact whose `algorithm` digest is hex_digest, or
        None. The file is re-hashed; a mismatch is a miss.
        """

        hex_digest = hex_digest.lower()

        if algorithm not in DIGEST_LENGTHS or len(hex_digest) != DIGEST_LENGTHS[algorithm]:
            return None

        row = self._fetch(
            "SELECT sha512_hex, extension FROM artifacts WHERE digest = ?",
            (f"{algorithm}:{hex_digest}",),
        )

        if row is None:
            return None

        path = self._migrate_legacy(row[0], row[1])

        try:
            data = path.read_bytes()
        except OSError:
            return None

        if hashlib.sha512(data).hexdigest() != row[0]:
            logger.warning("Cached artifact failed its integrity check; ignoring it")
            return None

        self._execute(
            "UPDATE artifacts SET accessed_at = ? WHERE sha512_hex = ?",
            (to_iso(utc_now()), row[0]),
        )

        return data

    # --------------------------------------------------------
    # ANALYSIS RESULTS (Phases 3-5)
    # --------------------------------------------------------

    @staticmethod
    def analysis_key(artifact_integrity: str, analyzer: str, analyzer_version: str) -> str:
        return f"{analyzer}@{analyzer_version}:{artifact_integrity}"

    def get_analysis(self, key: str) -> dict | None:

        row = self._fetch("SELECT body_zlib FROM analysis WHERE key = ?", (key,))

        return None if row is None else json.loads(zlib.decompress(row[0]))

    def put_analysis(self, key: str, analyzer: str, analyzer_version: str, body: dict) -> None:

        self._execute(
            "INSERT OR REPLACE INTO analysis (key, analyzer, analyzer_version, created_at, body_zlib) "
            "VALUES (?, ?, ?, ?, ?)",
            (
                key,
                analyzer,
                analyzer_version,
                to_iso(utc_now()),
                zlib.compress(json.dumps(body, separators=(",", ":")).encode("utf-8")),
            ),
        )

    # --------------------------------------------------------
    # SIZE AND PRUNING
    # --------------------------------------------------------

    def size_report(self) -> dict:
        """
        Bytes used by artifacts and by the metadata database.
        """

        row = self._fetch(
            "SELECT COUNT(DISTINCT sha512_hex), "
            "COALESCE(SUM(size), 0) FROM (SELECT sha512_hex, MAX(size) AS size "
            "FROM artifacts GROUP BY sha512_hex)"
        )
        count, artifact_bytes = row if row is not None else (0, 0)

        database_bytes = sum(
            path.stat().st_size
            for path in self.root.glob("metadata.db*")
            if path.is_file()
        )

        return {
            "artifact_count": count,
            "artifact_bytes": artifact_bytes,
            "metadata_bytes": database_bytes,
            "total_bytes": artifact_bytes + database_bytes,
        }

    def prune(self, max_bytes: int) -> int:
        """
        Delete least-recently-accessed artifacts until they use at most
        max_bytes. Returns the number of artifacts removed.
        """

        rows = self._fetch(
            "SELECT sha512_hex, extension, MAX(size), MAX(accessed_at) FROM artifacts "
            "GROUP BY sha512_hex ORDER BY MAX(accessed_at) ASC",
            one=False,
        )
        total = sum(row[2] for row in rows)
        removed = 0

        for sha512_hex, extension, size, _ in rows:

            if total <= max_bytes:
                break

            self.artifact_path(sha512_hex, extension).unlink(missing_ok=True)
            self.legacy_artifact_path(sha512_hex, extension).unlink(missing_ok=True)
            self._execute("DELETE FROM artifacts WHERE sha512_hex = ?", (sha512_hex,))
            total -= size
            removed += 1

        return removed
