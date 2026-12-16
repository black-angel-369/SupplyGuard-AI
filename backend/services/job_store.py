"""
Persistent scan job storage (stdlib sqlite3).

One row per /api/v2 scan. The uploaded files are never stored: only
their names, sizes and sha256 digests. Results are JSON compressed
with zlib. Error details must be sanitized strings (no exception
messages, which can echo lockfile values).

The connection is shared between threads (check_same_thread=False)
and every statement runs under one lock, so concurrent stage updates
from worker threads cannot interleave a read-modify-write.

Phase 7: "completed_partial" is a finished scan whose time budget cut
optional work short (the result says what was skipped); stage records
carry duration_seconds; generated reports (PDF bytes) are cached in the
"reports" table keyed by scan id, report kind and report version, and
deleted with their scan.
"""

import json
import logging
import sqlite3
import threading
import uuid
import zlib
from datetime import datetime, timezone
from pathlib import Path


logger = logging.getLogger("supplyguard.jobs")

SCHEMA_VERSION = "3.0"

JOB_STATUSES = ("queued", "running", "completed", "completed_partial", "failed", "cancelled")

TERMINAL_STATUSES = ("completed", "completed_partial", "failed", "cancelled")

# A result exists and can be fetched / reported on.
RESULT_STATUSES = ("completed", "completed_partial")

STAGE_STATUSES = (
    "pending",
    "running",
    "completed",
    "skipped",
    "failed",
    "unavailable",
)

INTERRUPTED_DETAIL = "Interrupted by server restart"

CREATE_TABLE = """
CREATE TABLE IF NOT EXISTS scans (
    scan_id TEXT PRIMARY KEY,
    owner_id TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    status TEXT NOT NULL,
    input_kind TEXT NOT NULL,
    input_name TEXT NOT NULL,
    input_sha256 TEXT NOT NULL,
    input_size INTEGER NOT NULL,
    inputs_json TEXT NOT NULL,
    stages_json TEXT NOT NULL,
    error_detail TEXT,
    result_json BLOB,
    schema_version TEXT NOT NULL
)
"""

CREATE_REPORTS_TABLE = """
CREATE TABLE IF NOT EXISTS reports (
    scan_id TEXT NOT NULL,
    kind TEXT NOT NULL,
    report_version TEXT NOT NULL,
    created_at TEXT NOT NULL,
    content BLOB NOT NULL,
    PRIMARY KEY (scan_id, kind, report_version)
)
"""

CREATE_INDEX = (
    "CREATE INDEX IF NOT EXISTS scans_created_at "
    "ON scans (created_at)"
)

SUMMARY_COLUMNS = (
    "scan_id, owner_id, created_at, updated_at, status, input_kind, "
    "input_name, input_sha256, input_size, inputs_json, "
    "stages_json, error_detail, schema_version"
)


def utc_now():
    """
    ISO-8601 UTC timestamp with milliseconds, e.g.
    2026-10-28T12:00:00.123Z.
    """

    return (
        datetime.now(timezone.utc)
        .isoformat(timespec="milliseconds")
        .replace("+00:00", "Z")
    )


def new_scan_id():

    return uuid.uuid4().hex


def compress_result(result):

    return zlib.compress(
        json.dumps(
            result,
            separators=(",", ":"),
            allow_nan=False,
        ).encode("utf-8")
    )


def decompress_result(blob):

    return json.loads(zlib.decompress(blob).decode("utf-8"))


class JobStore:
    """
    sqlite3-backed store for scan jobs at database_path, which must
    resolve inside data_dir.
    """

    def __init__(self, database_path, data_dir=None):

        path = Path(database_path).resolve()

        if data_dir is not None:
            base = Path(data_dir).resolve()

            if not path.is_relative_to(base):
                raise RuntimeError(
                    "The job database path is outside the "
                    "configured data directory."
                )

        path.parent.mkdir(parents=True, exist_ok=True)

        self.path = path
        self._lock = threading.Lock()
        self._connection = sqlite3.connect(
            str(path),
            check_same_thread=False,
            isolation_level=None,  # autocommit; we use explicit BEGIN
            timeout=30,
        )
        self._connection.row_factory = sqlite3.Row

        with self._lock:
            self._connection.execute("PRAGMA journal_mode=WAL")
            self._connection.execute("PRAGMA synchronous=NORMAL")
            self._connection.execute(CREATE_TABLE)
            columns = {
                row["name"]
                for row in self._connection.execute("PRAGMA table_info(scans)")
            }
            if "owner_id" not in columns:
                self._connection.execute("ALTER TABLE scans ADD COLUMN owner_id TEXT")
            self._connection.execute(CREATE_INDEX)
            self._connection.execute(CREATE_REPORTS_TABLE)

    # --------------------------------------------------------
    # INTERNAL HELPERS
    # --------------------------------------------------------

    def _fetch_row(self, scan_id, columns=SUMMARY_COLUMNS):

        return self._connection.execute(
            f"SELECT {columns} FROM scans WHERE scan_id = ?",
            (scan_id,),
        ).fetchone()

    @staticmethod
    def _row_to_record(row):

        record = {
            key: row[key]
            for key in row.keys()
            if key not in ("owner_id", "inputs_json", "stages_json", "result_json")
        }

        record["inputs"] = json.loads(row["inputs_json"])
        record["stages"] = json.loads(row["stages_json"])

        return record

    def _update(self, scan_id, **fields):
        """
        Set fields (plus updated_at). Returns False if the scan does
        not exist. Caller holds the lock.
        """

        fields["updated_at"] = utc_now()

        assignments = ", ".join(f"{name} = ?" for name in fields)

        cursor = self._connection.execute(
            f"UPDATE scans SET {assignments} WHERE scan_id = ?",
            (*fields.values(), scan_id),
        )

        return cursor.rowcount > 0

    # --------------------------------------------------------
    # PUBLIC API
    # --------------------------------------------------------

    def create(
        self,
        *,
        input_kind,
        input_name,
        input_sha256,
        input_size,
        stage_names,
        inputs=(),
        scan_id=None,
        owner_id=None,
    ):
        """
        Insert a queued scan with every stage pending. inputs is a
        list of {name, ecosystem, role, sha256, size} dicts (never
        file contents). Returns the new record.
        """

        scan_id = scan_id or new_scan_id()
        now = utc_now()

        stages = [
            {
                "name": name,
                "status": "pending",
                "started_at": None,
                "finished_at": None,
                "detail": None,
                "duration_seconds": None,
            }
            for name in stage_names
        ]

        with self._lock:
            self._connection.execute(
                "INSERT INTO scans (scan_id, created_at, updated_at, "
                "owner_id, status, input_kind, input_name, input_sha256, "
                "input_size, inputs_json, stages_json, error_detail, "
                "result_json, schema_version) "
                "VALUES (?, ?, ?, ?, 'queued', ?, ?, ?, ?, ?, ?, NULL, "
                "NULL, ?)",
                (
                    scan_id,
                    now,
                    now,
                    owner_id,
                    input_kind,
                    input_name,
                    input_sha256,
                    int(input_size),
                    json.dumps(list(inputs)),
                    json.dumps(stages),
                    SCHEMA_VERSION,
                ),
            )

        return self.get(scan_id)

    def set_status(self, scan_id, status):

        if status not in JOB_STATUSES:
            raise ValueError(f"Unknown job status {status!r}.")

        with self._lock:
            return self._update(scan_id, status=status)

    def update_stage(self, scan_id, name, status, detail=None, duration_seconds=None):
        """
        Set one stage's status. "running" records started_at; any
        other non-pending status records finished_at (and
        duration_seconds when given). Returns False if the scan or
        stage does not exist.
        """

        if status not in STAGE_STATUSES:
            raise ValueError(f"Unknown stage status {status!r}.")

        with self._lock:

            row = self._fetch_row(scan_id, "stages_json")

            if row is None:
                return False

            stages = json.loads(row["stages_json"])
            now = utc_now()

            for stage in stages:

                if stage["name"] != name:
                    continue

                stage["status"] = status
                stage["detail"] = detail

                if duration_seconds is not None:
                    stage["duration_seconds"] = duration_seconds

                if status == "running":
                    stage["started_at"] = now
                    stage["finished_at"] = None
                elif status != "pending":
                    stage["finished_at"] = now

                break

            else:
                return False

            return self._update(scan_id, stages_json=json.dumps(stages))

    def complete(self, scan_id, result, status="completed"):
        """
        Store the result and mark the scan completed (or
        completed_partial).
        """

        if status not in RESULT_STATUSES:
            raise ValueError("complete() status must be completed or completed_partial.")

        blob = compress_result(result)

        with self._lock:
            return self._update(
                scan_id,
                status=status,
                result_json=blob,
                error_detail=None,
            )

    def fail(self, scan_id, detail, status="failed"):
        """
        Mark the scan failed (or cancelled). detail must already be
        sanitized. Stages still pending/running become skipped /
        failed (cancelled for status="cancelled").
        """

        if status not in ("failed", "cancelled"):
            raise ValueError("fail() status must be failed or cancelled.")

        with self._lock:

            row = self._fetch_row(scan_id, "stages_json")

            if row is None:
                return False

            stages = json.loads(row["stages_json"])
            now = utc_now()

            for stage in stages:

                if stage["status"] == "running":
                    stage["status"] = "failed" if status == "failed" else "skipped"
                    stage["finished_at"] = now
                elif stage["status"] == "pending":
                    stage["status"] = "skipped"

            return self._update(
                scan_id,
                status=status,
                error_detail=detail,
                stages_json=json.dumps(stages),
            )

    def cancel(self, scan_id, detail="Cancelled by user."):

        return self.fail(scan_id, detail, status="cancelled")

    def get(self, scan_id, owner_id=None):
        """
        The scan record without its result, or None.
        """

        with self._lock:
            if owner_id is None:
                row = self._fetch_row(scan_id)
            else:
                row = self._connection.execute(
                    f"SELECT {SUMMARY_COLUMNS} FROM scans WHERE scan_id = ? AND owner_id = ?",
                    (scan_id, owner_id),
                ).fetchone()

        return None if row is None else self._row_to_record(row)

    def get_result(self, scan_id):
        """
        The decompressed result dict, or None if there is none.
        """

        with self._lock:
            row = self._fetch_row(scan_id, "result_json")

        if row is None or row["result_json"] is None:
            return None

        return decompress_result(row["result_json"])

    def list(self, limit=20, offset=0, owner_id=None):
        """
        (records newest first without results, total count).
        """

        with self._lock:
            if owner_id is None:
                rows = self._connection.execute(
                    f"SELECT {SUMMARY_COLUMNS} FROM scans "
                    "ORDER BY created_at DESC, rowid DESC LIMIT ? OFFSET ?",
                    (int(limit), int(offset)),
                ).fetchall()
                total = self._connection.execute(
                    "SELECT COUNT(*) FROM scans"
                ).fetchone()[0]
            else:
                rows = self._connection.execute(
                    f"SELECT {SUMMARY_COLUMNS} FROM scans WHERE owner_id = ? "
                    "ORDER BY created_at DESC, rowid DESC LIMIT ? OFFSET ?",
                    (owner_id, int(limit), int(offset)),
                ).fetchall()
                total = self._connection.execute(
                    "SELECT COUNT(*) FROM scans WHERE owner_id = ?",
                    (owner_id,),
                ).fetchone()[0]

        return [self._row_to_record(row) for row in rows], total

    def delete(self, scan_id, owner_id=None):

        with self._lock:
            if owner_id is None:
                cursor = self._connection.execute(
                    "DELETE FROM scans WHERE scan_id = ?",
                    (scan_id,),
                )
            else:
                cursor = self._connection.execute(
                    "DELETE FROM scans WHERE scan_id = ? AND owner_id = ?",
                    (scan_id, owner_id),
                )
            if cursor.rowcount:
                self._connection.execute("DELETE FROM reports WHERE scan_id = ?", (scan_id,))

        return cursor.rowcount > 0

    def get_report(self, scan_id, kind, report_version):
        """
        Cached report bytes, or None.
        """

        with self._lock:
            row = self._connection.execute(
                "SELECT content FROM reports WHERE scan_id = ? AND kind = ? AND report_version = ?",
                (scan_id, kind, report_version),
            ).fetchone()

        return None if row is None else bytes(row["content"])

    def put_report(self, scan_id, kind, report_version, content):
        """
        Cache generated report bytes for a scan that still exists.
        """

        with self._lock:
            if self._fetch_row(scan_id, "scan_id") is None:
                return False

            self._connection.execute(
                "INSERT OR REPLACE INTO reports (scan_id, kind, report_version, created_at, content) "
                "VALUES (?, ?, ?, ?, ?)",
                (scan_id, kind, report_version, utc_now(), sqlite3.Binary(content)),
            )

        return True

    def prune(self, retention):
        """
        Keep the newest `retention` scans; delete older finished
        ones. Queued and running scans are never pruned. Returns the
        number deleted.
        """

        if retention <= 0:
            raise ValueError("retention must be positive.")

        placeholders = ", ".join("?" for _ in TERMINAL_STATUSES)

        with self._lock:
            cursor = self._connection.execute(
                "DELETE FROM scans WHERE scan_id IN ("
                "SELECT scan_id FROM scans "
                "ORDER BY created_at DESC, rowid DESC "
                "LIMIT -1 OFFSET ?"
                f") AND status IN ({placeholders})",
                (int(retention), *TERMINAL_STATUSES),
            )
            self._connection.execute(
                "DELETE FROM reports WHERE scan_id NOT IN (SELECT scan_id FROM scans)"
            )

        if cursor.rowcount:
            logger.info("Pruned %d old scans", cursor.rowcount)

        return cursor.rowcount

    def recover_interrupted(self):
        """
        Mark scans left queued or running by a previous process as
        failed. Call once at startup, before accepting new scans.
        """

        with self._lock:
            rows = self._connection.execute(
                "SELECT scan_id FROM scans "
                "WHERE status IN ('queued', 'running')"
            ).fetchall()

        for row in rows:
            self.fail(row["scan_id"], INTERRUPTED_DETAIL)

        if rows:
            logger.warning(
                "Marked %d interrupted scans as failed", len(rows)
            )

        return len(rows)

    def close(self):

        with self._lock:
            self._connection.close()
