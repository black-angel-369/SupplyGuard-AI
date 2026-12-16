import sqlite3
import threading
import zlib

import pytest

from backend.services.job_store import (
    INTERRUPTED_DETAIL,
    SCHEMA_VERSION,
    JobStore,
)


STAGES = ["validate", "parse", "graph", "blast"]


@pytest.fixture
def store(tmp_path):

    job_store = JobStore(tmp_path / "data" / "supplyguard.db", data_dir=tmp_path / "data")

    yield job_store

    job_store.close()


def create(store, **overrides):

    values = {
        "input_kind": "npm",
        "input_name": "package-lock.json",
        "input_sha256": "0" * 64,
        "input_size": 1234,
        "stage_names": STAGES,
        "inputs": [{"name": "package-lock.json", "ecosystem": "npm", "role": "lockfile",
                    "format": "package-lock.json", "sha256": "0" * 64, "size": 1234}],
    }
    values.update(overrides)

    return store.create(**values)


# ------------------------------------------------------------
# CREATE / UPDATE / COMPLETE / FAIL
# ------------------------------------------------------------

def test_create_records_queued_scan_with_pending_stages(store):

    record = create(store)

    assert len(record["scan_id"]) == 32
    assert record["status"] == "queued"
    assert record["schema_version"] == SCHEMA_VERSION
    assert record["input_size"] == 1234
    assert record["error_detail"] is None
    assert record["created_at"].endswith("Z")
    assert [stage["name"] for stage in record["stages"]] == STAGES
    assert {stage["status"] for stage in record["stages"]} == {"pending"}
    assert "result_json" not in record


def test_update_stage_sets_timestamps(store):

    scan_id = create(store)["scan_id"]

    assert store.update_stage(scan_id, "parse", "running")

    running = store.get(scan_id)["stages"][1]
    assert running["status"] == "running"
    assert running["started_at"] is not None
    assert running["finished_at"] is None

    store.update_stage(scan_id, "parse", "completed", "npm: 3 packages")

    done = store.get(scan_id)["stages"][1]
    assert done["status"] == "completed"
    assert done["finished_at"] >= done["started_at"]
    assert done["detail"] == "npm: 3 packages"


def test_update_unknown_stage_or_scan(store):

    scan_id = create(store)["scan_id"]

    assert store.update_stage(scan_id, "nope", "running") is False
    assert store.update_stage("f" * 32, "parse", "running") is False

    with pytest.raises(ValueError):
        store.update_stage(scan_id, "parse", "exploded")


def test_complete_stores_compressed_result(store, tmp_path):

    scan_id = create(store)["scan_id"]
    result = {"schema_version": SCHEMA_VERSION, "values": list(range(500)), "text": "é✓"}

    store.complete(scan_id, result)

    assert store.get(scan_id)["status"] == "completed"
    assert store.get_result(scan_id) == result

    # The BLOB really is zlib data, not plain JSON.
    raw = sqlite3.connect(str(store.path)).execute(
        "SELECT result_json FROM scans WHERE scan_id = ?", (scan_id,)
    ).fetchone()[0]

    assert isinstance(raw, bytes)
    assert b'"values"' not in raw
    assert zlib.decompress(raw).startswith(b"{")


def test_fail_marks_stages(store):

    scan_id = create(store)["scan_id"]

    store.update_stage(scan_id, "validate", "completed")
    store.update_stage(scan_id, "parse", "running")
    store.fail(scan_id, "Uploaded file is empty.")

    record = store.get(scan_id)

    assert record["status"] == "failed"
    assert record["error_detail"] == "Uploaded file is empty."
    assert [stage["status"] for stage in record["stages"]] == [
        "completed", "failed", "skipped", "skipped",
    ]
    assert store.get_result(scan_id) is None


def test_cancel(store):

    scan_id = create(store)["scan_id"]

    store.update_stage(scan_id, "validate", "running")
    store.cancel(scan_id)

    record = store.get(scan_id)

    assert record["status"] == "cancelled"
    assert record["stages"][0]["status"] == "skipped"


# ------------------------------------------------------------
# LIST / DELETE / PRUNE
# ------------------------------------------------------------

def test_list_is_newest_first_and_paginated(store):

    ids = [create(store)["scan_id"] for _ in range(5)]

    page, total = store.list(limit=2, offset=0)

    assert total == 5
    assert [record["scan_id"] for record in page] == [ids[4], ids[3]]

    page, _ = store.list(limit=2, offset=4)

    assert [record["scan_id"] for record in page] == [ids[0]]


def test_delete(store):

    scan_id = create(store)["scan_id"]

    assert store.delete(scan_id) is True
    assert store.get(scan_id) is None
    assert store.delete(scan_id) is False


def test_owner_filters_list_get_and_delete(store):

    first = create(store, owner_id="user-a")
    second = create(store, owner_id="user-b")

    page, total = store.list(limit=20, offset=0, owner_id="user-a")

    assert total == 1
    assert [record["scan_id"] for record in page] == [first["scan_id"]]
    assert "owner_id" not in page[0]
    assert store.get(second["scan_id"], owner_id="user-a") is None
    assert store.delete(second["scan_id"], owner_id="user-a") is False
    assert store.get(second["scan_id"]) is not None


def test_prune_keeps_newest_and_never_active_scans(store):

    ids = [create(store)["scan_id"] for _ in range(6)]

    for scan_id in ids[1:]:
        store.complete(scan_id, {})

    # ids[0] is the oldest but still queued.
    deleted = store.prune(retention=2)

    remaining = {record["scan_id"] for record in store.list(limit=100)[0]}

    assert deleted == 3
    assert remaining == {ids[0], ids[4], ids[5]}


# ------------------------------------------------------------
# CONCURRENCY
# ------------------------------------------------------------

def test_concurrent_stage_updates_from_four_threads(store):

    stage_names = [f"stage-{index}" for index in range(4)]
    scan_id = create(store, stage_names=stage_names)["scan_id"]
    barrier = threading.Barrier(4)
    errors = []

    def worker(name):
        try:
            barrier.wait()
            for _ in range(25):
                store.update_stage(scan_id, name, "running")
                store.update_stage(scan_id, name, "completed", f"{name} done")
        except Exception as exc:  # pragma: no cover - reported below
            errors.append(exc)

    threads = [threading.Thread(target=worker, args=(name,)) for name in stage_names]

    for thread in threads:
        thread.start()

    for thread in threads:
        thread.join(timeout=30)

    assert not errors

    # No update was lost to an interleaved read-modify-write.
    stages = store.get(scan_id)["stages"]

    assert [(stage["status"], stage["detail"]) for stage in stages] == [
        ("completed", f"{name} done") for name in stage_names
    ]


# ------------------------------------------------------------
# RESTART RECOVERY
# ------------------------------------------------------------

def test_jobs_persist_and_interrupted_ones_fail_after_restart(tmp_path):

    path = tmp_path / "supplyguard.db"

    first = JobStore(path)
    done = create(first)["scan_id"]
    first.complete(done, {"ok": True})
    running = create(first)["scan_id"]
    first.set_status(running, "running")
    first.update_stage(running, "validate", "completed")
    first.update_stage(running, "parse", "running")
    queued = create(first)["scan_id"]
    first.close()

    second = JobStore(path)

    assert second.recover_interrupted() == 2

    assert second.get(done)["status"] == "completed"
    assert second.get_result(done) == {"ok": True}

    for scan_id in (running, queued):
        record = second.get(scan_id)
        assert record["status"] == "failed"
        assert record["error_detail"] == INTERRUPTED_DETAIL

    assert [stage["status"] for stage in second.get(running)["stages"]] == [
        "completed", "failed", "skipped", "skipped",
    ]

    second.close()


def test_database_must_be_inside_data_dir(tmp_path):

    with pytest.raises(RuntimeError, match="outside the configured data directory"):
        JobStore(tmp_path / "elsewhere" / "x.db", data_dir=tmp_path / "data")


def test_wal_mode(store):

    mode = store._connection.execute("PRAGMA journal_mode").fetchone()[0]

    assert mode.lower() == "wal"
