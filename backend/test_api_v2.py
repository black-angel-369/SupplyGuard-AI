import json
import logging
import threading
import time
import zlib
from dataclasses import replace
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from pydantic import BaseModel

import backend.main as main
from backend.main import app
from backend.schemas_v2 import ScanResultV2


PROJECT_ROOT = Path(__file__).resolve().parent.parent

SAMPLE_LOCKFILE = PROJECT_ROOT / "dependency_test" / "package-lock.json"

PYTHON_FIXTURES = PROJECT_ROOT / "ml_engines" / "python_deps" / "fixtures"

POLL_TIMEOUT_SECONDS = 120

# Must never appear in logs or in any stored column.
SECRET = "SECRET-LOCKFILE-MARKER-7f3a9c"


@pytest.fixture
def services(tmp_path, monkeypatch):
    """
    Fresh job store and runner under tmp_path for each test.
    """

    settings = replace(
        main.current_settings(),
        data_dir=tmp_path / "data",
        cache_dir=tmp_path / "cache",
    )

    fresh = main.build_v2_services(settings)
    monkeypatch.setattr(app.state, "v2", fresh)

    yield fresh

    fresh.runner.shutdown(wait=True)
    fresh.store.close()


@pytest.fixture
def client(services):
    return TestClient(app)


def submit(client, *files, field="files"):

    return client.post(
        "/api/v2/scans",
        files=[(field, (name, content, "application/octet-stream")) for name, content in files],
    )


def wait_for(client, scan_id, statuses=("completed", "failed", "cancelled")):

    deadline = time.monotonic() + POLL_TIMEOUT_SECONDS
    seen = []

    while time.monotonic() < deadline:

        body = client.get(f"/api/v2/scans/{scan_id}").json()
        seen.append(body)

        if body["status"] in statuses:
            return body, seen

        time.sleep(0.05)

    raise AssertionError(f"scan did not finish: {seen[-1]}")


def undeclared_fields(model, path="$"):

    found = [f"{path}.{name}" for name in (model.model_extra or {})]

    for name in type(model).model_fields:
        value = getattr(model, name)
        children = (
            list(value.values()) if isinstance(value, dict)
            else value if isinstance(value, list)
            else [value]
        )

        for index, child in enumerate(children):
            if isinstance(child, BaseModel):
                found.extend(undeclared_fields(child, f"{path}.{name}[{index}]"))

    return found


def sample_lockfile():
    return ("package-lock.json", SAMPLE_LOCKFILE.read_bytes())


# ------------------------------------------------------------
# SUBMIT, POLL, RESULT
# ------------------------------------------------------------

def test_submit_returns_202_and_completes_with_stage_progress(client):

    response = submit(client, sample_lockfile())

    assert response.status_code == 202

    body = response.json()
    scan_id = body["scan_id"]

    assert len(scan_id) == 32
    assert body["status"] == "queued"
    assert body["links"] == {
        "self": f"/api/v2/scans/{scan_id}",
        "result": f"/api/v2/scans/{scan_id}/result",
        "cancel": f"/api/v2/scans/{scan_id}/cancel",
        "report_json": f"/api/v2/scans/{scan_id}/report.json",
        "report_pdf": f"/api/v2/scans/{scan_id}/report.pdf",
    }

    final, _ = wait_for(client, scan_id)

    assert final["status"] == "completed"
    assert [stage["name"] for stage in final["stages"]] == [
        "validate", "parse", "graph", "blast", "typosquat", "package_metadata", "maintainer", "package_acquisition",
        "behavioral", "exposure", "aggregate", "unified", "serialize",
    ]
    assert {stage["status"] for stage in final["stages"]} == {"completed"}
    assert all(stage["started_at"] and stage["finished_at"] for stage in final["stages"])
    assert all(stage["duration_seconds"] >= 0 for stage in final["stages"])
    assert final["inputs"][0]["sha256"] == final["input_sha256"]
    assert final["input_size"] == SAMPLE_LOCKFILE.stat().st_size


def test_result_legacy_scan_equals_v1_response(client):

    scan_id = submit(client, sample_lockfile()).json()["scan_id"]
    wait_for(client, scan_id)

    result = client.get(f"/api/v2/scans/{scan_id}/result")

    assert result.status_code == 200

    body = result.json()
    v1 = client.post(
        "/api/v1/scan",
        files={"file": ("package-lock.json", SAMPLE_LOCKFILE.read_bytes(), "application/json")},
    ).json()

    assert body["schema_version"] == "3.0"
    assert body["legacy_scan"] == v1
    assert body["engines"]["typosquat"]["status"] == "completed"
    # Offline: the stage runs, but no sources are available.
    assert body["engines"]["behavioral"]["status"] == "completed"
    assert body["engines"]["behavioral"]["coverage"]["source_unavailable"] == body["engines"]["behavioral"]["coverage"]["targets"]


def test_result_matches_v2_schema_exactly(client):

    scan_id = submit(client, sample_lockfile()).json()["scan_id"]
    wait_for(client, scan_id)

    body = client.get(f"/api/v2/scans/{scan_id}/result").json()
    model = ScanResultV2.model_validate(body)

    assert undeclared_fields(model) == []
    assert model.model_dump(mode="json") == body


def test_npm_result_ids_are_namespaced(client):

    scan_id = submit(client, sample_lockfile()).json()["scan_id"]
    wait_for(client, scan_id)

    body = client.get(f"/api/v2/scans/{scan_id}/result").json()
    npm = body["ecosystems"]["npm"]
    legacy_ids = {node["id"] for node in body["legacy_scan"]["dependency_graph"]["nodes"]}

    assert all(node["id"].startswith("npm::node_modules/") for node in npm["dependency_graph"]["nodes"])
    assert {node["raw_id"] for node in npm["dependency_graph"]["nodes"]} == legacy_ids
    assert all(
        edge["source"].startswith("npm::") and edge["target"].startswith("npm::")
        for edge in npm["dependency_graph"]["edges"]
    )
    # The v1 shape keeps raw package-lock paths.
    assert not any(node_id.startswith("npm::") for node_id in legacy_ids)


# ------------------------------------------------------------
# ERRORS AND STATES
# ------------------------------------------------------------

@pytest.mark.parametrize("scan_id", ["nope", "A" * 32, "0" * 31, "../../etc/passwd"])
def test_bad_scan_id_returns_404(client, scan_id):

    for path in ("", "/result"):
        response = client.get(f"/api/v2/scans/{scan_id}{path}")
        assert response.status_code == 404

    assert client.post(f"/api/v2/scans/{scan_id}/cancel").status_code == 404
    assert client.delete(f"/api/v2/scans/{scan_id}").status_code == 404


def test_unknown_but_well_formed_scan_id_returns_404(client):

    assert client.get(f"/api/v2/scans/{'0' * 32}").status_code == 404


@pytest.fixture
def blocked_graph(monkeypatch):
    """
    Make the npm graph stage wait until released.
    """

    started = threading.Event()
    release = threading.Event()
    original = main.create_dependency_graph

    def blocking(dependencies):
        started.set()
        release.wait(timeout=60)
        return original(dependencies)

    monkeypatch.setattr(main, "create_dependency_graph", blocking)

    yield started, release

    release.set()


def test_result_before_completion_returns_409(client, blocked_graph):

    started, release = blocked_graph

    scan_id = submit(client, sample_lockfile()).json()["scan_id"]
    assert started.wait(timeout=30)

    response = client.get(f"/api/v2/scans/{scan_id}/result")

    assert response.status_code == 409
    assert response.json()["detail"] == "Scan is not completed (status: running)."

    status = client.get(f"/api/v2/scans/{scan_id}").json()
    stages = {stage["name"]: stage["status"] for stage in status["stages"]}

    assert stages["validate"] == "completed"
    assert stages["parse"] == "completed"
    assert stages["graph"] == "running"
    assert stages["serialize"] == "pending"

    # A running scan cannot be deleted.
    assert client.delete(f"/api/v2/scans/{scan_id}").status_code == 409

    release.set()
    final, _ = wait_for(client, scan_id)

    assert final["status"] == "completed"


def test_cancel_running_scan_stops_at_next_stage(client, blocked_graph):

    started, release = blocked_graph

    scan_id = submit(client, sample_lockfile()).json()["scan_id"]
    assert started.wait(timeout=30)

    response = client.post(f"/api/v2/scans/{scan_id}/cancel")

    assert response.status_code == 202
    assert response.json() == {"scan_id": scan_id, "status": "running", "cancel_requested": True}

    release.set()
    final, _ = wait_for(client, scan_id)
    stages = {stage["name"]: stage["status"] for stage in final["stages"]}

    assert final["status"] == "cancelled"
    assert stages["graph"] == "completed"
    assert stages["blast"] == "skipped"
    assert stages["serialize"] == "skipped"

    assert client.get(f"/api/v2/scans/{scan_id}/result").status_code == 409
    assert client.post(f"/api/v2/scans/{scan_id}/cancel").status_code == 409

    # Finished scans can be deleted.
    assert client.delete(f"/api/v2/scans/{scan_id}").status_code == 204
    assert client.get(f"/api/v2/scans/{scan_id}").status_code == 404


def test_cancel_queued_scan(tmp_path, monkeypatch, blocked_graph):

    started, release = blocked_graph

    settings = replace(
        main.current_settings(),
        data_dir=tmp_path / "data",
        cache_dir=tmp_path / "cache",
        scan_workers=1,
    )
    services = main.build_v2_services(settings)
    monkeypatch.setattr(app.state, "v2", services)
    client = TestClient(app)

    try:
        first = submit(client, sample_lockfile()).json()["scan_id"]
        assert started.wait(timeout=30)

        # The only worker is busy, so this one stays queued.
        second = submit(client, sample_lockfile()).json()["scan_id"]

        response = client.post(f"/api/v2/scans/{second}/cancel")

        assert response.status_code == 202
        assert response.json()["status"] == "cancelled"

        release.set()

        assert wait_for(client, first)[0]["status"] == "completed"

        record = client.get(f"/api/v2/scans/{second}").json()

        assert record["status"] == "cancelled"
        assert {stage["status"] for stage in record["stages"]} == {"skipped"}
    finally:
        release.set()
        services.runner.shutdown(wait=True)
        services.store.close()


def test_history_pagination(client):

    ids = []

    for _ in range(3):
        scan_id = submit(client, sample_lockfile()).json()["scan_id"]
        wait_for(client, scan_id)
        ids.append(scan_id)

    page = client.get("/api/v2/scans", params={"limit": 2, "offset": 0}).json()

    assert page["total"] == 3
    assert page["limit"] == 2
    assert [item["scan_id"] for item in page["items"]] == [ids[2], ids[1]]

    item = page["items"][0]

    assert item["stages_completed"] == item["stages_total"] == 13
    assert "stages" not in item
    assert "result" not in item and "legacy_scan" not in item

    rest = client.get("/api/v2/scans", params={"limit": 2, "offset": 2}).json()

    assert [item["scan_id"] for item in rest["items"]] == [ids[0]]
    assert client.get("/api/v2/scans", params={"limit": 0}).status_code == 422


def test_retention_prunes_old_finished_scans(tmp_path, monkeypatch):

    settings = replace(
        main.current_settings(),
        data_dir=tmp_path / "data",
        cache_dir=tmp_path / "cache",
        job_retention=2,
    )
    services = main.build_v2_services(settings)
    monkeypatch.setattr(app.state, "v2", services)
    monkeypatch.setattr(services, "settings_provider", lambda: settings)
    client = TestClient(app)

    try:
        for _ in range(4):
            scan_id = submit(client, sample_lockfile()).json()["scan_id"]
            wait_for(client, scan_id)

        assert client.get("/api/v2/scans").json()["total"] <= 3
    finally:
        services.runner.shutdown(wait=True)
        services.store.close()


# ------------------------------------------------------------
# ENGINE UNAVAILABLE
# ------------------------------------------------------------

def test_v2_completes_without_typosquat_while_v1_returns_503(client, monkeypatch):

    monkeypatch.setattr(main, "typosquat_detector", None)

    v1 = client.post(
        "/api/v1/scan",
        files={"file": ("package-lock.json", SAMPLE_LOCKFILE.read_bytes(), "application/json")},
    )

    assert v1.status_code == 503

    scan_id = submit(client, sample_lockfile()).json()["scan_id"]
    final, _ = wait_for(client, scan_id)
    stages = {stage["name"]: stage for stage in final["stages"]}

    assert final["status"] == "completed"
    assert stages["typosquat"]["status"] == "unavailable"
    assert stages["typosquat"]["detail"] == "The AI Typosquat Engine is currently unavailable."
    assert stages["aggregate"]["status"] == "completed"

    body = client.get(f"/api/v2/scans/{scan_id}/result").json()

    assert body["engines"]["typosquat"] == {
        "status": "unavailable",
        "ecosystems": {"npm": "unavailable"},
        "detail": "The AI Typosquat Engine is currently unavailable.",
        "coverage": None,
    }
    assert body["ecosystems"]["npm"]["risk"]["typosquat_coverage"] == "unavailable"
    assert body["ecosystems"]["npm"]["typosquat"]["packages_checked"] == 0
    assert body["legacy_scan"]["analysis_stage"]["typosquat"] == "unavailable"
    assert body["legacy_scan"]["typosquat"]["findings"] == []
    assert body["legacy_scan"]["risk_summary"]["components"]["typosquat"]["score"] == 0

    ScanResultV2.model_validate(body)


def test_v2_without_risk_aggregator_has_no_legacy_scan(client, monkeypatch):

    monkeypatch.setattr(main, "risk_aggregator", None)

    scan_id = submit(client, sample_lockfile()).json()["scan_id"]
    final, _ = wait_for(client, scan_id)

    assert final["status"] == "completed"

    body = client.get(f"/api/v2/scans/{scan_id}/result").json()

    assert body["legacy_scan"] is None
    assert body["engines"]["risk_aggregation"]["status"] == "unavailable"
    assert body["ecosystems"]["npm"]["risk"]["risk_summary"] is None


# ------------------------------------------------------------
# FAILED JOBS
# ------------------------------------------------------------

def test_parse_error_fails_job_with_sanitized_detail(client):

    content = json.dumps({
        "lockfileVersion": SECRET,
        "packages": {"node_modules/a": {"version": "1.0.0"}},
    }).encode()

    scan_id = submit(client, ("package-lock.json", content)).json()["scan_id"]
    final, _ = wait_for(client, scan_id)
    stages = {stage["name"]: stage["status"] for stage in final["stages"]}

    assert final["status"] == "failed"
    assert final["error_detail"] == (
        "Unsupported lockfileVersion. This parser currently supports version 3 only."
    )
    assert stages["validate"] == "completed"
    assert stages["parse"] == "failed"
    assert stages["graph"] == "skipped"


def test_unexpected_error_fails_job_with_generic_detail(client, monkeypatch):

    def failing_graph(dependencies):
        raise KeyError(f"node_modules/{SECRET}")

    monkeypatch.setattr(main, "create_dependency_graph", failing_graph)

    scan_id = submit(client, sample_lockfile()).json()["scan_id"]
    final, _ = wait_for(client, scan_id)

    assert final["status"] == "failed"
    assert final["error_detail"] == (
        "An internal error occurred while analyzing the dependency file."
    )


# ------------------------------------------------------------
# UPLOAD VALIDATION AND ROUTING
# ------------------------------------------------------------

def test_legacy_single_file_field(client):

    response = submit(client, sample_lockfile(), field="file")

    assert response.status_code == 202
    assert wait_for(client, response.json()["scan_id"])[0]["status"] == "completed"


@pytest.mark.parametrize("files, status, detail", [
    ([("notes.txt", b"x")], 400, "Unsupported file name. Supported files: "),
    ([("package.json", b"{}")], 400, "Unsupported file name."),
    ([("package-lock.json", b"")], 400, "Uploaded file is empty."),
    (
        [("package-lock.json", b"{}"), ("package-lock.json", b"{}")],
        400,
        "Upload at most one lockfile per ecosystem (2 npm lockfiles were uploaded).",
    ),
    (
        [("uv.lock", b"version = 1"), ("requirements.txt", b"a==1")],
        400,
        "Upload at most one lockfile per ecosystem (2 pypi lockfiles were uploaded).",
    ),
    ([("pyproject.toml", b"[project]")], 400, "pyproject.toml and Pipfile are only used"),
    ([(f"requirements-{index}.txt", b"a==1") for index in range(6)], 400,
     "A scan accepts at most 5 files."),
])
def test_invalid_uploads_are_rejected_synchronously(client, files, status, detail):

    response = submit(client, *files)

    assert response.status_code == status
    assert response.json()["detail"].startswith(detail)
    assert client.get("/api/v2/scans").json()["total"] == 0


def test_supported_file_list_is_reported(client):

    detail = submit(client, ("Gemfile.lock", b"x")).json()["detail"]

    for name in ("package-lock.json", "uv.lock", "poetry.lock", "Pipfile.lock",
                 "requirements.txt", "pyproject.toml", "Pipfile"):
        assert name in detail


def test_single_oversized_upload_uses_v1_message(client, monkeypatch):

    monkeypatch.setattr(main, "MAX_UPLOAD_BYTES", 1024)

    response = submit(client, ("package-lock.json", b" " * 1025))

    assert response.status_code == 413
    assert response.json()["detail"] == (
        "Uploaded file is too large. The maximum size is 1,024 bytes."
    )


def test_total_upload_size_is_limited(client, monkeypatch):

    monkeypatch.setattr(main, "MAX_UPLOAD_BYTES", 1024)

    response = submit(
        client,
        ("package-lock.json", b" " * 600),
        ("uv.lock", b" " * 600),
    )

    assert response.status_code == 413
    assert response.json()["detail"] == (
        "Uploaded files are too large. The maximum total size is 1,024 bytes."
    )


def test_requirements_variants_are_routed(client):

    for name in ("requirements-dev.txt", "requirements/base.txt", "requirements\\prod.txt"):
        response = submit(client, (name, b"requests==2.32.3\n"))
        assert response.status_code == 202, name
        assert wait_for(client, response.json()["scan_id"])[0]["status"] == "completed"


# ------------------------------------------------------------
# MULTI-ECOSYSTEM
# ------------------------------------------------------------

def test_mixed_npm_and_pypi_scan(client):

    response = submit(
        client,
        sample_lockfile(),
        ("poetry.lock", (PYTHON_FIXTURES / "poetry_v2.lock").read_bytes()),
        ("pyproject.toml", (PYTHON_FIXTURES / "pyproject.toml").read_bytes()),
    )

    assert response.status_code == 202

    scan_id = response.json()["scan_id"]
    final, _ = wait_for(client, scan_id)

    assert final["status"] == "completed"
    assert final["input_kind"] == "npm+pypi"
    assert [item["role"] for item in final["inputs"]] == ["lockfile", "lockfile", "manifest"]

    body = client.get(f"/api/v2/scans/{scan_id}/result").json()
    ScanResultV2.model_validate(body)

    npm = body["ecosystems"]["npm"]
    pypi = body["ecosystems"]["pypi"]

    npm_ids = {node["id"] for node in npm["dependency_graph"]["nodes"]}
    pypi_ids = {node["id"] for node in pypi["dependency_graph"]["nodes"]}

    assert all(node_id.startswith("npm::") for node_id in npm_ids)
    assert pypi_ids == {
        "pypi::certifi", "pypi::colorama", "pypi::pysocks",
        "pypi::pytest", "pypi::requests", "pypi::toolkit",
    }
    assert not npm_ids & pypi_ids

    assert ("pypi::requests", "pypi::certifi") in {
        (edge["source"], edge["target"]) for edge in pypi["dependency_graph"]["edges"]
    }

    assert pypi["input"]["manifest"] == "pyproject.toml"
    assert pypi["project"] == {"name": "demo-service", "format": "poetry.lock", "lockfile_version": "2.1"}
    assert pypi["direct_dependencies_known"] is True
    # Phase 5: PyPI typosquat detection runs (PEP 503 names).
    assert pypi["typosquat"]["status"] == "completed"
    assert pypi["typosquat"]["packages_checked"] > 0
    assert pypi["risk"]["status"] == "completed"

    assert body["engines"]["typosquat"]["status"] == "completed"
    assert body["engines"]["typosquat"]["ecosystems"] == {"npm": "completed", "pypi": "completed"}
    assert set(body["engines"]["typosquat"]["coverage"]["ecosystems"]) == {"npm", "pypi"}

    # v1 output is unchanged by the extra ecosystem.
    v1 = client.post(
        "/api/v1/scan",
        files={"file": ("package-lock.json", SAMPLE_LOCKFILE.read_bytes(), "application/json")},
    ).json()

    assert body["legacy_scan"] == v1


def test_pypi_only_scan_without_graph(client):

    scan_id = submit(
        client,
        ("Pipfile.lock", (PYTHON_FIXTURES / "Pipfile.lock").read_bytes()),
    ).json()["scan_id"]

    final, _ = wait_for(client, scan_id)
    stages = {stage["name"]: stage["status"] for stage in final["stages"]}

    assert final["status"] == "completed"
    # Phase 5: PyPI-only scans get typosquat detection too.
    assert stages["typosquat"] == "completed"

    body = client.get(f"/api/v2/scans/{scan_id}/result").json()
    pypi = body["ecosystems"]["pypi"]

    assert pypi["typosquat"]["status"] == "completed"

    assert body["legacy_scan"] is None
    assert "npm" not in body["ecosystems"]
    assert pypi["graph_available"] is False
    assert pypi["direct_dependencies_known"] is False
    assert pypi["dependency_statistics"]["direct"] is None
    assert pypi["dependency_graph"]["edges"] == []
    assert {node["direct"] for node in pypi["dependency_graph"]["nodes"]} == {None}
    assert pypi["risk"]["status"] == "not_applicable"
    assert any("Direct dependencies unknown" in item for item in pypi["limitations"])


def test_python_parse_error_fails_job(client):

    scan_id = submit(client, ("uv.lock", b"version = 1\n[[package]\n")).json()["scan_id"]
    final, _ = wait_for(client, scan_id)

    assert final["status"] == "failed"
    assert final["error_detail"] == "Invalid uv.lock: the file is not valid TOML."


# ------------------------------------------------------------
# NO LOCKFILE CONTENT IN LOGS OR STORAGE
# ------------------------------------------------------------

@pytest.fixture
def captured_logs():

    lines = []

    class ListHandler(logging.Handler):
        def emit(self, record):
            lines.append(self.format(record))

    handler = ListHandler(level=logging.DEBUG)
    handler.setFormatter(logging.Formatter(main.LOG_FORMAT))
    handler.addFilter(main.ScanIdFilter())

    supplyguard_logger = logging.getLogger("supplyguard")
    previous_level = supplyguard_logger.level
    supplyguard_logger.setLevel(logging.DEBUG)
    supplyguard_logger.addHandler(handler)

    try:
        yield lines
    finally:
        supplyguard_logger.removeHandler(handler)
        supplyguard_logger.setLevel(previous_level)


def database_text(store):
    """
    Every stored value (results decompressed) plus the raw database
    and WAL bytes, lower-cased.
    """

    rows = store._connection.execute("SELECT * FROM scans").fetchall()
    parts = []

    for row in rows:
        for key in row.keys():
            value = row[key]
            if key == "result_json" and value is not None:
                parts.append(zlib.decompress(value).decode("utf-8"))
            elif value is not None:
                parts.append(str(value))

    for suffix in ("", "-wal"):
        path = Path(str(store.path) + suffix)
        if path.exists():
            parts.append(path.read_bytes().decode("latin-1"))

    return "\n".join(parts).lower()


def test_lockfile_content_is_never_logged_or_stored(client, services, captured_logs):

    secret = SECRET.lower()

    # 1. A successful scan. The sentinel sits in lockfile fields that
    #    are not part of the analysis output.
    successful = json.dumps({
        "name": "demo",
        "lockfileVersion": 3,
        "packages": {
            "": {"name": "demo", "dependencies": {"left-pad": "^1.0.0"},
                 "description": SECRET},
            "node_modules/left-pad": {
                "version": "1.3.0",
                "resolved": f"https://registry.example.com/{SECRET}.tgz",
                "integrity": f"sha512-{SECRET}",
                "license": SECRET,
                "engines": {"node": SECRET},
                "bin": {"left-pad": f"{SECRET}.js"},
            },
        },
    }).encode()

    # 2. A failed scan whose parser message would echo the sentinel.
    failing = json.dumps({
        "lockfileVersion": SECRET,
        "packages": {"node_modules/a": {}},
    }).encode()

    # 3. A failed scan whose *package name* is the sentinel.
    sentinel_package = json.dumps({
        "lockfileVersion": 3,
        "packages": {f"node_modules/{secret}": {"version": "1.0.0"}},
    }).encode()

    def failing_graph(dependencies):
        raise KeyError(next(iter(dependencies)))

    ids = []

    for content in (successful, failing):
        scan_id = submit(client, ("package-lock.json", content)).json()["scan_id"]
        wait_for(client, scan_id)
        ids.append(scan_id)

    original = main.create_dependency_graph
    main.create_dependency_graph = failing_graph

    try:
        scan_id = submit(client, ("package-lock.json", sentinel_package)).json()["scan_id"]
        assert wait_for(client, scan_id)[0]["status"] == "failed"
    finally:
        main.create_dependency_graph = original

    # 4. Python files too.
    requirements = (
        f"--index-url https://user:{SECRET}@pypi.example/simple\n"
        "requests==2.32.3\n"
        f"# {SECRET}\n"
    ).encode()

    scan_id = submit(client, ("requirements.txt", requirements)).json()["scan_id"]
    assert wait_for(client, scan_id)[0]["status"] == "completed"

    assert client.get(f"/api/v2/scans/{ids[0]}").json()["status"] == "completed"
    assert client.get(f"/api/v2/scans/{ids[1]}").json()["status"] == "failed"

    leaked = [line for line in captured_logs if secret in line.lower()]

    assert not leaked, f"lockfile content leaked into logs: {leaked}"
    assert secret not in database_text(services.store)

    # Worker log lines carry the job's full scan ID.
    assert any(f"[scan={ids[0]}]" in line for line in captured_logs)


# ------------------------------------------------------------
# HEALTH
# ------------------------------------------------------------

def test_health_reports_future_engines_additively(client):

    engines = client.get("/api/v1/health").json()["engines"]

    assert engines["blast_radius"] == "ready"
    assert engines["dependency_graph"] == "ready"
    assert engines["behavioral"] == "ready"
    assert engines["maintainer"] == "offline"
    # Tests run with SUPPLYGUARD_OFFLINE=1 (conftest.py).
    assert engines["package_acquisition"] == "offline"


def test_openapi_documents_v2(client):

    paths = client.get("/openapi.json").json()["paths"]

    assert set(paths["/api/v2/scans"]) == {"get", "post"}
    assert set(paths["/api/v2/scans/{scan_id}"]) == {"get", "delete"}
    assert "post" in paths["/api/v2/scans/{scan_id}/cancel"]
    assert "get" in paths["/api/v2/scans/{scan_id}/result"]
    assert paths["/api/v2/scans"]["post"]["responses"]["202"]
