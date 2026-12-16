"""
Phase 10 hardening controls (docs/upgrade/SECURITY_REVIEW.md): security
headers, gzip, rate limiting, CORS allowlist on /api/v2, log injection,
and the JSON / TOML structure guards on uploads.
"""

import gzip
import json
import logging
from dataclasses import replace
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

import backend.main as main
from backend.main import app
from backend.security import ControlCharacterFilter, RateLimiter, strip_control_characters
from backend.services.log_utils import log_exception_without_message
from ml_engines.blast_radius.package_lock_parser import check_json_structure, parse_package_lock_bytes
from ml_engines.python_deps.common import MAX_NESTING_DEPTH, LockfileError, check_structure
from ml_engines.python_deps.dispatch import parse_python_lockfile

PROJECT_ROOT = Path(__file__).resolve().parent.parent

SAMPLE_LOCKFILE = (PROJECT_ROOT / "dependency_test" / "package-lock.json").read_bytes()


@pytest.fixture
def make_client(tmp_path, monkeypatch):

    created = []

    def build(**overrides):
        settings = replace(
            main.current_settings(), data_dir=tmp_path / "data", cache_dir=tmp_path / "cache", **overrides
        )
        services = main.build_v2_services(settings)
        monkeypatch.setattr(app.state, "v2", services)
        created.append(services)
        return TestClient(app)

    yield build

    for services in created:
        services.runner.shutdown(wait=True)
        services.store.close()


def submit(client, content=SAMPLE_LOCKFILE, name="package-lock.json", headers=None):
    return client.post(
        "/api/v2/scans", files=[("files", (name, content, "application/json"))], headers=headers or {}
    )


# --- headers -----------------------------------------------------------------


def test_api_responses_carry_security_headers(make_client):

    client = make_client()

    for path in ("/api/v1/health", "/api/v2/scans", "/api/v2/scans/" + "0" * 32):
        response = client.get(path)

        assert response.headers["x-content-type-options"] == "nosniff"
        assert response.headers["x-frame-options"] == "DENY"
        assert response.headers["cache-control"] == "no-store"
        assert response.headers["referrer-policy"] == "no-referrer"


def test_html_docs_get_a_content_security_policy(make_client):

    response = make_client().get("/docs")

    assert response.status_code == 200
    assert "frame-ancestors 'none'" in response.headers["content-security-policy"]
    assert "content-security-policy" not in make_client().get("/api/v1/health").headers


def test_large_json_is_gzipped_when_accepted(make_client):

    client = make_client()
    response = client.get("/openapi.json", headers={"Accept-Encoding": "gzip"})

    assert response.headers.get("content-encoding") == "gzip"
    assert response.json()["info"]["title"] == "SupplyGuard API"

    raw = client.get("/openapi.json", headers={"Accept-Encoding": "identity"})

    assert "content-encoding" not in raw.headers


# --- rate limiting -------------------------------------------------------------


def test_rate_limiter_window():

    now = [0.0]
    limiter = RateLimiter(2, window_seconds=60, clock=lambda: now[0])

    assert limiter.check("a") == (True, 0)
    assert limiter.check("a") == (True, 0)
    allowed, retry = limiter.check("a")

    assert not allowed and 1 <= retry <= 61
    assert limiter.check("b") == (True, 0)

    now[0] = 61.0

    assert limiter.check("a") == (True, 0)


def test_scan_submissions_are_rate_limited_with_429(make_client):

    client = make_client(scan_rate_limit_per_minute=2)
    statuses = [submit(client).status_code for _ in range(3)]
    response = submit(client)

    assert statuses == [202, 202, 429]
    assert response.status_code == 429
    assert "Too many scans submitted" in response.json()["detail"]
    assert int(response.headers["retry-after"]) >= 1
    # Reads are never rate limited.
    assert client.get("/api/v2/scans").status_code == 200


def test_investigation_body_over_the_limit_is_413(make_client):

    body = json.dumps({"mode": "investigate", "packages": [], "pad": "x" * 70_000})
    response = make_client().post(
        "/api/v2/scans", content=body, headers={"Content-Type": "application/json"}
    )

    assert response.status_code == 413
    assert "x" * 20 not in response.text


# --- CORS ------------------------------------------------------------------------


def test_v2_cors_allows_only_listed_origins(make_client):

    client = make_client()
    allowed = client.options(
        "/api/v2/scans",
        headers={"Origin": "http://localhost:5174", "Access-Control-Request-Method": "POST"},
    )
    blocked = client.options(
        "/api/v2/scans",
        headers={"Origin": "https://evil.example", "Access-Control-Request-Method": "POST"},
    )

    assert allowed.headers["access-control-allow-origin"] == "http://localhost:5174"
    assert "access-control-allow-origin" not in blocked.headers
    assert "access-control-allow-origin" not in client.get(
        "/api/v2/scans", headers={"Origin": "https://evil.example"}
    ).headers


# --- error responses ---------------------------------------------------------------


def test_error_responses_have_no_stack_traces_or_content(make_client):

    client = make_client()
    hostile = b'{"lockfileVersion": 3, "packages": {"Traceback-MARKER\\n": ' + b"[" * 100 + b"]" * 100 + b"}}"
    response = submit(client, hostile)

    assert response.status_code in (400, 202)

    if response.status_code == 202:
        scan_id = response.json()["scan_id"]
        for _ in range(400):
            body = client.get(f"/api/v2/scans/{scan_id}").json()
            if body["status"] in ("completed", "failed", "cancelled"):
                break
        text = json.dumps(body)
    else:
        text = response.text

    assert "Traceback" not in text and "MARKER" not in text and 'File "' not in text


# --- log injection -------------------------------------------------------------------


def test_control_characters_in_log_arguments_are_replaced():

    record = logging.LogRecord("supplyguard.test", logging.INFO, __file__, 1, "pkg %s %d", ("evil\nFAKE LINE\r\x1b[31m", 3), None)

    ControlCharacterFilter().filter(record)

    assert record.getMessage() == "pkg evil?FAKE LINE??[31m 3"
    assert strip_control_characters("a b") == "a?b"


def test_traceback_helper_keeps_its_newlines():

    lines = []

    class Collect(logging.Handler):
        def emit(self, record):
            lines.append(self.format(record))

    logger = logging.getLogger("supplyguard.test_security")
    handler = Collect()
    handler.addFilter(ControlCharacterFilter())
    logger.addHandler(handler)

    try:
        try:
            raise ValueError("-".join(("secret", "content")))
        except ValueError as exc:
            log_exception_without_message(logger, "failed", exc)
    finally:
        logger.removeHandler(handler)

    assert "\nTraceback (most recent call last):\n" in lines[0]
    assert "secret-content" not in lines[0]


def test_the_real_handler_has_the_filter():

    handlers = logging.getLogger("supplyguard").handlers

    assert any(
        isinstance(item, ControlCharacterFilter)
        for handler in handlers if getattr(handler, "_supplyguard", False)
        for item in handler.filters
    )


# --- upload structure guards ------------------------------------------------------------


def test_npm_lockfile_depth_and_string_guards():

    with pytest.raises(ValueError, match="nesting is deeper than 64"):
        parse_package_lock_bytes(b"[" * 65 + b"]" * 65)

    with pytest.raises(ValueError, match="longer than 1 MB"):
        parse_package_lock_bytes(b'{"a": "' + b"x" * (1024 * 1024 + 1) + b'"}')

    # Brackets inside strings and escaped quotes do not count.
    check_json_structure('{"a": "' + "[" * 100 + '\\"' + "{" * 100 + '"}')
    check_json_structure("[" * 64 + "]" * 64)

    # The real sample still parses.
    assert parse_package_lock_bytes(SAMPLE_LOCKFILE)


def test_deep_npm_upload_fails_the_job_with_a_clear_message(make_client):

    client = make_client()
    response = submit(client, b"[" * 5000 + b"]" * 5000)

    # v2 parses in the job: the job fails with the sanitized 400 detail.
    assert response.status_code == 202
    scan_id = response.json()["scan_id"]

    for _ in range(600):
        body = client.get(f"/api/v2/scans/{scan_id}").json()
        if body["status"] in ("completed", "failed", "cancelled"):
            break

    # v2 stores only a generic, content-free parse message.
    assert body["status"] == "failed"
    assert body["error_detail"] == "The uploaded dependency file could not be parsed."

    v1 = client.post(
        "/api/v1/scan", files={"file": ("package-lock.json", b"[" * 5000 + b"]" * 5000, "application/json")}
    )

    assert v1.status_code == 400
    assert "nesting is deeper than 64" in v1.json()["detail"]


def test_toml_and_pipfile_guards():

    deep_toml = b"a = " + b"[" * (MAX_NESTING_DEPTH + 1) + b"]" * (MAX_NESTING_DEPTH + 1) + b"\n"

    with pytest.raises(LockfileError, match="nests deeper"):
        parse_python_lockfile("uv.lock", deep_toml)

    deep_json = b"[" * (MAX_NESTING_DEPTH + 1) + b"]" * (MAX_NESTING_DEPTH + 1)

    with pytest.raises(LockfileError, match="nests deeper"):
        parse_python_lockfile("Pipfile.lock", deep_json)

    # Brackets in strings and comments are ignored.
    check_structure('a = "' + "[" * 200 + '"\n# ' + "{" * 200 + "\nb = '''" + "[" * 200 + "'''\n", "uv.lock")

    with pytest.raises(LockfileError, match="larger than 10 MB"):
        check_structure("a" * (10 * 1024 * 1024 + 1), "uv.lock")


def test_gzip_body_is_valid():

    payload = gzip.compress(b"{}")

    assert gzip.decompress(payload) == b"{}"


def test_the_test_session_runs_offline_on_temporary_storage():
    """
    Guard (Phase 10): if any conftest imports backend.main at module
    level, the app is built before the root conftest switches tests to
    offline mode and temporary folders, and unit tests silently reach
    the registries and the real .supplyguard cache.
    """

    settings = main.current_settings()

    assert settings.offline is True
    assert ".supplyguard" not in str(settings.cache_dir)
    assert ".supplyguard" not in str(settings.data_dir)
