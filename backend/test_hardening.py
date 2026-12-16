import json
import threading

import pytest
from fastapi.testclient import TestClient

import backend.main as main
from backend.main import app


ALLOWED_ORIGIN = "http://localhost:5174"
DISALLOWED_ORIGIN = "http://evil.example.com"


@pytest.fixture(scope="module")
def client():
    return TestClient(app)


def upload(client, content):
    return client.post(
        "/api/v1/scan",
        files={"file": ("package-lock.json", content, "application/json")},
    )


def lockfile_with_packages(count):
    packages = {"": {"name": "demo", "version": "1.0.0"}}

    for index in range(count):
        packages[f"node_modules/pkg-{index}"] = {"version": "1.0.0"}

    return json.dumps({
        "name": "demo",
        "lockfileVersion": 3,
        "packages": packages,
    }).encode()


# ------------------------------------------------------------
# CORS
# ------------------------------------------------------------

def test_cors_preflight_rejects_unknown_origin(client):

    response = client.options(
        "/api/v1/scan",
        headers={
            "Origin": DISALLOWED_ORIGIN,
            "Access-Control-Request-Method": "POST",
        },
    )

    assert response.status_code == 400
    assert "access-control-allow-origin" not in response.headers


def test_cors_simple_request_from_unknown_origin_gets_no_allow_header(client):

    response = client.get(
        "/api/v1/health",
        headers={"Origin": DISALLOWED_ORIGIN},
    )

    assert response.status_code == 200
    assert "access-control-allow-origin" not in response.headers


def test_cors_allows_local_frontend_origin(client):

    response = client.options(
        "/api/v1/scan",
        headers={
            "Origin": ALLOWED_ORIGIN,
            "Access-Control-Request-Method": "POST",
        },
    )

    assert response.status_code == 200
    assert response.headers["access-control-allow-origin"] == ALLOWED_ORIGIN


def test_cors_origins_from_environment(monkeypatch):

    monkeypatch.setenv(
        "SUPPLYGUARD_CORS_ORIGINS",
        " https://supplyguard.example.com/ , http://localhost:8080 ,",
    )

    assert main.get_cors_origins() == [
        "https://supplyguard.example.com",
        "http://localhost:8080",
    ]


def test_cors_origins_default_when_unset(monkeypatch):

    monkeypatch.delenv("SUPPLYGUARD_CORS_ORIGINS", raising=False)

    assert main.get_cors_origins() == main.DEFAULT_CORS_ORIGINS


# ------------------------------------------------------------
# CONFIGURABLE LIMITS
# ------------------------------------------------------------

def test_limit_defaults():

    assert main.MAX_UPLOAD_BYTES == 10 * 1024 * 1024
    assert main.MAX_PACKAGES == 20_000


@pytest.mark.parametrize("value", ["abc", "0", "-5"])
def test_invalid_limit_environment_value_raises(monkeypatch, value):

    monkeypatch.setenv("SUPPLYGUARD_MAX_PACKAGES", value)

    with pytest.raises(RuntimeError, match="SUPPLYGUARD_MAX_PACKAGES"):
        main.get_positive_int_env("SUPPLYGUARD_MAX_PACKAGES", 20_000)


def test_limit_from_environment(monkeypatch):

    monkeypatch.setenv("SUPPLYGUARD_MAX_UPLOAD_BYTES", "2048")

    assert main.get_positive_int_env("SUPPLYGUARD_MAX_UPLOAD_BYTES", 1) == 2048


# ------------------------------------------------------------
# UPLOAD SIZE (413)
# ------------------------------------------------------------

def test_upload_over_default_10_mb_returns_413(client):

    content = b" " * (10 * 1024 * 1024 + 1)

    response = upload(client, content)

    assert response.status_code == 413
    assert response.json()["detail"] == (
        "Uploaded file is too large. The maximum size is 10 MB."
    )


def test_upload_size_limit_is_configurable(client, monkeypatch):

    monkeypatch.setattr(main, "MAX_UPLOAD_BYTES", 1024)

    content = lockfile_with_packages(1)
    content += b" " * (1025 - len(content))

    response = upload(client, content)

    assert response.status_code == 413
    assert response.json()["detail"].endswith("maximum size is 1,024 bytes.")

    # Exactly at the limit is accepted by the size check.
    at_limit = lockfile_with_packages(1)
    at_limit += b" " * (1024 - len(at_limit))

    assert upload(client, at_limit).status_code == 200


# ------------------------------------------------------------
# PACKAGE COUNT (400)
# ------------------------------------------------------------

def test_lockfile_over_default_package_limit_returns_400(client):

    response = upload(client, lockfile_with_packages(20_001))

    assert response.status_code == 400
    assert "exceeds the limit of 20000" in response.json()["detail"]


def test_package_limit_is_configurable(client, monkeypatch):

    monkeypatch.setattr(main, "MAX_PACKAGES", 3)

    response = upload(client, lockfile_with_packages(4))

    assert response.status_code == 400
    assert "lists 4 packages, which exceeds the limit of 3" in response.json()["detail"]

    assert upload(client, lockfile_with_packages(3)).status_code == 200


# ------------------------------------------------------------
# HEALTH STAYS RESPONSIVE DURING A SCAN
# ------------------------------------------------------------

def test_health_responds_while_scan_is_running(monkeypatch):

    scan_started = threading.Event()
    release_scan = threading.Event()
    original_create_graph = main.create_dependency_graph

    def blocking_create_graph(dependencies):
        scan_started.set()
        release_scan.wait(timeout=30)
        return original_create_graph(dependencies)

    monkeypatch.setattr(main, "create_dependency_graph", blocking_create_graph)

    scan_responses = []
    health_responses = []

    # Used as a context manager, TestClient serves every request on one
    # shared event loop (like uvicorn). Without it each request gets its
    # own loop and a blocked loop would go unnoticed.
    with TestClient(app) as shared_client:

        scan_thread = threading.Thread(
            target=lambda: scan_responses.append(
                upload(shared_client, lockfile_with_packages(2))
            ),
            daemon=True,
        )
        scan_thread.start()

        try:
            assert scan_started.wait(timeout=30)

            # The scan is now blocked inside the pipeline. If the
            # endpoint were async it would hold the event loop and
            # health could only answer after the scan finished.
            health_thread = threading.Thread(
                target=lambda: health_responses.append(
                    shared_client.get("/api/v1/health")
                ),
                daemon=True,
            )
            health_thread.start()
            health_thread.join(timeout=5)

            assert health_responses, "health did not respond during the scan"
            assert health_responses[0].status_code == 200
            assert not scan_responses, "scan finished before health responded"
        finally:
            release_scan.set()
            scan_thread.join(timeout=60)

    assert scan_responses[0].status_code == 200
