"""
Integration test fixtures (Phase 10): full /api/v2 scans in offline
mode against a private copy of the committed demo cache
(demo/offline_cache), with every external connection blocked.

Run with: python -m pytest -m integration

backend.main is imported inside the fixtures, never at module level:
pytest loads conftest files of "test*" folders before the root
conftest's pytest_configure sets SUPPLYGUARD_OFFLINE and the temporary
data / cache folders, so a module-level import would build the app
with the real settings for the whole test session.
"""

import shutil
import time
from dataclasses import replace
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from evaluation.historical.socket_guard import block_network

PROJECT_ROOT = Path(__file__).resolve().parents[2]

DEMO_CACHE = PROJECT_ROOT / "demo" / "offline_cache"

NPM_LOCKFILE = PROJECT_ROOT / "dependency_test" / "package-lock.json"

PYTHON_PROJECT = PROJECT_ROOT / "dependency_test_python"

FINISHED = ("completed", "completed_partial", "failed", "cancelled")

POLL_TIMEOUT_SECONDS = 180


@pytest.fixture(scope="session")
def demo_cache_copy(tmp_path_factory):
    """
    One pristine copy of the demo cache per session (scans write
    analysis rows into the cache they use).
    """

    if not (DEMO_CACHE / "metadata.db").is_file():
        pytest.skip("demo/offline_cache is missing (see demo/README.md)")

    target = tmp_path_factory.mktemp("demo") / "cache"
    shutil.copytree(DEMO_CACHE, target, ignore=shutil.ignore_patterns("MANIFEST.json"))
    return target


@pytest.fixture
def offline_app(tmp_path, monkeypatch, demo_cache_copy):
    """
    build(**settings_overrides) -> TestClient for an offline app whose
    cache is a fresh copy of the demo cache (or cache_dir=... to use
    another one). Network access other than loopback raises.
    """

    import backend.main as main
    from backend.main import app

    created = []

    def build(cache_dir=None, **overrides):

        cache = cache_dir
        if cache is None:
            cache = tmp_path / f"cache{len(created)}"
            shutil.copytree(demo_cache_copy, cache)

        settings = replace(
            main.current_settings(), offline=True, data_dir=tmp_path / f"data{len(created)}", cache_dir=cache,
            **overrides,
        )
        monkeypatch.setattr(main, "current_settings", lambda: settings)
        services = main.build_v2_services(settings)
        monkeypatch.setattr(app.state, "v2", services)
        created.append(services)
        return TestClient(app)

    with block_network(allow_loopback=True):
        yield build

    for services in created:
        services.runner.shutdown(wait=True)
        services.store.close()


def upload(client, files):

    response = client.post(
        "/api/v2/scans",
        files=[("files", (name, content, "application/octet-stream")) for name, content in files],
    )

    assert response.status_code == 202, response.text
    return response.json()["scan_id"]


def wait(client, scan_id, statuses=FINISHED):

    deadline = time.monotonic() + POLL_TIMEOUT_SECONDS

    while time.monotonic() < deadline:
        body = client.get(f"/api/v2/scans/{scan_id}").json()

        if body["status"] in statuses:
            return body

        time.sleep(0.1)

    raise AssertionError(f"scan {scan_id} did not finish: {body['status']}")


def npm_files():
    return [("package-lock.json", NPM_LOCKFILE.read_bytes())]


def python_files():
    return [
        ("uv.lock", (PYTHON_PROJECT / "uv.lock").read_bytes()),
        ("pyproject.toml", (PYTHON_PROJECT / "pyproject.toml").read_bytes()),
    ]
