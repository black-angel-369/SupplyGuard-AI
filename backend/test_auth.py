from dataclasses import replace
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

import backend.auth as auth
import backend.main as main
from backend.main import app


USER_A = "11111111-1111-1111-1111-111111111111"
USER_B = "22222222-2222-2222-2222-222222222222"


@pytest.fixture
def auth_client(tmp_path, monkeypatch):
    monkeypatch.setenv("SUPPLYGUARD_AUTH_REQUIRED", "1")
    monkeypatch.setenv("SUPPLYGUARD_SUPABASE_URL", "https://supplyguard-test.supabase.co")
    monkeypatch.setenv("SUPPLYGUARD_SUPABASE_ANON_KEY", "public-test-key")

    settings = replace(
        main.current_settings(),
        data_dir=tmp_path / "data",
        cache_dir=tmp_path / "cache",
    )
    services = main.build_v2_services(settings)
    monkeypatch.setattr(app.state, "v2", services)
    profiles = {
        USER_A: {
            "role": "user",
            "subscription_status": "active",
            "subscription_plan": "pro",
            "subscription_expires_at": None,
        },
        USER_B: {
            "role": "user",
            "subscription_status": "pending",
            "subscription_plan": None,
            "subscription_expires_at": None,
        },
    }

    def fake_get(url, headers, timeout, params=None):
        assert headers["apikey"] == "public-test-key"
        token = headers["Authorization"].removeprefix("Bearer ")
        if url.endswith("/auth/v1/user"):
            user_id = {"token-a": USER_A, "token-b": USER_B}.get(token)
            if user_id is None:
                return SimpleNamespace(status_code=401, ok=False, json=lambda: {})
            return SimpleNamespace(status_code=200, ok=True, json=lambda: {"id": user_id})
        user_id = params["id"].removeprefix("eq.")
        return SimpleNamespace(
            status_code=200,
            ok=True,
            json=lambda: [profiles[user_id]] if user_id in profiles else [],
        )

    monkeypatch.setattr(auth.requests, "get", fake_get)
    yield TestClient(app), services
    services.runner.shutdown(wait=True)
    services.store.close()


def _create_owned_scan(store, owner_id):
    return store.create(
        input_kind="npm",
        input_name="package-lock.json",
        input_sha256="0" * 64,
        input_size=1,
        stage_names=["validate"],
        owner_id=owner_id,
    )


def test_scan_api_requires_a_valid_active_subscription(auth_client):
    client, _ = auth_client

    assert client.get("/api/v2/scans").status_code == 401
    assert client.get("/api/v2/scans", headers={"Authorization": "Bearer invalid"}).status_code == 401
    pending = client.get("/api/v2/scans", headers={"Authorization": "Bearer token-b"})
    assert pending.status_code == 403
    assert client.get("/api/v2/scans", headers={"Authorization": "Bearer token-a"}).status_code == 200


def test_scan_history_and_records_are_scoped_to_the_signed_in_user(auth_client):
    client, services = auth_client
    owned = _create_owned_scan(services.store, USER_A)
    other = _create_owned_scan(services.store, USER_B)
    headers = {"Authorization": "Bearer token-a"}

    history = client.get("/api/v2/scans", headers=headers).json()
    assert [item["scan_id"] for item in history["items"]] == [owned["scan_id"]]
    assert client.get(f"/api/v2/scans/{owned['scan_id']}", headers=headers).status_code == 200
    assert client.get(f"/api/v2/scans/{other['scan_id']}", headers=headers).status_code == 404


def test_admin_profile_bypasses_subscription_status(auth_client, monkeypatch):
    client, _ = auth_client
    admin_id = "33333333-3333-3333-3333-333333333333"
    original_get = auth.requests.get

    def fake_get(url, headers, timeout, params=None):
        if url.endswith("/auth/v1/user"):
            return SimpleNamespace(status_code=200, ok=True, json=lambda: {"id": admin_id})
        return SimpleNamespace(
            status_code=200,
            ok=True,
            json=lambda: [{
                "role": "admin",
                "subscription_status": "suspended",
                "subscription_plan": None,
                "subscription_expires_at": None,
            }],
        )

    monkeypatch.setattr(auth.requests, "get", fake_get)
    assert client.get("/api/v2/scans", headers={"Authorization": "Bearer admin"}).status_code == 200
    monkeypatch.setattr(auth.requests, "get", original_get)
