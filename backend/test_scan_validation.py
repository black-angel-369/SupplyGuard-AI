import json

import pytest
from fastapi.testclient import TestClient

from backend.main import app


INVALID_LOCKFILES = {
    "missing_packages": (
        json.dumps({"name": "demo", "lockfileVersion": 3}).encode(),
        "missing the 'packages' section",
    ),
    "root_only": (
        json.dumps({
            "name": "demo",
            "lockfileVersion": 3,
            "packages": {"": {"name": "demo", "version": "1.0.0"}},
        }).encode(),
        "does not contain any installed packages",
    ),
    "invalid_utf8": (
        b'{"name": "\xff\xfe", "lockfileVersion": 3, "packages": {}}',
        "not valid UTF-8 text",
    ),
}


@pytest.fixture(scope="module")
def client():
    return TestClient(app)


def upload(client, content):
    return client.post(
        "/api/v1/scan",
        files={"file": ("package-lock.json", content, "application/json")},
    )


@pytest.mark.parametrize("case", sorted(INVALID_LOCKFILES))
def test_invalid_lockfile_returns_400(client, case):

    content, expected_detail = INVALID_LOCKFILES[case]

    response = upload(client, content)

    assert response.status_code == 400
    assert expected_detail in response.json()["detail"]
    assert "codec" not in response.json()["detail"]


def test_health_after_invalid_uploads(client):

    for content, _ in INVALID_LOCKFILES.values():
        assert upload(client, content).status_code == 400

    response = client.get("/api/v1/health")

    assert response.status_code == 200
    assert response.json()["status"] == "healthy"


def lockfile_bytes(packages):
    return json.dumps({
        "name": "demo",
        "lockfileVersion": 3,
        "packages": {
            "": {"name": "demo", "dependencies": {"app": "^1.0.0"}},
            **packages,
        },
    }).encode()


def test_scan_reports_edge_types_and_unresolved_dependencies(client):

    content = lockfile_bytes({
        "node_modules/app": {
            "version": "1.0.0",
            "dependencies": {"prod-dep": "^1.0.0", "missing-prod": "^1.0.0"},
            "optionalDependencies": {"optional-dep": "^1.0.0", "fsevents": "^2.0.0"},
            "peerDependencies": {"peer-dep": "^1.0.0", "react": ">=18"},
        },
        "node_modules/prod-dep": {"version": "1.0.0"},
        "node_modules/optional-dep": {"version": "1.0.0", "optional": True},
        "node_modules/peer-dep": {"version": "1.0.0", "peer": True},
    })

    response = upload(client, content)

    assert response.status_code == 200

    body = response.json()

    edges = {
        (edge["source"], edge["target"]): edge["edge_type"]
        for edge in body["dependency_graph"]["edges"]
    }

    assert edges == {
        ("node_modules/app", "node_modules/prod-dep"): "prod",
        ("node_modules/app", "node_modules/optional-dep"): "optional",
        ("node_modules/app", "node_modules/peer-dep"): "peer",
    }

    unresolved = body["dependency_statistics"]["unresolved_dependencies"]

    assert unresolved["count"] == 3
    assert unresolved["truncated"] is False
    assert unresolved["items"] == [
        {"package": "node_modules/app", "dependency": "fsevents", "edge_type": "optional"},
        {"package": "node_modules/app", "dependency": "missing-prod", "edge_type": "prod"},
        {"package": "node_modules/app", "dependency": "react", "edge_type": "peer"},
    ]


def test_scan_caps_unresolved_dependency_list_at_50(client):

    content = lockfile_bytes({
        "node_modules/app": {
            "version": "1.0.0",
            "dependencies": {
                f"missing-{index:03d}": "^1.0.0" for index in range(60)
            },
        },
    })

    response = upload(client, content)

    assert response.status_code == 200

    unresolved = response.json()["dependency_statistics"]["unresolved_dependencies"]

    assert unresolved["count"] == 60
    assert unresolved["truncated"] is True
    assert len(unresolved["items"]) == 50
    assert unresolved["items"][0]["dependency"] == "missing-000"
    assert unresolved["items"][-1]["dependency"] == "missing-049"
