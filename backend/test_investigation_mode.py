"""
Investigation mode: POST /api/v2/scans with JSON {mode: "investigate",
packages: [...]} (Phase 7). Offline fixtures only: npm packages come
from the fake registry, PyPI names are not served by it (metadata
unavailable), so nothing reaches a real registry.
"""

import json

import pytest

from backend.schemas_v2 import UnifiedScanResult
from backend.services.investigation import (
    MAX_BODY_BYTES,
    MAX_PACKAGES,
    parse_investigation_request,
)
from backend.services.scan_pipeline import PipelineError
from backend.test_api_v2 import (  # noqa: F401 (fixtures)
    client,
    services,
    undeclared_fields,
    wait_for,
)
from backend.test_api_v2_behavioral import fake_registry, publish_scenario  # noqa: F401 (fixture)
from ml_engines.behavioral.testing_packages import parse_scenario


INVESTIGATION_STAGES = [
    "validate", "parse", "typosquat", "package_metadata", "maintainer", "package_acquisition", "behavioral",
    "unified", "serialize",
]


def investigate(client, packages, **extra):

    return client.post("/api/v2/scans", json={"mode": "investigate", "packages": packages, **extra})


# ------------------------------------------------------------
# VALIDATION
# ------------------------------------------------------------

@pytest.mark.parametrize("body, status, fragment", [
    ({"mode": "investigate", "packages": []}, 400, "non-empty list"),
    ({"mode": "scan", "packages": [{"name": "a", "version": "1.0.0"}]}, 400, "mode must be"),
    ({"mode": "investigate", "packages": [{"name": "a", "version": "1.0.0"}], "extra": 1}, 400, "Unknown field"),
    ({"mode": "investigate", "packages": [{"name": "a", "version": "1.0.0", "url": "x"}]}, 400, "unknown field"),
    ({"mode": "investigate", "packages": [{"name": "../etc/passwd", "version": "1.0.0"}]}, 400,
     "not a valid npm package name"),
    ({"mode": "investigate", "packages": [{"name": "a", "version": "latest"}]}, 400, "SemVer"),
    ({"mode": "investigate", "packages": [{"name": "a", "version": "1.0.0", "baseline_version": "1.0.0"}]}, 400,
     "must differ"),
    ({"mode": "investigate", "packages": [{"name": "not a name!", "version": "1.0", "ecosystem": "pypi"}]}, 400,
     "not a valid pypi package name"),
    ({"mode": "investigate", "packages": [{"name": "requests", "version": "1.0", "ecosystem": "cargo"}]}, 400,
     "ecosystem must be"),
    ({"mode": "investigate", "packages": [{"name": "requests", "version": "one", "ecosystem": "pypi"}]}, 400,
     "PEP 440"),
    ({"mode": "investigate", "packages": [{"name": "a", "version": "1.0.0"}], "as_of": "yesterday"}, 400,
     "YYYY-MM-DD"),
])
def test_invalid_requests_are_rejected(client, body, status, fragment):

    response = client.post("/api/v2/scans", json=body)

    assert response.status_code == status
    assert fragment in response.json()["detail"]
    # Submitted values are never echoed.
    assert "passwd" not in response.json()["detail"]


def test_package_limit(client):

    packages = [{"name": f"pkg-{index}", "version": "1.0.0"} for index in range(MAX_PACKAGES + 1)]
    response = investigate(client, packages)

    assert response.status_code == 400
    assert "At most 25 packages" in response.json()["detail"]


def test_body_size_cap(client):

    body = json.dumps({"mode": "investigate", "packages": [{"name": "a", "version": "1.0.0"}],
                       "as_of": None, "padding": "x" * MAX_BODY_BYTES})
    response = client.post("/api/v2/scans", content=body, headers={"content-type": "application/json"})

    assert response.status_code == 413


def test_parse_defaults_and_normalization():

    request = parse_investigation_request(json.dumps({
        "mode": "investigate",
        "packages": [
            {"name": "event-stream", "version": "3.3.6", "baseline_version": "3.3.5"},
            {"name": "Requests_OAuthlib", "version": "1.3.1", "ecosystem": "pypi"},
            {"name": "event-stream", "version": "3.3.6", "baseline_version": "3.3.5"},
        ],
        "as_of": "2018-11-26",
    }).encode())

    assert [(item.ecosystem, item.name, item.version, item.baseline_version) for item in request.packages] == [
        ("npm", "event-stream", "3.3.6", "3.3.5"),
        ("pypi", "requests-oauthlib", "1.3.1", None),
    ]
    assert request.ecosystems == ["npm", "pypi"]
    assert request.as_of_text == "2018-11-26"
    assert len(request.sha256) == 64

    with pytest.raises(PipelineError):
        parse_investigation_request(b"[1, 2]")


# ------------------------------------------------------------
# OFFLINE FIXTURE RUN
# ------------------------------------------------------------

@pytest.mark.slow
def test_mixed_ecosystem_investigation(client, fake_registry):  # noqa: F811

    name, version, _ = publish_scenario(fake_registry, "npm_b_exfil")
    response = investigate(client, [
        {"name": name, "version": version},
        {"name": "reqeusts", "version": "2.31.0", "ecosystem": "pypi"},
    ], as_of="2024-03-01")

    assert response.status_code == 202

    scan_id = response.json()["scan_id"]
    final, _ = wait_for(client, scan_id, statuses=("completed", "completed_partial", "failed", "cancelled"))

    assert final["status"] == "completed", final
    assert final["input_kind"] == "investigation"
    assert final["inputs"] == []
    assert [stage["name"] for stage in final["stages"]] == INVESTIGATION_STAGES

    result = client.get(f"/api/v2/scans/{scan_id}/result").json()
    model = UnifiedScanResult.model_validate(result)

    assert undeclared_fields(model) == []
    assert result["scan"]["mode"] == "investigate"
    assert result["scan"]["as_of"] == "2024-03-01"
    assert result["graph"] is None and result["legacy_scan"] is None and result["ecosystems"] == {}

    for engine in ("exposure", "dependency_graph", "blast_radius", "risk_aggregation"):
        assert result["engines"][engine]["status"] == "not_applicable"

    packages = {(item["ecosystem"], item["package"]): item for item in result["packages"]}
    npm = packages[("npm", name)]
    pypi = packages[("pypi", "reqeusts")]

    assert npm["exposure"]["status"] == pypi["exposure"]["status"] == "not_applicable"
    assert npm["exposure"]["factor"] == 1.0
    assert npm["engine_signals"]["behavioral"]["status"] == "ran"
    assert npm["engine_signals"]["maintainer"]["status"] == "ran"
    assert npm["findings_ids"] and npm["recommended_actions"]
    assert npm["level"] in ("medium", "high", "critical")
    assert pypi["engine_signals"]["maintainer"]["status"] != "ran"
    assert pypi["confidence"] < npm["confidence"]
    assert any(gap.startswith("maintainer:") for gap in pypi["coverage_gaps"])
    assert set(result["unified"]["ecosystems"]) == {"npm", "pypi"}
    assert "PyPI maintainer signals are limited by registry data availability." in result["unified"]["statements"]

    # The maintainer engine saw the as_of date.
    maintainer = {item["name"]: item for item in result["engines"]["maintainer"]["coverage"]["packages"]}

    assert maintainer[name]["as_of"].startswith("2024-03-01")

    # Reports work without a graph.
    report = client.get(f"/api/v2/scans/{scan_id}/report.json")

    assert report.status_code == 200
    assert report.json()["report_metadata"]["as_of"] == "2024-03-01"
    assert report.json()["dependency_impact"]["npm"]["status"] == "not_applicable"
    assert client.get(f"/api/v2/scans/{scan_id}/report.pdf").status_code == 200


def test_explicit_baseline_is_used(client, fake_registry):  # noqa: F811

    name, version, _ = publish_scenario(fake_registry, "npm_a_benign_patch")
    baseline = parse_scenario("npm_a_benign_patch")[0]["baseline_version"]
    response = investigate(client, [{"name": name, "version": version, "baseline_version": baseline}])
    scan_id = response.json()["scan_id"]
    final, _ = wait_for(client, scan_id, statuses=("completed", "completed_partial", "failed", "cancelled"))

    assert final["status"] == "completed"

    result = client.get(f"/api/v2/scans/{scan_id}/result").json()
    targets = result["engines"]["package_acquisition"]["coverage"]["targets"]

    assert targets[0]["reason"] == "investigation"
    assert targets[0]["baseline_version"] == baseline
    assert targets[0]["baseline_reason"] == "user_specified"
    assert result["packages"][0]["engine_signals"]["behavioral"]["status"] == "ran"
