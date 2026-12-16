"""
Phase 7 reports: the "supplyguard-report/1.0" JSON report, the PDF
rendering and the report endpoints.
"""

import copy
import io
import json
import re
from dataclasses import replace

import pypdf
import pytest
from fastapi.testclient import TestClient

import backend.main as main
from backend.reports.pdf_renderer import PDF_EVIDENCE_LIMIT, render_pdf
from backend.reports.report_builder import REPORT_VERSION, SECTION_ORDER, build_report, report_filename
from backend.test_api_v2 import PYTHON_FIXTURES, SAMPLE_LOCKFILE, services, client  # noqa: F401 (fixtures)
from ml_engines.common.finding import Evidence, Finding


SECRET = "SECRET-LOCKFILE-MARKER-7f3a9c"

INJECTION = '<b>bold</b><font color="red">red</font><a href="javascript:alert(1)">link</a>&amp;'

FINISHED = ("completed", "completed_partial", "failed", "cancelled")


def lockfile_with_secret() -> bytes:

    data = json.loads(SAMPLE_LOCKFILE.read_bytes())
    data["packages"]["node_modules/express"]["license"] = SECRET

    return json.dumps(data).encode()


def pdf_text(content: bytes) -> str:

    reader = pypdf.PdfReader(io.BytesIO(content))

    return "\n".join(page.extract_text() for page in reader.pages)


@pytest.fixture(scope="module")
def mixed_scan(tmp_path_factory):
    """
    (client, scan_id, result) of a real offline scan with an npm
    lockfile and a flat PyPI input (Pipfile.lock, no graph).
    """

    base = tmp_path_factory.mktemp("reports")
    settings = replace(main.current_settings(), data_dir=base / "data", cache_dir=base / "cache")
    fresh = main.build_v2_services(settings)
    previous = main.app.state.v2
    main.app.state.v2 = fresh
    test_client = TestClient(main.app)

    response = test_client.post("/api/v2/scans", files=[
        ("files", ("package-lock.json", lockfile_with_secret(), "application/json")),
        ("files", ("Pipfile.lock", (PYTHON_FIXTURES / "Pipfile.lock").read_bytes(), "application/json")),
    ])
    scan_id = response.json()["scan_id"]

    import time

    deadline = time.monotonic() + 120

    while test_client.get(f"/api/v2/scans/{scan_id}").json()["status"] not in FINISHED:
        assert time.monotonic() < deadline
        time.sleep(0.05)

    result = test_client.get(f"/api/v2/scans/{scan_id}/result").json()

    yield test_client, scan_id, result

    main.app.state.v2 = previous
    fresh.runner.shutdown(wait=True)
    fresh.store.close()


def with_findings(result, count=1):
    """
    A copy of result with synthetic findings (markup injection,
    e-mail address, look-alike character) on one npm and one PyPI
    package, linked from their assessments.
    """

    result = copy.deepcopy(result)
    targets = {}

    for item in result["packages"]:
        targets.setdefault(item["ecosystem"], item)

    for ecosystem, item in targets.items():

        for index in range(count):
            finding = Finding(
                engine="behavioral", package=item["package"], version=item["version"], category="network_access",
                title=f"Network call {index} {INJECTION}",
                description=f"Package description {INJECTION} mail attacker@evil.example lоdash",
                severity="high", signal_strength=0.8, confidence=0.7, status="observed",
                evidence=[Evidence(kind="code", description="https request", file=f"lib/net{index}.js", line=index,
                                   snippet=f"fetch('https://x.example/?{INJECTION}') // owner@evil.example")],
                introduced=True, baseline_version="0.0.1", ecosystem=ecosystem,
            ).to_dict()
            result["findings"].append(finding)
            item["findings_ids"].append(finding["id"])

        item["recommended_actions"].append({
            "id": "review_introduced_code", "action": f"Review the introduced code in lib/net0.js {INJECTION}",
            "rationale": "synthetic", "finding_ids": item["findings_ids"][-1:], "effort": "medium",
            "priority": 50.0,
        })

    return result


# ------------------------------------------------------------
# JSON REPORT
# ------------------------------------------------------------

def test_json_report_keys_order_and_grouping(mixed_scan):

    _, _, result = mixed_scan
    report = build_report(with_findings(result))

    assert list(report) == list(SECTION_ORDER)
    assert report["report_format"] == REPORT_VERSION == "supplyguard-report/1.0"
    assert list(report["report_metadata"]) == [
        "generated_at", "report_version", "schema_version", "scan_id", "scan_created_at", "mode", "project_name",
        "input_kind", "input_name", "input_sha256", "as_of", "manifests", "tool_version", "engine_versions",
        "model_revision",
    ]
    assert report["report_metadata"]["input_sha256"] == result["scan"]["input_sha256"]
    assert report["report_metadata"]["manifests"] == {"npm": ["package-lock.json"], "pypi": ["Pipfile.lock"]}

    for section in ("suspicious_behaviors", "risk_scores", "dependency_impact"):
        assert list(report[section]) == ["npm", "pypi"]

    assert report["dependency_impact"]["pypi"]["status"] == "unavailable"
    assert report["limitations"]["flat_input_limitations"]
    assert report["limitations"]["pypi_applicability"][0]["signal"] == "S1"
    assert set(report["limitations"]["interpretation"]) == {
        "suspicious_indicator", "corroborated_suspicious_change", "confirmed_malicious"}
    assert "SupplyGuard never asserts this" in report["limitations"]["interpretation"]["confirmed_malicious"]
    assert report["executive_summary"]["disclaimer"].endswith("not proof of maliciousness.")
    assert report["mitigation_plan"][0]["step"] == 1
    json.dumps(report, allow_nan=False)


def test_report_has_no_lockfile_content_or_emails(mixed_scan):

    _, _, result = mixed_scan
    report = build_report(with_findings(result))
    text = json.dumps(report)

    assert SECRET not in text
    assert "evil.example" not in text.replace("x.example", "")
    assert "attacker@" not in text and "owner@" not in text
    assert "[email removed]" in text


def test_report_builds_for_results_stored_before_phase_7(mixed_scan):

    _, _, result = mixed_scan
    old = {key: value for key, value in result.items() if key not in ("scan", "project", "packages", "unified")}
    report = build_report(old)

    assert report["executive_summary"]["level"] == "not_analyzed"
    assert report["risk_scores"] == {}
    assert render_pdf(report)[:5] == b"%PDF-"


# ------------------------------------------------------------
# PDF
# ------------------------------------------------------------

def test_pdf_opens_and_contains_disclaimer_package_and_both_ecosystems(mixed_scan):

    _, _, result = mixed_scan
    report = build_report(with_findings(result))
    content = render_pdf(report)
    text = pdf_text(content)
    flat = re.sub(r"\s+", " ", text)
    npm_package = next(item["package"] for item in result["packages"] if item["ecosystem"] == "npm")

    assert content.startswith(b"%PDF-")
    assert len(pypdf.PdfReader(io.BytesIO(content)).pages) >= 5
    assert "not proof of maliciousness" in flat
    assert "SupplyGuard Security Report" in flat
    assert npm_package in flat
    assert result["scan"]["input_sha256"] in flat
    assert "npm manifests" in flat and "PyPI manifests" in flat
    assert "Risk scores and confidence - npm" in flat and "Risk scores and confidence - PyPI" in flat
    assert "Evidence - npm" in flat and "Evidence - PyPI" in flat
    assert "Contents" in flat and "Page 3" in flat
    assert "Confirmed malicious" in flat and "SupplyGuard never asserts this" in flat
    assert SECRET not in flat and "attacker@" not in flat


def test_markup_injection_renders_literally(mixed_scan):

    _, _, result = mixed_scan
    text = re.sub(r"\s+", "", pdf_text(render_pdf(build_report(with_findings(result)))))

    assert '<b>bold</b><fontcolor="red">red</font>' in text
    assert '<ahref="javascript:alert(1)">link</a>&amp;' in text
    # Look-alike characters stay visible.
    assert "l\\u{043E}dash" in text


def test_evidence_is_limited_with_a_pointer_to_the_json(mixed_scan):

    _, _, result = mixed_scan
    report = build_report(with_findings(result, count=110))

    assert report["evidence_appendix"]["total"] == 220
    assert len(report["evidence_appendix"]["findings"]) == 220

    text = re.sub(r"\s+", " ", pdf_text(render_pdf(report)))

    assert f"Showing the top {PDF_EVIDENCE_LIMIT} of 220 findings" in text
    assert "report.json" in text


# ------------------------------------------------------------
# ENDPOINTS
# ------------------------------------------------------------

def test_report_endpoints(mixed_scan):

    test_client, scan_id, result = mixed_scan

    response = test_client.get(f"/api/v2/scans/{scan_id}/report.json")

    assert response.status_code == 200
    assert response.headers["content-type"].startswith("application/json")
    assert list(response.json()) == list(SECTION_ORDER)

    pdf = test_client.get(f"/api/v2/scans/{scan_id}/report.pdf")
    disposition = pdf.headers["content-disposition"]
    filename = re.fullmatch(r'attachment; filename="([^"]+)"', disposition).group(1)

    assert pdf.status_code == 200
    assert pdf.headers["content-type"] == "application/pdf"
    assert re.fullmatch(r"[A-Za-z0-9._-]+\.pdf", filename)
    assert pdf.content.startswith(b"%PDF-")

    # Cached: the same bytes, served from the job store.
    store = main.app.state.v2.store
    cached = [row for row in store._connection.execute("SELECT kind, report_version FROM reports").fetchall()]

    assert len(cached) == 1
    assert test_client.get(f"/api/v2/scans/{scan_id}/report.pdf").content == pdf.content


def test_report_endpoints_need_a_completed_scan(client):  # noqa: F811

    store = main.app.state.v2.store
    record = store.create(input_kind="npm", input_name="package-lock.json", input_sha256="0" * 64,
                          input_size=1, stage_names=["validate"])

    for path in ("report.json", "report.pdf"):
        response = client.get(f"/api/v2/scans/{record['scan_id']}/{path}")

        assert response.status_code == 409
        assert "not completed" in response.json()["detail"]
        assert client.get(f"/api/v2/scans/{'f' * 32}/{path}").status_code == 404
        assert client.get(f"/api/v2/scans/not-an-id/{path}").status_code == 404


def test_report_filename_is_sanitized():

    report = {"report_metadata": {"project_name": '../../evil "name"<script>\r\n.pdf', "scan_id": "a" * 32}}
    name = report_filename(report, "pdf")

    assert re.fullmatch(r"[A-Za-z0-9._-]+", name)
    assert "/" not in name and '"' not in name
    assert name.endswith("_aaaaaaaa.pdf")


def test_deleting_a_scan_drops_its_cached_report(client):  # noqa: F811

    store = main.app.state.v2.store
    record = store.create(input_kind="npm", input_name="x", input_sha256="0" * 64, input_size=1,
                          stage_names=["validate"])
    store.complete(record["scan_id"], {"schema_version": "3.0"})
    store.put_report(record["scan_id"], "pdf", "v", b"%PDF-1.4")

    assert store.get_report(record["scan_id"], "pdf", "v") == b"%PDF-1.4"
    assert store.delete(record["scan_id"])
    assert store.get_report(record["scan_id"], "pdf", "v") is None
