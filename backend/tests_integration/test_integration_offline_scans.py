"""
Offline end-to-end scans through the HTTP API (Phase 10): npm, Python,
mixed, investigation mode, report downloads, concurrency and restart
recovery. Every scan uses the committed demo cache; the network is
blocked (loopback only).
"""

import json
import threading
import time

import pytest
from pypdf import PdfReader

import backend.main as main
from backend.services.job_store import JobStore
from backend.tests_integration.conftest import npm_files, python_files, upload, wait

pytestmark = pytest.mark.integration


def result_of(client, scan_id):

    response = client.get(f"/api/v2/scans/{scan_id}/result")
    assert response.status_code == 200
    return response.json()


def test_npm_lockfile_scan_offline_uses_every_engine(offline_app):

    client = offline_app()
    scan_id = upload(client, npm_files())
    job = wait(client, scan_id)

    assert job["status"] == "completed", job
    assert all(stage["status"] == "completed" for stage in job["stages"])
    assert all(stage["duration_seconds"] is not None for stage in job["stages"])

    result = result_of(client, scan_id)
    engines = result["engines"]
    acquisition = engines["package_acquisition"]["coverage"]

    assert acquisition["offline"] is True
    assert acquisition["requests"] == 0 and acquisition["bytes_downloaded"] == 0
    assert acquisition["metadata"]["cached"] == acquisition["metadata"]["requested"]
    assert acquisition["sources"]["installed_available"] == acquisition["sources"]["requested"] > 0
    assert engines["behavioral"]["coverage"]["analyzed"] > 0
    assert engines["typosquat"]["status"] == "completed"
    assert result["legacy_scan"] is not None
    assert result["unified"]["coverage"]["packages_total"] == 80
    assert result["graph"]["nodes"]


def test_report_downloads(offline_app, tmp_path):

    client = offline_app()
    scan_id = upload(client, npm_files())
    wait(client, scan_id)

    report = client.get(f"/api/v2/scans/{scan_id}/report.json")
    pdf = client.get(f"/api/v2/scans/{scan_id}/report.pdf")

    assert report.status_code == 200 and pdf.status_code == 200
    assert report.headers["content-disposition"].startswith("attachment;")
    assert pdf.headers["content-disposition"].startswith("attachment;")
    assert pdf.headers["content-type"] == "application/pdf"
    assert report.json()["report_format"].startswith("supplyguard-report/")
    assert pdf.content.startswith(b"%PDF-") and len(pdf.content) > 10_000

    path = tmp_path / "report.pdf"
    path.write_bytes(pdf.content)

    assert len(PdfReader(path).pages) >= 2


def test_python_project_scan_offline(offline_app):

    client = offline_app()
    scan_id = upload(client, python_files())
    job = wait(client, scan_id)

    assert job["status"] == "completed", job

    result = result_of(client, scan_id)

    assert set(result["ecosystems"]) == {"pypi"}
    assert result["legacy_scan"] is None
    assert result["engines"]["package_acquisition"]["coverage"]["requests"] == 0
    assert result["engines"]["behavioral"]["coverage"]["analyzed"] > 0
    names = {package["package"] for package in result["packages"]}

    assert {"flask", "requests", "click"} <= names
    assert all(package["ecosystem"] == "pypi" for package in result["packages"])


def test_mixed_npm_and_python_scan_with_per_ecosystem_report(offline_app):

    client = offline_app()
    scan_id = upload(client, npm_files() + python_files())
    job = wait(client, scan_id)

    assert job["status"] == "completed", job

    result = result_of(client, scan_id)

    assert set(result["ecosystems"]) == {"npm", "pypi"}
    assert {package["ecosystem"] for package in result["packages"]} == {"npm", "pypi"}
    assert set(result["unified"]["ecosystems"]) == {"npm", "pypi"}
    assert any(node["id"].startswith("pypi::") for node in result["graph"]["nodes"])
    assert any(node["id"].startswith("npm::") for node in result["graph"]["nodes"])

    report = client.get(f"/api/v2/scans/{scan_id}/report.json").json()

    assert set(report["executive_summary"]["ecosystems"]) == {"npm", "pypi"}

    pdf = client.get(f"/api/v2/scans/{scan_id}/report.pdf").content

    assert pdf.startswith(b"%PDF-")


def test_investigation_mode_with_demo_packages(offline_app):

    client = offline_app()
    body = {
        "mode": "investigate",
        "packages": [
            {"name": "axios", "version": "1.13.2"},
            {"name": "flask", "version": "3.1.2", "ecosystem": "pypi"},
        ],
    }
    lock = json.loads((main.PROJECT_ROOT / "dependency_test" / "package-lock.json").read_text(encoding="utf-8"))
    body["packages"][0]["version"] = lock["packages"]["node_modules/axios"]["version"]

    response = client.post("/api/v2/scans", json=body)

    assert response.status_code == 202, response.text

    scan_id = response.json()["scan_id"]
    job = wait(client, scan_id)

    assert job["status"] == "completed", job

    result = result_of(client, scan_id)

    assert result["scan"]["mode"] == "investigate"
    assert result["graph"] is None
    assert {(package["ecosystem"], package["package"]) for package in result["packages"]} == {
        ("npm", "axios"), ("pypi", "flask"),
    }
    assert result["engines"]["maintainer"]["status"] in ("completed", "offline")


def test_three_concurrent_scans_with_two_workers_keep_health_responsive(offline_app):

    client = offline_app(scan_workers=2)
    scan_ids = [upload(client, npm_files()) for _ in range(3)]
    latencies = []
    stop = threading.Event()

    def poll_health():
        while not stop.is_set():
            started = time.perf_counter()
            response = client.get("/api/v1/health")
            latencies.append(time.perf_counter() - started)
            assert response.status_code == 200
            time.sleep(0.1)

    poller = threading.Thread(target=poll_health)
    poller.start()

    try:
        jobs = [wait(client, scan_id) for scan_id in scan_ids]
    finally:
        stop.set()
        poller.join()

    assert [job["status"] for job in jobs] == ["completed"] * 3
    assert len(latencies) >= 5
    assert max(latencies) < 0.5, f"slowest health response {max(latencies):.3f}s"


def test_restart_marks_interrupted_jobs_failed(offline_app, tmp_path):

    client = offline_app()
    settings = main.current_settings()
    store = JobStore(settings.database_path, data_dir=settings.data_dir)
    record = store.create(
        input_kind="npm", input_name="package-lock.json", input_sha256="0" * 64, input_size=1,
        stage_names=["validate", "parse"], inputs=[],
    )
    store.set_status(record["scan_id"], "running")
    store.close()

    # A new process (here: new services on the same database) recovers.
    services = main.build_v2_services(settings)

    try:
        job = services.store.get(record["scan_id"])
    finally:
        services.runner.shutdown(wait=True)
        services.store.close()

    assert job["status"] == "failed"
    assert job["error_detail"] == "Interrupted by server restart"
    assert client.get("/api/v1/health").status_code == 200
