"""
The /api/v2 soft time budget (Phase 7): work cut short by the budget is
a coverage gap and the scan finishes as "completed_partial".
"""

import time
from dataclasses import replace

import backend.main as main
from backend.schemas_v2 import UnifiedScanResult
from backend.test_api_v2 import (  # noqa: F401 (fixtures)
    client,
    sample_lockfile,
    services,
    submit,
    undeclared_fields,
    wait_for,
)
from ml_engines.behavioral.behavioral_engine import unavailable_result


FINISHED = ("completed", "completed_partial", "failed", "cancelled")


class SlowBehavioralEngine:
    """
    Honours the BehavioralEngine.analyze_many contract: it spends the
    whole budget and reports every target it did not reach as
    "timeout: budget_exceeded", like the real process pool does.
    """

    def __init__(self):
        self.stats = {}
        self.budgets = []

    def analyze_many(self, pairs, metadata=None, budget_seconds=None, cancel_event=None):

        self.budgets.append(budget_seconds)
        time.sleep(min(budget_seconds or 0.0, 5.0))

        return {
            pair.key: unavailable_result(pair.key, pair.ecosystem, pair.name, pair.version, "timeout",
                                         "timeout: budget_exceeded")
            for pair in pairs
        }

    def close(self):
        pass


def run_scan(client):

    scan_id = submit(client, sample_lockfile()).json()["scan_id"]
    final, _ = wait_for(client, scan_id, statuses=FINISHED)

    return scan_id, final


def test_slow_behavioral_stage_completes_partial_with_coverage_gaps(client, monkeypatch):

    engine = SlowBehavioralEngine()
    monkeypatch.setattr(main, "behavioral_factory", lambda job_settings: engine)
    monkeypatch.setattr(main, "settings", replace(main.settings, scan_budget_seconds=4.0))

    scan_id, final = run_scan(client)

    assert final["status"] == "completed_partial"
    # The stage got only what was left of the 4 s scan budget.
    assert engine.budgets and 0 < engine.budgets[0] < 4.0

    response = client.get(f"/api/v2/scans/{scan_id}/result")

    assert response.status_code == 200

    result = response.json()
    budget = result["scan"]["budget"]

    assert budget["partial"] is True and budget["seconds"] == 4.0
    assert any(reason.startswith("behavioral:") and "scan time budget" in reason for reason in budget["reasons"])

    targets = [item for item in result["packages"]
               if item["engine_signals"]["behavioral"]["detail"] == "skipped: scan time budget reached"]

    assert targets
    assert all("behavioral: skipped: scan time budget reached" in item["coverage_gaps"] for item in targets)
    # Gaps lower confidence; nothing is treated as clean.
    assert all(item["engine_signals"]["behavioral"]["status"] == "not_run" for item in targets)
    assert UnifiedScanResult.model_validate(result)

    # A partial scan's reports are served and say so.
    report = client.get(f"/api/v2/scans/{scan_id}/report.json").json()

    assert report["executive_summary"]["partial"] is True
    assert client.get(f"/api/v2/scans/{scan_id}/report.pdf").status_code == 200

    # It is a finished scan: it can be deleted, and history counts it.
    history = client.get("/api/v2/scans").json()

    assert history["items"][0]["status"] == "completed_partial"
    assert client.delete(f"/api/v2/scans/{scan_id}").status_code == 204


def test_exhausted_budget_skips_the_behavioral_stage(client, monkeypatch):

    engine = SlowBehavioralEngine()
    monkeypatch.setattr(main, "behavioral_factory", lambda job_settings: engine)
    monkeypatch.setattr(main, "settings", replace(main.settings, scan_budget_seconds=0.001))

    scan_id, final = run_scan(client)
    stages = {stage["name"]: stage for stage in final["stages"]}

    assert final["status"] == "completed_partial"
    assert stages["behavioral"]["status"] == "skipped"
    assert stages["behavioral"]["detail"] == "Skipped: scan time budget reached."
    # Later stages still ran.
    assert stages["unified"]["status"] == stages["serialize"]["status"] == "completed"
    assert engine.budgets == []

    result = client.get(f"/api/v2/scans/{scan_id}/result").json()

    assert result["engines"]["behavioral"]["status"] == "skipped"
    assert result["unified"]["coverage"]["engines"]["behavioral"]["ran"] == 0
    assert any("Behavioral code analysis covered 0 of" in text for text in result["unified"]["statements"])
    assert all(item["engine_signals"]["behavioral"]["detail"] == "skipped: scan time budget reached"
               for item in result["packages"])


def test_within_budget_completes_normally(client):

    _, final = run_scan(client)

    assert final["status"] == "completed"
