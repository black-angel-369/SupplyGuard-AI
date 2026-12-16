"""
SupplyGuard — Re-run every evaluation and collect the evidence.

Runs, in order:
    1. Blast Radius ground truth      (evaluate_blast_radius)
    2. Blast Radius edge cases        (evaluate_blast_edge_cases)
    3. Real dependency graph          (evaluate_real_dependency_graph)
    4. API graph comparison           (compare_api_graph, against a
                                       freshly generated API response)
    5. Typosquat development set      (evaluate_typosquat)
    6. Typosquat frozen holdout       (evaluate_holdout)

Every output (reports, predictions, metrics, console logs, and the
fresh API response) is written to docs/final_fyp/evidence/ with a
timestamp. The original evidence files in evaluation/ are never
modified: each script's output path is redirected before it runs.

Run from SupplyGuard/:

    python -m evaluation.run_evidence
"""

import contextlib
import hashlib
import importlib
import io
import json
import sys
from datetime import datetime, timezone
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]

EVIDENCE_DIR = ROOT / "docs" / "final_fyp" / "evidence"

LOCKFILE = ROOT / "dependency_test" / "package-lock.json"


def sha256(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def generate_api_response(timestamp):
    """
    Scan dependency_test/package-lock.json with the current backend
    (in-process) and save the response for compare_api_graph.
    """

    from fastapi.testclient import TestClient

    from backend.main import app

    response = TestClient(app).post(
        "/api/v1/scan",
        files={
            "file": (
                "package-lock.json",
                LOCKFILE.read_bytes(),
                "application/json",
            )
        },
    )

    if response.status_code != 200:
        raise RuntimeError(
            f"API scan failed: HTTP {response.status_code}"
        )

    api_file = EVIDENCE_DIR / f"api_scan_{timestamp}.json"

    with api_file.open("x", encoding="utf-8") as file:
        json.dump(response.json(), file, indent=4)

    return api_file


def run_step(name, timestamp, module_name, entry, configure):
    """
    Import an evaluation module, redirect its outputs, run it and
    save its console output. Returns "PASS", "FAIL" or "ERROR".
    """

    module = importlib.import_module(f"evaluation.{module_name}")

    configure(module)

    log = io.StringIO()
    status = "PASS"

    with contextlib.redirect_stdout(log):
        try:
            entry(module)
        except SystemExit as exc:
            status = "PASS" if exc.code in (0, None) else "FAIL"
        except Exception as exc:  # noqa: BLE001 - recorded in the log
            status = "ERROR"
            print(f"\n[ERROR] {type(exc).__name__}: {exc}")

    log_file = EVIDENCE_DIR / f"{name}_{timestamp}.log"
    log_file.write_text(log.getvalue(), encoding="utf-8")

    print(f"[{status}] {name:<28} log: {log_file.name}")

    return status


def main():

    EVIDENCE_DIR.mkdir(parents=True, exist_ok=True)

    timestamp = datetime.now(timezone.utc).strftime(
        "%Y%m%d_%H%M%S"
    )

    print(f"[+] Evidence directory: {EVIDENCE_DIR}")
    print(f"[+] Run timestamp:      {timestamp}")

    api_file = generate_api_response(timestamp)

    print(f"[+] Fresh API response: {api_file.name}")

    def redirect_base_dir(module):
        module.BASE_DIR = EVIDENCE_DIR

    def redirect_evaluation_dir(module):
        module.EVALUATION_DIR = EVIDENCE_DIR

    def compare_against_fresh_response(module):
        module.EVALUATION_DIR = EVIDENCE_DIR
        module.API_FILE = api_file
        module.EXPECTED_API_HASH = sha256(api_file)

    def typosquat_outputs(prefix):
        def configure(module):
            module.PREDICTIONS_FILE = (
                EVIDENCE_DIR / f"{prefix}_predictions_{timestamp}.csv"
            )
            module.METRICS_FILE = (
                EVIDENCE_DIR / f"{prefix}_metrics_{timestamp}.json"
            )
        return configure

    steps = [
        ("blast_radius_ground_truth", "evaluate_blast_radius",
         lambda m: m.evaluate(), redirect_base_dir),
        ("blast_edge_cases", "evaluate_blast_edge_cases",
         lambda m: m.main(), redirect_base_dir),
        ("real_dependency_graph", "evaluate_real_dependency_graph",
         lambda m: m.evaluate(m.DEFAULT_LOCK.resolve()), redirect_evaluation_dir),
        ("api_graph_comparison", "compare_api_graph",
         lambda m: m.main(), compare_against_fresh_response),
        ("typosquat_dev", "evaluate_typosquat",
         lambda m: m.evaluate(), typosquat_outputs("typosquat_dev")),
        ("typosquat_holdout", "evaluate_holdout",
         lambda m: m.evaluate(), typosquat_outputs("typosquat_holdout")),
    ]

    results = {
        name: run_step(name, timestamp, module_name, entry, configure)
        for name, module_name, entry, configure in steps
    }

    if any(status != "PASS" for status in results.values()):
        sys.exit(1)


if __name__ == "__main__":
    main()
