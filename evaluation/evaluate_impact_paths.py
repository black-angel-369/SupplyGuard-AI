"""
SupplyGuard — Impact Path Ground-Truth Evaluation (Phase 6)

Checks ImpactAnalyzer (ml_engines/blast_radius/impact_paths.py)
against hand-specified expectations in impact_paths_ground_truth.json:

    1. reverse dependents
    2. entry points (affected direct dependencies)
    3. shortest root paths (entry point -> ... -> node)
    4. exposure scope
    5. exposure signal (documented formula)
    6. consistency of forward reach / reverse impact with BlastRadiusEngine

The script does not change the engine.

Run:
    python -m evaluation.evaluate_impact_paths
"""

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path

import networkx as nx

from ml_engines.blast_radius.engine import BlastRadiusEngine
from ml_engines.blast_radius.impact_paths import ImpactAnalyzer


EVALUATION_DIR = Path(__file__).resolve().parent

GROUND_TRUTH_FILE = EVALUATION_DIR / "impact_paths_ground_truth.json"

RESULTS_DIR = EVALUATION_DIR / "results"


def build(spec):

    graph = nx.DiGraph()
    graph.add_nodes_from((node, {"package_name": node}) for node in spec["nodes"])

    for source, target, edge_type in spec["edges"]:
        graph.add_edge(source, target, edge_type=edge_type)

    metadata = {
        node: {"direct": node in spec["direct"], "dev": node in spec["dev"], "dev_optional": False, "version": "1.0.0"}
        for node in spec["nodes"]
    }

    return graph, metadata


def check(name, expected, actual):
    return {"check": name, "expected": expected, "actual": actual, "passed": expected == actual}


def evaluate():

    print("=" * 65)
    print("SUPPLYGUARD — IMPACT PATH GROUND-TRUTH EVALUATION")
    print("=" * 65)

    data = GROUND_TRUTH_FILE.read_bytes()
    truth = json.loads(data)
    cases = []

    for spec in truth["graphs"]:

        graph, metadata = build(spec)
        analyzer = ImpactAnalyzer(graph, metadata, max_paths=20)
        engine = BlastRadiusEngine(graph)

        for node, expected in spec["expected"].items():

            report = analyzer.impact_for(node, max_paths=20)
            checks = [
                check("reverse_dependents", expected["reverse_dependents"], report.reverse_dependents),
                check("entry_points", expected["entry_points"], report.affected_direct_dependencies),
                check("root_paths", sorted(expected["root_paths"]), sorted(path["nodes"] for path in report.root_paths)),
                check("scope", expected["scope"], report.exposure_scope),
                check("exposure_signal", expected["exposure_signal"], report.exposure_signal),
                check("forward_reach_unchanged", engine.calculate_blast_radius(node), report.forward_reach),
                check("reverse_impact_unchanged", engine.calculate_impact_radius(node), report.reverse_impact),
            ]

            passed = all(item["passed"] for item in checks)
            cases.append({"graph": spec["name"], "node": node, "passed": passed, "checks": checks})

            print(f"[{'PASS' if passed else 'FAIL'}] {spec['name']:18} {node:4} "
                  + " ".join(f"{item['check']}={'ok' if item['passed'] else 'X'}" for item in checks if not item["passed"]))

    total = len(cases)
    passed = sum(case["passed"] for case in cases)
    total_checks = sum(len(case["checks"]) for case in cases)
    passed_checks = sum(item["passed"] for case in cases for item in case["checks"])

    print("\n" + "=" * 65)
    print("IMPACT PATH EVALUATION RESULTS")
    print("=" * 65)
    print(f"Total cases  : {total}")
    print(f"Passed       : {passed}")
    print(f"Failed       : {total - passed}")
    print(f"Checks       : {passed_checks}/{total_checks}")

    RESULTS_DIR.mkdir(exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S_%f")
    output = RESULTS_DIR / f"impact_paths_evaluation_{stamp}.json"
    output.write_text(json.dumps({
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "ground_truth": GROUND_TRUTH_FILE.name,
        "ground_truth_sha256": hashlib.sha256(data).hexdigest(),
        "total_cases": total,
        "passed": passed,
        "checks": {"total": total_checks, "passed": passed_checks},
        "cases": cases,
    }, indent=2) + "\n", encoding="utf-8")

    print(f"\nReport saved:\n{output}")

    return passed == total


if __name__ == "__main__":
    raise SystemExit(0 if evaluate() else 1)
