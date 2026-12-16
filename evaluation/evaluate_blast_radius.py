"""
SupplyGuard — Blast Radius Ground-Truth Evaluation

Evaluates:
    1. Forward dependency traversal
    2. Reverse impact traversal
    3. BFS and DFS consistency
    4. Reachable-node counts
    5. Impacted-node counts
    6. Percentage calculations
    7. Structural risk bands

Expected results are read from an independently
specified ground-truth JSON file.

The script does not change the engine.

Run:
    python -m evaluation.evaluate_blast_radius
"""

import hashlib
import json
import sys

from datetime import datetime, timezone
from pathlib import Path

import networkx as nx

from ml_engines.blast_radius.engine import (
    BlastRadiusEngine,
)

from ml_engines.blast_radius.graph_utils import (
    calculate_reachability_percentage,
    calculate_reverse_impact_percentage,
    get_dependency_summary,
)


# ============================================================
# PATH CONFIGURATION
# ============================================================

BASE_DIR = Path(__file__).resolve().parent

GROUND_TRUTH_FILE = (
    BASE_DIR / "blast_radius_ground_truth.json"
)


# Independently specified expected risk bands.
# Do not calculate these using the engine itself.

EXPECTED_BANDS = {

    "Application": {
        "reach": "Critical",
        "impact": "Low",
    },

    "A": {
        "reach": "High",
        "impact": "Medium",
    },

    "B": {
        "reach": "High",
        "impact": "Medium",
    },

    "C": {
        "reach": "Medium",
        "impact": "High",
    },

    "D": {
        "reach": "Low",
        "impact": "Critical",
    },

    "E": {
        "reach": "Low",
        "impact": "Low",
    },

}


# ============================================================
# FILE HASH
# ============================================================

def sha256(path):

    return hashlib.sha256(
        path.read_bytes()
    ).hexdigest()


# ============================================================
# CHECK FUNCTION
# ============================================================

def check(actual, expected, description, errors):

    if actual != expected:

        errors.append(
            {
                "check": description,
                "expected": expected,
                "actual": actual,
            }
        )

        return False

    return True


# ============================================================
# LOAD GROUND TRUTH
# ============================================================

def load_ground_truth():

    if not GROUND_TRUTH_FILE.exists():

        raise FileNotFoundError(
            f"Ground truth not found: {GROUND_TRUTH_FILE}"
        )

    with GROUND_TRUTH_FILE.open(
        "r",
        encoding="utf-8",
    ) as file:

        data = json.load(file)

    required = {

        "nodes",
        "edges",
        "total_nodes",
        "expected_results",

    }

    if not required.issubset(data):

        raise ValueError(
            "Ground-truth JSON is missing required fields."
        )

    nodes = data["nodes"]

    edges = data["edges"]

    expected = data["expected_results"]

    if len(nodes) != len(set(nodes)):

        raise ValueError(
            "Duplicate nodes in ground truth."
        )

    if len(nodes) != data["total_nodes"]:

        raise ValueError(
            "Ground-truth node count is inconsistent."
        )

    if len(expected) != len(nodes):

        raise ValueError(
            "Expected results do not cover all nodes."
        )

    expected_names = [
        item["package"]
        for item in expected
    ]

    if (
        len(expected_names) != len(set(expected_names))
        or set(expected_names) != set(nodes)
    ):

        raise ValueError(
            "Expected results contain missing or duplicate packages."
        )

    for edge in edges:

        if (
            len(edge) != 2
            or edge[0] not in nodes
            or edge[1] not in nodes
        ):

            raise ValueError(
                f"Invalid ground-truth edge: {edge}"
            )

    if set(nodes) != set(EXPECTED_BANDS):

        raise ValueError(
            "Expected risk bands do not cover all nodes."
        )

    return data


# ============================================================
# CREATE SYNTHETIC GRAPH
# ============================================================

def create_test_graph(data):

    graph = nx.DiGraph()

    # Include isolated nodes explicitly.
    graph.add_nodes_from(
        data["nodes"]
    )

    # Preserve package -> dependency direction.
    graph.add_edges_from(
        data["edges"]
    )

    return graph


# ============================================================
# EVALUATE ONE NODE
# ============================================================

def evaluate_node(
    engine,
    graph,
    expected,
    method,
):

    package = expected["package"]

    errors = []

    # --------------------------------------------------------
    # ACTUAL REACHABLE SETS
    # --------------------------------------------------------

    actual_reachable = engine.get_reachable_nodes(
        package,
        method=method,
    )

    actual_impacted = engine.get_impacted_nodes(
        package,
        method=method,
    )

    # --------------------------------------------------------
    # ACTUAL ENGINE OUTPUTS
    # --------------------------------------------------------

    reach_result = engine.calculate_blast_radius(
        package,
        method=method,
    )

    impact_result = engine.calculate_impact_radius(
        package,
        method=method,
    )

    # --------------------------------------------------------
    # EXPECTED SETS
    # --------------------------------------------------------

    expected_reachable = set(
        expected["reachable_dependencies"]
    )

    expected_impacted = set(
        expected["impacted_dependents"]
    )

    # Compare actual node identities, not only counts.

    check(
        sorted(actual_reachable),
        sorted(expected_reachable),
        "reachable_dependency_set",
        errors,
    )

    check(
        sorted(actual_impacted),
        sorted(expected_impacted),
        "impacted_dependent_set",
        errors,
    )

    # --------------------------------------------------------
    # FORWARD DEPENDENCY REACH
    # --------------------------------------------------------

    check(
        reach_result["reachable_nodes"],
        expected["dependency_reach_count"],
        "dependency_reach_count",
        errors,
    )

    check(
        reach_result["blast_radius"],
        expected["dependency_reach_percentage"],
        "dependency_reach_percentage",
        errors,
    )

    check(
        reach_result["risk_band"],
        EXPECTED_BANDS[package]["reach"],
        "dependency_reach_band",
        errors,
    )

    # --------------------------------------------------------
    # REVERSE IMPACT
    # --------------------------------------------------------

    check(
        impact_result["impacted_nodes"],
        expected["reverse_impact_count"],
        "reverse_impact_count",
        errors,
    )

    check(
        impact_result["impact_radius"],
        expected["reverse_impact_percentage"],
        "reverse_impact_percentage",
        errors,
    )

    check(
        impact_result["impact_band"],
        EXPECTED_BANDS[package]["impact"],
        "reverse_impact_band",
        errors,
    )

    # --------------------------------------------------------
    # DENOMINATOR VERIFICATION
    # --------------------------------------------------------

    check(
        reach_result["total_nodes"],
        len(graph),
        "reach_total_nodes",
        errors,
    )

    check(
        impact_result["total_nodes"],
        len(graph),
        "impact_total_nodes",
        errors,
    )

    # --------------------------------------------------------
    # GRAPH UTILITIES
    # --------------------------------------------------------

    utils_reach = calculate_reachability_percentage(
        graph,
        package,
        method=method,
    )

    utils_impact = calculate_reverse_impact_percentage(
        graph,
        package,
        method=method,
    )

    check(
        utils_reach,
        expected["dependency_reach_percentage"],
        "graph_utils_reach_percentage",
        errors,
    )

    check(
        utils_impact,
        expected["reverse_impact_percentage"],
        "graph_utils_impact_percentage",
        errors,
    )

    # --------------------------------------------------------
    # SELECTED NODE MUST BE EXCLUDED
    # --------------------------------------------------------

    check(
        package not in actual_reachable,
        True,
        "selected_node_excluded_from_reach",
        errors,
    )

    check(
        package not in actual_impacted,
        True,
        "selected_node_excluded_from_impact",
        errors,
    )

    # --------------------------------------------------------
    # RESULT
    # --------------------------------------------------------

    return {

        "package": package,

        "method": method,

        "status": (
            "PASS"
            if not errors
            else "FAIL"
        ),

        "actual": {

            "reachable_dependencies": sorted(
                actual_reachable
            ),

            "dependency_reach_count":
                reach_result["reachable_nodes"],

            "dependency_reach_percentage":
                reach_result["blast_radius"],

            "dependency_reach_band":
                reach_result["risk_band"],

            "impacted_dependents": sorted(
                actual_impacted
            ),

            "reverse_impact_count":
                impact_result["impacted_nodes"],

            "reverse_impact_percentage":
                impact_result["impact_radius"],

            "reverse_impact_band":
                impact_result["impact_band"],

        },

        "errors": errors,

    }


# ============================================================
# MAIN EVALUATION
# ============================================================

def evaluate():

    print("=" * 65)

    print(
        "SUPPLYGUARD — BLAST RADIUS GROUND-TRUTH EVALUATION"
    )

    print("=" * 65)

    # --------------------------------------------------------
    # LOAD DATASET
    # --------------------------------------------------------

    data = load_ground_truth()

    graph = create_test_graph(
        data
    )

    engine = BlastRadiusEngine(
        graph
    )

    # --------------------------------------------------------
    # VERIFY GRAPH STRUCTURE
    # --------------------------------------------------------

    summary = get_dependency_summary(
        graph
    )

    if (
        summary["total_nodes"] != data["total_nodes"]
        or
        summary["total_dependencies"] != len(data["edges"])
    ):

        raise ValueError(
            "Constructed graph does not match ground truth."
        )

    print("\n[PASS] Ground-truth graph loaded.")

    print(
        f"[+] Nodes: {summary['total_nodes']}"
    )

    print(
        f"[+] Edges: {summary['total_dependencies']}"
    )

    print(
        f"[+] Dataset SHA-256: {sha256(GROUND_TRUTH_FILE)}"
    )

    # --------------------------------------------------------
    # EVALUATE BFS AND DFS
    # --------------------------------------------------------

    results = []

    for method in (
        "bfs",
        "dfs",
    ):

        print(
            f"\n===== {method.upper()} EVALUATION ====="
        )

        for expected in data["expected_results"]:

            result = evaluate_node(
                engine,
                graph,
                expected,
                method,
            )

            results.append(
                result
            )

            print(
                f"[{result['status']}] "
                f"{result['package']:<15} "
                f"reach="
                f"{result['actual']['dependency_reach_percentage']:>6.2f}% "
                f"impact="
                f"{result['actual']['reverse_impact_percentage']:>6.2f}%"
            )

            for error in result["errors"]:

                print(
                    f"    [FAIL] {error['check']}"
                )

                print(
                    f"           expected: {error['expected']}"
                )

                print(
                    f"           actual:   {error['actual']}"
                )

    # --------------------------------------------------------
    # FINAL METRICS
    # --------------------------------------------------------

    passed = sum(
        result["status"] == "PASS"
        for result in results
    )

    failed = len(results) - passed

    overall_status = (
        "PASS"
        if failed == 0
        else "FAIL"
    )

    # --------------------------------------------------------
    # BUILD REPORT
    # --------------------------------------------------------

    timestamp = datetime.now(
        timezone.utc
    ).strftime("%Y%m%d_%H%M%S_%f")

    report_file = (
        BASE_DIR
        / f"blast_radius_evaluation_{timestamp}.json"
    )

    report = {

        "evaluation_name":
            "SupplyGuard Blast Radius Ground Truth",

        "timestamp_utc":
            datetime.now(timezone.utc).isoformat(),

        "dataset":
            GROUND_TRUTH_FILE.name,

        "dataset_sha256":
            sha256(GROUND_TRUTH_FILE),

        "graph": summary,

        "evaluation_cases":
            len(results),

        "passed": passed,

        "failed": failed,

        "status": overall_status,

        "results": results,

        "limitations": (
            "This evaluation verifies structural graph "
            "calculations on a small synthetic graph. "
            "It does not establish the presence of "
            "vulnerabilities or malicious packages."
        ),

    }

    # A unique filename preserves previous evaluation runs.

    with report_file.open(
        "x",
        encoding="utf-8",
    ) as file:

        json.dump(
            report,
            file,
            indent=4,
        )

    # --------------------------------------------------------
    # PRINT FINAL SUMMARY
    # --------------------------------------------------------

    print("\n" + "=" * 65)

    print(
        "GROUND-TRUTH EVALUATION RESULTS"
    )

    print("=" * 65)

    print(
        f"Total cases : {len(results)}"
    )

    print(
        f"Passed      : {passed}"
    )

    print(
        f"Failed      : {failed}"
    )

    print(
        f"Status      : {overall_status}"
    )

    print("\nReport saved:")

    print(report_file)

    print("\nReport SHA-256:")

    print(
        sha256(report_file)
    )

    # Fail the command if any evaluation case fails.

    if failed > 0:

        sys.exit(1)


if __name__ == "__main__":

    evaluate()