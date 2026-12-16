"""
SupplyGuard — Blast Radius Edge-Case Evaluation

Tests:
    1. Cyclic dependencies
    2. Shared dependencies
    3. Disconnected and unknown packages
    4. Self-loops
    5. Empty graph

Runs both BFS and DFS.

Expected node sets are specified independently.
This script does not modify the engine.
"""

import hashlib
import json
import sys

from datetime import datetime, timezone
from pathlib import Path

import networkx as nx

from ml_engines.blast_radius.engine import BlastRadiusEngine

from ml_engines.blast_radius.graph_utils import (
    calculate_reachability_percentage,
    calculate_reverse_impact_percentage,
)


BASE_DIR = Path(__file__).resolve().parent


# ============================================================
# INDEPENDENTLY SPECIFIED TEST SCENARIOS
#
# Each expected entry contains:
#
# reachable dependencies,
# impacted dependents,
# expected reach band,
# expected impact band
# ============================================================

SCENARIOS = {

    "cyclic_dependencies": {

        "nodes": ["A", "B", "C", "D"],

        "edges": [
            ["A", "B"],
            ["B", "C"],
            ["C", "A"],
        ],

        "expected": {

            "A": (
                {"B", "C"},
                {"B", "C"},
                "High",
                "High",
            ),

            "B": (
                {"A", "C"},
                {"A", "C"},
                "High",
                "High",
            ),

            "C": (
                {"A", "B"},
                {"A", "B"},
                "High",
                "High",
            ),

            "D": (
                set(),
                set(),
                "Low",
                "Low",
            ),

        },

    },

    "shared_dependency": {

        "nodes": [
            "Application",
            "A",
            "B",
            "C",
        ],

        "edges": [
            ["Application", "A"],
            ["Application", "B"],
            ["A", "C"],
            ["B", "C"],
        ],

        "expected": {

            "Application": (
                {"A", "B", "C"},
                set(),
                "Critical",
                "Low",
            ),

            "A": (
                {"C"},
                {"Application"},
                "Medium",
                "Medium",
            ),

            "B": (
                {"C"},
                {"Application"},
                "Medium",
                "Medium",
            ),

            "C": (
                set(),
                {"Application", "A", "B"},
                "Low",
                "Critical",
            ),

        },

    },

    "disconnected_and_unknown": {

        "nodes": ["X", "Y", "Z"],

        "edges": [
            ["X", "Y"],
        ],

        "expected": {

            "X": (
                {"Y"},
                set(),
                "High",
                "Low",
            ),

            "Y": (
                set(),
                {"X"},
                "Low",
                "High",
            ),

            "Z": (
                set(),
                set(),
                "Low",
                "Low",
            ),

            "Unknown": (
                set(),
                set(),
                "Low",
                "Low",
            ),

        },

    },

    "self_loop": {

        "nodes": ["A", "B"],

        "edges": [
            ["A", "A"],
            ["A", "B"],
        ],

        "expected": {

            "A": (
                {"B"},
                set(),
                "High",
                "Low",
            ),

            "B": (
                set(),
                {"A"},
                "Low",
                "High",
            ),

        },

    },

    "empty_graph": {

        "nodes": [],

        "edges": [],

        "expected": {

            "Unknown": (
                set(),
                set(),
                "Low",
                "Low",
            ),

        },

    },

}


# ============================================================
# CHECK
# ============================================================

def check(name, actual, expected, errors):

    if actual != expected:

        errors.append({

            "check": name,

            "actual": actual,

            "expected": expected,

        })


# ============================================================
# EVALUATE ONE CASE
# ============================================================

def evaluate_case(
    engine,
    graph,
    package,
    expected,
    method,
):

    errors = []

    expected_reach = expected[0]
    expected_impact = expected[1]

    expected_reach_band = expected[2]
    expected_impact_band = expected[3]

    total_nodes = len(graph)

    # Expected percentages use manually specified
    # node sets rather than engine output.

    expected_reach_percentage = round(
        len(expected_reach) / total_nodes * 100,
        2,
    ) if total_nodes else 0.0

    expected_impact_percentage = round(
        len(expected_impact) / total_nodes * 100,
        2,
    ) if total_nodes else 0.0

    # --------------------------------------------------------
    # ACTUAL TRAVERSAL
    # --------------------------------------------------------

    actual_reach = engine.get_reachable_nodes(
        package,
        method=method,
    )

    actual_impact = engine.get_impacted_nodes(
        package,
        method=method,
    )

    reach_result = engine.calculate_blast_radius(
        package,
        method=method,
    )

    impact_result = engine.calculate_impact_radius(
        package,
        method=method,
    )

    # --------------------------------------------------------
    # NODE SET COMPARISON
    # --------------------------------------------------------

    check(
        "reachable_set",
        sorted(actual_reach),
        sorted(expected_reach),
        errors,
    )

    check(
        "impacted_set",
        sorted(actual_impact),
        sorted(expected_impact),
        errors,
    )

    # --------------------------------------------------------
    # COUNTS
    # --------------------------------------------------------

    check(
        "reachable_count",
        reach_result["reachable_nodes"],
        len(expected_reach),
        errors,
    )

    check(
        "impacted_count",
        impact_result["impacted_nodes"],
        len(expected_impact),
        errors,
    )

    # --------------------------------------------------------
    # PERCENTAGES
    # --------------------------------------------------------

    check(
        "reach_percentage",
        reach_result["blast_radius"],
        expected_reach_percentage,
        errors,
    )

    check(
        "impact_percentage",
        impact_result["impact_radius"],
        expected_impact_percentage,
        errors,
    )

    # --------------------------------------------------------
    # RISK BANDS
    # --------------------------------------------------------

    check(
        "reach_band",
        reach_result["risk_band"],
        expected_reach_band,
        errors,
    )

    check(
        "impact_band",
        impact_result["impact_band"],
        expected_impact_band,
        errors,
    )

    # --------------------------------------------------------
    # DENOMINATOR AND METHOD
    # --------------------------------------------------------

    check(
        "reach_total_nodes",
        reach_result["total_nodes"],
        total_nodes,
        errors,
    )

    check(
        "impact_total_nodes",
        impact_result["total_nodes"],
        total_nodes,
        errors,
    )

    check(
        "reach_method",
        reach_result["method"],
        method,
        errors,
    )

    check(
        "impact_method",
        impact_result["method"],
        method,
        errors,
    )

    # --------------------------------------------------------
    # GRAPH UTILITY PERCENTAGES
    # --------------------------------------------------------

    check(
        "graph_utils_reach",
        calculate_reachability_percentage(
            graph,
            package,
            method=method,
        ),
        expected_reach_percentage,
        errors,
    )

    check(
        "graph_utils_impact",
        calculate_reverse_impact_percentage(
            graph,
            package,
            method=method,
        ),
        expected_impact_percentage,
        errors,
    )

    # --------------------------------------------------------
    # SELECTED NODE EXCLUSION
    # --------------------------------------------------------

    check(
        "self_excluded_from_reach",
        package not in actual_reach,
        True,
        errors,
    )

    check(
        "self_excluded_from_impact",
        package not in actual_impact,
        True,
        errors,
    )

    # Unknown package must not be added to the graph.
    check(
        "graph_node_count_unchanged",
        len(graph),
        total_nodes,
        errors,
    )

    return {

        "package": package,

        "method": method,

        "status": "PASS" if not errors else "FAIL",

        "reachable_nodes": sorted(actual_reach),

        "impacted_nodes": sorted(actual_impact),

        "reach_percentage": reach_result["blast_radius"],

        "impact_percentage": impact_result["impact_radius"],

        "errors": errors,

    }


# ============================================================
# MAIN
# ============================================================

def main():

    print("=" * 65)

    print(
        "SUPPLYGUARD — BLAST RADIUS EDGE-CASE EVALUATION"
    )

    print("=" * 65)

    all_results = []

    for scenario_name, scenario in SCENARIOS.items():

        print(
            f"\n===== {scenario_name.upper()} ====="
        )

        graph = nx.DiGraph()

        graph.add_nodes_from(
            scenario["nodes"]
        )

        graph.add_edges_from(
            scenario["edges"]
        )

        engine = BlastRadiusEngine(
            graph
        )

        for method in ("bfs", "dfs"):

            for package, expected in scenario["expected"].items():

                result = evaluate_case(
                    engine,
                    graph,
                    package,
                    expected,
                    method,
                )

                result["scenario"] = scenario_name

                all_results.append(result)

                print(
                    f"[{result['status']}] "
                    f"{method.upper():<4} "
                    f"{package:<15} "
                    f"reach={result['reach_percentage']:.2f}% "
                    f"impact={result['impact_percentage']:.2f}%"
                )

                for error in result["errors"]:

                    print(
                        f"    [FAIL] {error['check']}"
                    )

                    print(
                        f"        Expected: {error['expected']}"
                    )

                    print(
                        f"        Actual:   {error['actual']}"
                    )

    passed = sum(
        result["status"] == "PASS"
        for result in all_results
    )

    failed = len(all_results) - passed

    status = "PASS" if failed == 0 else "FAIL"

    timestamp = datetime.now(
        timezone.utc
    ).strftime("%Y%m%d_%H%M%S_%f")

    report_file = (
        BASE_DIR
        / f"blast_edge_cases_{timestamp}.json"
    )

    report = {

        "evaluation": "Blast Radius Edge Cases",

        "timestamp_utc": (
            datetime.now(timezone.utc).isoformat()
        ),

        "scenario_count": len(SCENARIOS),

        "total_cases": len(all_results),

        "passed": passed,

        "failed": failed,

        "status": status,

        "results": all_results,

        "limitations": (
            "Synthetic graph evaluation only. "
            "Structural reach and impact do not "
            "prove that a vulnerability exists."
        ),

    }

    with report_file.open(
        "x",
        encoding="utf-8",
    ) as file:

        json.dump(
            report,
            file,
            indent=4,
        )

    report_hash = hashlib.sha256(
        report_file.read_bytes()
    ).hexdigest()

    print("\n" + "=" * 65)

    print("EDGE-CASE EVALUATION RESULTS")

    print("=" * 65)

    print(f"Scenarios   : {len(SCENARIOS)}")
    print(f"Total cases : {len(all_results)}")
    print(f"Passed      : {passed}")
    print(f"Failed      : {failed}")
    print(f"Status      : {status}")

    print("\nReport saved:")
    print(report_file)

    print("\nSHA-256:")
    print(report_hash)

    if failed:
        sys.exit(1)


if __name__ == "__main__":

    main()