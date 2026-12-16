"""
SupplyGuard — Real Dependency Graph Evaluation

Reads an npm package-lock.json file.

Compares:
    - SupplyGuard BFS
    - SupplyGuard DFS
    - Independent NetworkX descendants/ancestors
    - Dependency Reach percentages
    - Reverse Impact percentages
    - Structural risk bands

This evaluates traversal consistency on a graph constructed
from package-lock metadata. It does not independently validate
the production dependency parser or establish vulnerabilities.

Run:
    python -m evaluation.evaluate_real_dependency_graph
"""

import argparse
import hashlib
import json
import sys

from datetime import datetime, timezone
from pathlib import Path

import networkx as nx

from ml_engines.blast_radius.engine import BlastRadiusEngine

from ml_engines.blast_radius.graph_utils import (
    create_dependency_graph,
)


ROOT = Path(__file__).resolve().parents[1]

EVALUATION_DIR = ROOT / "evaluation"

DEFAULT_LOCK = (
    ROOT / "dependency_test" / "package-lock.json"
)


def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def expected_band(percentage):

    if percentage > 50:
        return "Critical"

    if percentage >= 30:
        return "High"

    if percentage >= 10:
        return "Medium"

    return "Low"


def load_lockfile(path):

    with path.open(
        "r",
        encoding="utf-8",
    ) as file:
        lock = json.load(file)

    packages = lock.get("packages")

    if not isinstance(packages, dict):
        raise ValueError(
            "package-lock.json v2/v3 with a packages "
            "object is required."
        )

    dependencies = {}
    skipped_entries = []

    for path, metadata in packages.items():

        if path == "":
            continue

        normalized = path.replace("\\", "/")

        # Include installed package instances.
        # Exclude workspace-only entries from this evaluation.
        if "node_modules/" not in normalized:
            skipped_entries.append(normalized)
            continue

        if not isinstance(metadata, dict):
            raise ValueError(
                f"Invalid metadata for {normalized}"
            )

        declared = metadata.get("dependencies") or {}

        if not isinstance(declared, dict):
            raise ValueError(
                f"Invalid dependencies for {normalized}"
            )

        package_name = normalized.rsplit(
            "node_modules/",
            1,
        )[-1]

        dependencies[normalized] = {
            "package_name": package_name,
            "dependencies": list(declared.keys()),
        }

    if not dependencies:
        raise ValueError(
            "No installed packages found in the lockfile."
        )

    return dependencies, skipped_entries


def evaluate(lock_path):

    print("=" * 65)
    print("SUPPLYGUARD — REAL DEPENDENCY GRAPH EVALUATION")
    print("=" * 65)

    if not lock_path.exists():
        raise FileNotFoundError(lock_path)

    dependencies, skipped = load_lockfile(lock_path)

    graph = create_dependency_graph(dependencies)

    engine = BlastRadiusEngine(graph)

    total_nodes = graph.number_of_nodes()
    total_edges = graph.number_of_edges()

    if total_nodes != len(dependencies):
        raise AssertionError(
            "Graph node count does not match parsed instances."
        )

    print(f"\n[+] Lockfile: {lock_path.name}")
    print(f"[+] Installed instances: {len(dependencies)}")
    print(f"[+] Graph nodes: {total_nodes}")
    print(f"[+] Graph edges: {total_edges}")
    print(f"[+] Skipped workspace entries: {len(skipped)}")
    print(f"[+] Lockfile SHA-256: {sha256(lock_path)}")

    print("\n[+] Comparing engine results with NetworkX...")

    results = []

    failed = 0

    for node in sorted(graph.nodes):

        # NetworkX provides a separate traversal implementation.
        expected_reach = nx.descendants(graph, node)
        expected_impact = nx.ancestors(graph, node)

        # The selected node must never count itself.
        expected_reach.discard(node)
        expected_impact.discard(node)

        reach_percentage = round(
            len(expected_reach) / total_nodes * 100,
            2,
        )

        impact_percentage = round(
            len(expected_impact) / total_nodes * 100,
            2,
        )

        for method in ("bfs", "dfs"):

            actual_reach = engine.get_reachable_nodes(
                node,
                method=method,
            )

            actual_impact = engine.get_impacted_nodes(
                node,
                method=method,
            )

            reach_result = engine.calculate_blast_radius(
                node,
                method=method,
            )

            impact_result = engine.calculate_impact_radius(
                node,
                method=method,
            )

            errors = []

            if actual_reach != expected_reach:
                errors.append("reachable_set_mismatch")

            if actual_impact != expected_impact:
                errors.append("impacted_set_mismatch")

            if (
                reach_result["reachable_nodes"]
                != len(expected_reach)
            ):
                errors.append("reach_count_mismatch")

            if (
                impact_result["impacted_nodes"]
                != len(expected_impact)
            ):
                errors.append("impact_count_mismatch")

            if (
                reach_result["blast_radius"]
                != reach_percentage
            ):
                errors.append("reach_percentage_mismatch")

            if (
                impact_result["impact_radius"]
                != impact_percentage
            ):
                errors.append("impact_percentage_mismatch")

            if (
                reach_result["risk_band"]
                != expected_band(reach_percentage)
            ):
                errors.append("reach_band_mismatch")

            if (
                impact_result["impact_band"]
                != expected_band(impact_percentage)
            ):
                errors.append("impact_band_mismatch")

            if reach_result["total_nodes"] != total_nodes:
                errors.append("reach_denominator_mismatch")

            if impact_result["total_nodes"] != total_nodes:
                errors.append("impact_denominator_mismatch")

            if errors:
                failed += 1

                print(
                    f"[FAIL] {node} ({method}): "
                    f"{', '.join(errors)}"
                )

            results.append({

                "package": node,

                "method": method,

                "status": "FAIL" if errors else "PASS",

                "reachable_count": len(actual_reach),

                "impacted_count": len(actual_impact),

                "reach_percentage":
                    reach_result["blast_radius"],

                "impact_percentage":
                    impact_result["impact_radius"],

                "errors": errors,

            })

    total_cases = len(results)

    passed = total_cases - failed

    status = "PASS" if failed == 0 else "FAIL"

    # --------------------------------------------------------
    # SAVE EVALUATION REPORT
    # --------------------------------------------------------

    timestamp = datetime.now(
        timezone.utc
    ).strftime("%Y%m%d_%H%M%S_%f")

    report_path = (
        EVALUATION_DIR
        / f"real_graph_evaluation_{timestamp}.json"
    )

    report = {

        "evaluation":
            "Real Dependency Graph Traversal Consistency",

        "timestamp_utc":
            datetime.now(timezone.utc).isoformat(),

        "lockfile": str(lock_path),

        "lockfile_sha256": sha256(lock_path),

        "graph_nodes": total_nodes,

        "graph_edges": total_edges,

        "skipped_workspace_entries": skipped,

        "total_cases": total_cases,

        "passed": passed,

        "failed": failed,

        "status": status,

        "results": results,

        "limitations": (
            "This evaluation compares traversal implementations "
            "on the same constructed graph. Only regular "
            "dependencies are included; optional and peer "
            "dependencies are not separately expanded. "
            "The production parser's correctness is not "
            "independently established, and structural "
            "scores do not prove vulnerabilities."
        ),

    }

    with report_path.open(
        "x",
        encoding="utf-8",
    ) as file:

        json.dump(
            report,
            file,
            indent=4,
        )

    # --------------------------------------------------------
    # PRINT RESULTS
    # --------------------------------------------------------

    print("\n" + "=" * 65)
    print("REAL GRAPH EVALUATION RESULTS")
    print("=" * 65)

    print(f"Graph nodes   : {total_nodes}")
    print(f"Graph edges   : {total_edges}")

    print(f"Total cases   : {total_cases}")
    print(f"Passed        : {passed}")
    print(f"Failed        : {failed}")
    print(f"Status        : {status}")

    print("\nReport saved:")
    print(report_path)

    print("\nReport SHA-256:")
    print(sha256(report_path))

    if failed:
        sys.exit(1)


if __name__ == "__main__":

    parser = argparse.ArgumentParser()

    parser.add_argument(
        "--lock",
        type=Path,
        default=DEFAULT_LOCK,
        help="Path to package-lock.json",
    )

    args = parser.parse_args()

    evaluate(args.lock.resolve())