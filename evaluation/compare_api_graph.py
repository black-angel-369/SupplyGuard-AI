"""
SupplyGuard — API Graph Comparison

Compare the saved FastAPI response against a separately
reconstructed dependency graph from package-lock.json.

Checks:
    - Input file SHA-256
    - Graph node IDs
    - Exact dependency edges
    - Duplicate nodes and edges
    - Package names and versions
    - Dependency reach
    - Reverse impact
    - Percentages and structural bands

Does not modify the backend or original evidence files.

Run:
    python -m evaluation.compare_api_graph
"""

import hashlib
import json
import sys

from datetime import datetime, timezone
from pathlib import Path

import networkx as nx


ROOT = Path(__file__).resolve().parents[1]

EVALUATION_DIR = ROOT / "evaluation"

LOCKFILE = (
    ROOT / "dependency_test" / "package-lock.json"
)

API_FILE = (
    EVALUATION_DIR / "api_scan_step5125.json"
)


EXPECTED_LOCK_HASH = (
    "d4db12393e7dc9d58cdc3162eaa491022cfc"
    "ba89d613c3e05fac42a4868f75fc"
)

EXPECTED_API_HASH = (
    "bc85b3ff1090d737c1d7c7e55c74eab8763b"
    "23ab4ee5768ec3850f97c3ca125c"
)


def sha256(path):
    return hashlib.sha256(
        path.read_bytes()
    ).hexdigest()


def load_json(path):

    if not path.exists():
        raise FileNotFoundError(path)

    with path.open(
        "r",
        encoding="utf-8",
    ) as file:
        return json.load(file)


def verify_inputs():

    if sha256(LOCKFILE) != EXPECTED_LOCK_HASH:
        raise ValueError(
            "Lockfile SHA-256 mismatch."
        )

    if sha256(API_FILE) != EXPECTED_API_HASH:
        raise ValueError(
            "Saved API response SHA-256 mismatch."
        )

    print("[PASS] Input file hashes verified.")


# ============================================================
# SEPARATE DEPENDENCY RESOLVER
# ============================================================

def resolve_dependency(
    package_path,
    dependency_name,
    installed,
):
    """
    Search nested node_modules first, then walk upward.

    This implementation is separate from production
    graph_utils.py.
    """

    current = package_path

    while True:

        if current:
            candidate = (
                current
                + "/node_modules/"
                + dependency_name
            )

        else:
            candidate = (
                "node_modules/"
                + dependency_name
            )

        if candidate in installed:
            return candidate

        if not current:
            return None

        if "/node_modules/" in current:

            current = current.rsplit(
                "/node_modules/",
                1,
            )[0]

        else:
            current = ""


# ============================================================
# RECONSTRUCT EXPECTED GRAPH
# ============================================================

def reconstruct_graph(lock):

    packages = lock.get("packages")

    if not isinstance(packages, dict):
        raise ValueError(
            "Lockfile packages object is missing."
        )

    installed = {}

    skipped = []

    for path, metadata in packages.items():

        normalized = path.replace("\\", "/")

        if (
            not normalized
            or "node_modules/" not in normalized
        ):
            skipped.append(normalized)
            continue

        if normalized in installed:
            raise ValueError(
                f"Duplicate normalized path: {normalized}"
            )

        if not isinstance(metadata, dict):
            raise ValueError(
                f"Invalid package metadata: {normalized}"
            )

        dependencies = (
            metadata.get("dependencies") or {}
        )

        if not isinstance(dependencies, dict):
            raise ValueError(
                f"Invalid dependencies: {normalized}"
            )

        installed[normalized] = {

            "name": normalized.rsplit(
                "node_modules/",
                1,
            )[-1],

            "version": metadata.get("version"),

            "dependencies": list(
                dependencies.keys()
            ),

        }

    graph = nx.DiGraph()

    graph.add_nodes_from(installed)

    unresolved = []

    for package_path, metadata in installed.items():

        for dependency in metadata["dependencies"]:

            target = resolve_dependency(
                package_path,
                dependency,
                installed,
            )

            if target is None:

                unresolved.append({
                    "package": package_path,
                    "dependency": dependency,
                })

                continue

            graph.add_edge(
                package_path,
                target,
            )

    return graph, installed, skipped, unresolved


# ============================================================
# COMPARISON UTILITIES
# ============================================================

def expected_band(value):

    if value > 50:
        return "Critical"

    if value >= 30:
        return "High"

    if value >= 10:
        return "Medium"

    return "Low"


def main():

    print("=" * 65)
    print("SUPPLYGUARD — EXACT API GRAPH COMPARISON")
    print("=" * 65)

    verify_inputs()

    lock = load_json(LOCKFILE)

    response = load_json(API_FILE)

    if response.get("status") != "success":
        raise ValueError(
            "Saved API response is not successful."
        )

    graph_data = response.get(
        "dependency_graph"
    )

    if not isinstance(graph_data, dict):
        raise ValueError(
            "API dependency_graph is missing."
        )

    expected_graph, installed, skipped, unresolved = (
        reconstruct_graph(lock)
    )

    expected_nodes = set(
        expected_graph.nodes
    )

    expected_edges = set(
        expected_graph.edges
    )

    api_nodes = graph_data.get("nodes")
    api_edges = graph_data.get("edges")

    if not isinstance(api_nodes, list):
        raise ValueError(
            "API nodes must be a list."
        )

    if not isinstance(api_edges, list):
        raise ValueError(
            "API edges must be a list."
        )

    errors = []

    def check(label, actual, expected):

        if actual != expected:

            errors.append({
                "check": label,
                "expected": expected,
                "actual": actual,
            })

    # ========================================================
    # NODE VALIDATION
    # ========================================================

    api_node_lookup = {}

    for node in api_nodes:

        if not isinstance(node, dict):
            errors.append({
                "check": "invalid_node_structure",
                "actual": str(node),
            })
            continue

        node_id = node.get("id")

        if not isinstance(node_id, str):
            errors.append({
                "check": "invalid_node_id",
                "actual": str(node_id),
            })
            continue

        if node_id in api_node_lookup:

            errors.append({
                "check": "duplicate_node",
                "actual": node_id,
            })

        api_node_lookup[node_id] = node

    actual_nodes = set(
        api_node_lookup
    )

    missing_nodes = sorted(
        expected_nodes - actual_nodes
    )

    extra_nodes = sorted(
        actual_nodes - expected_nodes
    )

    check(
        "exact_node_ids",
        sorted(actual_nodes),
        sorted(expected_nodes),
    )

    # ========================================================
    # EDGE VALIDATION
    # ========================================================

    actual_edge_list = []

    for edge in api_edges:

        if not isinstance(edge, dict):
            errors.append({
                "check": "invalid_edge_structure",
                "actual": str(edge),
            })
            continue

        source = edge.get("source")
        target = edge.get("target")

        if (
            not isinstance(source, str)
            or not isinstance(target, str)
        ):
            errors.append({
                "check": "invalid_edge_endpoint",
                "actual": str(edge),
            })
            continue

        actual_edge_list.append(
            (source, target)
        )

    actual_edges = set(
        actual_edge_list
    )

    missing_edges = sorted(
        expected_edges - actual_edges
    )

    extra_edges = sorted(
        actual_edges - expected_edges
    )

    check(
        "exact_dependency_edges",
        sorted(actual_edges),
        sorted(expected_edges),
    )

    check(
        "duplicate_edge_count",
        len(actual_edge_list),
        len(actual_edges),
    )

    # Check that every API edge references API nodes.

    for source, target in actual_edge_list:

        if (
            source not in actual_nodes
            or target not in actual_nodes
        ):

            errors.append({
                "check": "edge_with_missing_endpoint",
                "actual": [source, target],
            })

    # ========================================================
    # GRAPH COUNT VERIFICATION
    # ========================================================

    check(
        "reported_package_count",
        graph_data.get("total_packages"),
        len(expected_nodes),
    )

    check(
        "reported_relationship_count",
        graph_data.get("total_relationships"),
        len(expected_edges),
    )

    check(
        "actual_node_entry_count",
        len(api_nodes),
        len(expected_nodes),
    )

    check(
        "actual_edge_entry_count",
        len(api_edges),
        len(expected_edges),
    )

    # ========================================================
    # NODE METADATA AND STRUCTURAL METRICS
    # ========================================================

    checked_metrics = 0

    for node_id in sorted(
        expected_nodes & actual_nodes
    ):

        api_node = api_node_lookup[node_id]

        expected_metadata = installed[node_id]

        check(
            f"{node_id}:name",
            api_node.get("name"),
            expected_metadata["name"],
        )

        expected_version = (
            expected_metadata["version"]
        )

        if expected_version is not None:

            check(
                f"{node_id}:version",
                api_node.get("version"),
                expected_version,
            )

        reachable = nx.descendants(
            expected_graph,
            node_id,
        )

        impacted = nx.ancestors(
            expected_graph,
            node_id,
        )

        reachable.discard(node_id)
        impacted.discard(node_id)

        total = len(expected_nodes)

        reach_raw = (
            len(reachable) / total * 100
            if total else 0.0
        )

        impact_raw = (
            len(impacted) / total * 100
            if total else 0.0
        )

        expected_fields = {

            "reachable_nodes": len(reachable),

            "blast_radius": round(reach_raw, 2),

            "risk_band": expected_band(reach_raw),

            "impacted_nodes": len(impacted),

            "impact_radius": round(impact_raw, 2),

            "impact_band": expected_band(impact_raw),

            "total_nodes": total,

        }

        for field, expected_value in expected_fields.items():

            check(
                f"{node_id}:{field}",
                api_node.get(field),
                expected_value,
            )

        checked_metrics += 1

    # ========================================================
    # FINAL SUMMARY
    # ========================================================

    status = (
        "PASS"
        if not errors
        else "FAIL"
    )

    print("\n===== EXACT GRAPH COMPARISON =====")

    print(
        f"Expected nodes     : {len(expected_nodes)}"
    )

    print(
        f"API nodes          : {len(actual_nodes)}"
    )

    print(
        f"Expected edges     : {len(expected_edges)}"
    )

    print(
        f"API edges          : {len(actual_edges)}"
    )

    print(
        f"Missing nodes      : {len(missing_nodes)}"
    )

    print(
        f"Extra nodes        : {len(extra_nodes)}"
    )

    print(
        f"Missing edges      : {len(missing_edges)}"
    )

    print(
        f"Extra edges        : {len(extra_edges)}"
    )

    print(
        f"Node metrics tested: {checked_metrics}"
    )

    print(
        f"Unresolved dependencies: {len(unresolved)}"
    )

    print(
        f"Total mismatches   : {len(errors)}"
    )

    print(
        f"Status             : {status}"
    )

    if errors:

        print("\n===== FIRST 10 MISMATCHES =====")

        for error in errors[:10]:

            print(
                json.dumps(
                    error,
                    indent=2,
                )
            )

    # ========================================================
    # SAVE REPORT
    # ========================================================

    timestamp = datetime.now(
        timezone.utc
    ).strftime("%Y%m%d_%H%M%S_%f")

    report_file = (
        EVALUATION_DIR
        / f"api_graph_comparison_{timestamp}.json"
    )

    report = {

        "evaluation":
            "Production API vs Independent Graph Reconstruction",

        "timestamp_utc":
            datetime.now(timezone.utc).isoformat(),

        "lockfile_sha256":
            sha256(LOCKFILE),

        "api_response_sha256":
            sha256(API_FILE),

        "expected_nodes":
            len(expected_nodes),

        "api_nodes":
            len(actual_nodes),

        "expected_edges":
            len(expected_edges),

        "api_edges":
            len(actual_edges),

        "missing_nodes":
            missing_nodes,

        "extra_nodes":
            extra_nodes,

        "missing_edges":
            missing_edges,

        "extra_edges":
            extra_edges,

        "node_metrics_checked":
            checked_metrics,

        "skipped_entries":
            skipped,

        "unresolved_dependencies":
            unresolved,

        "mismatches":
            errors,

        "status":
            status,

        "limitations": (
            "Graph reconstructed separately using regular "
            "dependency entries and npm-style upward lookup. "
            "This is a parser cross-check, not a complete "
            "validation of every npm resolution rule. "
            "Structural reach and impact do not prove "
            "that vulnerabilities exist."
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

    print("\nReport saved:")
    print(report_file)

    print("\nReport SHA-256:")
    print(sha256(report_file))

    if errors:
        sys.exit(1)


if __name__ == "__main__":
    main()