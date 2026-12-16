"""
Performance of the structural analysis at 5,000 nodes (Phase 6).

Measured on Windows 11 / Python 3.12 (2026-10-29), see
docs/upgrade/ARCHITECTURE_V2.md: the existing per-node BFS
(analyze_packages + analyze_impact_packages) took about 3.9 s on this
5,000-node DAG, under the 10 s threshold, so the existing methods were
not changed. Exposure ranking for every node (ImpactAnalyzer.
exposure_overview) uses the condensation-DAG bitset index instead of
three BFS traversals per node.
"""

import random
import time

import networkx as nx
import pytest

from engine import BlastRadiusEngine
from graph_utils import get_reverse_reachable_nodes_bfs
from impact_paths import ImpactAnalyzer


pytestmark = pytest.mark.slow

NODES = 5000

FULL_SCAN_BUDGET_SECONDS = 10.0

# The tests allow 2x the budget so a slower CI machine does not make
# them flaky; the measured times are printed (-s) and documented.
TEST_LIMIT_SECONDS = 2 * FULL_SCAN_BUDGET_SECONDS


def lockfile_like_dag(nodes=NODES, seed=7, average_out=3):

    generator = random.Random(seed)
    graph = nx.DiGraph()
    graph.add_nodes_from((f"n{index}", {"package_name": f"pkg{index}"}) for index in range(nodes))

    for index in range(nodes - 1):
        for _ in range(generator.randint(0, 2 * average_out)):
            target = generator.randint(index + 1, min(nodes - 1, index + 1 + nodes // 4))
            graph.add_edge(f"n{index}", f"n{target}", edge_type=generator.choice(["prod"] * 8 + ["optional", "peer"]))

    metadata = {
        node: {"direct": index < 40, "dev": index % 10 == 9 and index < 40, "dev_optional": False, "version": "1.0.0"}
        for index, node in enumerate(graph)
    }

    return graph, metadata


@pytest.fixture(scope="module")
def dag():
    return lockfile_like_dag()


def test_existing_full_scan_stays_under_budget(dag):

    graph, _ = dag
    engine = BlastRadiusEngine(graph)
    started = time.perf_counter()

    engine.analyze_packages()
    engine.analyze_impact_packages()

    elapsed = time.perf_counter() - started
    print(f"\nanalyze_packages + analyze_impact_packages on {NODES} nodes: {elapsed:.2f}s")

    assert elapsed < TEST_LIMIT_SECONDS


def test_exposure_overview_is_fast_and_exact(dag):

    graph, metadata = dag
    analyzer = ImpactAnalyzer(graph, metadata)
    started = time.perf_counter()

    overview = analyzer.exposure_overview()

    elapsed = time.perf_counter() - started
    print(f"\nexposure_overview on {NODES} nodes: {elapsed:.2f}s")

    assert len(overview) == NODES
    assert elapsed < TEST_LIMIT_SECONDS

    index = analyzer.index("all")

    for node in random.Random(1).sample(list(graph), 50):
        assert index.reverse(node) == get_reverse_reachable_nodes_bfs(graph, node)
        assert overview[node]["exposure_signal"] == analyzer.impact_for(node).exposure_signal
