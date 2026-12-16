"""
ImpactAnalyzer: entry points, root paths, exposure scope, instances,
exposure signal, and the bitset index (Phase 6).
"""

import random
from pathlib import Path

import networkx as nx
import pytest

from engine import BlastRadiusEngine
from graph_utils import get_reverse_reachable_nodes_bfs
from impact_paths import STATEMENT, ImpactAnalyzer, ReachabilityIndex


PYTHON_FIXTURES = Path(__file__).resolve().parents[1] / "python_deps" / "fixtures"


def build(edges, metadata, nodes=()):
    """
    edges: [(source, target, edge_type)]; metadata: {node: {...}}.
    Unlisted metadata fields default to a non-dev transitive package.
    """

    graph = nx.DiGraph()

    for node in set(nodes) | {n for edge in edges for n in edge[:2]} | set(metadata):
        graph.add_node(node, package_name=node.rsplit("node_modules/", 1)[-1])

    for source, target, edge_type in edges:
        graph.add_edge(source, target, edge_type=edge_type)

    full = {
        node: {"direct": False, "dev": False, "dev_optional": False, "version": "1.0.0", **metadata.get(node, {})}
        for node in graph
    }

    return graph, full


def analyzer(edges, metadata, nodes=()):
    graph, full = build(edges, metadata, nodes)
    return ImpactAnalyzer(graph, full)


# ------------------------------------------------------------
# SCENARIOS (a)-(h)
# ------------------------------------------------------------

def test_a_linear_chain():

    report = analyzer([("A", "B", "prod"), ("B", "C", "prod")], {"A": {"direct": True}}).impact_for("C")

    assert report.affected_direct_dependencies == ["A"]
    assert [path["nodes"] for path in report.root_paths] == [["A", "B", "C"]]
    assert report.root_paths[0]["edge_types"] == ["prod", "prod"]
    assert report.reverse_dependents == ["A", "B"]
    assert report.exposure_scope == "production"
    assert report.statement == STATEMENT


def test_b_diamond_has_two_paths():

    report = analyzer(
        [("A", "B", "prod"), ("A", "C", "prod"), ("B", "D", "prod"), ("C", "D", "prod")],
        {"A": {"direct": True}},
    ).impact_for("D")

    assert sorted(path["nodes"] for path in report.root_paths) == [["A", "B", "D"], ["A", "C", "D"]]


def test_c_dev_only_entry_point():

    report = analyzer(
        [("T", "X", "prod")],
        {"T": {"direct": True, "dev": True}, "X": {"dev": True}},
    ).impact_for("X")

    assert report.exposure_scope == "development_only"
    assert report.root_paths[0]["entry_point_dev"] is True


def test_d_optional_on_every_path():

    report = analyzer(
        [("A", "B", "optional"), ("B", "X", "prod"), ("C", "X", "optional")],
        {"A": {"direct": True}, "C": {"direct": True}},
    ).impact_for("X")

    assert report.exposure_scope == "optional_only"
    assert all(path["conditional"] for path in report.root_paths)


def test_d2_one_production_path_wins():

    report = analyzer(
        [("A", "X", "optional"), ("C", "X", "prod")],
        {"A": {"direct": True}, "C": {"direct": True}},
    ).impact_for("X")

    assert report.exposure_scope == "production"


def test_e_cycle_does_not_loop():

    a = analyzer(
        [("A", "B", "prod"), ("B", "C", "prod"), ("C", "B", "peer"), ("C", "D", "prod")],
        {"A": {"direct": True}},
    )
    report = a.impact_for("D")

    assert [path["nodes"] for path in report.root_paths] == [["A", "B", "C", "D"]]
    assert report.reverse_dependents == ["A", "B", "C"]
    # Inside the cycle: C's dependents are A and B (not C itself).
    assert a.impact_for("C").reverse_dependents == ["A", "B"]


def test_f_duplicate_instances_are_listed():

    report = analyzer(
        [("node_modules/a", "node_modules/a/node_modules/x", "prod"), ("node_modules/b", "node_modules/x", "prod")],
        {
            "node_modules/a": {"direct": True}, "node_modules/b": {"direct": True},
            "node_modules/x": {"version": "2.0.0"}, "node_modules/a/node_modules/x": {"version": "1.0.0"},
        },
    ).impact_for("node_modules/x")

    assert report.instances == [
        {"node": "node_modules/a/node_modules/x", "version": "1.0.0"},
        {"node": "node_modules/x", "version": "2.0.0"},
    ]


def test_g_direct_node_is_its_own_entry_point():

    report = analyzer([("A", "B", "prod")], {"A": {"direct": True}}).impact_for("A")

    assert report.affected_direct_dependencies == ["A"]
    assert [path["nodes"] for path in report.root_paths] == [["A"]]
    assert report.exposure_scope == "production"


def test_h_exposure_signal_ignores_forward_reach():

    base = [("A", "X", "prod")]
    metadata = {"A": {"direct": True}}
    small = analyzer(base, metadata).impact_for("X")
    large = analyzer(base + [("X", f"dep{i}", "prod") for i in range(20)], metadata).impact_for("X")

    assert large.forward_reach["reachable_nodes"] == 20
    assert small.forward_reach["reachable_nodes"] == 0
    # Same reverse structure -> same components; the total node count
    # only rescales the reverse-impact share, never the footprint.
    assert small.signal_components["entry_point_share"] == large.signal_components["entry_point_share"]
    assert small.signal_components["scope_factor"] == large.signal_components["scope_factor"]
    assert large.exposure_signal == round(
        0.5 * (1 / (large.reverse_impact["total_nodes"] - 1)) + 0.3 * 1.0 + 0.2 * 1.0, 4
    )


def test_h2_adding_successors_never_changes_the_signal_at_fixed_size():

    # Same nodes, different successors of X.
    metadata = {"A": {"direct": True}}
    nodes = ["A", "X", "L1", "L2", "L3"]
    without = analyzer([("A", "X", "prod")], metadata, nodes).impact_for("X")
    with_successors = analyzer([("A", "X", "prod"), ("X", "L1", "prod"), ("L1", "L2", "prod")], metadata,
                               nodes).impact_for("X")

    assert with_successors.forward_reach["reachable_nodes"] == 2
    assert with_successors.exposure_signal == without.exposure_signal


# ------------------------------------------------------------
# METRICS, CAPS, ERRORS
# ------------------------------------------------------------

def test_existing_metrics_are_unchanged():

    graph, metadata = build([("A", "B", "prod"), ("B", "C", "prod")], {"A": {"direct": True}})
    report = ImpactAnalyzer(graph, metadata).impact_for("B")
    engine = BlastRadiusEngine(graph)

    assert report.forward_reach == engine.calculate_blast_radius("B")
    assert report.reverse_impact == engine.calculate_impact_radius("B")


def test_path_count_is_capped():

    edges = [("A", f"M{i}", "prod") for i in range(30)] + [(f"M{i}", "X", "prod") for i in range(30)]
    a = analyzer(edges, {"A": {"direct": True}})

    assert len(a.impact_for("X").root_paths) == 5
    assert a.impact_for("X").root_paths_truncated is True
    assert len(a.impact_for("X", max_paths=100).root_paths) == 20


def test_path_length_is_capped():

    chain = [(f"N{i}", f"N{i + 1}", "prod") for i in range(40)]
    report = analyzer(chain, {"N0": {"direct": True}}).impact_for("N40")

    assert report.root_paths == []
    assert report.root_paths_truncated is True


def test_unknown_node_raises():

    with pytest.raises(KeyError):
        analyzer([("A", "B", "prod")], {"A": {"direct": True}}).impact_for("nope")


def test_unreachable_from_any_entry_point_is_unknown():

    report = analyzer([("A", "B", "prod")], {"A": {"direct": True}}, nodes=["Z"]).impact_for("Z")

    assert report.affected_direct_dependencies == []
    assert report.exposure_scope == "unknown"


def test_top_exposed_ranks_by_signal():

    a = analyzer(
        [("A", "S", "prod"), ("B", "S", "prod"), ("A", "L", "prod")],
        {"A": {"direct": True}, "B": {"direct": True}},
    )
    overview = a.exposure_overview()

    assert a.top_exposed(1) == ["S"]
    assert overview["S"]["exposure_signal"] == a.impact_for("S").exposure_signal
    assert overview["A"]["is_entry_point"] is True


# ------------------------------------------------------------
# BITSET INDEX == BFS
# ------------------------------------------------------------

def random_dag(nodes, seed):

    generator = random.Random(seed)
    graph = nx.DiGraph()
    graph.add_nodes_from(range(nodes))

    for index in range(nodes - 1):
        for _ in range(generator.randint(0, 4)):
            graph.add_edge(index, generator.randint(index + 1, min(nodes - 1, index + 200)), edge_type="prod")

    return graph


@pytest.mark.parametrize("seed", range(20))
def test_bitset_index_equals_bfs_on_random_dags(seed):

    graph = random_dag(2000, seed)
    index = ReachabilityIndex(graph)

    for node in random.Random(seed).sample(list(graph), 60):
        assert index.reverse(node) == get_reverse_reachable_nodes_bfs(graph, node)


def test_bitset_index_equals_bfs_with_cycles_and_self_loops():

    generator = random.Random(1)
    graph = nx.gnp_random_graph(300, 0.01, seed=3, directed=True)
    graph.add_edge(5, 5)

    for u, v in graph.edges:
        graph.edges[u, v]["edge_type"] = generator.choice(["prod", "optional", "peer"])

    index = ReachabilityIndex(graph)
    production = ReachabilityIndex(graph, {"prod", "peer"})
    view = nx.subgraph_view(graph, filter_edge=lambda u, v: graph.edges[u, v]["edge_type"] in {"prod", "peer"})

    for node in graph:
        assert index.reverse(node) == get_reverse_reachable_nodes_bfs(graph, node)
        assert production.reverse(node) == get_reverse_reachable_nodes_bfs(view, node)


# ------------------------------------------------------------
# PYTHON GRAPHS (addendum)
# ------------------------------------------------------------

def python_analyzer(file_format, fixture, manifests=None):

    from ml_engines.python_deps.dispatch import parse_python_lockfile
    from ml_engines.python_deps.graph_builder import create_python_dependency_graph

    parsed = parse_python_lockfile(
        file_format, (PYTHON_FIXTURES / fixture).read_bytes(), max_packages=1000, manifests=manifests or {},
    )

    return ImpactAnalyzer(create_python_dependency_graph(parsed), parsed["package_metadata"])


def test_uv_lock_entry_points_and_paths():

    a = python_analyzer("uv.lock", "uv.lock")
    report = a.impact_for("urllib3")

    assert report.affected_direct_dependencies == ["requests"]
    assert [path["packages"] for path in report.root_paths] == [["requests", "urllib3"]]
    assert report.exposure_scope == "production"
    assert report.instances == [{"node": "urllib3", "version": report.version}]


def test_uv_lock_marker_gated_edge_is_conditional():

    a = python_analyzer("uv.lock", "uv.lock")
    pysocks = a.impact_for("pysocks")
    colorama = a.impact_for("colorama")
    gated = next(path for path in colorama.root_paths if path["length"] == 1)

    # pysocks only via an extra.
    assert pysocks.exposure_scope == "optional_only"
    assert pysocks.root_paths[0]["conditional"] is True
    # pytest -> colorama is marker-gated; the marker is shown.
    assert gated["nodes"] == ["pytest", "colorama"]
    assert gated["edges"][0]["condition"] == "(sys_platform == 'win32')"


def test_poetry_without_manifest_is_unknown():

    report = python_analyzer("poetry.lock", "poetry_v2.lock").impact_for("certifi")

    assert report.affected_direct_dependencies == "unknown"
    assert report.exposure_scope == "unknown"
    assert "no project manifest" in report.scope_explanation
    assert report.reverse_dependents == ["requests"]
    assert report.signal_components["entry_point_share"] is None
