import networkx as nx

from ml_engines.blast_radius.graph_utils import (
    create_dependency_graph,
    get_reachable_nodes_bfs,
    get_reachable_nodes_dfs,
    get_reverse_reachable_nodes_bfs,
    get_reverse_reachable_nodes_dfs,
)

from ml_engines.blast_radius.engine import BlastRadiusEngine


def test_dependency_and_reverse_impact():

    graph = nx.DiGraph()

    graph.add_edges_from([
        ("PackageA", "PackageB"),
        ("PackageC", "PackageB"),
        ("PackageB", "PackageD"),
    ])

    engine = BlastRadiusEngine(graph)

    # PackageB depends on PackageD.
    assert engine.get_reachable_nodes(
        "PackageB"
    ) == {"PackageD"}

    # PackageA and PackageC depend on PackageB.
    assert engine.get_impacted_nodes(
        "PackageB"
    ) == {"PackageA", "PackageC"}

    result = engine.calculate_impact_radius(
        "PackageB"
    )

    assert result["impacted_nodes"] == 2
    assert result["total_nodes"] == 4
    assert result["impact_radius"] == 50.0


def test_bfs_dfs_consistency():

    graph = nx.DiGraph()

    graph.add_edges_from([
        ("A", "B"),
        ("B", "C"),
        ("C", "D"),
    ])

    assert get_reachable_nodes_bfs(
        graph, "A"
    ) == get_reachable_nodes_dfs(
        graph, "A"
    )

    assert get_reverse_reachable_nodes_bfs(
        graph, "D"
    ) == get_reverse_reachable_nodes_dfs(
        graph, "D"
    )


def test_nested_dependency_resolution():

    dependencies = {
        "node_modules/a": {
            "package_name": "a",
            "dependencies": ["x"],
        },
        "node_modules/a/node_modules/x": {
            "package_name": "x",
            "dependencies": [],
        },
        "node_modules/x": {
            "package_name": "x",
            "dependencies": [],
        },
    }

    graph = create_dependency_graph(
        dependencies
    )

    assert graph.has_edge(
        "node_modules/a",
        "node_modules/a/node_modules/x",
    )

    assert not graph.has_edge(
        "node_modules/a",
        "node_modules/x",
    )


def test_cycle_does_not_count_starting_node():

    graph = nx.DiGraph()

    graph.add_edges_from([
        ("A", "B"),
        ("B", "A"),
    ])

    assert get_reachable_nodes_bfs(
        graph, "A"
    ) == {"B"}

    assert get_reverse_reachable_nodes_bfs(
        graph, "A"
    ) == {"B"}