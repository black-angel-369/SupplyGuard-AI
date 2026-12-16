import networkx as nx

from graph_utils import (
    create_dependency_graph,
    get_reachable_nodes_bfs,
    get_reachable_nodes_dfs,
    calculate_reachability_percentage,
    get_dependency_summary,
)


def test_graph_creation():

    dependencies = {
        "node_modules/package-a": {
            "package_name": "package-a",
            "dependencies": ["package-b"],
        },
        "node_modules/package-b": {
            "package_name": "package-b",
            "dependencies": [],
        },
    }

    graph = create_dependency_graph(dependencies)

    assert isinstance(graph, nx.DiGraph)
    assert graph.number_of_nodes() == 2
    assert graph.number_of_edges() == 1


def test_dependency_edges():

    dependencies = {
        "node_modules/package-a": {
            "package_name": "package-a",
            "dependencies": ["package-b"],
        },
        "node_modules/package-b": {
            "package_name": "package-b",
            "dependencies": [],
        },
    }

    graph = create_dependency_graph(dependencies)

    assert graph.has_edge(
        "node_modules/package-a",
        "node_modules/package-b"
    )


def test_bfs_reachable_nodes():

    dependencies = {
        "node_modules/a": {
            "package_name": "a",
            "dependencies": ["b"],
        },
        "node_modules/b": {
            "package_name": "b",
            "dependencies": ["c"],
        },
        "node_modules/c": {
            "package_name": "c",
            "dependencies": [],
        },
    }

    graph = create_dependency_graph(dependencies)

    reachable = get_reachable_nodes_bfs(
        graph,
        "node_modules/a"
    )

    assert reachable == {
        "node_modules/b",
        "node_modules/c",
    }


def test_dfs_reachable_nodes():

    dependencies = {
        "node_modules/a": {
            "package_name": "a",
            "dependencies": ["b"],
        },
        "node_modules/b": {
            "package_name": "b",
            "dependencies": ["c"],
        },
        "node_modules/c": {
            "package_name": "c",
            "dependencies": [],
        },
    }

    graph = create_dependency_graph(dependencies)

    reachable = get_reachable_nodes_dfs(
        graph,
        "node_modules/a"
    )

    assert reachable == {
        "node_modules/b",
        "node_modules/c",
    }


def test_bfs_and_dfs_same_reachability():

    dependencies = {
        "node_modules/a": {
            "package_name": "a",
            "dependencies": ["b", "c"],
        },
        "node_modules/b": {
            "package_name": "b",
            "dependencies": ["d"],
        },
        "node_modules/c": {
            "package_name": "c",
            "dependencies": ["d"],
        },
        "node_modules/d": {
            "package_name": "d",
            "dependencies": [],
        },
    }

    graph = create_dependency_graph(dependencies)

    bfs_result = get_reachable_nodes_bfs(
        graph,
        "node_modules/a"
    )

    dfs_result = get_reachable_nodes_dfs(
        graph,
        "node_modules/a"
    )

    assert bfs_result == dfs_result


def test_reachability_percentage():

    dependencies = {
        "node_modules/a": {
            "package_name": "a",
            "dependencies": ["b"],
        },
        "node_modules/b": {
            "package_name": "b",
            "dependencies": ["c"],
        },
        "node_modules/c": {
            "package_name": "c",
            "dependencies": [],
        },
        "node_modules/d": {
            "package_name": "d",
            "dependencies": [],
        },
    }

    graph = create_dependency_graph(dependencies)

    percentage = calculate_reachability_percentage(
        graph,
        "node_modules/a"
    )

    assert percentage == 50.0


def test_dfs_reachability_percentage():

    dependencies = {
        "node_modules/a": {
            "package_name": "a",
            "dependencies": ["b"],
        },
        "node_modules/b": {
            "package_name": "b",
            "dependencies": ["c"],
        },
        "node_modules/c": {
            "package_name": "c",
            "dependencies": [],
        },
        "node_modules/d": {
            "package_name": "d",
            "dependencies": [],
        },
    }

    graph = create_dependency_graph(dependencies)

    percentage = calculate_reachability_percentage(
        graph,
        "node_modules/a",
        method="dfs"
    )

    assert percentage == 50.0


def test_unknown_package():

    dependencies = {
        "node_modules/a": {
            "package_name": "a",
            "dependencies": [],
        },
    }

    graph = create_dependency_graph(dependencies)

    bfs_result = get_reachable_nodes_bfs(
        graph,
        "node_modules/unknown"
    )

    dfs_result = get_reachable_nodes_dfs(
        graph,
        "node_modules/unknown"
    )

    assert bfs_result == set()
    assert dfs_result == set()


def test_empty_graph():

    graph = nx.DiGraph()

    assert (
        calculate_reachability_percentage(
            graph,
            "node_modules/a"
        )
        == 0.0
    )


def test_dependency_summary():

    dependencies = {
        "node_modules/a": {
            "package_name": "a",
            "dependencies": ["b"],
        },
        "node_modules/b": {
            "package_name": "b",
            "dependencies": [],
        },
    }

    graph = create_dependency_graph(dependencies)

    summary = get_dependency_summary(graph)

    assert summary["total_nodes"] == 2
    assert summary["total_dependencies"] == 1

def test_edge_types_for_prod_optional_and_peer():

    dependencies = {
        "node_modules/app": {
            "package_name": "app",
            "dependencies": ["prod-dep"],
            "optional_dependencies": ["optional-dep"],
            "peer_dependencies": ["peer-dep"],
        },
        "node_modules/prod-dep": {"package_name": "prod-dep"},
        "node_modules/optional-dep": {"package_name": "optional-dep"},
        "node_modules/peer-dep": {"package_name": "peer-dep"},
    }

    graph = create_dependency_graph(dependencies)

    edge_types = {
        target: data["edge_type"]
        for _, target, data in graph.out_edges(
            "node_modules/app",
            data=True,
        )
    }

    assert edge_types == {
        "node_modules/prod-dep": "prod",
        "node_modules/optional-dep": "optional",
        "node_modules/peer-dep": "peer",
    }
    assert graph.graph["unresolved_dependencies"] == []


def test_legacy_entries_default_to_prod_edges():

    dependencies = {
        "node_modules/a": {"package_name": "a", "dependencies": ["b"]},
        "node_modules/b": {"package_name": "b", "dependencies": []},
    }

    graph = create_dependency_graph(dependencies)

    assert graph.edges[
        "node_modules/a", "node_modules/b"
    ]["edge_type"] == "prod"


def test_missing_optional_and_peer_targets_create_no_edges():

    dependencies = {
        "node_modules/app": {
            "package_name": "app",
            "dependencies": ["missing-prod"],
            "optional_dependencies": ["fsevents"],
            "peer_dependencies": ["react"],
        },
    }

    graph = create_dependency_graph(dependencies)

    assert graph.number_of_edges() == 0
    assert set(graph.nodes) == {"node_modules/app"}
    assert graph.graph["unresolved_dependencies"] == [
        {"package": "node_modules/app", "dependency": "fsevents", "edge_type": "optional"},
        {"package": "node_modules/app", "dependency": "missing-prod", "edge_type": "prod"},
        {"package": "node_modules/app", "dependency": "react", "edge_type": "peer"},
    ]


def test_name_in_several_maps_keeps_strongest_edge_type():

    dependencies = {
        "node_modules/app": {
            "package_name": "app",
            "dependencies": ["shared"],
            "optional_dependencies": ["shared", "maybe"],
            "peer_dependencies": ["shared", "maybe", "absent"],
        },
        "node_modules/shared": {"package_name": "shared"},
        "node_modules/maybe": {"package_name": "maybe"},
    }

    graph = create_dependency_graph(dependencies)

    assert graph.edges["node_modules/app", "node_modules/shared"]["edge_type"] == "prod"
    assert graph.edges["node_modules/app", "node_modules/maybe"]["edge_type"] == "optional"
    assert graph.graph["unresolved_dependencies"] == [
        {"package": "node_modules/app", "dependency": "absent", "edge_type": "peer"},
    ]


def test_optional_and_peer_edges_use_nested_resolution():

    dependencies = {
        "node_modules/a": {
            "package_name": "a",
            "optional_dependencies": ["x"],
            "peer_dependencies": ["y"],
        },
        "node_modules/a/node_modules/x": {"package_name": "x"},
        "node_modules/x": {"package_name": "x"},
        "node_modules/y": {"package_name": "y"},
    }

    graph = create_dependency_graph(dependencies)

    assert graph.has_edge("node_modules/a", "node_modules/a/node_modules/x")
    assert not graph.has_edge("node_modules/a", "node_modules/x")
    assert graph.edges["node_modules/a", "node_modules/y"]["edge_type"] == "peer"
