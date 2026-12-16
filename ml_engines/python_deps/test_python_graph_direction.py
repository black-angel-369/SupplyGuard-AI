"""
Python graph direction guard (mirrors
evaluation/test_blast_radius_direction.py): edges point
Package -> Dependency, so Blast Radius follows successors and impact
radius follows predecessors.
"""

from ml_engines.blast_radius.engine import BlastRadiusEngine
from ml_engines.python_deps.graph_builder import create_python_dependency_graph
from ml_engines.python_deps.uv_lock_parser import parse_uv_lock


# A -> B, C -> B, B -> D, written as a uv.lock whose project depends
# on A and C.
UV_LOCK = b"""
version = 1

[[package]]
name = "app"
version = "0.1.0"
source = { editable = "." }
dependencies = [{ name = "package-a" }, { name = "Package_C" }]

[[package]]
name = "package-a"
version = "1.0.0"
dependencies = [{ name = "package-b" }]

[[package]]
name = "package-b"
version = "1.0.0"
dependencies = [{ name = "package-d" }]

[[package]]
name = "package-c"
version = "1.0.0"
dependencies = [{ name = "package-b" }, { name = "not-locked", marker = "python_version < '3.9'" }]

[[package]]
name = "package-d"
version = "1.0.0"
dev-dependencies = { test = [{ name = "package-a" }] }
"""


def build_graph():
    return create_python_dependency_graph(parse_uv_lock(UV_LOCK))


def test_edges_point_from_package_to_dependency():

    graph = build_graph()

    assert set(graph.edges()) == {
        ("package-a", "package-b"),
        ("package-c", "package-b"),
        ("package-b", "package-d"),
        ("package-d", "package-a"),
    }
    assert graph.nodes["package-c"]["package_name"] == "package-c"


def test_dependency_and_reverse_impact():

    engine = BlastRadiusEngine(build_graph())

    # package-b depends on package-d (and, through its dev group,
    # package-a).
    assert engine.get_reachable_nodes("package-b") == {"package-d", "package-a"}

    # package-a and package-c depend on package-b (plus package-d
    # through the dev edge cycle).
    assert engine.get_impacted_nodes("package-b") == {
        "package-a", "package-c", "package-d",
    }


def test_edge_types():

    graph = build_graph()

    assert graph.edges["package-a", "package-b"]["edge_type"] == "prod"
    assert graph.edges["package-d", "package-a"]["edge_type"] == "dev"


def test_unresolved_dependencies_are_recorded():

    graph = build_graph()

    assert graph.graph["unresolved_dependencies"] == [
        {"package": "package-c", "dependency": "not-locked", "edge_type": "optional"},
    ]
    assert "not-locked" not in graph


def test_root_project_is_not_a_node():

    assert "app" not in build_graph()
