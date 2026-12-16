"""
Dependency graph for parsed Python lockfiles.

Same contract as ml_engines/blast_radius/graph_utils.py::
create_dependency_graph:

    Node identity:   PEP 503 normalized name (one version per name)
    Node attribute:  package_name
    Edge direction:  package -> dependency
    Edge attribute:  edge_type = "prod" | "optional" | "dev"

"optional" edges are extra- or marker-gated; "dev" edges come from
dependency groups. A name listed under several kinds keeps the first
in EDGE_TYPE_SOURCES order. Dependencies that are not nodes create no
edge and are recorded, sorted, in graph.graph["unresolved_dependencies"].
"""

import networkx as nx


# (edge_type, key in the parsed package entry), in precedence order.
EDGE_TYPE_SOURCES = (
    ("prod", "dependencies"),
    ("optional", "optional_dependencies"),
    ("dev", "dev_dependencies"),
)


def create_python_dependency_graph(parsed):
    """
    Build a networkx.DiGraph from parse_* output.
    """

    dependencies = parsed["dependencies"]

    graph = nx.DiGraph()

    for node_id, info in dependencies.items():
        graph.add_node(node_id, package_name=info["package_name"])

    unresolved_dependencies = []

    for node_id, info in dependencies.items():

        seen_names = set()

        for edge_type, key in EDGE_TYPE_SOURCES:

            for dependency_name in info.get(key, []):

                if dependency_name in seen_names:
                    continue

                seen_names.add(dependency_name)

                if dependency_name not in dependencies:
                    unresolved_dependencies.append({
                        "package": node_id,
                        "dependency": dependency_name,
                        "edge_type": edge_type,
                    })
                    continue

                graph.add_edge(node_id, dependency_name, edge_type=edge_type)

    graph.graph["unresolved_dependencies"] = sorted(
        unresolved_dependencies,
        key=lambda item: (item["package"], item["dependency"]),
    )

    return graph
