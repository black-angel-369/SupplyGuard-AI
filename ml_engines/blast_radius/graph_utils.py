import networkx as nx
from collections import deque


# (edge_type, key in the parsed package entry), in precedence order.
EDGE_TYPE_SOURCES = (
    ("prod", "dependencies"),
    ("optional", "optional_dependencies"),
    ("peer", "peer_dependencies"),
)


def create_dependency_graph(dependencies):
    """
    Create a directed dependency graph.

    Node identity:
        Exact package-lock.json package path.

    Edge direction:
        package -> dependency

    Example:
        express -> body-parser

    Edge attribute:
        edge_type: "prod", "optional" or "peer"

    A name listed under more than one map keeps the first type in
    EDGE_TYPE_SOURCES order (prod > optional > peer).

    Dependencies that cannot be resolved create no edge and are
    recorded, sorted, in graph.graph["unresolved_dependencies"]
    as {"package", "dependency", "edge_type"} dicts.
    """

    graph = nx.DiGraph()

    # Add all installed package instances first.
    for package_path, package_info in dependencies.items():
        graph.add_node(
            package_path,
            package_name=package_info["package_name"],
        )

    unresolved_dependencies = []

    # Resolve and add dependency relationships.
    for package_path, package_info in dependencies.items():

        seen_names = set()

        for edge_type, key in EDGE_TYPE_SOURCES:

            for dependency_name in package_info.get(key, []):

                if dependency_name in seen_names:
                    continue

                seen_names.add(dependency_name)

                dependency_path = resolve_dependency_path(
                    package_path,
                    dependency_name,
                    dependencies,
                )

                if dependency_path is None:
                    unresolved_dependencies.append({
                        "package": package_path,
                        "dependency": dependency_name,
                        "edge_type": edge_type,
                    })
                    continue

                graph.add_edge(
                    package_path,
                    dependency_path,
                    edge_type=edge_type,
                )

    graph.graph["unresolved_dependencies"] = sorted(
        unresolved_dependencies,
        key=lambda item: (item["package"], item["dependency"]),
    )

    return graph


def resolve_dependency_path(
    package_path,
    dependency_name,
    dependencies,
):
    """
    Resolve a dependency using npm-style upward lookup.

    Search order example:

        node_modules/a/node_modules/b/node_modules/x
        node_modules/a/node_modules/x
        node_modules/x

    Exact paths preserve nested package versions.
    """

    current_path = package_path.replace("\\", "/")

    while True:

        # First check the package's own nested node_modules.
        if current_path:
            candidate = (
                current_path
                + "/node_modules/"
                + dependency_name
            )
        else:
            candidate = (
                "node_modules/"
                + dependency_name
            )

        if candidate in dependencies:
            return candidate

        # We have reached the project-level node_modules.
        if not current_path:
            break

        # Move up one package installation level.
        if "/node_modules/" in current_path:

            current_path = current_path.rsplit(
                "/node_modules/",
                1,
            )[0]

        elif current_path.startswith("node_modules/"):

            current_path = ""

        else:

            current_path = ""

    return None


def get_reachable_nodes_bfs(graph, package):
    """
    Downstream dependency traversal using BFS.

    Follows:
        package -> dependency

    The starting package is excluded from results.
    """

    if package not in graph:
        return set()

    visited = {package}
    queue = deque([package])

    while queue:

        current = queue.popleft()

        for neighbor in graph.successors(current):

            if neighbor not in visited:
                visited.add(neighbor)
                queue.append(neighbor)

    visited.discard(package)

    return visited


def get_reachable_nodes_dfs(graph, package):
    """
    Downstream dependency traversal using DFS.

    The starting package is excluded from results.
    """

    if package not in graph:
        return set()

    visited = {package}
    stack = [package]

    while stack:

        current = stack.pop()

        for neighbor in graph.successors(current):

            if neighbor not in visited:
                visited.add(neighbor)
                stack.append(neighbor)

    visited.discard(package)

    return visited


def get_reverse_reachable_nodes_bfs(graph, package):
    """
    Reverse dependency traversal using BFS.

    Finds packages that directly or transitively
    depend on the selected package.

    Example:

        A -> B
        C -> B

    For B, the result is:
        {A, C}

    The starting package is excluded.
    """

    if package not in graph:
        return set()

    visited = {package}
    queue = deque([package])

    while queue:

        current = queue.popleft()

        for parent in graph.predecessors(current):

            if parent not in visited:
                visited.add(parent)
                queue.append(parent)

    visited.discard(package)

    return visited


def get_reverse_reachable_nodes_dfs(graph, package):
    """
    Reverse dependency traversal using DFS.

    Finds direct and transitive dependent packages.
    """

    if package not in graph:
        return set()

    visited = {package}
    stack = [package]

    while stack:

        current = stack.pop()

        for parent in graph.predecessors(current):

            if parent not in visited:
                visited.add(parent)
                stack.append(parent)

    visited.discard(package)

    return visited


def calculate_reachability_percentage(
    graph,
    package,
    method="bfs",
):
    """
    Calculate downstream dependency reach.

    Formula:
        reachable dependencies / total packages * 100
    """

    total_nodes = graph.number_of_nodes()

    if total_nodes == 0:
        return 0.0

    if method.lower() == "dfs":

        reachable_nodes = get_reachable_nodes_dfs(
            graph,
            package,
        )

    else:

        reachable_nodes = get_reachable_nodes_bfs(
            graph,
            package,
        )

    percentage = (
        len(reachable_nodes) / total_nodes
    ) * 100

    return round(percentage, 2)


def calculate_reverse_impact_percentage(
    graph,
    package,
    method="bfs",
):
    """
    Calculate reverse dependency impact.

    Formula:
        impacted dependent packages / total packages * 100

    This is a structural impact indicator, not proof
    that an installed package is malicious or vulnerable.
    """

    total_nodes = graph.number_of_nodes()

    if total_nodes == 0:
        return 0.0

    if method.lower() == "dfs":

        impacted_nodes = get_reverse_reachable_nodes_dfs(
            graph,
            package,
        )

    else:

        impacted_nodes = get_reverse_reachable_nodes_bfs(
            graph,
            package,
        )

    percentage = (
        len(impacted_nodes) / total_nodes
    ) * 100

    return round(percentage, 2)


def get_dependency_summary(graph):
    """
    Return basic graph statistics.
    """

    return {
        "total_nodes": graph.number_of_nodes(),
        "total_dependencies": graph.number_of_edges(),
    }