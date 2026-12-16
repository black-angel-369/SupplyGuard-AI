from package_lock_parser import parse_package_lock
from graph_utils import create_dependency_graph


def main():

    # ---------------------------------------------------------
    # STEP 1: Parse package-lock.json
    # ---------------------------------------------------------

    lockfile_path = "../../dependency_test/package-lock.json"

    result = parse_package_lock(lockfile_path)

    print("=" * 70)
    print("SupplyGuard - Real Dependency Graph Test")
    print("=" * 70)

    print("\n[1] Package Lock Information")
    print("-" * 70)

    print(
        f"    Project Name: "
        f"{result['project_name']}"
    )

    print(
        f"    Packages Discovered: "
        f"{len(result['dependencies'])}"
    )

    # ---------------------------------------------------------
    # STEP 2: Create NetworkX dependency graph
    # ---------------------------------------------------------

    graph = create_dependency_graph(
        result["dependencies"]
    )

    print("\n[2] NetworkX Dependency Graph")
    print("-" * 70)

    print(
        f"    Total Nodes: "
        f"{graph.number_of_nodes()}"
    )

    print(
        f"    Total Edges: "
        f"{graph.number_of_edges()}"
    )

    # ---------------------------------------------------------
    # STEP 3: Display selected packages
    # ---------------------------------------------------------

    print("\n[3] Selected Dependency Relationships")
    print("-" * 70)

    selected_packages = [
        "express",
        "axios",
        "body-parser"
    ]

    for package_name in selected_packages:

        matching_nodes = [
            node
            for node, data in graph.nodes(data=True)
            if data.get("package_name") == package_name
        ]

        for node in matching_nodes:

            print(
                f"\n    {package_name}"
            )

            print(
                f"        Path: {node}"
            )

            dependencies = list(
                graph.successors(node)
            )

            if dependencies:

                for dependency in dependencies:

                    dependency_name = graph.nodes[
                        dependency
                    ].get(
                        "package_name",
                        dependency
                    )

                    print(
                        f"        └── "
                        f"{dependency_name}"
                    )

            else:

                print(
                    "        └── No dependencies"
                )

    print("\n" + "=" * 70)
    print(
        "Real dependency graph created successfully."
    )
    print("=" * 70)


if __name__ == "__main__":
    main()