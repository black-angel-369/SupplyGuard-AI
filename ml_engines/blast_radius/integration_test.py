from dependency_parser import parse_package_json
from graph_utils import create_dependency_graph
from engine import BlastRadiusEngine


def main():
    # ---------------------------------------------------------
    # STEP 1: Parse package.json
    # ---------------------------------------------------------

    package_file = "sample_package.json"

    parsed_data = parse_package_json(package_file)

    print("=" * 70)
    print("SupplyGuard - Blast Radius Integration Test")
    print("=" * 70)

    print("\n[1] Package Information")
    print("-" * 70)

    print(f"    Project Name: {parsed_data['package_name']}")

    print("\n    Dependencies:")
    for dependency in parsed_data["all_dependencies"]:
        print(f"        - {dependency}")

    # ---------------------------------------------------------
    # STEP 2: Build dependency graph
    # ---------------------------------------------------------

    dependencies = parsed_data["all_dependencies"]

    graph_data = {
        parsed_data["package_name"]: dependencies
    }

    graph = create_dependency_graph(graph_data)

    print("\n[2] Dependency Graph")
    print("-" * 70)

    print(f"    Total Nodes: {graph.number_of_nodes()}")
    print(f"    Total Edges: {graph.number_of_edges()}")

    # ---------------------------------------------------------
    # STEP 3: Initialize Blast Radius Engine
    # ---------------------------------------------------------

    engine = BlastRadiusEngine(graph)

    # ---------------------------------------------------------
    # STEP 4: Analyze project dependencies
    # ---------------------------------------------------------

    print("\n[3] Blast Radius Analysis")
    print("-" * 70)

    for package in dependencies:

        result = engine.calculate_blast_radius(package)

        print(
            f"    {package:<15} "
            f"| Reachable: {result['reachable_nodes']:<3} "
            f"| Radius: {result['blast_radius']:>6.2f}% "
            f"| Risk: {result['risk_band']}"
        )

    print("\n" + "=" * 70)
    print("Integration test completed successfully.")
    print("=" * 70)


if __name__ == "__main__":
    main()