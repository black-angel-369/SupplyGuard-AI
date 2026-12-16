from package_lock_parser import parse_package_lock
from graph_utils import create_dependency_graph
from engine import BlastRadiusEngine


def main():
    # ---------------------------------------------------------
    # STEP 1: Parse real package-lock.json
    # ---------------------------------------------------------

    lockfile_path = "../../dependency_test/package-lock.json"

    result = parse_package_lock(lockfile_path)

    # ---------------------------------------------------------
    # STEP 2: Create real dependency graph
    # ---------------------------------------------------------

    graph = create_dependency_graph(
        result["dependencies"]
    )

    # ---------------------------------------------------------
    # STEP 3: Initialize Blast Radius Engine
    # ---------------------------------------------------------

    engine = BlastRadiusEngine(graph)

    print("=" * 70)
    print("SupplyGuard - Real Blast Radius Analysis")
    print("=" * 70)

    print("\n[1] Project Information")
    print("-" * 70)
    print(f"    Project Name: {result['project_name']}")
    print(f"    Total Packages: {graph.number_of_nodes()}")
    print(f"    Total Relationships: {graph.number_of_edges()}")

    # ---------------------------------------------------------
    # STEP 4: Calculate blast radius
    # ---------------------------------------------------------

    print("\n[2] Blast Radius Results")
    print("-" * 70)

    results = []

    for package in graph.nodes:

        analysis = engine.calculate_blast_radius(package)

        results.append(analysis)

    # ---------------------------------------------------------
    # STEP 5: Sort by blast radius
    # ---------------------------------------------------------

    results.sort(
        key=lambda item: item["blast_radius"],
        reverse=True
    )

    # ---------------------------------------------------------
    # STEP 6: Display results
    # ---------------------------------------------------------

    for item in results:

        print(
            f"    {item['package']:<25} "
            f"| Reachable: {item['reachable_nodes']:<3} "
            f"| Radius: {item['blast_radius']:>6.2f}% "
            f"| Risk: {item['risk_band']}"
        )

    # ---------------------------------------------------------
    # STEP 7: Summary
    # ---------------------------------------------------------

    print("\n[3] Highest Blast Radius Packages")
    print("-" * 70)

    for item in results[:10]:

        print(
            f"    {item['package']:<25} "
            f"-> {item['blast_radius']:>6.2f}% "
            f"({item['risk_band']})"
        )

    print("\n" + "=" * 70)
    print("Real Blast Radius analysis completed successfully.")
    print("=" * 70)


if __name__ == "__main__":
    main()