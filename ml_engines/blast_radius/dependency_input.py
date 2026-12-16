from engine import BlastRadiusEngine
from graph_utils import create_dependency_graph


def build_sample_project():
    """
    Build a realistic software dependency graph
    for SupplyGuard testing.
    """

    dependencies = {
        "SupplyGuard-App": [
            "express",
            "lodash",
            "axios"
        ],

        "express": [
            "body-parser",
            "cookie-parser"
        ],

        "body-parser": [
            "bytes"
        ],

        "cookie-parser": [
            "cookie"
        ],

        "axios": [
            "follow-redirects"
        ],

        "lodash": []
    }

    return dependencies


def analyze_project():
    """
    Create the dependency graph and calculate
    blast radius for important packages.
    """

    dependencies = build_sample_project()

    graph = create_dependency_graph(dependencies)

    engine = BlastRadiusEngine(graph)

    print("=" * 70)
    print("SupplyGuard - Real Dependency Blast Radius Analysis")
    print("=" * 70)

    print("\n[+] Dependency Graph")
    print("-" * 70)

    for package, deps in dependencies.items():
        if deps:
            for dependency in deps:
                print(f"    {package} -> {dependency}")
        else:
            print(f"    {package} -> No dependencies")

    print("\n[+] Graph Statistics")
    print("-" * 70)

    summary = {
        "total_nodes": graph.number_of_nodes(),
        "total_dependencies": graph.number_of_edges()
    }

    print(f"    Total Packages      : {summary['total_nodes']}")
    print(f"    Total Dependencies  : {summary['total_dependencies']}")

    print("\n[+] Blast Radius Analysis")
    print("-" * 70)

    packages_to_analyze = [
        "express",
        "body-parser",
        "axios",
        "lodash"
    ]

    for package in packages_to_analyze:
        result = engine.calculate_blast_radius(package)

        print(
            f"    {package:<20} "
            f"Blast Radius: {result['blast_radius']:>6.2f}% "
            f"| Risk: {result['risk_band']}"
        )

    print("\n" + "=" * 70)


if __name__ == "__main__":
    analyze_project()