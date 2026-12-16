import networkx as nx

try:
    from .graph_utils import (
        get_reachable_nodes_bfs,
        get_reachable_nodes_dfs,
        get_reverse_reachable_nodes_bfs,
        get_reverse_reachable_nodes_dfs,
    )

except (ImportError, ValueError):
    from graph_utils import (
        get_reachable_nodes_bfs,
        get_reachable_nodes_dfs,
        get_reverse_reachable_nodes_bfs,
        get_reverse_reachable_nodes_dfs,
    )


class BlastRadiusEngine:
    """
    SupplyGuard Blast Radius Analysis Engine.

    Calculates the percentage of dependency nodes
    reachable from a selected package.

    Formula:

        Blast Radius (%) =
        Reachable Nodes / Total Nodes × 100

    Risk Bands:
        > 50%       Critical
        30% - 50%   High
        10% - 30%   Medium
        < 10%       Low
    """

    RISK_BANDS = {
        "Critical": 50,
        "High": 30,
        "Medium": 10,
        "Low": 0,
    }

    def __init__(self, graph=None):
        """
        Initialize the Blast Radius Engine.

        A graph can be supplied for real dependency analysis.
        If no graph is supplied, an empty directed graph is created.
        """

        self.graph = (
            graph
            if graph is not None
            else nx.DiGraph()
        )

    def add_dependency(self, package, dependency):
        """
        Add a dependency relationship.

        Edge direction:

            package -> dependency
        """

        self.graph.add_edge(
            package,
            dependency
        )

    def get_reachable_nodes(
        self,
        package,
        method="bfs"
    ):
        """
        Return all nodes reachable from a package.

        Supported methods:
            bfs
            dfs
        """

        if package not in self.graph:
            return set()

        if method.lower() == "dfs":
            return get_reachable_nodes_dfs(
                self.graph,
                package
            )

        return get_reachable_nodes_bfs(
            self.graph,
            package
        )

    def calculate_blast_radius(
        self,
        package,
        method="bfs"
    ):
        """
        Calculate blast radius for a package.
        """

        total_nodes = self.graph.number_of_nodes()

        # --------------------------------------------------
        # Unknown package
        # --------------------------------------------------

        if package not in self.graph:
            return {
                "package": package,
                "package_name": None,
                "reachable_nodes": 0,
                "total_nodes": total_nodes,
                "blast_radius": 0.0,
                "risk_band": "Low",
                "method": method.lower(),
            }

        # --------------------------------------------------
        # Empty graph
        # --------------------------------------------------

        if total_nodes == 0:
            return {
                "package": package,
                "package_name": self._get_package_name(
                    package
                ),
                "reachable_nodes": 0,
                "total_nodes": 0,
                "blast_radius": 0.0,
                "risk_band": "Low",
                "method": method.lower(),
            }

        # --------------------------------------------------
        # Find reachable dependencies
        # --------------------------------------------------

        reachable_nodes = self.get_reachable_nodes(
            package,
            method
        )

        # --------------------------------------------------
        # Calculate blast radius
        # --------------------------------------------------

        blast_radius = (
            len(reachable_nodes)
            / total_nodes
        ) * 100

        return {
            "package": package,
            "package_name": self._get_package_name(
                package
            ),
            "reachable_nodes": len(
                reachable_nodes
            ),
            "total_nodes": total_nodes,
            "blast_radius": round(
                blast_radius,
                2
            ),
            "risk_band": self.get_risk_band(
                blast_radius
            ),
            "method": method.lower(),
        }

    def _get_package_name(self, package):
        """
        Retrieve human-readable package name
        from NetworkX node attributes.

        For example:

            node_modules/express
                -> express
        """

        if package not in self.graph:
            return package

        return self.graph.nodes[
            package
        ].get(
            "package_name",
            package
        )

    def get_risk_band(self, blast_radius):
        """
        Classify blast radius according to
        SupplyGuard risk thresholds.
        """

        if blast_radius > 50:
            return "Critical"

        if blast_radius >= 30:
            return "High"

        if blast_radius >= 10:
            return "Medium"

        return "Low"

    def analyze_packages(
        self,
        packages=None,
        method="bfs"
    ):
        """
        Analyze multiple packages.

        If packages is None, all graph nodes
        are analyzed.

        Results are sorted by blast radius
        in descending order.
        """

        if packages is None:
            packages = list(
                self.graph.nodes
            )

        results = []

        for package in packages:

            result = (
                self.calculate_blast_radius(
                    package,
                    method
                )
            )

            results.append(result)

        results.sort(
            key=lambda item: item[
                "blast_radius"
            ],
            reverse=True
        )

        return results

    def get_impacted_nodes(
        self,
        package,
        method="bfs",
    ):
        """
        Return packages depending on the selected package.

        Traversal direction:
            dependency -> dependents
        """

        if package not in self.graph:
            return set()

        if method.lower() == "dfs":
            return get_reverse_reachable_nodes_dfs(
                self.graph,
                package,
            )

        return get_reverse_reachable_nodes_bfs(
            self.graph,
            package,
        )

    def calculate_impact_radius(
        self,
        package,
        method="bfs",
    ):
        """
        Calculate reverse dependency impact.

        The existing calculate_blast_radius() remains
        unchanged for backward compatibility.
        """

        total_nodes = self.graph.number_of_nodes()

        if package not in self.graph:

            return {
                "package": package,
                "package_name": None,
                "impacted_nodes": 0,
                "total_nodes": total_nodes,
                "impact_radius": 0.0,
                "impact_band": "Low",
                "method": method.lower(),
            }

        impacted_nodes = self.get_impacted_nodes(
            package,
            method,
        )

        impact_radius = (
            len(impacted_nodes) / total_nodes * 100
            if total_nodes > 0
            else 0.0
        )

        return {
            "package": package,
            "package_name": self._get_package_name(package),
            "impacted_nodes": len(impacted_nodes),
            "total_nodes": total_nodes,
            "impact_radius": round(impact_radius, 2),
            "impact_band": self.get_risk_band(impact_radius),
            "method": method.lower(),
        }

    def analyze_impact_packages(
        self,
        packages=None,
        method="bfs",
    ):
        """
        Analyze reverse impact for multiple packages.
        """

        if packages is None:
            packages = list(self.graph.nodes)

        results = []

        for package in packages:

            result = self.calculate_impact_radius(
                package,
                method,
            )

            results.append(result)

        results.sort(
            key=lambda item: item["impact_radius"],
            reverse=True,
        )

        return results

    def get_impact_analyzer(
        self,
        package_metadata,
        max_paths=5,
    ):
        """
        Phase 6: an ImpactAnalyzer (impact_paths.py) over this graph:
        entry points, root paths, exposure scope, instances and the
        exposure signal. Existing methods are unchanged.
        """

        try:
            from .impact_paths import ImpactAnalyzer
        except (ImportError, ValueError):
            from impact_paths import ImpactAnalyzer

        return ImpactAnalyzer(
            self.graph,
            package_metadata,
            max_paths=max_paths,
        )

    def compare_traversal_methods(
        self,
        package
    ):
        """
        Compare BFS and DFS results for
        the same package.

        This is useful for verification
        because both traversal methods
        should identify the same reachable
        dependency set.
        """

        bfs_result = (
            self.calculate_blast_radius(
                package,
                method="bfs"
            )
        )

        dfs_result = (
            self.calculate_blast_radius(
                package,
                method="dfs"
            )
        )

        return {
            "package": package,
            "package_name": bfs_result[
                "package_name"
            ],
            "bfs": bfs_result,
            "dfs": dfs_result,
            "same_reachable_nodes": (
                bfs_result[
                    "reachable_nodes"
                ]
                ==
                dfs_result[
                    "reachable_nodes"
                ]
            ),
            "same_blast_radius": (
                bfs_result[
                    "blast_radius"
                ]
                ==
                dfs_result[
                    "blast_radius"
                ]
            ),
        }


def print_results(results):
    """
    Print blast-radius analysis results
    in a readable console format.
    """

    print("\n" + "=" * 100)
    print(
        "SupplyGuard - Blast Radius Analysis"
    )
    print("=" * 100)

    print(
        f"\n{'Package':<32}"
        f"{'Reachable':<12}"
        f"{'Total':<10}"
        f"{'Radius':<12}"
        f"Risk"
    )

    print("-" * 100)

    for result in results:

        package_name = (
            result.get("package_name")
            or result["package"]
        )

        print(
            f"{package_name:<32}"
            f"{result['reachable_nodes']:<12}"
            f"{result['total_nodes']:<10}"
            f"{result['blast_radius']:>7.2f}%   "
            f"{result['risk_band']}"
        )

    print("=" * 100)


if __name__ == "__main__":

    print("=" * 70)
    print(
        "SupplyGuard - Blast Radius Engine"
    )
    print("=" * 70)

    # Simple standalone demonstration
    engine = BlastRadiusEngine()

    engine.add_dependency(
        "Application",
        "PackageA"
    )

    engine.add_dependency(
        "Application",
        "PackageB"
    )

    engine.add_dependency(
        "PackageA",
        "PackageC"
    )

    engine.add_dependency(
        "PackageA",
        "PackageD"
    )

    result = engine.calculate_blast_radius(
        "PackageA"
    )

    print("\n[Demo Result]")

    for key, value in result.items():
        print(
            f"    {key}: {value}"
        )

    print(
        "\nBlast Radius Engine ready."
    )