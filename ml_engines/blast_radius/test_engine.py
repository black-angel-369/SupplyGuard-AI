import pytest

from engine import BlastRadiusEngine


def test_low_risk():
    """
    Blast radius < 10% should be classified as Low.
    """

    engine = BlastRadiusEngine()

    # Total nodes = 12
    for package in range(1, 13):
        engine.graph.add_node(f"Package{package}")

    # Package1 can reach only Package2
    engine.add_dependency("Package1", "Package2")

    result = engine.calculate_blast_radius("Package1")

    assert result["reachable_nodes"] == 1
    assert result["total_nodes"] == 12
    assert result["blast_radius"] == 8.33
    assert result["risk_band"] == "Low"


def test_medium_risk():
    """
    Blast radius between 10% and 30% should be classified as Medium.
    """

    engine = BlastRadiusEngine()

    # Total nodes = 10
    for package in range(1, 11):
        engine.graph.add_node(f"Package{package}")

    # Package1 can reach Package2 and Package3
    engine.add_dependency("Package1", "Package2")
    engine.add_dependency("Package1", "Package3")

    result = engine.calculate_blast_radius("Package1")

    assert result["reachable_nodes"] == 2
    assert result["total_nodes"] == 10
    assert result["blast_radius"] == 20.0
    assert result["risk_band"] == "Medium"


def test_high_risk():
    """
    Blast radius between 30% and 50% should be classified as High.
    """

    engine = BlastRadiusEngine()

    # Total nodes = 10
    for package in range(1, 11):
        engine.graph.add_node(f"Package{package}")

    # Package1 can reach 4 packages
    engine.add_dependency("Package1", "Package2")
    engine.add_dependency("Package1", "Package3")
    engine.add_dependency("Package1", "Package4")
    engine.add_dependency("Package1", "Package5")

    result = engine.calculate_blast_radius("Package1")

    assert result["reachable_nodes"] == 4
    assert result["total_nodes"] == 10
    assert result["blast_radius"] == 40.0
    assert result["risk_band"] == "High"


def test_critical_risk():
    """
    Blast radius > 50% should be classified as Critical.
    """

    engine = BlastRadiusEngine()

    # Total nodes = 10
    for package in range(1, 11):
        engine.graph.add_node(f"Package{package}")

    # Package1 can reach 6 packages
    for package in range(2, 8):
        engine.add_dependency("Package1", f"Package{package}")

    result = engine.calculate_blast_radius("Package1")

    assert result["reachable_nodes"] == 6
    assert result["total_nodes"] == 10
    assert result["blast_radius"] == 60.0
    assert result["risk_band"] == "Critical"


def test_unknown_package():
    """
    An unknown package should return zero blast radius
    and Low risk.
    """

    engine = BlastRadiusEngine()

    engine.add_dependency("PackageA", "PackageB")

    result = engine.calculate_blast_radius("UnknownPackage")

    assert result["package"] == "UnknownPackage"
    assert result["reachable_nodes"] == 0
    assert result["total_nodes"] == 2
    assert result["blast_radius"] == 0.0
    assert result["risk_band"] == "Low"


def test_transitive_dependencies():
    """
    The engine should detect indirect/transitive dependencies.

    PackageA -> PackageB -> PackageC -> PackageD

    Therefore PackageA can reach B, C and D.
    """

    engine = BlastRadiusEngine()

    # Total nodes = 5
    for package in ["PackageA", "PackageB", "PackageC", "PackageD", "PackageE"]:
        engine.graph.add_node(package)

    engine.add_dependency("PackageA", "PackageB")
    engine.add_dependency("PackageB", "PackageC")
    engine.add_dependency("PackageC", "PackageD")

    result = engine.calculate_blast_radius("PackageA")

    assert result["reachable_nodes"] == 3
    assert result["total_nodes"] == 5
    assert result["blast_radius"] == 60.0
    assert result["risk_band"] == "Critical"