import pytest

from risk_aggregator import RiskAggregator


# ============================================================
# FIXTURES
# ============================================================

@pytest.fixture
def aggregator():
    return RiskAggregator()


@pytest.fixture
def sample_blast_results():
    return [
        {
            "package": "express",
            "blast_radius": 78.05,
            "risk_band": "Critical",
        },
        {
            "package": "body-parser",
            "blast_radius": 47.56,
            "risk_band": "High",
        },
        {
            "package": "axios",
            "blast_radius": 31.71,
            "risk_band": "High",
        },
        {
            "package": "form-data",
            "blast_radius": 23.17,
            "risk_band": "Medium",
        },
        {
            "package": "serve-static",
            "blast_radius": 23.17,
            "risk_band": "Medium",
        },
    ]


# ============================================================
# INITIALIZATION TESTS
# ============================================================

def test_default_weights():
    aggregator = RiskAggregator()

    assert aggregator.blast_weight == 0.60
    assert aggregator.typosquat_weight == 0.40


def test_custom_weights_are_normalized():
    aggregator = RiskAggregator(
        blast_weight=3,
        typosquat_weight=2,
    )

    assert aggregator.blast_weight == 0.60
    assert aggregator.typosquat_weight == 0.40


def test_negative_weights_raise_error():
    with pytest.raises(ValueError):
        RiskAggregator(
            blast_weight=-1,
            typosquat_weight=1,
        )


def test_zero_total_weight_raises_error():
    with pytest.raises(ValueError):
        RiskAggregator(
            blast_weight=0,
            typosquat_weight=0,
        )


# ============================================================
# BLAST RADIUS TESTS
# ============================================================

def test_empty_blast_results(aggregator):
    score = aggregator.calculate_blast_radius_score([])

    assert score == 0.0


def test_single_blast_result(aggregator):
    results = [
        {
            "package": "express",
            "blast_radius": 80,
        }
    ]

    score = aggregator.calculate_blast_radius_score(results)

    assert score == 80.0


def test_critical_dependency_is_not_hidden(
    aggregator,
    sample_blast_results,
):
    score = aggregator.calculate_blast_radius_score(
        sample_blast_results
    )

    # Critical express dependency should produce a meaningful
    # blast-radius score rather than an artificially low average.
    assert score > 40
    assert score < 100


def test_blast_radius_score_is_capped():
    aggregator = RiskAggregator()

    results = [
        {
            "package": "test-package",
            "blast_radius": 150,
        }
    ]

    score = aggregator.calculate_blast_radius_score(results)

    assert score == 100.0


def test_negative_blast_radius_is_clamped():
    aggregator = RiskAggregator()

    results = [
        {
            "package": "test-package",
            "blast_radius": -50,
        }
    ]

    score = aggregator.calculate_blast_radius_score(results)

    assert score == 0.0


def test_invalid_blast_radius_values_are_ignored():
    aggregator = RiskAggregator()

    results = [
        {
            "package": "invalid",
            "blast_radius": "invalid",
        },
        {
            "package": "valid",
            "blast_radius": 50,
        },
    ]

    score = aggregator.calculate_blast_radius_score(results)

    assert score == 50.0


def test_blast_results_are_ranked_by_impact(aggregator):
    results = [
        {
            "package": "low",
            "blast_radius": 10,
        },
        {
            "package": "critical",
            "blast_radius": 90,
        },
        {
            "package": "medium",
            "blast_radius": 50,
        },
    ]

    score = aggregator.calculate_blast_radius_score(results)

    assert score > 50


# ============================================================
# TYPOSQUAT TESTS
# ============================================================

def test_empty_typosquat_data(aggregator):
    score = aggregator.calculate_typosquat_score({})

    assert score == 0.0


def test_no_typosquat_findings(aggregator):
    data = {
        "findings": []
    }

    score = aggregator.calculate_typosquat_score(data)

    assert score == 0.0


def test_single_typosquat_finding(aggregator):
    data = {
        "findings": [
            {
                "package": "numppy",
                "confidence": 0.90,
            }
        ]
    }

    score = aggregator.calculate_typosquat_score(data)

    assert score == 90.0


def test_multiple_typosquat_findings(aggregator):
    data = {
        "findings": [
            {
                "package": "numppy",
                "confidence": 0.90,
            },
            {
                "package": "requets",
                "confidence": 0.80,
            },
        ]
    }

    score = aggregator.calculate_typosquat_score(data)

    assert score > 80
    assert score <= 100


def test_typosquat_confidence_is_capped(aggregator):
    data = {
        "findings": [
            {
                "package": "test",
                "confidence": 2.0,
            }
        ]
    }

    score = aggregator.calculate_typosquat_score(data)

    assert score == 100.0


def test_negative_typosquat_confidence_is_clamped(aggregator):
    data = {
        "findings": [
            {
                "package": "test",
                "confidence": -1,
            }
        ]
    }

    score = aggregator.calculate_typosquat_score(data)

    assert score == 0.0


# ============================================================
# OVERALL SCORE TESTS
# ============================================================

def test_overall_score():
    aggregator = RiskAggregator()

    score = aggregator.calculate_overall_score(
        blast_score=50,
        typosquat_score=50,
    )

    assert score == 50.0


def test_overall_score_with_default_weights():
    aggregator = RiskAggregator()

    score = aggregator.calculate_overall_score(
        blast_score=80,
        typosquat_score=0,
    )

    assert score == 48.0


def test_overall_score_zero():
    aggregator = RiskAggregator()

    score = aggregator.calculate_overall_score(
        blast_score=0,
        typosquat_score=0,
    )

    assert score == 0.0


def test_overall_score_maximum():
    aggregator = RiskAggregator()

    score = aggregator.calculate_overall_score(
        blast_score=100,
        typosquat_score=100,
    )

    assert score == 100.0


# ============================================================
# RISK LEVEL TESTS
# ============================================================

def test_critical_risk():
    aggregator = RiskAggregator()

    assert aggregator.get_risk_level(90) == "CRITICAL"
    assert aggregator.get_risk_level(100) == "CRITICAL"


def test_high_risk():
    aggregator = RiskAggregator()

    assert aggregator.get_risk_level(70) == "HIGH"
    assert aggregator.get_risk_level(89.99) == "HIGH"


def test_medium_risk():
    aggregator = RiskAggregator()

    assert aggregator.get_risk_level(40) == "MEDIUM"
    assert aggregator.get_risk_level(69.99) == "MEDIUM"


def test_low_risk():
    aggregator = RiskAggregator()

    assert aggregator.get_risk_level(0) == "LOW"
    assert aggregator.get_risk_level(39.99) == "LOW"


def test_risk_score_is_clamped():
    aggregator = RiskAggregator()

    assert aggregator.get_risk_level(-10) == "LOW"
    assert aggregator.get_risk_level(150) == "CRITICAL"


# ============================================================
# COMPLETE ANALYSIS TESTS
# ============================================================

def test_complete_analysis(
    aggregator,
    sample_blast_results,
):
    typosquat_data = {
        "findings": []
    }

    result = aggregator.analyze(
        top_dependencies=sample_blast_results,
        typosquat_data=typosquat_data,
    )

    assert "overall_score" in result
    assert "risk_level" in result
    assert "components" in result

    assert "blast_radius" in result["components"]
    assert "typosquat" in result["components"]

    assert result["components"]["blast_radius"]["score"] > 0
    assert result["components"]["typosquat"]["score"] == 0


def test_analysis_with_typosquat(
    aggregator,
    sample_blast_results,
):
    typosquat_data = {
        "findings": [
            {
                "package": "numppy",
                "confidence": 0.90,
            }
        ]
    }

    result = aggregator.analyze(
        top_dependencies=sample_blast_results,
        typosquat_data=typosquat_data,
    )

    assert result["components"]["typosquat"]["score"] == 90.0
    assert result["overall_score"] > 0


def test_analysis_returns_valid_risk_level(
    aggregator,
    sample_blast_results,
):
    result = aggregator.analyze(
        top_dependencies=sample_blast_results,
        typosquat_data={"findings": []},
    )

    assert result["risk_level"] in {
        "LOW",
        "MEDIUM",
        "HIGH",
        "CRITICAL",
    }


# ============================================================
# REAL PROJECT-LIKE SCENARIO
# ============================================================

def test_realistic_supplyguard_scenario(aggregator):
    """
    Simulates the dependency_test result:

    express       = Critical
    body-parser   = High
    axios         = High
    """

    blast_results = [
        {
            "package": "express",
            "blast_radius": 78.05,
            "risk_band": "Critical",
        },
        {
            "package": "body-parser",
            "blast_radius": 47.56,
            "risk_band": "High",
        },
        {
            "package": "axios",
            "blast_radius": 31.71,
            "risk_band": "High",
        },
        {
            "package": "form-data",
            "blast_radius": 23.17,
            "risk_band": "Medium",
        },
        {
            "package": "serve-static",
            "blast_radius": 23.17,
            "risk_band": "Medium",
        },
    ]

    result = aggregator.analyze(
        top_dependencies=blast_results,
        typosquat_data={
            "findings": []
        },
    )

    assert result["components"]["blast_radius"]["score"] > 40
    assert result["overall_score"] > 25

    # Most importantly, the new calculation must not produce
    # an artificially tiny score like the previous 3.15.
    assert result["overall_score"] > 20


# ============================================================
# END
# ============================================================