import pytest

from ml_engines.risk_aggregation.risk_aggregator import (
    RiskAggregator,
)


def test_scoring_v2_without_typosquat():

    aggregator = RiskAggregator()

    blast_results = [
        {
            "package": "A",
            "blast_radius": 80.0,
        }
    ]

    impact_results = [
        {
            "package": "A",
            "impact_radius": 20.0,
        }
    ]

    result = aggregator.compare_scoring_models(
        blast_results=blast_results,
        impact_results=impact_results,
        typosquat_data={"findings": []},
    )

    experimental = result["experimental"]

    assert experimental["dependency_reach_score"] == 80.0

    assert experimental["reverse_impact_score"] == 20.0

    assert experimental["structural_exposure_score"] == 50.0

    assert experimental["overall_score"] == 30.0

    assert experimental["risk_level"] == "LOW"

    assert result["baseline"]["overall_score"] == 48.0


def test_scoring_v2_with_typosquat():

    aggregator = RiskAggregator()

    result = aggregator.compare_scoring_models(

        blast_results=[
            {"blast_radius": 80.0}
        ],

        impact_results=[
            {"impact_radius": 20.0}
        ],

        typosquat_data={
            "findings": [
                {
                    "package": "numppy",
                    "suspicious": True,
                    "detections": [
                        {
                            "confidence": 0.80
                        }
                    ],
                }
            ]
        },

    )

    assert result["experimental"]["typosquat_score"] == 80.0

    assert result["experimental"]["overall_score"] == 62.0


def test_missing_impact_data_raises_error():

    aggregator = RiskAggregator()

    with pytest.raises(ValueError):

        aggregator.compare_scoring_models(

            blast_results=[
                {"blast_radius": 80.0}
            ],

            impact_results=[],

            typosquat_data={
                "findings": []
            },

        )


def test_missing_impact_radius_raises_error():

    aggregator = RiskAggregator()

    with pytest.raises(ValueError):

        aggregator.compare_scoring_models(

            blast_results=[
                {"blast_radius": 80.0}
            ],

            impact_results=[
                {"package": "A"}
            ],

            typosquat_data={
                "findings": []
            },

        )