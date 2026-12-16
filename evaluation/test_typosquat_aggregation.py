import pytest

from ml_engines.risk_aggregation.risk_aggregator import (
    RiskAggregator,
)


def test_nested_typosquat_detection():

    aggregator = RiskAggregator()

    data = {
        "findings": [
            {
                "package": "numppy",
                "suspicious": True,
                "detections": [
                    {
                        "target_package": "numpy",
                        "confidence": 0.83,
                    }
                ],
            }
        ]
    }

    score = aggregator.calculate_typosquat_score(data)

    assert score == pytest.approx(83.0)


def test_multiple_detection_confidences():

    aggregator = RiskAggregator()

    data = {
        "findings": [
            {
                "package": "requets",
                "suspicious": True,
                "detections": [
                    {"confidence": 0.85},
                    {"confidence": 0.80},
                ],
            }
        ]
    }

    score = aggregator.calculate_typosquat_score(data)

    assert score == pytest.approx(84.25)


def test_no_typosquat_findings():

    aggregator = RiskAggregator()

    score = aggregator.calculate_typosquat_score(
        {"findings": []}
    )

    assert score == 0.0


def test_legacy_confidence_format():

    aggregator = RiskAggregator()

    data = {
        "findings": [
            {
                "package": "numppy",
                "confidence": 0.83,
            }
        ]
    }

    score = aggregator.calculate_typosquat_score(data)

    assert score == pytest.approx(83.0)