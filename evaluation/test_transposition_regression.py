import pytest

from ml_engines.typosquat.detector import (
    TyposquatDetector,
)


@pytest.fixture(scope="module")
def detector():
    return TyposquatDetector()


@pytest.mark.parametrize(
    "package_name,expected_target,ecosystem",
    [
        ("chlak", "chalk", "npm"),
        ("reatc", "react", "npm"),
    ],
)
def test_adjacent_transposition_detection(
    detector,
    package_name,
    expected_target,
    ecosystem,
):
    """
    Verify that common adjacent-character swaps
    detect their intended reference package.
    """

    results = detector.detect_batch(
        [package_name],
        top_k=5,
    )

    assert len(results) == 1

    result = results[0]

    # Package must be classified as suspicious.
    assert result["suspicious"] is True

    # Intended target must appear in top-five detections.
    target_found = any(
        detection["similar_to"] == expected_target
        and detection["ecosystem"] == ecosystem
        for detection in result["detections"]
    )

    assert target_found, (
        f"Expected target '{expected_target}' "
        f"not detected for '{package_name}'."
    )