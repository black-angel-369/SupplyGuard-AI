"""
Scoring: noisy-OR, groups, combinations, the single-signal cap and
confidence.
"""

from ml_engines.maintainer.signals import SIGNAL_IDS, SIGNAL_NAMES, SignalResult
from ml_engines.maintainer.trust_scorer import load_config, score


def make(statuses: dict, strengths: dict | None = None, default="not_observed"):

    strengths = strengths or {}

    return {
        signal_id: SignalResult(
            id=signal_id,
            name=SIGNAL_NAMES["npm"][signal_id],
            status=statuses.get(signal_id, default),
            strength=strengths.get(signal_id, 1.0) if statuses.get(signal_id, default) == "observed" else 0.0,
            post_disclosure=signal_id == "S12",
        )
        for signal_id in SIGNAL_IDS
    }


def test_weight_files_have_identical_keys():

    npm, pypi = load_config("npm"), load_config("pypi")

    assert set(npm["weights"]) == set(pypi["weights"])
    assert npm["weights"] == pypi["weights"]
    assert "S12" not in npm["weights"]


def test_nothing_observed_is_full_trust():

    result = score(make({}), load_config("npm"))

    assert result.maintainer_risk == 0.0 and result.trust_score == 100.0
    assert result.level == "low"
    assert result.confidence == 1.0


def test_noisy_or_over_observed_signals():

    result = score(make({"S4": "observed", "S7": "observed"}), load_config("npm"))

    assert result.maintainer_risk == round(100 * (1 - (1 - 0.30) * (1 - 0.30)), 1)


def test_identity_group_is_counted_once():

    config = load_config("npm")
    both = score(make({"S1": "observed", "S2": "observed", "S3": "observed"}), config)
    alone = score(make({"S1": "observed"}), config)

    assert both.maintainer_risk == alone.maintainer_risk
    assert both.contributions["S2"]["counted"] is False


def test_single_signal_cannot_exceed_medium():

    config = dict(load_config("npm"))
    config["weights"] = {**config["weights"], "S7": 0.95}

    result = score(make({"S7": "observed"}), config)

    assert result.maintainer_risk == 95.0
    assert result.level == "medium" and result.level_capped is True


def test_combination_boost_is_bounded_and_recorded():

    config = load_config("npm")
    result = score(make({"S1": "observed", "S4": "observed", "S13": "observed", "S8": "observed", "S9": "observed"}), config)

    assert {item["id"] for item in result.combinations} == {
        "new_publisher_after_dormancy", "new_publisher_adds_dependency",
        "new_publisher_adds_install_script", "provenance_lost_new_publisher",
    }
    assert result.level == "critical"
    assert result.maintainer_risk <= 100.0


def test_post_disclosure_signal_never_scores():

    result = score(make({"S12": "observed"}), load_config("npm"))

    assert result.maintainer_risk == 0.0


def test_unavailable_lowers_confidence_and_is_not_safe():

    config = load_config("npm")
    full = score(make({}), config)
    missing = score(make({"S1": "unavailable", "S9": "unavailable"}), config)
    uncertain = score(make({"S1": "uncertain"}), config)

    assert missing.confidence < uncertain.confidence < full.confidence
    assert missing.maintainer_risk == 0.0
    total = sum(config["weights"].values())
    assert missing.confidence == round((total - 0.40 - 0.35) / total, 4)


def test_data_quality_reduces_confidence():

    config = load_config("npm")

    assert score(make({}), config, data_quality_issues=2).confidence == 0.8
    assert score(make({}), config, data_quality_issues=9).confidence == 0.5
