"""
Popularity / age context and the package-level signal (pure).
"""

from ml_engines.typosquat.typosquat_context import adjust, apply_context
from ml_engines.typosquat.typosquat_signal import finding_for, to_package_signal


def detection(target="express", confidence=0.86, rank=262, operations=1):
    return {
        "package": "expresss", "similar_to": target, "ecosystem": "npm", "similarity": 0.95,
        "lexical_similarity": 0.88, "edit_distance": 1, "transposition": False, "confidence": confidence,
        "reason": "One-character package-name variation targeting a popular package.", "suspicious": True,
        "attack_types": ["insertion", "repetition"],
        "edit_operations": [{"op": "insert", "position": 5, "from": "", "to": "s"}] * operations,
        "evidence": ["Inserted 's' at position 5."], "target_rank": rank, "pathway": "legacy",
    }


def v2_result(detections, package="expresss"):
    return {
        "package": package, "suspicious": bool(detections), "detections": detections, "dismissed_detections": [],
        "legacy": {"package": package, "suspicious": bool(detections), "detections": list(detections)},
        "ecosystem": "npm", "known_reference": False, "flags": [], "context_status": "not_requested",
    }


# ------------------------------------------------------------
# adjust()
# ------------------------------------------------------------

def test_high_download_candidate_is_dismissed():

    relative = adjust(detection(), 2_000_000 // 20, 1_000_000, 400)
    absolute = adjust(detection(), 1_500_000, 50_000_000, 400)

    assert relative["decision"] == "dismissed" and relative["popularity_ratio"] == 0.1
    assert absolute["decision"] == "dismissed"
    assert "established legitimate package" in absolute["reasons"][0]


def test_young_low_download_candidate_gets_bounded_boost():

    block = adjust(detection(confidence=0.97), 12, 30_000_000, 10)

    assert block["decision"] == "boosted"
    assert block["adjusted_confidence"] == 1.0
    assert adjust(detection(confidence=0.80), 12, 30_000_000, 10)["adjusted_confidence"] == 0.85


def test_boost_only_for_top_1000_targets_and_young_packages():

    assert adjust(detection(rank=4000), 12, 1_000, 10)["decision"] == "unchanged"
    assert adjust(detection(), 12, 30_000_000, 365)["decision"] == "unchanged"


def test_unknown_context_changes_nothing():

    block = adjust(detection(), None, 30_000_000, None)

    assert block["status"] == "unavailable"
    assert block["decision"] == "unchanged"
    assert block["adjusted_confidence"] == block["original_confidence"]


# ------------------------------------------------------------
# apply_context()
# ------------------------------------------------------------

def test_dismissed_detections_are_kept_and_labelled():

    results = [v2_result([detection()])]
    apply_context(results, lambda names: {"expresss": {"downloads": 5_000_000, "age_days": 900},
                                          "express": {"downloads": 40_000_000, "age_days": 5000}})
    result = results[0]

    assert result["suspicious"] is False
    assert result["detections"] == []
    assert result["dismissed_detections"][0]["contextually_dismissed"] is True
    assert result["dismissed_detections"][0]["dismissal"]["kind"] == "context"
    assert result["status"] == "contextually_dismissed"
    assert result["context_status"] == "available"
    # The legacy (v1) view is untouched.
    assert result["legacy"]["suspicious"] is True


def test_provider_failure_is_unavailable_not_an_exception():

    def broken(names):
        raise RuntimeError("registry down")

    results = [v2_result([detection()])]
    apply_context(results, broken)

    assert results[0]["context_status"] == "unavailable"
    assert results[0]["suspicious"] is True
    assert results[0]["detections"][0]["context"]["decision"] == "unchanged"


def test_clean_results_need_no_context():

    calls = []
    results = [v2_result([], package="lodash")]
    apply_context(results, lambda names: calls.append(names) or {})

    assert calls == []
    assert results[0]["context_status"] == "not_needed"


# ------------------------------------------------------------
# PACKAGE SIGNAL AND FINDINGS
# ------------------------------------------------------------

def test_package_signal_observed_and_findings():

    result = v2_result([detection()])
    result["context_status"] = "available"
    signal = to_package_signal(result)

    assert signal["status"] == "observed"
    assert signal["signal"] == 0.86
    assert signal["confidence"] == 1.0
    assert signal["top_target"] == "express"

    finding = finding_for(result, "1.0.0")
    data = finding.evidence[0].data

    assert finding.engine.value == "typosquat"
    assert finding.version == "1.0.0"
    assert data["target"] == "express" and data["target_rank"] == 262
    assert data["edit_operations"][0]["op"] == "insert"
    assert data["ai_similarity"] == 0.95 and data["lexical_similarity"] == 0.88
    assert "Verify the intended package name in package.json" in finding.recommendations[0]
    assert "express" in finding.recommendations[0]


def test_package_signal_confidence_reflects_context_and_operations():

    unknown = v2_result([detection(operations=6)])
    unknown["context_status"] = "unavailable"

    assert to_package_signal(unknown)["confidence"] == round(0.5 + 0.25 * 0.2 + 0.25 * 0.3, 4)


def test_dismissed_and_clean_packages_have_zero_signal():

    clean = to_package_signal(v2_result([], package="lodash"))
    dismissed = v2_result([])
    dismissed["dismissed_detections"] = [detection()]

    assert clean["signal"] == 0.0 and clean["status"] == "not_observed"
    assert to_package_signal(dismissed)["status"] == "contextually_dismissed"
    assert finding_for(dismissed, "1.0.0") is None
