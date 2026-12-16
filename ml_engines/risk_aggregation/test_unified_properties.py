"""
Unified risk (unified-v3) properties with Hypothesis (Phase 10):
suspicion and priority never decrease when an engine signal, its
confidence or the exposure increase, and every score stays in range.
"""

import copy

from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from ml_engines.risk_aggregation.unified_risk import SUSPICION_ENGINES, UnifiedRiskModel

MODEL = UnifiedRiskModel()

UNIT = st.floats(0.0, 1.0, allow_nan=False)

ENGINE = st.one_of(
    st.builds(lambda s, c: {"status": "ran", "signal": s, "confidence": c, "detail": None}, UNIT, UNIT),
    st.just({"status": "unavailable", "detail": "offline"}),
)


def package(engines, exposure, ecosystem):

    return {
        "ecosystem": ecosystem,
        "name": "pkg",
        "version": "1.0.1",
        "node_ids": [f"{ecosystem}::pkg"],
        "engines": engines,
        "exposure": {"status": "available", "signal": exposure, "scope": "production", "is_entry_point": True},
        "findings": [],
        "maintainer_signals": {},
        "maintainer_signal_names": {},
        "typosquat_target": None,
        "baseline_version": "1.0.0",
    }


PACKAGE = st.builds(
    package,
    st.fixed_dictionaries({name: ENGINE for name in SUSPICION_ENGINES}),
    UNIT,
    st.sampled_from(["npm", "pypi"]),
)

PROPERTY_SETTINGS = settings(max_examples=300, deadline=None, suppress_health_check=[HealthCheck.too_slow])


@PROPERTY_SETTINGS
@given(PACKAGE, st.sampled_from(SUSPICION_ENGINES), st.sampled_from(["signal", "confidence"]), UNIT)
def test_suspicion_and_priority_are_monotone(base, engine, field, increase):

    raised = copy.deepcopy(base)

    if raised["engines"][engine]["status"] != "ran":
        raised["engines"][engine] = {"status": "ran", "signal": 0.0, "confidence": 0.0, "detail": None}
        base = copy.deepcopy(base)

    raised["engines"][engine][field] = min(1.0, raised["engines"][engine][field] + increase)

    _, before, _ = MODEL.suspicion(base)
    _, after, _ = MODEL.suspicion(raised)

    assert after >= before - 1e-9

    first, second = MODEL.assess_package(base), MODEL.assess_package(raised)

    if first["priority"] is not None and second["priority"] is not None:
        assert second["priority"] >= first["priority"] - 1e-9


@PROPERTY_SETTINGS
@given(PACKAGE, UNIT)
def test_priority_is_monotone_in_exposure(base, increase):

    raised = copy.deepcopy(base)
    raised["exposure"]["signal"] = min(1.0, base["exposure"]["signal"] + increase)

    first, second = MODEL.assess_package(base), MODEL.assess_package(raised)

    if first["priority"] is not None:
        assert second["priority"] >= first["priority"] - 1e-9


@PROPERTY_SETTINGS
@given(PACKAGE)
def test_scores_stay_in_range(item):

    assessment = MODEL.assess_package(item)

    if assessment["priority"] is not None:
        assert 0.0 <= assessment["priority"] <= 100.0

    assert 0.0 <= assessment["confidence"] <= 1.0
