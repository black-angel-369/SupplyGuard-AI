"""
Unified Risk Engine (unified-v3) unit tests with synthetic engine
outputs.
"""

import copy
import json
import random

import pytest

from ml_engines.common.finding import Evidence, Finding
from ml_engines.risk_aggregation.unified_risk import (
    SUSPICION_ENGINES,
    UnifiedConfigError,
    UnifiedRiskModel,
    check_configuration,
    load_actions,
    load_weights,
    validate_weights,
)


@pytest.fixture(scope="module")
def model():
    return UnifiedRiskModel()


def engine(signal, confidence=1.0):
    return {"status": "ran", "signal": signal, "confidence": confidence, "detail": None}


def missing(status="unavailable", detail="offline"):
    return {"status": status, "detail": detail}


def behavioral_finding(category, introduced=True, confidence=0.8, rule_id="js.net.http", package="pkg",
                       version="1.0.1", ecosystem="npm", file="index.js"):

    return Finding(
        engine="behavioral", package=package, version=version, category=category, title=f"{category} finding",
        description="synthetic", severity="high", signal_strength=0.9, confidence=confidence, status="observed",
        evidence=[Evidence(kind="code", description="synthetic", file=file, line=3,
                           data={"rule_id": rule_id})],
        baseline_version="1.0.0" if introduced is not None else None, introduced=introduced, ecosystem=ecosystem,
    ).to_dict()


def finding(engine_name, category, package="pkg", version="1.0.1", ecosystem="npm", signal=0.8):

    return Finding(
        engine=engine_name, package=package, version=version, category=category, title=category,
        description="synthetic", severity="medium", signal_strength=signal, confidence=0.8, status="observed",
        ecosystem=ecosystem,
    ).to_dict()


def package(ecosystem="npm", name="pkg", version="1.0.1", exposure=1.0, findings=(), maintainer_signals=None,
            target=None, baseline="1.0.0", **engines):

    defaults = {name_: missing() for name_ in SUSPICION_ENGINES}
    defaults.update(engines)

    return {
        "ecosystem": ecosystem,
        "name": name,
        "version": version,
        "node_ids": [f"{ecosystem}::node_modules/{name}"],
        "engines": defaults,
        "exposure": {"status": "available", "signal": exposure, "scope": "production", "is_entry_point": True}
        if exposure is not None else {"status": "unavailable", "detail": "input format has no dependency graph"},
        "findings": list(findings),
        "maintainer_signals": maintainer_signals or {},
        "maintainer_signal_names": {"S1": "new_publisher_on_installed", "S8": "install_script_added",
                                    "S9": "provenance_lost", "S10": "young_package"},
        "typosquat_target": target,
        "baseline_version": baseline,
    }


def weights_with(**engine_weights):

    weights = load_weights()
    weights["engine_weights"].update(engine_weights)

    return weights


# ------------------------------------------------------------
# ESCALATION GUARD
# ------------------------------------------------------------

def test_single_strong_typosquat_signal_is_capped_at_high(model):

    result = model.assess_package(package(typosquat=engine(1.0, 1.0), target="lodash"))

    assert result["level"] == "high"
    assert result["priority"] == 80.0

    # Even if a weight allowed a single engine past the critical
    # threshold, the guard caps it.
    strict = UnifiedRiskModel(weights=weights_with(typosquat=1.0))
    capped = strict.assess_package(package(typosquat=engine(1.0, 1.0), target="lodash"))

    assert capped["level_before_guard"] == "critical"
    assert capped["level"] == "high"
    assert capped["escalation"]["applied"] is True
    assert capped["escalation"]["critical_allowed"] is False


def test_behavioral_combination_with_confidence_08_allows_critical(model):

    combo = behavioral_finding("combination", confidence=0.8, rule_id="combo.network_with_secrets")
    result = model.assess_package(package(behavioral=engine(1.0, 1.0), findings=[combo]))

    assert result["priority"] == 90.0
    assert result["level"] == "critical"
    assert result["escalation"]["critical_allowed"] is True
    assert result["escalation"]["combination_confidence"] == 0.8
    assert result["escalation"]["applied"] is False


def test_weak_combination_alone_is_capped(model):

    combo = behavioral_finding("combination", confidence=0.6, rule_id="combo.network_with_secrets")
    result = model.assess_package(package(behavioral=engine(1.0, 1.0), findings=[combo]))

    assert result["level_before_guard"] == "critical"
    assert result["level"] == "high"


def test_pre_existing_combination_does_not_unlock_critical(model):

    combo = behavioral_finding("combination", introduced=False, confidence=0.95, rule_id="combo.decode_execute")
    result = model.assess_package(package(behavioral=engine(1.0, 1.0), findings=[combo]))

    assert result["level"] == "high"


def test_two_independent_engines_allow_critical(model):

    result = model.assess_package(package(behavioral=engine(0.95, 1.0), maintainer=engine(0.9, 0.9)))

    assert result["escalation"]["strong_engines"] == ["behavioral", "maintainer"]
    assert result["level"] == "critical"
    assert result["interpretation"] == "corroborated_suspicious_change"


# ------------------------------------------------------------
# COVERAGE, EXPOSURE, CONFIDENCE
# ------------------------------------------------------------

def test_unanalyzed_package_is_not_analyzed_never_low(model):

    result = model.assess_package(package())

    assert result["status"] == "not_analyzed"
    assert result["level"] == "not_analyzed"
    assert result["suspicion"] is None and result["priority"] is None
    assert result["confidence"] == 0.0
    assert len(result["coverage_gaps"]) == 4

    project = model.assess_project([
        package(), package(name="ok", typosquat=engine(0.0, 0.8), maintainer=engine(0.0, 0.9)),
    ])["unified"]

    assert project["distribution"]["not_analyzed"] == 1
    assert project["distribution"]["low"] == 1
    assert any("not_analyzed, not as low risk" in text for text in project["statements"])


def removed_version_finding(package_name="pkg", version="1.0.1", state="installed_not_in_registry"):

    return Finding(
        engine="maintainer", package=package_name, version=version, category="deprecated_or_unpublished",
        title="Post-disclosure: Deprecated or unpublished", description="synthetic", severity="high",
        signal_strength=1.0, confidence=0.0, status="observed",
        evidence=[Evidence(kind="registry_metadata", description="missing", data={"version": version, "state": state})],
        ecosystem="npm",
    ).to_dict()


def test_name_check_only_without_signal_is_not_analyzed(model):
    """
    Regression (xz-utils@5.6.1 / event-stream@3.3.6 investigations): when
    only the typosquat name check ran and saw nothing, the package was
    reported LOW 0/100. No code, integrity or history was examined, so
    it must be not_analyzed.
    """

    result = model.assess_package(package(
        typosquat=engine(0.0, 0.8), maintainer=missing(detail="installed not in registry"),
        exposure=None, findings=[removed_version_finding()],
    ))

    assert result["status"] == "not_analyzed"
    assert result["level"] == "not_analyzed"
    assert result["priority"] is None and result["confidence"] == 0.0
    assert result["engine_signals"]["typosquat"]["status"] == "ran"
    assert "only the name check" in result["summary"]
    assert any("not served by the registry" in note for note in result["uncertainty_notes"])

    project = model.assess_project([package(typosquat=engine(0.0, 0.8), findings=[removed_version_finding()])])
    unified = project["unified"]

    assert unified["level"] == "not_analyzed" and unified["project_score"] is None
    assert any("not served by the registry (pkg@1.0.1)" in text for text in unified["statements"])


def test_name_check_signal_or_evidence_engine_keeps_package_analyzed(model):

    typo = model.assess_package(package(typosquat=engine(0.9, 0.8), target="cross-env"))
    with_history = model.assess_package(package(typosquat=engine(0.0, 0.8), maintainer=engine(0.0, 0.9)))

    assert typo["status"] == "analyzed" and typo["level"] in ("medium", "high")
    assert with_history["status"] == "analyzed" and with_history["level"] == "low"


def test_removed_version_is_reported_but_not_scored(model):

    plain = model.assess_package(package(typosquat=engine(0.0, 0.8), maintainer=engine(0.2, 0.9)))
    removed = model.assess_package(package(typosquat=engine(0.0, 0.8), maintainer=engine(0.2, 0.9),
                                           findings=[removed_version_finding(state="unpublished")]))

    assert removed["priority"] == plain["priority"]
    assert any("not served by the registry (unpublished)" in note for note in removed["uncertainty_notes"])


def test_exposure_changes_priority_but_not_suspicion(model):

    low = model.assess_package(package(exposure=0.0, typosquat=engine(0.9, 0.9)))
    high = model.assess_package(package(exposure=1.0, typosquat=engine(0.9, 0.9)))

    assert low["suspicion"] == high["suspicion"]
    assert low["priority"] < high["priority"]
    assert low["exposure"]["factor"] == 0.6 and high["exposure"]["factor"] == 1.0


def test_unknown_exposure_is_conservative_and_lowers_confidence(model):

    known = model.assess_package(package(exposure=0.0, typosquat=engine(0.9, 0.9), maintainer=engine(0.1, 0.8)))
    unknown = model.assess_package(package(exposure=None, typosquat=engine(0.9, 0.9), maintainer=engine(0.1, 0.8)))

    assert unknown["priority"] >= known["priority"]
    assert unknown["confidence"] < known["confidence"]
    assert any(gap.startswith("exposure:") for gap in unknown["coverage_gaps"])


def test_confidence_is_coverage_weighted(model):

    full = model.assess_package(package(behavioral=engine(0, 1), integrity=engine(0, 1), maintainer=engine(0, 1),
                                        typosquat=engine(0, 1)))
    # A typosquat signal keeps a name-check-only package analyzed.
    partial = model.assess_package(package(typosquat=engine(0.5, 1)))

    assert full["confidence"] == 1.0
    # typosquat (0.15) and exposure (0.1) of a total weight of 1.0.
    assert partial["confidence"] == round((0.15 * 1.0 + 0.1) / 1.0, 2)
    assert "behavioral: offline" in partial["coverage_gaps"]


def test_suspicion_formula_is_noisy_or(model):

    result = model.assess_package(package(typosquat=engine(0.5, 0.8), maintainer=engine(0.5, 1.0)))
    expected = 1 - (1 - 0.8 * 0.5 * 0.8) * (1 - 0.6 * 0.5 * 1.0)

    assert result["suspicion"] == round(expected, 2)
    assert result["priority"] == round(100 * expected, 2)


@pytest.mark.parametrize("seed", range(200))
def test_suspicion_is_monotone_in_every_signal(model, seed):

    rng = random.Random(seed)
    facts = set(rng.sample([
        "behavioral:category:combination:introduced", "maintainer:S1", "typosquat:observed", "maintainer:S10",
        "behavioral:category:install_script:active", "maintainer:S8",
    ], rng.randint(0, 4)))
    ecosystem = rng.choice(["npm", "pypi"])
    engines = {
        name: engine(rng.random(), rng.random()) if rng.random() < 0.8 else missing()
        for name in SUSPICION_ENGINES
    }
    base = package(ecosystem=ecosystem, **engines)
    _, before, _ = model.suspicion(base, facts)

    for name in SUSPICION_ENGINES:
        for field in ("signal", "confidence"):

            raised = copy.deepcopy(base)

            if raised["engines"][name]["status"] != "ran":
                raised["engines"][name] = engine(0.0, 0.0)

            raised["engines"][name][field] = min(1.0, raised["engines"][name][field] + rng.random())
            _, after, _ = model.suspicion(raised, facts)

            assert after >= before - 1e-12, (name, field)

    # Adding a fact (a corroboration) never lowers it either.
    _, with_more, _ = model.suspicion(base, facts | {"maintainer:S1", "behavioral:category:combination:introduced"})

    assert with_more >= before - 1e-12


# ------------------------------------------------------------
# CORROBORATION
# ------------------------------------------------------------

def corroboration_ids(result):
    return [item["id"] for item in result["corroborations"]]


def test_npm_corroboration_rules(model):

    combo = behavioral_finding("combination", rule_id="combo.install_runs_obfuscated_new_file")
    install = behavioral_finding("install_script", rule_id="install.lifecycle_script", file="package.json")
    s1 = finding("maintainer", "new_publisher_on_installed")

    result = model.assess_package(package(
        behavioral=engine(0.5, 0.8), maintainer=engine(0.4, 0.7), typosquat=engine(0.6, 0.8),
        findings=[combo, install, s1], maintainer_signals={"S1": "observed", "S8": "observed", "S10": "observed"},
        target="lodash",
    ))

    assert corroboration_ids(result) == ["C1", "C2", "C3"]
    assert result["suspicion"] > result["suspicion_before_corroboration"]
    # Boosts are bounded.
    assert result["suspicion"] <= round(1 - (1 - result["suspicion_before_corroboration"]) * (1 - 0.3), 2) + 0.01
    assert s1["id"] in result["corroborations"][0]["finding_ids"]
    assert combo["id"] in result["corroborations"][0]["finding_ids"]


def test_python_corroboration_rules(model):

    cmdclass = behavioral_finding("install_script", rule_id="py.setup.cmdclass_override", ecosystem="pypi",
                                  file="setup.py")
    exfil = behavioral_finding("combination", rule_id="combo.import_time_exfiltration", ecosystem="pypi",
                               file="pkg/__init__.py")
    divergence = behavioral_finding("release_artifact", introduced=None, rule_id="release.artifact_divergence",
                                    ecosystem="pypi", file="pkg/core.py")

    result = model.assess_package(package(
        ecosystem="pypi", behavioral=engine(0.6, 0.8), maintainer=engine(0.3, 0.5),
        findings=[cmdclass, exfil, divergence], maintainer_signals={"S1": "observed"},
    ))

    assert set(corroboration_ids(result)) == {"C1", "P1", "P2", "P3"}

    # P1 also fires on lost provenance (S9) with a new .pth file.
    pth = behavioral_finding("import_time_execution", rule_id="py.pth.exec_line", ecosystem="pypi", file="evil.pth")
    provenance = model.assess_package(package(
        ecosystem="pypi", behavioral=engine(0.6, 0.8), maintainer=engine(0.3, 0.5), findings=[pth],
        maintainer_signals={"S9": "observed"},
    ))

    assert corroboration_ids(provenance) == ["P1"]

    # npm-only rules never fire for PyPI and vice versa.
    npm = model.assess_package(package(behavioral=engine(0.6, 0.8), findings=[
        behavioral_finding("install_script", rule_id="py.setup.cmdclass_override")],
        maintainer_signals={"S1": "observed"}, maintainer=engine(0.3, 0.5)))

    assert "P1" not in corroboration_ids(npm)


# ------------------------------------------------------------
# ECOSYSTEMS
# ------------------------------------------------------------

def test_pypi_typosquat_only_stays_capped_with_lower_confidence(model):

    pypi = model.assess_package(package(
        ecosystem="pypi", typosquat=engine(1.0, 0.9), maintainer=missing(detail="metadata unavailable"),
        exposure=None, target="requests",
    ))
    npm = model.assess_package(package(typosquat=engine(1.0, 0.9), maintainer=engine(0.2, 0.9), target="lodash"))

    assert pypi["level"] in ("medium", "high")
    assert pypi["escalation"]["critical_allowed"] is False
    assert pypi["confidence"] < npm["confidence"]
    assert any("maintainer" in gap for gap in pypi["coverage_gaps"])


def test_mixed_ecosystem_project(model):

    packages = [
        package(name="lodahs", typosquat=engine(0.9, 0.9), maintainer=engine(0.1, 0.8), target="lodash"),
        package(name="express", typosquat=engine(0.0, 0.8), maintainer=engine(0.05, 0.9), exposure=0.9),
        package(ecosystem="pypi", name="reqeusts", typosquat=engine(0.85, 0.8), exposure=None, target="requests"),
        package(ecosystem="pypi", name="flask"),
    ]
    result = model.assess_project(packages, findings=[finding("typosquat", "typosquat", package="lodahs")])
    unified = result["unified"]

    # lodahs: 100 * (1 - (1 - 0.8*0.9*0.9) * (1 - 0.6*0.1*0.8)) = 66.5; reqeusts: 100 * 0.8*0.85*0.8 = 54.4
    assert [(item["package"], item["priority"]) for item in result["packages"]][:2] == [
        ("lodahs", 66.49), ("reqeusts", 54.4)]
    assert result["packages"][-1]["status"] == "not_analyzed"
    assert set(unified["ecosystems"]) == {"npm", "pypi"}
    assert unified["ecosystems"]["pypi"]["coverage"]["not_analyzed"] == 1
    assert "PyPI maintainer signals are limited by registry data availability." in unified["statements"]
    assert unified["counts"]["by_engine"] == {"typosquat": 1}

    priorities = sorted((item["priority"] for item in result["packages"] if item["priority"] is not None),
                        reverse=True)
    expected = 0.6 * priorities[0] + 0.4 * sum(priorities[:5]) / len(priorities[:5])

    assert unified["project_score"] == pytest.approx(expected, abs=0.02)
    # The project is never rated above its highest package.
    assert unified["level"] == result["packages"][0]["level"]


# ------------------------------------------------------------
# ACTIONS
# ------------------------------------------------------------

def test_recommended_actions_are_deterministic_and_linked(model):

    install = behavioral_finding("install_script", rule_id="install.lifecycle_script", file="scripts/post.js")
    typo = finding("typosquat", "typosquat")
    item = package(behavioral=engine(0.7, 0.8), typosquat=engine(0.9, 0.9), findings=[install, typo],
                   target="lodash")

    first = model.assess_package(item)["recommended_actions"]
    second = model.assess_package(copy.deepcopy(item))["recommended_actions"]
    texts = {action["id"]: action["action"] for action in first}

    assert first == second
    assert texts["pin_baseline_npm"] == (
        "Pin pkg to the baseline version 1.0.0 in package.json and regenerate the lockfile."
    )
    assert texts["review_introduced_code"] == "Review the introduced code in scripts/post.js."
    assert texts["remove_mistyped"].endswith("the intended package is likely lodash.")
    assert texts["ignore_scripts"].startswith("Run npm install with --ignore-scripts")
    assert all(action["finding_ids"] and action["effort"] in ("low", "medium", "high") for action in first)


def test_python_actions(model):

    pth = behavioral_finding("import_time_execution", rule_id="py.pth.exec_line", ecosystem="pypi", file="x.pth")
    item = package(ecosystem="pypi", behavioral=engine(0.7, 0.8), findings=[pth])
    texts = [action["action"] for action in model.assess_package(item)["recommended_actions"]]

    assert "Pin pkg to 1.0.0 in pyproject/requirements and re-lock." in texts
    assert any(".pth file" in text for text in texts)
    assert any(text.startswith("Rotate PyPI/CI tokens") for text in texts)


def test_action_without_placeholder_value_is_skipped(model):

    item = package(typosquat=engine(0.9, 0.9), findings=[finding("typosquat", "typosquat")], target=None)

    assert "remove_mistyped" not in [action["id"] for action in model.assess_package(item)["recommended_actions"]]


# ------------------------------------------------------------
# CONFIGURATION
# ------------------------------------------------------------

def test_shipped_configuration_is_valid():

    assert check_configuration() is None
    assert load_weights()["model"] == "unified-v3"
    assert load_weights()["ecosystem_overrides"] == {}
    assert load_actions()["actions"]


@pytest.mark.parametrize("mutate, message", [
    (lambda data: data.update(surprise=1), "unknown key(s): surprise"),
    (lambda data: data["engine_weights"].update(blockchain=0.5), "engine_weights has unknown key(s): blockchain"),
    (lambda data: data["engine_weights"].update(behavioral=1.5), "between 0 and 1"),
    (lambda data: data["corroboration"]["rules"][0].update(when="always"), "unknown key(s): when"),
    (lambda data: data["priority"].update(base=0.7), "must equal 1"),
    (lambda data: data["escalation_guard"].update(independent_engines=1), "independent_engines"),
    (lambda data: data["ecosystem_overrides"].update(pypi={"engine_weights": {"maintainer": 0.9}}), "reason"),
])
def test_invalid_weights_are_rejected(mutate, message):

    data = load_weights()
    mutate(data)

    with pytest.raises(UnifiedConfigError, match=message.replace("(", r"\(").replace(")", r"\)")):
        validate_weights(data)


def test_ecosystem_override_is_applied_and_reported():

    data = load_weights()
    data["ecosystem_overrides"]["pypi"] = {"reason": "test override", "engine_weights": {"typosquat": 0.5}}
    overridden = UnifiedRiskModel(weights=data)
    result = overridden.assess_project([package(ecosystem="pypi", typosquat=engine(1.0, 1.0))])

    assert result["packages"][0]["engine_signals"]["typosquat"]["weight"] == 0.5
    assert result["unified"]["overrides_used"] == {"pypi": "test override"}


def test_output_is_json_serializable_and_rounded(model):

    result = model.assess_project([package(typosquat=engine(0.123456, 0.987654), maintainer=engine(0.3333, 0.7))])
    text = json.dumps(result, allow_nan=False)

    assert "0.123456" not in text
    assert result["packages"][0]["engine_signals"]["typosquat"]["signal"] == 0.12
