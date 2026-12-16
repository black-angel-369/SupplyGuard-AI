"""
Unified Risk Engine (scoring model "unified-v3", Phase 7).

Combines the behavioral, maintainer, typosquat and integrity engine
signals of one package version into an explainable assessment, and the
assessments of a scan into a project assessment. Formulae, weights
rationale and a worked example: docs/upgrade/UNIFIED_RISK_MODEL.md.

The score is a heuristic suspicion / prioritization score for deciding
what to review first. It is NOT CVSS, NOT a vulnerability rating and
NOT proof of maliciousness.

Per package:

    suspicion  = 1 - prod(1 - w_e * s_e * c_e)        noisy-OR over engines
                 then bounded corroboration boosts:
                 suspicion = 1 - (1 - suspicion) * (1 - min(sum boosts, max_total_boost))
    priority   = 100 * suspicion * (base + exposure_weight * exposure_signal)
    level      = thresholds on priority (same as RiskAggregator.get_risk_level),
                 then the escalation guard (critical needs two independent
                 engines >= 0.6 or a confident behavioral combination pattern)
    confidence = sum(cw_e * c_e for engines that ran) / sum(cw_e for applicable engines)

Inputs are plain dicts (build them with backend/services/unified_stage.py
or by hand in tests), so the model has no dependency on the orchestrator.
Configuration: unified_weights.json and unified_actions.json next to this
file, validated strictly (unknown keys are rejected).
"""

import copy
import fnmatch
import json
import math
from pathlib import Path

from ml_engines.common.finding import Finding


MODEL_ID = "unified-v3"

HERE = Path(__file__).resolve().parent

WEIGHTS_PATH = HERE / "unified_weights.json"

ACTIONS_PATH = HERE / "unified_actions.json"

SUSPICION_ENGINES = ("behavioral", "integrity", "maintainer", "typosquat")

CONFIDENCE_COMPONENTS = SUSPICION_ENGINES + ("exposure",)

# Engines that look at the package's content or registry history. A
# package that only the name check (typosquat) looked at, without a
# typosquat signal, has no evidence either way and is not_analyzed.
EVIDENCE_ENGINES = ("behavioral", "integrity", "maintainer")

# Maintainer S12 evidence states meaning "this version is not served by
# the registry". Post-disclosure: reported prominently, never scored.
REGISTRY_MISSING_STATES = ("installed_not_in_registry", "unpublished", "tombstoned")

ENGINE_STATUSES = ("ran", "unavailable", "not_run", "not_applicable", "error")

EXPOSURE_STATUSES = ("available", "unavailable", "not_applicable")

LEVELS = ("low", "medium", "high", "critical")

NOT_ANALYZED = "not_analyzed"

EFFORTS = ("low", "medium", "high")

# Key order of a PackageAssessment (matches backend/schemas_v2.py).
PACKAGE_FIELDS = (
    "ecosystem", "package", "version", "key", "node_ids", "status", "suspicion", "suspicion_before_corroboration",
    "priority", "level", "level_before_guard", "confidence", "engine_signals", "findings_ids", "corroborations",
    "escalation", "interpretation", "recommended_actions", "exposure", "coverage_gaps", "uncertainty_notes", "summary",
)

DISCLAIMER = (
    "The unified score is a heuristic suspicion and prioritization score for deciding what to review "
    "first. It is not CVSS, not a vulnerability rating and not proof of maliciousness."
)

INTERPRETATION = {
    "suspicious_indicator": (
        "Suspicious indicator: one engine observed a signal that deserves review. Many legitimate "
        "packages show such indicators."
    ),
    "corroborated_suspicious_change": (
        "Corroborated suspicious change: independent engines (or a documented corroboration rule) agree "
        "on a change in this version. This raises review priority; it is still not a verdict."
    ),
    "confirmed_malicious": (
        "Confirmed malicious: only when confirmed externally (registry takedown, advisory, maintainer "
        "statement). SupplyGuard never asserts this."
    ),
}


class UnifiedConfigError(ValueError):
    """
    The unified weights or actions file is invalid. The message names
    the offending key and is safe to show in the health check.
    """


# ============================================================
# CONFIGURATION
# ============================================================

def _unit(value, where):

    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value):
        raise UnifiedConfigError(f"{where} must be a finite number.")

    if not 0.0 <= float(value) <= 1.0:
        raise UnifiedConfigError(f"{where} must be between 0 and 1.")

    return float(value)


def _keys(data, where, required, optional=()):

    if not isinstance(data, dict):
        raise UnifiedConfigError(f"{where} must be an object.")

    unknown = sorted(set(data) - set(required) - set(optional))

    if unknown:
        raise UnifiedConfigError(f"{where} has unknown key(s): {', '.join(unknown)}.")

    missing = sorted(set(required) - set(data))

    if missing:
        raise UnifiedConfigError(f"{where} is missing key(s): {', '.join(missing)}.")


def _string(value, where):

    if not isinstance(value, str) or not value:
        raise UnifiedConfigError(f"{where} must be a non-empty string.")

    return value


def _engine_map(data, where, engines, partial=False):

    _keys(data, where, () if partial else engines, engines if partial else ())

    return {engine: _unit(value, f"{where}.{engine}") for engine, value in data.items()}


def validate_weights(data) -> dict:
    """
    The validated weights config (a deep copy). Raises UnifiedConfigError.
    """

    _keys(data, "unified_weights", (
        "model", "config_version", "description", "engine_weights", "confidence_weights", "corroboration",
        "escalation_guard", "priority", "level_thresholds", "project", "ecosystem_overrides",
    ))

    if data["model"] != MODEL_ID:
        raise UnifiedConfigError(f"unified_weights.model must be {MODEL_ID!r}.")

    _string(data["config_version"], "unified_weights.config_version")
    _string(data["description"], "unified_weights.description")
    _engine_map(data["engine_weights"], "engine_weights", SUSPICION_ENGINES)
    _engine_map(data["confidence_weights"], "confidence_weights", CONFIDENCE_COMPONENTS)

    if sum(data["confidence_weights"].values()) <= 0:
        raise UnifiedConfigError("confidence_weights must not all be zero.")

    corroboration = data["corroboration"]
    _keys(corroboration, "corroboration", ("max_total_boost", "rules"))
    _unit(corroboration["max_total_boost"], "corroboration.max_total_boost")

    if not isinstance(corroboration["rules"], list):
        raise UnifiedConfigError("corroboration.rules must be a list.")

    seen = set()

    for index, rule in enumerate(corroboration["rules"]):

        where = f"corroboration.rules[{index}]"
        _keys(rule, where, ("id", "description", "ecosystems", "all_of", "boost"))
        _string(rule["id"], f"{where}.id")
        _string(rule["description"], f"{where}.description")
        _unit(rule["boost"], f"{where}.boost")

        if rule["id"] in seen:
            raise UnifiedConfigError(f"{where}.id {rule['id']!r} is duplicated.")

        seen.add(rule["id"])

        if not isinstance(rule["ecosystems"], list) or not rule["ecosystems"] or any(
            item not in ("npm", "pypi") for item in rule["ecosystems"]
        ):
            raise UnifiedConfigError(f"{where}.ecosystems must be a non-empty list of npm / pypi.")

        if not isinstance(rule["all_of"], list) or not rule["all_of"]:
            raise UnifiedConfigError(f"{where}.all_of must be a non-empty list.")

        for group in rule["all_of"]:
            if not isinstance(group, list) or not group or not all(isinstance(fact, str) and fact for fact in group):
                raise UnifiedConfigError(f"{where}.all_of entries must be non-empty lists of fact strings.")

    guard = data["escalation_guard"]
    _keys(guard, "escalation_guard", ("independent_engines", "engine_signal_threshold", "combination_confidence"))

    if isinstance(guard["independent_engines"], bool) or not isinstance(guard["independent_engines"], int) or not (
        2 <= guard["independent_engines"] <= len(SUSPICION_ENGINES)
    ):
        raise UnifiedConfigError("escalation_guard.independent_engines must be an integer from 2 to 4.")

    _unit(guard["engine_signal_threshold"], "escalation_guard.engine_signal_threshold")
    _unit(guard["combination_confidence"], "escalation_guard.combination_confidence")

    priority = data["priority"]
    _keys(priority, "priority", ("base", "exposure_weight", "unknown_exposure"))
    _unit(priority["base"], "priority.base")
    _unit(priority["exposure_weight"], "priority.exposure_weight")
    _unit(priority["unknown_exposure"], "priority.unknown_exposure")

    if abs(priority["base"] + priority["exposure_weight"] - 1.0) > 1e-9:
        raise UnifiedConfigError("priority.base + priority.exposure_weight must equal 1.")

    thresholds = data["level_thresholds"]
    _keys(thresholds, "level_thresholds", ("critical", "high", "medium"))

    for name, value in thresholds.items():
        if isinstance(value, bool) or not isinstance(value, (int, float)) or not 0 < value <= 100:
            raise UnifiedConfigError(f"level_thresholds.{name} must be a number in (0, 100].")

    if not thresholds["medium"] < thresholds["high"] < thresholds["critical"]:
        raise UnifiedConfigError("level_thresholds must satisfy medium < high < critical.")

    project = data["project"]
    _keys(project, "project", ("max_weight", "top_weight", "top_n"))
    _unit(project["max_weight"], "project.max_weight")
    _unit(project["top_weight"], "project.top_weight")

    if abs(project["max_weight"] + project["top_weight"] - 1.0) > 1e-9:
        raise UnifiedConfigError("project.max_weight + project.top_weight must equal 1.")

    if isinstance(project["top_n"], bool) or not isinstance(project["top_n"], int) or project["top_n"] < 1:
        raise UnifiedConfigError("project.top_n must be a positive integer.")

    overrides = data["ecosystem_overrides"]
    _keys(overrides, "ecosystem_overrides", (), ("npm", "pypi"))

    for ecosystem, override in overrides.items():
        where = f"ecosystem_overrides.{ecosystem}"
        _keys(override, where, ("reason",), ("engine_weights", "confidence_weights"))
        _string(override["reason"], f"{where}.reason")

        if "engine_weights" in override:
            _engine_map(override["engine_weights"], f"{where}.engine_weights", SUSPICION_ENGINES, partial=True)

        if "confidence_weights" in override:
            _engine_map(override["confidence_weights"], f"{where}.confidence_weights", CONFIDENCE_COMPONENTS,
                        partial=True)

    return copy.deepcopy(data)


def validate_actions(data) -> dict:
    """
    The validated actions config (a deep copy). Raises UnifiedConfigError.
    """

    _keys(data, "unified_actions", ("config_version", "description", "actions"))
    _string(data["config_version"], "unified_actions.config_version")

    if not isinstance(data["actions"], list) or not data["actions"]:
        raise UnifiedConfigError("unified_actions.actions must be a non-empty list.")

    seen = set()

    for index, action in enumerate(data["actions"]):

        where = f"actions[{index}]"
        _keys(action, where, ("id", "ecosystems", "match", "template", "rationale", "effort"))

        for key in ("id", "template", "rationale"):
            _string(action[key], f"{where}.{key}")

        if action["id"] in seen:
            raise UnifiedConfigError(f"{where}.id {action['id']!r} is duplicated.")

        seen.add(action["id"])

        if action["effort"] not in EFFORTS:
            raise UnifiedConfigError(f"{where}.effort must be one of {', '.join(EFFORTS)}.")

        if not isinstance(action["ecosystems"], list) or not action["ecosystems"] or any(
            item not in ("npm", "pypi") for item in action["ecosystems"]
        ):
            raise UnifiedConfigError(f"{where}.ecosystems must be a non-empty list of npm / pypi.")

        if not isinstance(action["match"], list) or not action["match"]:
            raise UnifiedConfigError(f"{where}.match must be a non-empty list.")

        for position, matcher in enumerate(action["match"]):
            _keys(matcher, f"{where}.match[{position}]", ("engine", "categories"), ("introduced_only",))

            if matcher["engine"] not in SUSPICION_ENGINES:
                raise UnifiedConfigError(f"{where}.match[{position}].engine is not a known engine.")

            if not isinstance(matcher["categories"], list) or not matcher["categories"]:
                raise UnifiedConfigError(f"{where}.match[{position}].categories must be a non-empty list.")

            if not isinstance(matcher.get("introduced_only", False), bool):
                raise UnifiedConfigError(f"{where}.match[{position}].introduced_only must be a boolean.")

    return copy.deepcopy(data)


def _read_json(path, label):

    try:
        with open(path, "r", encoding="utf-8") as handle:
            return json.load(handle)
    except FileNotFoundError:
        raise UnifiedConfigError(f"{label} not found: {Path(path).name}.") from None
    except json.JSONDecodeError as exc:
        raise UnifiedConfigError(f"{label} is not valid JSON (line {exc.lineno}).") from None


def load_weights(path=None) -> dict:

    return validate_weights(_read_json(path or WEIGHTS_PATH, "unified_weights.json"))


def load_actions(path=None) -> dict:

    return validate_actions(_read_json(path or ACTIONS_PATH, "unified_actions.json"))


def check_configuration() -> str | None:
    """
    None if both config files load, else a clear message (health check).
    """

    try:
        load_weights()
        load_actions()
    except UnifiedConfigError as exc:
        return f"Unified risk configuration is invalid: {exc}"

    return None


# ============================================================
# HELPERS
# ============================================================

def r2(value):

    return None if value is None else round(float(value), 2)


def level_for(score, thresholds) -> str:
    """
    Same thresholds as RiskAggregator.get_risk_level, lower-case.
    """

    score = max(0.0, min(100.0, float(score)))

    if score >= thresholds["critical"]:
        return "critical"

    if score >= thresholds["high"]:
        return "high"

    if score >= thresholds["medium"]:
        return "medium"

    return "low"


def noisy_or(terms) -> float:

    product = 1.0

    for term in terms:
        product *= 1.0 - min(max(term, 0.0), 1.0)

    return 1.0 - product


def finding_dict(finding) -> dict:

    return finding.to_dict() if isinstance(finding, Finding) else finding


def finding_rule_ids(finding: dict) -> list:

    return sorted({
        item["data"]["rule_id"]
        for item in finding.get("evidence") or []
        if isinstance(item.get("data"), dict) and isinstance(item["data"].get("rule_id"), str)
    })


def is_active(finding: dict) -> bool:
    """
    An observed finding that is not pre-existing behavior (behavioral
    findings with introduced False describe what the baseline already
    did).
    """

    return finding.get("status") == "observed" and not (
        finding.get("engine") == "behavioral" and finding.get("introduced") is False
    )


def package_facts(package: dict) -> set:
    """
    Fact strings used by the corroboration rules:

        behavioral:category:<category>:introduced|active
        behavioral:rule:<rule id>:introduced|active
        maintainer:<signal id>        (signal observed)
        typosquat:observed            (typosquat signal > 0)
    """

    facts = set()

    for finding in package.get("findings") or []:

        if finding.get("engine") != "behavioral" or not is_active(finding):
            continue

        states = ["active"] + (["introduced"] if finding.get("introduced") is True else [])

        for state in states:
            facts.add(f"behavioral:category:{finding['category']}:{state}")

            for rule_id in finding_rule_ids(finding):
                facts.add(f"behavioral:rule:{rule_id}:{state}")

    for signal_id, status in (package.get("maintainer_signals") or {}).items():
        if status == "observed":
            facts.add(f"maintainer:{signal_id}")

    typosquat = (package.get("engines") or {}).get("typosquat") or {}

    if typosquat.get("status") == "ran" and (typosquat.get("signal") or 0) > 0:
        facts.add("typosquat:observed")

    return facts


def registry_missing_state(package: dict) -> str | None:
    """
    The S12 state when an observed maintainer finding says the version
    is not served by the registry (removed, unpublished or never
    published), else None.
    """

    for finding in package.get("findings") or []:

        if finding.get("engine") != "maintainer" or finding.get("status") != "observed":
            continue

        for item in finding.get("evidence") or []:
            state = (item.get("data") or {}).get("state")

            if state in REGISTRY_MISSING_STATES:
                return state

    return None


def registry_missing_note(package: dict, state: str) -> str:

    return (
        f"Version {package['version']} is not served by the registry ({state.replace('_', ' ')}). Registries often "
        "remove malicious releases; review this package manually. This post-disclosure signal is reported, not "
        "scored."
    )


def fact_findings(package: dict, fact: str) -> list:
    """
    Finding ids behind one fact (for the corroboration evidence).
    """

    parts = fact.split(":")
    ids = []

    for finding in package.get("findings") or []:

        if parts[0] == "behavioral" and finding.get("engine") == "behavioral" and is_active(finding):
            if parts[3] == "introduced" and finding.get("introduced") is not True:
                continue

            if (parts[1] == "category" and finding["category"] == parts[2]) or (
                parts[1] == "rule" and parts[2] in finding_rule_ids(finding)
            ):
                ids.append(finding["id"])

        elif parts[0] == "maintainer" and finding.get("engine") == "maintainer":
            if finding.get("category") == (package.get("maintainer_signal_names") or {}).get(parts[1]):
                ids.append(finding["id"])

        elif parts[0] == "typosquat" and finding.get("engine") == "typosquat":
            ids.append(finding["id"])

    return ids


# ============================================================
# MODEL
# ============================================================

class UnifiedRiskModel:

    def __init__(self, weights=None, actions=None):

        self.weights = validate_weights(weights) if weights is not None else load_weights()
        self.actions = validate_actions(actions) if actions is not None else load_actions()

    # --------------------------------------------------------
    # CONFIG VIEWS
    # --------------------------------------------------------

    @property
    def config_version(self):
        return self.weights["config_version"]

    def engine_weights(self, ecosystem) -> dict:

        override = self.weights["ecosystem_overrides"].get(ecosystem, {})

        return {**self.weights["engine_weights"], **override.get("engine_weights", {})}

    def confidence_weights(self, ecosystem) -> dict:

        override = self.weights["ecosystem_overrides"].get(ecosystem, {})

        return {**self.weights["confidence_weights"], **override.get("confidence_weights", {})}

    # --------------------------------------------------------
    # PER PACKAGE
    # --------------------------------------------------------

    def suspicion_terms(self, package) -> dict:
        """
        {engine: w_e * s_e * c_e} for engines that ran.
        """

        weights = self.engine_weights(package["ecosystem"])
        terms = {}

        for engine in SUSPICION_ENGINES:

            entry = (package.get("engines") or {}).get(engine) or {}

            if entry.get("status") != "ran":
                continue

            terms[engine] = weights[engine] * float(entry.get("signal") or 0.0) * float(entry.get("confidence") or 0.0)

        return terms

    def corroborations(self, package, facts) -> list:

        results = []

        for rule in self.weights["corroboration"]["rules"]:

            if package["ecosystem"] not in rule["ecosystems"]:
                continue

            matched = []

            for group in rule["all_of"]:
                hit = next((fact for fact in group if fact in facts), None)

                if hit is None:
                    break

                matched.append(hit)
            else:
                results.append({
                    "id": rule["id"],
                    "description": rule["description"],
                    "boost": rule["boost"],
                    "facts": matched,
                    "finding_ids": sorted({
                        finding_id for fact in matched for finding_id in fact_findings(package, fact)
                    }),
                })

        return results

    def suspicion(self, package, facts=None) -> tuple:
        """
        (suspicion before boosts, after boosts, corroborations).
        Monotone: raising any s_e or c_e never lowers it.
        """

        facts = package_facts(package) if facts is None else facts
        base = noisy_or(self.suspicion_terms(package).values())
        corroborations = self.corroborations(package, facts)
        boost = min(sum(item["boost"] for item in corroborations), self.weights["corroboration"]["max_total_boost"])

        return base, 1.0 - (1.0 - base) * (1.0 - boost), corroborations

    def escalation(self, package) -> dict:
        """
        Whether "critical" is allowed: (a) at least N independent
        engines with signal >= threshold, or (b) an active behavioral
        combination pattern with confidence >= combination_confidence.
        """

        guard = self.weights["escalation_guard"]
        strong = sorted(
            engine for engine in SUSPICION_ENGINES
            if ((package.get("engines") or {}).get(engine) or {}).get("status") == "ran"
            and float(package["engines"][engine].get("signal") or 0.0) >= guard["engine_signal_threshold"]
        )
        combinations = [
            finding.get("confidence") or 0.0
            for finding in package.get("findings") or []
            if finding.get("engine") == "behavioral" and finding.get("category") == "combination" and is_active(finding)
        ]
        best = max(combinations) if combinations else None
        behavioral_ran = ((package.get("engines") or {}).get("behavioral") or {}).get("status") == "ran"

        if len(strong) >= guard["independent_engines"]:
            reason = f"{len(strong)} independent engines have a signal >= {guard['engine_signal_threshold']}"
            allowed = True
        elif behavioral_ran and best is not None and best >= guard["combination_confidence"]:
            reason = f"a behavioral combination pattern has confidence {r2(best)} >= {guard['combination_confidence']}"
            allowed = True
        else:
            reason = (
                f"critical needs {guard['independent_engines']} independent engines with a signal >= "
                f"{guard['engine_signal_threshold']} or a behavioral combination pattern with confidence >= "
                f"{guard['combination_confidence']}"
            )
            allowed = False

        return {"critical_allowed": allowed, "reason": reason, "strong_engines": strong,
                "combination_confidence": r2(best)}

    def exposure_factor(self, package) -> tuple:

        priority = self.weights["priority"]
        exposure = package.get("exposure") or {}

        if exposure.get("status") == "available" and exposure.get("signal") is not None:
            value = min(max(float(exposure["signal"]), 0.0), 1.0)
        elif exposure.get("status") == "not_applicable":
            # Investigation mode: no project, so nothing to modulate.
            value = 1.0
        else:
            value = priority["unknown_exposure"]

        return value, priority["base"] + priority["exposure_weight"] * value

    def confidence(self, package) -> tuple:
        """
        (confidence, coverage gaps). Engines that did not run count in
        the denominator (they lower confidence) unless not applicable.
        """

        weights = self.confidence_weights(package["ecosystem"])
        engines = package.get("engines") or {}
        numerator = denominator = 0.0
        gaps = []

        for engine in SUSPICION_ENGINES:

            entry = engines.get(engine) or {"status": "not_run"}
            status = entry.get("status", "not_run")

            if status == "not_applicable":
                continue

            denominator += weights[engine]

            if status == "ran":
                numerator += weights[engine] * float(entry.get("confidence") or 0.0)
            else:
                gaps.append(f"{engine}: {entry.get('detail') or status.replace('_', ' ')}")

        exposure = package.get("exposure") or {}

        if exposure.get("status") != "not_applicable":
            denominator += weights["exposure"]

            if exposure.get("status") == "available":
                numerator += weights["exposure"]
            else:
                gaps.append(f"exposure: {exposure.get('detail') or 'unavailable'}")

        return (numerator / denominator if denominator else 0.0), gaps

    def uncertainty_notes(self, package, gaps, exposure_value) -> list:

        notes = []
        engines = package.get("engines") or {}
        behavioral = engines.get("behavioral") or {}
        missing_state = registry_missing_state(package)

        if missing_state:
            notes.append(registry_missing_note(package, missing_state))

        if behavioral.get("status") != "ran":
            notes.append(
                "No behavioral code analysis: code-level changes in this version were not inspected, so the "
                "absence of behavioral findings is not evidence of safety."
            )
        elif behavioral.get("baseline_missing"):
            notes.append(
                "Behavioral analysis had no baseline version: findings cannot be called new, and introduced "
                "behavior cannot be separated from long-standing behavior."
            )

        maintainer = engines.get("maintainer") or {}

        if maintainer.get("status") != "ran":
            notes.append("No maintainer analysis: publisher and release-history changes were not checked.")
        elif package["ecosystem"] == "pypi":
            notes.append(
                "PyPI maintainer signals are limited by registry data availability (no per-release uploader; "
                "Trusted Publisher identity only where PEP 740 attestations exist)."
            )

        if (package.get("exposure") or {}).get("status") == "unavailable":
            notes.append(
                f"Exposure is unknown ({(package.get('exposure') or {}).get('detail') or 'unavailable'}); priority "
                f"uses the conservative exposure value {r2(exposure_value)}."
            )

        for limitation in package.get("limitations") or []:
            if limitation not in notes:
                notes.append(limitation)

        return notes

    def recommended_actions(self, package, priority) -> list:
        """
        Deterministic: unified_actions.json matched against the active
        findings; one entry per action id with every finding it addresses.
        """

        findings = [finding for finding in package.get("findings") or [] if is_active(finding)]
        introduced_files = sorted({
            item["file"]
            for finding in findings
            if finding.get("engine") == "behavioral" and finding.get("introduced") is True
            for item in finding.get("evidence") or []
            if item.get("file")
        })

        files = None

        if introduced_files:
            files = ", ".join(introduced_files[:5]) + (
                f" and {len(introduced_files) - 5} more" if len(introduced_files) > 5 else ""
            )

        values = {
            "package": package["name"],
            "version": package["version"],
            "baseline": package.get("baseline_version"),
            "files": files,
            "target": package.get("typosquat_target"),
        }

        actions = []

        for action in self.actions["actions"]:

            if package["ecosystem"] not in action["ecosystems"]:
                continue

            matched = sorted({
                finding["id"]
                for finding in findings
                for matcher in action["match"]
                if finding.get("engine") == matcher["engine"]
                and any(fnmatch.fnmatchcase(finding["category"], pattern) for pattern in matcher["categories"])
                and (not matcher.get("introduced_only") or finding.get("introduced") is True)
            })

            if not matched:
                continue

            try:
                text = action["template"].format_map(_Strict(values))
                rationale = action["rationale"].format_map(_Strict(values))
            except KeyError:
                # A placeholder has no value for this package.
                continue

            actions.append({
                "id": action["id"],
                "action": text,
                "rationale": rationale,
                "finding_ids": matched,
                "effort": action["effort"],
                "priority": r2(priority),
            })

        return actions

    def assess_package(self, package) -> dict:
        """
        See _assess; the keys are returned in PACKAGE_FIELDS order.
        """

        result = self._assess(package)

        return {key: result[key] for key in PACKAGE_FIELDS}

    def _assess(self, package) -> dict:
        """
        One PackageAssessment dict. package: {ecosystem, name, version,
        node_ids, engines: {engine: {status, signal, confidence,
        detail}}, exposure: {status, signal, scope, is_entry_point,
        detail}, findings: [Finding dicts], maintainer_signals,
        maintainer_signal_names, typosquat_target, baseline_version,
        limitations}.
        """

        ecosystem = package["ecosystem"]
        engines = package.get("engines") or {}
        findings = [finding_dict(finding) for finding in package.get("findings") or []]
        package = {**package, "findings": findings}
        finding_ids = sorted({finding["id"] for finding in findings})
        ran = [engine for engine in SUSPICION_ENGINES if (engines.get(engine) or {}).get("status") == "ran"]
        confidence, gaps = self.confidence(package)
        exposure_value, factor = self.exposure_factor(package)
        exposure = package.get("exposure") or {}

        base = {
            "ecosystem": ecosystem,
            "package": package["name"],
            "version": package["version"],
            "key": f"{ecosystem}::{package['name']}@{package['version']}",
            "node_ids": sorted(package.get("node_ids") or []),
            "engine_signals": self.engine_signals(package),
            "findings_ids": finding_ids,
            "exposure": {
                "status": exposure.get("status", "unavailable"),
                "signal": r2(exposure.get("signal")),
                "scope": exposure.get("scope"),
                "is_entry_point": exposure.get("is_entry_point"),
                "factor": r2(factor),
                "detail": exposure.get("detail"),
            },
            "coverage_gaps": gaps,
        }

        # Only the name check ran and it saw nothing: no code, integrity
        # or registry history was examined, so a low score would be a
        # claim without evidence. A typosquat signal > 0 is evidence and
        # is scored as before.
        name_check_only = (
            bool(ran)
            and not any(engine in ran for engine in EVIDENCE_ENGINES)
            and not float((engines.get("typosquat") or {}).get("signal") or 0.0) > 0
        )

        if not ran or name_check_only:

            if name_check_only:
                lead = (
                    "Only the name check (typosquat) ran and found no look-alike; the package's code, integrity "
                    "and registry history were not examined. It is not_analyzed, which is not the same as low risk."
                )
                summary = "Not analyzed: only the name check ran; no statement about its risk is possible."
            else:
                lead = "No engine analyzed this package. It is not_analyzed, which is not the same as low risk."
                summary = "Not analyzed by any engine; no statement about its risk is possible."

            return {
                **base,
                "status": NOT_ANALYZED,
                "suspicion": None,
                "suspicion_before_corroboration": None,
                "priority": None,
                "level": NOT_ANALYZED,
                "level_before_guard": None,
                "confidence": 0.0,
                "corroborations": [],
                "escalation": None,
                "interpretation": None,
                "recommended_actions": [],
                "uncertainty_notes": [lead] + self.uncertainty_notes(package, gaps, exposure_value),
                "summary": summary,
            }

        before, suspicion, corroborations = self.suspicion(package)
        priority = 100.0 * suspicion * factor
        level_before_guard = level_for(priority, self.weights["level_thresholds"])
        escalation = self.escalation(package)
        level = level_before_guard

        if level == "critical" and not escalation["critical_allowed"]:
            level = "high"

        strong = escalation["strong_engines"]
        interpretation = None

        if suspicion > 0:
            interpretation = (
                "corroborated_suspicious_change" if corroborations or len(strong) >= 2
                else "suspicious_indicator"
            )

        terms = self.suspicion_terms(package)
        contributors = ", ".join(
            f"{engine} {r2(value)}" for engine, value in sorted(terms.items(), key=lambda item: (-item[1], item[0]))
            if value > 0
        ) or "no engine signal"

        return {
            **base,
            "status": "analyzed",
            "suspicion": r2(suspicion),
            "suspicion_before_corroboration": r2(before),
            "priority": r2(priority),
            "level": level,
            "level_before_guard": level_before_guard,
            "confidence": r2(confidence),
            "corroborations": [{**item, "boost": r2(item["boost"])} for item in corroborations],
            "escalation": {**escalation, "applied": level != level_before_guard},
            "interpretation": interpretation,
            "recommended_actions": self.recommended_actions(package, priority),
            "uncertainty_notes": self.uncertainty_notes(package, gaps, exposure_value),
            "summary": (
                f"Suspicion {r2(suspicion)} ({contributors}"
                + (f"; corroborated by {', '.join(item['id'] for item in corroborations)}" if corroborations else "")
                + f"), exposure factor {r2(factor)}, priority {r2(priority)} ({level}"
                + (", capped by the escalation guard" if level != level_before_guard else "")
                + f"), confidence {r2(confidence)}."
            ),
        }

    def engine_signals(self, package) -> dict:

        weights = self.engine_weights(package["ecosystem"])
        signals = {}

        for engine in SUSPICION_ENGINES:

            entry = (package.get("engines") or {}).get(engine) or {"status": "not_run"}
            ran = entry.get("status") == "ran"
            signal = float(entry.get("signal") or 0.0) if ran else None
            confidence = float(entry.get("confidence") or 0.0) if ran else None

            signals[engine] = {
                "status": entry.get("status", "not_run"),
                "signal": r2(signal),
                "confidence": r2(confidence),
                "weight": r2(weights[engine]),
                "contribution": r2(weights[engine] * signal * confidence) if ran else None,
                "detail": entry.get("detail"),
            }

        return signals

    # --------------------------------------------------------
    # PROJECT
    # --------------------------------------------------------

    def project_score(self, priorities) -> float | None:

        if not priorities:
            return None

        project = self.weights["project"]
        ordered = sorted(priorities, reverse=True)
        top = ordered[: project["top_n"]]

        return project["max_weight"] * ordered[0] + project["top_weight"] * (sum(top) / len(top))

    def summarize(self, assessments, findings) -> dict:
        """
        Score, level, distribution, counts and coverage for a set of
        assessments (the whole project or one ecosystem).
        """

        analyzed = [item for item in assessments if item["status"] == "analyzed"]
        score = self.project_score([item["priority"] for item in analyzed])
        level = None if score is None else level_for(score, self.weights["level_thresholds"])

        if level is not None:
            # The project is never rated above its highest package
            # (which already passed the escalation guard).
            highest = max((LEVELS.index(item["level"]) for item in analyzed), default=0)
            level = LEVELS[min(LEVELS.index(level), highest)]

        distribution = {name: 0 for name in LEVELS + (NOT_ANALYZED,)}

        for item in assessments:
            distribution[item["level"]] += 1

        total = len(assessments)
        per_engine = {}

        for engine in SUSPICION_ENGINES:
            counts = {status: 0 for status in ENGINE_STATUSES}

            for item in assessments:
                counts[item["engine_signals"][engine]["status"]] += 1

            applicable = total - counts["not_applicable"]
            counts["percent"] = r2(100.0 * counts["ran"] / applicable) if applicable else None
            per_engine[engine] = counts

        exposure = {status: 0 for status in EXPOSURE_STATUSES}

        for item in assessments:
            exposure[item["exposure"]["status"]] += 1

        by_engine, by_category = {}, {}

        for finding in findings:
            by_engine[finding["engine"]] = by_engine.get(finding["engine"], 0) + 1
            category = f"{finding['engine']}:{finding['category']}"
            by_category[category] = by_category.get(category, 0) + 1

        return {
            "project_score": r2(score),
            "level": level or NOT_ANALYZED,
            "confidence": r2(sum(item["confidence"] for item in analyzed) / len(analyzed)) if analyzed else 0.0,
            "distribution": distribution,
            "counts": {
                "findings": len(findings),
                "by_engine": dict(sorted(by_engine.items())),
                "by_category": dict(sorted(by_category.items())),
            },
            "coverage": {
                "packages_total": total,
                "analyzed": len(analyzed),
                "not_analyzed": total - len(analyzed),
                "engines": per_engine,
                "exposure": exposure,
            },
        }

    def statements(self, summary, assessments, ecosystems, missing=()) -> list:
        """
        missing: keys of the packages whose version the registry does
        not serve (registry_missing_state).
        """

        statements = []
        missing = sorted(set(missing) & {item["key"] for item in assessments})

        if missing:
            shown = ", ".join(key.split("::", 1)[-1] for key in missing[:5])
            more = f" and {len(missing) - 5} more" if len(missing) > 5 else ""
            statements.append(
                f"{len(missing)} package version(s) are not served by the registry ({shown}{more}). Registries often "
                "remove malicious releases; review these first. This is reported, not scored."
            )
        behavioral = summary["coverage"]["engines"]["behavioral"]
        total = summary["coverage"]["packages_total"]

        if total and (behavioral["percent"] is None or behavioral["percent"] < 100):
            statements.append(
                f"Behavioral code analysis covered {behavioral['ran']} of {total} packages "
                f"({behavioral['percent'] or 0}%). The other packages were scored on registry metadata and name "
                "signals only; the absence of findings for them is not evidence that they are safe."
            )

        if summary["coverage"]["not_analyzed"]:
            statements.append(
                f"{summary['coverage']['not_analyzed']} package(s) could not be analyzed (no engine ran, or only the "
                "name check ran and found nothing) and are reported as not_analyzed, not as low risk."
            )

        if "pypi" in ecosystems:
            statements.append("PyPI maintainer signals are limited by registry data availability.")

        unknown_exposure = summary["coverage"]["exposure"]["unavailable"]

        if unknown_exposure:
            statements.append(
                f"Exposure could not be computed for {unknown_exposure} package(s) (no dependency graph for the "
                "input); their priority uses the conservative exposure factor and their confidence is lower."
            )

        return statements

    def headline(self, summary, assessments) -> str:

        analyzed = [item for item in assessments if item["status"] == "analyzed"]

        if not analyzed:
            return "No package could be analyzed; no statement about the project's risk is possible."

        top = analyzed[0]
        elevated = summary["distribution"]["high"] + summary["distribution"]["critical"]

        return (
            f"Project score {summary['project_score']} ({summary['level']}). Highest review priority: "
            f"{top['package']}@{top['version']} (priority {top['priority']}, {top['level']}). "
            f"{elevated} package(s) are rated high or critical."
        )

    def assess_project(self, packages, findings=(), legacy=None) -> dict:
        """
        {"packages": [PackageAssessment] (sorted by priority desc, then
        ecosystem, name, version; not_analyzed last), "unified": project
        assessment}.
        """

        findings = [finding_dict(finding) for finding in findings]
        assessments = sorted(
            (self.assess_package(package) for package in packages),
            key=lambda item: (
                item["status"] != "analyzed", -(item["priority"] or 0.0), item["ecosystem"], item["package"],
                item["version"],
            ),
        )
        ecosystems = sorted({item["ecosystem"] for item in assessments})
        missing = {
            f"{package['ecosystem']}::{package['name']}@{package['version']}"
            for package in packages
            if registry_missing_state({"findings": [finding_dict(item) for item in package.get("findings") or []]})
        }
        summary = self.summarize(assessments, findings)
        statements = self.statements(summary, assessments, ecosystems, missing)

        per_ecosystem = {}

        for ecosystem in ecosystems:
            subset = [item for item in assessments if item["ecosystem"] == ecosystem]
            sub = self.summarize(subset, [finding for finding in findings if finding["ecosystem"] == ecosystem])
            sub["statements"] = self.statements(sub, subset, [ecosystem], missing)
            per_ecosystem[ecosystem] = sub

        overrides = self.weights["ecosystem_overrides"]

        return {
            "packages": assessments,
            "unified": {
                **summary,
                "statement": self.headline(summary, assessments),
                "statements": statements,
                "disclaimer": DISCLAIMER,
                "interpretation": dict(INTERPRETATION),
                "ecosystems": per_ecosystem,
                "methodology": self.methodology(),
                "overrides_used": {
                    ecosystem: overrides[ecosystem]["reason"] for ecosystem in ecosystems if ecosystem in overrides
                },
                "legacy": legacy if legacy is not None else {"v1": {}, "v2": {}},
            },
        }

    def methodology(self) -> dict:

        weights = self.weights

        return {
            "model": MODEL_ID,
            "config_version": weights["config_version"],
            "actions_version": self.actions["config_version"],
            "suspicion": "1 - prod(1 - w_e * s_e * c_e) over behavioral (introduced / no-baseline findings), "
                         "integrity, maintainer and typosquat; then 1 - (1 - suspicion) * (1 - min(sum of "
                         "corroboration boosts, max_total_boost))",
            "priority": f"100 * suspicion * ({weights['priority']['base']} + {weights['priority']['exposure_weight']} "
                        "* exposure_signal); unknown exposure uses "
                        f"{weights['priority']['unknown_exposure']}, investigation mode 1.0",
            "level": "priority thresholds LOW < {medium}, MEDIUM < {high}, HIGH < {critical}, CRITICAL >= {critical} "
                     "(as RiskAggregator), then the escalation guard".format(**weights["level_thresholds"]),
            "escalation_guard": (
                f"critical requires {weights['escalation_guard']['independent_engines']} independent engines with a "
                f"signal >= {weights['escalation_guard']['engine_signal_threshold']} or a behavioral combination "
                f"pattern with confidence >= {weights['escalation_guard']['combination_confidence']}; otherwise "
                "capped at high"
            ),
            "confidence": "coverage-weighted mean of the confidences of the engines that ran; engines that did not "
                          "run (and missing exposure) lower it",
            "project_score": f"{weights['project']['max_weight']} * max priority + {weights['project']['top_weight']} "
                             f"* mean of the top {weights['project']['top_n']} priorities; the project level never "
                             "exceeds its highest package level",
            "engine_weights": dict(weights["engine_weights"]),
            "confidence_weights": dict(weights["confidence_weights"]),
            "corroboration_rules": [
                {"id": rule["id"], "description": rule["description"], "boost": rule["boost"],
                 "ecosystems": list(rule["ecosystems"])}
                for rule in weights["corroboration"]["rules"]
            ],
            "weights_origin": "expert-set, not learned; there is no labelled ground truth to calibrate against",
            "disclaimer": DISCLAIMER,
        }


class _Strict(dict):
    """
    format_map mapping that raises KeyError for missing or None values.
    """

    def __missing__(self, key):
        raise KeyError(key)

    def __getitem__(self, key):

        value = dict.__getitem__(self, key)

        if value is None or value == "":
            raise KeyError(key)

        return value
