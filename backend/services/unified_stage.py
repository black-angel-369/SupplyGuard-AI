"""
The "unified" orchestrator stage (Phase 7, Unified Risk Engine).

It runs after every engine stage and turns their outputs into one
input dict per package version (keyed by ecosystem, normalized name and
version) for ml_engines/risk_aggregation/unified_risk.py:

    behavioral   behavioral.results[eco::name@version]: analyzed /
                 baseline_unavailable count as "ran" (package_signal is
                 already a noisy-OR over introduced / no-baseline
                 findings); packages that were not deep-scan targets are
                 "not_run"
    integrity    deep-scan targets only: a verified download is a "ran"
                 with signal 0, an integrity Finding gives its strength
    maintainer   maintainer.results: "analyzed" -> signal maintainer_risk/100
    typosquat    package signals of the ecosystem, matched by name
    exposure     the exposure overview of the package's graph nodes
                 (the most exposed instance); "not_applicable" in
                 investigation mode

An engine that was unavailable, failed or skipped is recorded with that
status (a coverage gap), never as a clean result. Legacy V1 / V2 scores
(RiskAggregator.analyze / compare_scoring_models, from the aggregate
stage) are passed through unchanged.
"""

import functools
import json
import logging
import time
from pathlib import Path

from ml_engines.common.ecosystem import normalize_name
from ml_engines.risk_aggregation.unified_risk import MODEL_ID, UnifiedConfigError, UnifiedRiskModel


logger = logging.getLogger("supplyguard.orchestrator")

TOOL_VERSION = "3.0.0"

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent

BUDGET_DETAIL = "skipped: scan time budget reached"


class UnifiedUnavailable(Exception):

    def __init__(self, detail):

        super().__init__(detail)
        self.detail = detail


def canonical(ecosystem, name):

    try:
        return normalize_name(ecosystem, name)
    except ValueError:
        return name


@functools.lru_cache(maxsize=1)
def typosquat_model_revision():
    """
    The pinned sentence-transformer revision of the typosquat reference
    data (read from reference_names.json, so this module never loads
    the model).
    """

    try:
        with open(PROJECT_ROOT / "ml_engines" / "typosquat" / "reference_names.json", encoding="utf-8") as handle:
            data = json.load(handle)
        return f"{data.get('model_name')}@{data.get('model_revision')}"
    except (OSError, ValueError):
        return None


def engine_versions(model) -> dict:

    from ml_engines.behavioral.behavioral_engine import ANALYZER_VERSION as BEHAVIORAL_VERSION
    from ml_engines.maintainer.maintainer_engine import ANALYZER_VERSION as MAINTAINER_VERSION

    return {
        "behavioral": BEHAVIORAL_VERSION,
        "maintainer": MAINTAINER_VERSION,
        "typosquat": typosquat_model_revision(),
        "unified": f"{MODEL_ID}/{model.config_version}" if model is not None else MODEL_ID,
    }


# ============================================================
# PACKAGE UNIVERSE
# ============================================================

def package_universe(ctx) -> dict:
    """
    {(ecosystem, canonical name, version): {ecosystem, name, version,
    node_ids}} for every package of the scan (investigation mode: the
    requested packages, without node ids).
    """

    packages = {}
    investigation = getattr(ctx.scan_input, "mode", "scan") == "investigate"

    for ecosystem, parsed in ctx.outputs["parse"].items():

        for node_id, entry in sorted(parsed.get("package_metadata", {}).items()):

            name = entry.get("name")

            if not isinstance(name, str) or not name:
                continue

            version = entry.get("version") if isinstance(entry.get("version"), str) and entry.get("version") else "unknown"
            key = (ecosystem, canonical(ecosystem, name), version)
            item = packages.setdefault(key, {"ecosystem": ecosystem, "name": name, "version": version, "node_ids": []})

            if not investigation:
                item["node_ids"].append(f"{ecosystem}::{node_id}")

    return packages


def all_findings(ctx) -> list:
    """
    Every Finding dict of the scan, deduplicated by id, in a stable
    order (engine stages first, then typosquat per ecosystem).
    """

    findings, seen = [], set()
    sources = [
        finding
        for stage in ("package_acquisition", "maintainer", "behavioral")
        for finding in (ctx.outputs.get(stage) or {}).get("findings", [])
    ] + [
        finding
        for output in (ctx.outputs.get("typosquat") or {}).values()
        for finding in output.get("findings", [])
    ]

    for finding in sources:

        data = finding.to_dict() if hasattr(finding, "to_dict") else finding

        if data["id"] not in seen:
            seen.add(data["id"])
            findings.append(data)

    return findings


def stage_gap(ctx, stage, default):

    status = ctx.statuses.get(stage)

    if status in ("unavailable", "failed"):
        return ("error" if status == "failed" else "unavailable"), (
            ctx.coverage.get(f"{stage}_detail") or f"the {stage} stage was {status}"
        )

    if status == "skipped":
        return "not_run", ctx.coverage.get(f"{stage}_detail") or f"the {stage} stage was skipped"

    return "not_run", default


# ============================================================
# ENGINE OBSERVATIONS
# ============================================================

def typosquat_observations(ctx) -> dict:
    """
    {(ecosystem, canonical name): (entry, top_target)}.
    """

    observations = {}

    for ecosystem, output in (ctx.outputs.get("typosquat") or {}).items():
        for signal in output.get("signals", []):
            observations[(ecosystem, canonical(ecosystem, signal["package"]))] = (
                {
                    "status": "ran",
                    "signal": signal["signal"],
                    "confidence": signal["confidence"],
                    "detail": None if signal["status"] != "contextually_dismissed" else
                    "detection dismissed by popularity / age context",
                },
                signal.get("top_target"),
            )

    return observations


def typosquat_entry(ctx, observations, ecosystem, name):

    found = observations.get((ecosystem, canonical(ecosystem, name)))

    if found is not None:
        return found

    status = (ctx.coverage.get("typosquat") or {}).get(ecosystem)

    if status == "completed":
        return {"status": "not_run", "detail": "name was not checked"}, None

    if status in ("unavailable", "failed"):
        return {"status": "unavailable" if status == "unavailable" else "error",
                "detail": ctx.coverage.get("typosquat_detail") or f"typosquat {status}"}, None

    status, detail = stage_gap(ctx, "typosquat", "typosquat detection did not run")

    return {"status": status, "detail": detail}, None


def index_by_package(results) -> dict:

    indexed = {}

    for result in (results or {}).values():
        indexed[(result.ecosystem, canonical(result.ecosystem, result.name), result.version)] = result

    return indexed


def maintainer_entry(ctx, results, key):

    result = results.get(key)

    if result is None:
        status, detail = stage_gap(ctx, "maintainer", "no registry metadata was requested for this package")
        return {"status": status, "detail": detail}, result

    if result.status == "analyzed":
        return {
            "status": "ran",
            "signal": min(max(result.maintainer_risk / 100.0, 0.0), 1.0),
            "confidence": result.confidence,
            "detail": None,
        }, result

    return {"status": "unavailable", "detail": result.status.replace("_", " ")}, result


def behavioral_entry(ctx, results, key):

    result = results.get(key)

    if result is None:
        if "behavioral" in ctx.coverage.get("budget_skipped", ()):
            return {"status": "not_run", "detail": BUDGET_DETAIL}, None

        if ctx.statuses.get("behavioral") == "completed" or ctx.statuses.get("package_acquisition") == "completed":
            return {"status": "not_run", "detail": "not selected for deep scan"}, None

        status, detail = stage_gap(ctx, "behavioral", "behavioral analysis did not run")
        return {"status": status, "detail": detail}, None

    if result.status in ("analyzed", "baseline_unavailable"):
        return {
            "status": "ran",
            "signal": result.package_signal,
            "confidence": result.confidence,
            "detail": "no baseline version" if result.status == "baseline_unavailable" else None,
            "baseline_missing": result.status == "baseline_unavailable",
        }, result

    if result.status == "timeout" and any("budget_exceeded" in item for item in result.limitations):
        return {"status": "not_run", "detail": BUDGET_DETAIL}, result

    return {
        "status": "error" if result.status in ("error", "timeout") else "unavailable",
        "detail": result.status.replace("_", " "),
    }, result


def integrity_entry(ctx, sources, findings, key):

    integrity = [finding for finding in findings if finding["engine"] == "integrity"]

    if integrity:
        return {
            "status": "ran",
            "signal": max(finding["signal_strength"] for finding in integrity),
            "confidence": max(finding["confidence"] for finding in integrity),
            "detail": None,
        }

    pair = sources.get(key)

    if pair is None:
        if ctx.statuses.get("package_acquisition") == "completed":
            return {"status": "not_run", "detail": "not selected for deep scan (integrity is verified on download)"}

        status, detail = stage_gap(ctx, "package_acquisition", "package sources were not acquired")
        return {"status": status, "detail": detail}

    if pair.installed.status == "ok":
        # Every downloaded artifact was verified against the lockfile /
        # registry digest; a match is a definite "no signal".
        return {"status": "ran", "signal": 0.0, "confidence": 1.0, "detail": None}

    return {"status": "unavailable", "detail": f"source {pair.installed.status.replace('_', ' ')}"}


def exposure_entry(ctx, ecosystem, node_ids):

    if getattr(ctx.scan_input, "mode", "scan") == "investigate":
        return {"status": "not_applicable", "detail": "investigation mode has no dependency graph"}

    exposure = (ctx.outputs.get("exposure") or {}).get("ecosystems", {}).get(ecosystem)

    if exposure is None:
        status, detail = stage_gap(ctx, "exposure", "exposure analysis did not run")
        return {"status": "unavailable", "detail": detail}

    if exposure["status"] != "completed":
        return {"status": "unavailable", "detail": exposure.get("detail") or "unavailable"}

    overview = exposure.get("overview") or {}
    candidates = [
        overview[node_id.split("::", 1)[1]] for node_id in node_ids if node_id.split("::", 1)[1] in overview
    ]

    if not candidates:
        return {"status": "unavailable", "detail": "package is not a node of the dependency graph"}

    best = max(candidates, key=lambda item: item["exposure_signal"])

    return {
        "status": "available",
        "signal": best["exposure_signal"],
        "scope": best.get("exposure_scope"),
        "is_entry_point": best.get("is_entry_point"),
        "detail": None,
    }


# ============================================================
# STAGE
# ============================================================

def build_package_inputs(ctx, findings) -> list:

    universe = package_universe(ctx)
    behavioral = index_by_package((ctx.outputs.get("behavioral") or {}).get("results"))
    maintainer = index_by_package((ctx.outputs.get("maintainer") or {}).get("results"))
    sources = index_by_package((ctx.outputs.get("package_acquisition") or {}).get("sources"))
    typosquat = typosquat_observations(ctx)

    by_package, by_name = {}, {}

    for finding in findings:
        name = canonical(finding["ecosystem"], finding["package"])

        if finding["version"] == "unknown":
            by_name.setdefault((finding["ecosystem"], name), []).append(finding)
        else:
            by_package.setdefault((finding["ecosystem"], name, finding["version"]), []).append(finding)

    packages = []

    for key in sorted(universe):

        item = universe[key]
        ecosystem, name, version = key
        package_findings = by_package.get(key, []) + by_name.get((ecosystem, name), [])

        typosquat_info, target = typosquat_entry(ctx, typosquat, ecosystem, item["name"])
        maintainer_info, maintainer_result = maintainer_entry(ctx, maintainer, key)
        behavioral_info, behavioral_result = behavioral_entry(ctx, behavioral, key)

        signals = maintainer_result.signals if maintainer_result is not None else []
        baseline = next(
            (result.baseline_version for result in (behavioral_result, maintainer_result)
             if result is not None and result.baseline_version),
            None,
        )

        if baseline is None and key in sources and sources[key].selection is not None:
            baseline = sources[key].selection.baseline_version

        packages.append({
            **item,
            "engines": {
                "behavioral": behavioral_info,
                "integrity": integrity_entry(ctx, sources, package_findings, key),
                "maintainer": maintainer_info,
                "typosquat": typosquat_info,
            },
            "exposure": exposure_entry(ctx, ecosystem, item["node_ids"]),
            "findings": package_findings,
            "maintainer_signals": {signal["id"]: signal["status"] for signal in signals},
            "maintainer_signal_names": {signal["id"]: signal["name"] for signal in signals},
            "typosquat_target": target,
            "baseline_version": baseline,
        })

    return packages


def legacy_scores(ctx) -> dict:
    """
    The V1 (RiskAggregator.analyze) and V2 (compare_scoring_models)
    outputs per ecosystem, exactly as the aggregate stage produced them.
    """

    aggregate = ctx.outputs.get("aggregate") or {}

    return {
        "v1": {ecosystem: output["risk_summary"] for ecosystem, output in aggregate.items()},
        "v2": {ecosystem: output["scoring_v2"] for ecosystem, output in aggregate.items()},
    }


def run_unified(ctx, model_factory=UnifiedRiskModel):
    """
    Stage callable. Raises UnifiedUnavailable when the configuration is
    invalid (the health check reports the same message).
    """

    started = time.monotonic()

    try:
        model = model_factory()
    except UnifiedConfigError as exc:
        raise UnifiedUnavailable(f"Unified risk configuration is invalid: {exc}") from None

    findings = all_findings(ctx)
    packages = build_package_inputs(ctx, findings)
    assessed = model.assess_project(packages, findings, legacy=legacy_scores(ctx))
    unified = assessed["unified"]

    ctx.report(
        f"{unified['coverage']['analyzed']}/{unified['coverage']['packages_total']} packages assessed, "
        f"project {unified['level']}"
    )
    logger.info(
        "Unified risk: %d packages, %d findings in %.2fs",
        len(packages),
        len(findings),
        time.monotonic() - started,
    )

    return {
        "packages": assessed["packages"],
        "unified": unified,
        "findings": findings,
        "engine_versions": engine_versions(model),
        "model_revision": typosquat_model_revision(),
    }
