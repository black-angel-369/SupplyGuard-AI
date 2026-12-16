"""
The optional "behavioral" orchestrator stage (Phase 3, Engine 1).

It runs after package_acquisition and analyzes every deep-scan target
whose sources were fetched: the installed version is compared with its
baseline (ml_engines/behavioral/behavioral_engine.py). Packages run in
a process pool with a per-package timeout; a package that times out or
crashes is reported with that status and the scan continues.

The result gets engines.behavioral.coverage (honest counts: targets,
analyzed, baseline_unavailable, source_unavailable, timed_out, errors,
cached, timings, and one summary per package) and the behavioral
findings in the top-level findings list. Nothing is added to the v1
response.
"""

import logging
import time

from backend.services.log_utils import log_exception_without_message


logger = logging.getLogger("supplyguard.orchestrator")

BEHAVIORAL_BUDGET_SECONDS = 400.0

PER_PACKAGE_TIMEOUT_SECONDS = 180.0


class BehavioralUnavailable(Exception):

    def __init__(self, detail):

        super().__init__(detail)
        self.detail = detail


def count_by(values) -> dict:

    counts = {}

    for value in values:
        counts[value] = counts.get(value, 0) + 1

    return dict(sorted(counts.items()))


def run_behavioral(ctx):
    """
    Stage callable. Raises BehavioralUnavailable (turned into
    StageUnavailable by the orchestrator) if no engine can be built.
    """

    factory = ctx.services.behavioral_factory

    if factory is None:
        raise BehavioralUnavailable("Behavioral analysis is not configured.")

    try:
        engine = factory(ctx.settings)
    except Exception as exc:
        log_exception_without_message(logger, "Behavioral engine could not start", exc)
        raise BehavioralUnavailable("Behavioral analysis is unavailable.") from None

    pairs = list(ctx.outputs["package_acquisition"]["sources"].values())
    started = time.monotonic()

    # Phase 7: never run past the scan's soft time budget.
    remaining = ctx.remaining_budget() if hasattr(ctx, "remaining_budget") else None
    budget = BEHAVIORAL_BUDGET_SECONDS if remaining is None else min(BEHAVIORAL_BUDGET_SECONDS, remaining)

    try:
        results = engine.analyze_many(
            pairs,
            budget_seconds=budget,
            cancel_event=ctx.cancel_event,
        )
        engine_stats = dict(engine.stats)
    finally:
        engine.close()

    duration = time.monotonic() - started
    ordered = [results[pair.key] for pair in pairs if pair.key in results]
    statuses = count_by(result.status for result in ordered)
    analyzed = [result for result in ordered if result.status in ("analyzed", "baseline_unavailable")]
    findings = [finding for result in ordered for finding in result.findings]

    coverage = {
        "targets": len(pairs),
        "analyzed": statuses.get("analyzed", 0),
        "baseline_unavailable": statuses.get("baseline_unavailable", 0),
        "source_unavailable": statuses.get("source_unavailable", 0),
        "timed_out": statuses.get("timeout", 0),
        "errors": statuses.get("error", 0),
        "cached": engine_stats.get("cache_hits", 0),
        "budget_seconds": BEHAVIORAL_BUDGET_SECONDS,
        "per_package_timeout_seconds": PER_PACKAGE_TIMEOUT_SECONDS,
        "duration_seconds": round(duration, 2),
        "average_package_seconds": (
            round(sum(result.duration_seconds for result in analyzed) / len(analyzed), 3) if analyzed else None
        ),
        "findings": len(findings),
        "findings_by_severity": count_by(finding.severity.value for finding in findings),
        "introduced_findings": sum(finding.introduced is True for finding in findings),
        "packages": [result.to_dict(include_findings=False) for result in ordered],
    }

    cut_short = sum(
        result.status == "timeout" and any("budget_exceeded" in item for item in result.limitations)
        for result in ordered
    )

    if cut_short and budget < BEHAVIORAL_BUDGET_SECONDS:
        ctx.partial_reasons.append(
            f"behavioral: {cut_short} of {len(pairs)} targets not analyzed because the scan time budget was reached"
        )

    ctx.coverage["behavioral_summary"] = coverage
    ctx.report(
        f"{coverage['analyzed'] + coverage['baseline_unavailable']}/{len(pairs)} packages analyzed, "
        f"{len(findings)} findings"
        + (f", {coverage['timed_out']} timed out" if coverage["timed_out"] else "")
    )

    logger.info(
        "Behavioral analysis: %d packages, %d findings in %.2fs",
        len(pairs),
        len(findings),
        duration,
    )

    return {"results": results, "findings": findings, "coverage": coverage}
