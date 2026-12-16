"""
The optional "maintainer" orchestrator stage (Phase 4, Engine 2).

It runs after package_metadata and before package_acquisition, on every
unique (name, version) of every ecosystem whose metadata was requested
(it needs no downloads beyond the registry metadata, so it is cheap).
Packages rated medium or above are passed to deep-scan selection
(selection tier "maintainer_flagged").

The result gets engines.maintainer.coverage (counts by status, level and
signal status, and one summary per package) and the maintainer findings
in the top-level findings list. Nothing is added to the v1 response.
"""

import logging
import time

from backend.services.acquisition_stage import package_entries
from backend.services.log_utils import log_exception_without_message

from ml_engines.maintainer.maintainer_engine import MaintainerRequest
from ml_engines.maintainer.signals import SIGNAL_IDS
from ml_engines.package_acquisition.models import Unavailable
from ml_engines.package_acquisition.selection import UNFETCHABLE_VERSIONS


logger = logging.getLogger("supplyguard.orchestrator")

FLAGGED_LEVELS = ("medium", "high", "critical")


class MaintainerUnavailable(Exception):

    def __init__(self, detail):

        super().__init__(detail)
        self.detail = detail


def count_by(values) -> dict:

    counts = {}

    for value in values:
        counts[value] = counts.get(value, 0) + 1

    return dict(sorted(counts.items()))


def run_maintainer(ctx):
    """
    Stage callable. Raises MaintainerUnavailable if no engine can be
    built.
    """

    factory = ctx.services.maintainer_factory

    if factory is None:
        raise MaintainerUnavailable("Maintainer analysis is not configured.")

    try:
        engine = factory(ctx.settings)
    except Exception as exc:
        log_exception_without_message(logger, "Maintainer engine could not start", exc)
        raise MaintainerUnavailable("Maintainer analysis is unavailable.") from None

    metadata = ctx.outputs["package_metadata"]
    requests = []
    unversioned = 0
    not_requested = 0

    for ecosystem, parsed in ctx.outputs["parse"].items():

        histories = metadata["histories"].get(ecosystem, {})
        downloads = metadata["downloads"].get(ecosystem, {})

        for name, version in dict.fromkeys(package_entries(parsed["package_metadata"])):

            if version in UNFETCHABLE_VERSIONS:
                unversioned += 1
                continue

            if name not in histories:
                # Beyond the metadata name cap.
                not_requested += 1
                continue

            requests.append(MaintainerRequest(
                ecosystem=ecosystem,
                name=name,
                version=version,
                history=histories[name],
                downloads=downloads.get(name),
                # Phase 7 investigation mode: history as of a date.
                as_of=getattr(ctx.scan_input, "as_of", None),
            ))

    started = time.monotonic()

    try:
        results = engine.analyze_many(requests)
        engine_stats = dict(engine.stats)
    finally:
        engine.close()

    duration = time.monotonic() - started
    ordered = [results[request.key] for request in requests if request.key in results]
    findings = [finding for result in ordered for finding in result.findings]
    flagged = {}

    for result in ordered:
        if result.status == "analyzed" and result.level in FLAGGED_LEVELS:
            flagged.setdefault(result.ecosystem, set()).add((result.name, result.version))

    signal_counts = {
        signal_id: count_by(
            next(item["status"] for item in result.signals if item["id"] == signal_id)
            for result in ordered if result.signals
        )
        for signal_id in SIGNAL_IDS
    }

    metadata_reasons = count_by(
        request.history.reason for request in requests if isinstance(request.history, Unavailable)
    )
    analyzed = [result for result in ordered if result.status == "analyzed"]

    coverage = {
        "offline": metadata["offline"],
        "packages_total": len(requests) + unversioned + not_requested,
        "requested": len(requests),
        "analyzed": len(analyzed),
        "metadata_unavailable": sum(result.status == "metadata_unavailable" for result in ordered),
        "metadata_unavailable_by_reason": metadata_reasons,
        "installed_not_in_registry": sum(result.status == "installed_not_in_registry" for result in ordered),
        "unversioned": unversioned,
        "not_requested": not_requested,
        "cached": engine_stats.get("cache_hits", 0),
        "errors": engine_stats.get("errors", 0),
        "duration_seconds": round(duration, 3),
        "levels": count_by(result.level for result in analyzed),
        "average_confidence": (
            round(sum(result.confidence for result in analyzed) / len(analyzed), 4) if analyzed else None
        ),
        "signals": signal_counts,
        "flagged_for_deep_scan": sum(len(items) for items in flagged.values()),
        "findings": len(findings),
        "packages": [result.to_dict(include_findings=False) for result in ordered],
    }

    ctx.coverage["maintainer_summary"] = coverage
    ctx.report(
        f"{len(analyzed)}/{len(requests)} packages analyzed, {coverage['flagged_for_deep_scan']} flagged"
        + (" (offline)" if metadata["offline"] else "")
    )

    logger.info(
        "Maintainer analysis: %d packages, %d findings in %.2fs",
        len(requests),
        len(findings),
        duration,
    )

    return {"results": results, "findings": findings, "flagged": flagged, "coverage": coverage}
