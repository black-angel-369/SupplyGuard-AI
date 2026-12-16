"""
The optional package acquisition stages (Phase 2, split in Phase 4).

    package_metadata      registry metadata for all unique package names
                          (capped at MAX_METADATA_NAMES), PyPI per-version
                          detail for the installed and baseline versions,
                          and weekly downloads for every name
    (maintainer)          Phase 4 engine, runs on that metadata
    package_acquisition   deep-scan target selection (typosquat- and
                          maintainer-flagged packages first) and installed
                          + baseline sources of the targets

Both stages share one wall-clock budget (ACQUISITION_BUDGET_SECONDS,
counted from the start of package_metadata). Each creates its own
AcquisitionService and closes it when it ends; the sources stage reuses
the histories of the metadata stage (prime_histories), and its coverage
adds up the request statistics of both. The result gets the same
engines.package_acquisition.coverage as in Phase 2, plus any integrity
findings. Nothing is added to the v1 response.
"""

import logging
import time

from backend.services.log_utils import log_exception_without_message

from ml_engines.package_acquisition.acquisition_service import SourceRequest
from ml_engines.package_acquisition.adapters.base import LockEvidence
from ml_engines.package_acquisition.models import PackageHistory, Unavailable
from ml_engines.package_acquisition.selection import (
    DeepScanSelection,
    DeepScanTarget,
    select_deep_scan_targets,
)
from ml_engines.package_acquisition.version_selector import select_baseline


logger = logging.getLogger("supplyguard.orchestrator")

ACQUISITION_BUDGET_SECONDS = 40.0

MAX_METADATA_NAMES = 500

# Downloads cover every name (Phase 4 uses them as context); they must
# not eat the budget of the source downloads.
DOWNLOADS_BUDGET_SECONDS = 15.0

# Phase 10: package_metadata stops after this many seconds, so at least
# ACQUISITION_BUDGET_SECONDS - METADATA_BUDGET_SECONDS remain for the
# deep-scan sources. Measured on a 928-package lockfile, metadata for
# 500 names used the whole 40 s and no source was fetched, so behavioral
# analysis covered 0 packages (docs/upgrade/PERFORMANCE.md).
METADATA_BUDGET_SECONDS = 25.0


class AcquisitionUnavailable(Exception):

    def __init__(self, detail):

        super().__init__(detail)
        self.detail = detail


def lock_evidence(ecosystem: str, metadata: dict) -> LockEvidence:

    if ecosystem == "npm":
        resolved = metadata.get("resolved")
        integrity = metadata.get("integrity")

        return LockEvidence(
            resolved_url=resolved if isinstance(resolved, str) else None,
            integrity=integrity if isinstance(integrity, str) else None,
        )

    return LockEvidence(hashes=tuple(metadata.get("hashes") or ()))


def split_limit(limit: int, ecosystems: list) -> dict:
    """
    The per-scan deep-scan limit shared out between ecosystems (npm
    gets any remainder).
    """

    if not ecosystems:
        return {}

    share, extra = divmod(limit, len(ecosystems))

    return {
        ecosystem: share + (extra if index == 0 else 0)
        for index, ecosystem in enumerate(ecosystems)
    }


def count_reasons(values) -> dict:

    counts = {}

    for value in values:
        counts[value] = counts.get(value, 0) + 1

    return dict(sorted(counts.items()))


def build_service(ctx):

    factory = ctx.services.acquisition_factory

    if factory is None:
        raise AcquisitionUnavailable("Package acquisition is not configured.")

    try:
        return factory(ctx.settings)
    except Exception as exc:
        log_exception_without_message(logger, "Package acquisition could not start", exc)
        raise AcquisitionUnavailable("Package acquisition is unavailable.") from None


def package_entries(metadata: dict) -> list:
    """
    [(name, version)] of a parse stage's package_metadata.
    """

    return [
        (entry["name"], entry.get("version") if isinstance(entry.get("version"), str) else "")
        for entry in metadata.values()
        if isinstance(entry.get("name"), str)
    ]


def add_stats(first: dict, second: dict) -> dict:
    """
    Sum of two AcquisitionService.stats() dicts.
    """

    total = {}

    for key in sorted(set(first) | set(second)):

        left, right = first.get(key, 0), second.get(key, 0)

        if isinstance(left, dict) or isinstance(right, dict):
            left, right = left or {}, right or {}
            total[key] = {name: left.get(name, 0) + right.get(name, 0) for name in sorted(set(left) | set(right))}
        else:
            total[key] = left + right

    return total


def run_package_metadata(ctx):
    """
    Stage callable: histories, PyPI focus enrichment and downloads for
    every unique name. Raises AcquisitionUnavailable.
    """

    service = build_service(ctx)
    started = time.monotonic()
    deadline = started + ACQUISITION_BUDGET_SECONDS
    metadata_deadline = started + METADATA_BUDGET_SECONDS

    def remaining():
        return max(metadata_deadline - time.monotonic(), 0.0)

    histories, downloads, enriched = {}, {}, {}
    names_total = names_capped = 0

    try:
        for ecosystem in ctx.outputs["parse"]:

            metadata = ctx.outputs["parse"][ecosystem]["package_metadata"]
            names = list(dict.fromkeys(name for name, _ in package_entries(metadata)))
            names_total += len(names)
            names_capped += max(len(names) - MAX_METADATA_NAMES, 0)

            histories[ecosystem] = service.acquire_metadata(
                names[:MAX_METADATA_NAMES],
                ecosystem,
                budget_seconds=remaining(),
                cancel_event=ctx.cancel_event,
            )

            if ecosystem == "pypi":
                # Per-version detail (requires_dist, project URLs,
                # self-declared names, PEP 740 publishers) for the
                # installed and baseline version of every package.
                focus = {}

                for name, version in package_entries(metadata):

                    history = histories[ecosystem].get(name)

                    if not isinstance(history, PackageHistory) or version not in history.versions:
                        continue

                    baseline = select_baseline(history, version).baseline_version
                    focus.setdefault(name, []).extend(item for item in (version, baseline) if item)

                enriched[ecosystem] = service.enrich_versions(
                    ecosystem, focus, budget_seconds=remaining(), cancel_event=ctx.cancel_event,
                )

            downloads[ecosystem] = service.acquire_downloads(
                [name for name, history in histories[ecosystem].items() if isinstance(history, PackageHistory)],
                ecosystem,
                budget_seconds=min(remaining(), DOWNLOADS_BUDGET_SECONDS),
                cancel_event=ctx.cancel_event,
            )

        stats = service.stats()
        offline = service.offline

    finally:
        service.close()

    all_histories = [history for by_name in histories.values() for history in by_name.values()]
    available = sum(isinstance(history, PackageHistory) for history in all_histories)

    ctx.report(f"metadata {available}/{len(all_histories)}" + (" (offline)" if offline else ""))

    return {
        "histories": histories,
        "downloads": downloads,
        "enriched": enriched,
        "names_total": names_total,
        "names_capped": names_capped,
        "started": started,
        "deadline": deadline,
        "stats": stats,
        "offline": offline,
    }


def run_package_acquisition(ctx):
    """
    Stage callable: deep-scan selection and sources. Raises
    AcquisitionUnavailable (turned into StageUnavailable by the
    orchestrator) if the metadata stage did not complete or no service
    can be built.
    """

    prepared = ctx.outputs.get("package_metadata")

    if prepared is None:
        raise AcquisitionUnavailable(
            ctx.coverage.get("package_metadata_detail") or "Package acquisition is unavailable."
        )

    service = build_service(ctx)
    started, deadline = prepared["started"], prepared["deadline"]

    def remaining():
        return max(deadline - time.monotonic(), 0.0)

    histories, downloads = prepared["histories"], prepared["downloads"]
    flagged = ctx.outputs.get("maintainer", {}).get("flagged", {})
    selections = {}
    requests = []

    try:
        ecosystems = list(ctx.outputs["parse"])
        limits = split_limit(ctx.settings.deep_scan_limit, ecosystems)

        for ecosystem in ecosystems:

            service.prime_histories(ecosystem, histories.get(ecosystem, {}))
            metadata = ctx.outputs["parse"][ecosystem]["package_metadata"]
            baselines = ctx.outputs["parse"][ecosystem].get("investigation")

            if baselines is not None:
                # Phase 7 investigation mode: every named package is a
                # target; an explicit baseline_version wins.
                selection = DeepScanSelection(
                    targets=[
                        DeepScanTarget(node_id, entry["name"], entry["version"], "investigation")
                        for node_id, entry in metadata.items()
                    ],
                    candidates=len(metadata),
                    limit=len(metadata),
                )
                selections[ecosystem] = selection
                requests.extend(
                    SourceRequest(
                        ecosystem,
                        target.name,
                        target.version,
                        None,
                        baseline_policy="explicit" if baselines.get(target.node_id) else "previous_published",
                        explicit_baseline=baselines.get(target.node_id),
                    )
                    for target in selection.targets
                )
                continue

            blast = ctx.outputs["blast"][ecosystem]
            # Phase 5: the v2 results (extended pathways, after context)
            # pick deep-scan targets; the v1 view still feeds risk
            # aggregation and legacy_scan.
            typosquat = ctx.outputs.get("typosquat", {}).get(ecosystem, {})
            suspicious = [
                result for result in typosquat.get("full_results", typosquat.get("suspicious", []))
                if result.get("suspicious")
            ]

            selection = select_deep_scan_targets(
                metadata,
                blast["blast_results"],
                blast["impact_results"],
                suspicious,
                limits[ecosystem],
                maintainer_flagged=flagged.get(ecosystem, ()),
            )
            selections[ecosystem] = selection

            requests.extend(
                SourceRequest(
                    ecosystem,
                    target.name,
                    target.version,
                    lock_evidence(ecosystem, metadata[target.node_id]),
                )
                for target in selection.targets
            )

        sources = service.acquire_sources(
            requests,
            budget_seconds=remaining(),
            cancel_event=ctx.cancel_event,
        )

        stats = add_stats(prepared["stats"], service.stats())
        offline = prepared["offline"]

    finally:
        service.close()

    duration = time.monotonic() - started
    names_total, names_capped = prepared["names_total"], prepared["names_capped"]
    findings = [finding for pair in sources.values() for finding in pair.findings]

    all_histories = [history for by_name in histories.values() for history in by_name.values()]
    pairs = list(sources.values())
    artifacts = [
        artifact
        for pair in pairs
        for side in (pair.installed, pair.baseline)
        for artifact in side.artifacts
        if artifact.fetch.status == "ok"
    ]

    metadata_unavailable = count_reasons(
        history.reason for history in all_histories if isinstance(history, Unavailable)
    )
    sources_unavailable = count_reasons(
        pair.installed.status for pair in pairs if pair.installed.status != "ok"
    )

    coverage = {
        "offline": offline,
        "budget_seconds": ACQUISITION_BUDGET_SECONDS,
        "duration_seconds": round(duration, 2),
        "metadata": {
            "names_total": names_total,
            "names_capped": names_capped,
            "requested": len(all_histories),
            "fetched": sum(isinstance(h, PackageHistory) and h.source == "network" for h in all_histories),
            "cached": sum(isinstance(h, PackageHistory) and h.source != "network" for h in all_histories),
            "unavailable": sum(isinstance(h, Unavailable) for h in all_histories),
            "unavailable_by_reason": metadata_unavailable,
        },
        "sources": {
            "requested": len(pairs),
            "not_selected": sum(selection.not_selected for selection in selections.values()),
            "unfetchable": sum(selection.unfetchable for selection in selections.values()),
            "installed_available": sum(pair.installed.status == "ok" for pair in pairs),
            "baseline_available": sum(pair.baseline.status == "ok" for pair in pairs),
            "artifacts_fetched": sum(not artifact.fetch.from_cache for artifact in artifacts),
            "artifacts_cached": sum(bool(artifact.fetch.from_cache) for artifact in artifacts),
            "unavailable_by_reason": sources_unavailable,
        },
        "downloads": {
            "requested": sum(len(values) for values in downloads.values()),
            "available": sum(value is not None for values in downloads.values() for value in values.values()),
        },
        "unavailable_by_reason": {
            reason: metadata_unavailable.get(reason, 0) + sources_unavailable.get(reason, 0)
            for reason in sorted({*metadata_unavailable, *sources_unavailable})
        },
        "bytes_downloaded": stats["bytes_downloaded"],
        "requests": stats["requests"],
        "cache": {
            "metadata_hits": stats["metadata_cache_hits"],
            "metadata_misses": stats["metadata_cache_misses"],
            "artifact_hits": stats["artifact_cache_hits"],
            "artifact_misses": stats["artifact_cache_misses"],
        },
        "integrity_findings": len(findings),
        "targets": [
            {
                "ecosystem": pair.ecosystem,
                "name": pair.name,
                "version": pair.version,
                "reason": next(
                    (t.reason for t in selections[pair.ecosystem].targets
                     if t.name == pair.name and t.version == pair.version),
                    None,
                ),
                "installed_status": pair.installed.status,
                "baseline_version": pair.selection.baseline_version if pair.selection else None,
                "baseline_reason": pair.selection.reason if pair.selection else None,
                "baseline_status": pair.baseline.status,
            }
            for pair in pairs
        ],
    }

    ctx.coverage["package_acquisition_summary"] = coverage
    ctx.report(
        f"metadata {coverage['metadata']['requested'] - coverage['metadata']['unavailable']}"
        f"/{coverage['metadata']['requested']}, sources "
        f"{coverage['sources']['installed_available']}/{len(pairs)}"
        + (" (offline)" if offline else "")
    )

    logger.info(
        "Package acquisition: %d metadata, %d sources, %d bytes in %.2fs",
        len(all_histories),
        len(pairs),
        stats["bytes_downloaded"],
        duration,
    )

    return {
        "histories": histories,
        "downloads": downloads,
        "selections": selections,
        "sources": sources,
        "findings": findings,
        "coverage": coverage,
        "offline": offline,
    }
