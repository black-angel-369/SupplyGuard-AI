"""
The v2 "typosquat" orchestrator stage (Phase 5, Engine 3).

For every ecosystem in the scan (npm and PyPI; each has its own
detector instance sharing one loaded model) it runs
TyposquatDetector.detect_batch with the Phase 5 pathways
(extended_patterns=True) and a registry context provider:

    RegistryContextProvider  weekly downloads (Phase 2 DownloadsService)
                             and package age (Phase 4
                             get_package_age_days) of the candidates and
                             their targets. Lazy (only names with a
                             detection), cache-backed, bounded by
                             CONTEXT_BUDGET_SECONDS, names validated with
                             the Phase 2 validators before any lookup.
                             Offline: cache only. Any failure leaves the
                             context "unavailable" (never an exception).

Outputs per ecosystem: the v1 view (unchanged; feeds legacy_scan and
risk aggregation), the full v2 results (dismissed detections kept and
labelled), package signals and typosquat Findings.
"""

import logging
import time
from datetime import datetime, timezone

from backend.services.scan_pipeline import (
    EngineUnavailableError,
    PipelineError,
    typosquat_stage,
)

from ml_engines.maintainer.history_view import get_package_age_days
from ml_engines.package_acquisition.models import PackageHistory
from ml_engines.package_acquisition.names import (
    InvalidPackageName,
    validate_npm_name,
    validate_pypi_name,
)
from ml_engines.typosquat.typosquat_signal import finding_for, to_package_signal


logger = logging.getLogger("supplyguard.orchestrator")

CONTEXT_BUDGET_SECONDS = 10.0

MAX_CONTEXT_NAMES = 200


class TyposquatUnavailable(Exception):

    def __init__(self, detail):

        super().__init__(detail)
        self.detail = detail


def valid_name(ecosystem: str, name: str) -> bool:

    try:
        if ecosystem == "npm":
            validate_npm_name(name, legacy=True)
        else:
            validate_pypi_name(name)
    except InvalidPackageName:
        return False

    return True


class RegistryContextProvider:
    """
    provider(names) -> {name: {"downloads", "age_days"}} for one
    ecosystem, using a short-lived AcquisitionService.
    """

    def __init__(self, factory, settings, ecosystem, cancel_event=None, budget_seconds=CONTEXT_BUDGET_SECONDS):

        self.factory = factory
        self.settings = settings
        self.ecosystem = ecosystem
        self.cancel_event = cancel_event
        self.budget_seconds = budget_seconds
        self.stats = {"requested": 0, "invalid_names": 0, "downloads_available": 0, "age_available": 0,
                      "offline": None, "error": None}

    def __call__(self, names):

        valid = [name for name in names if valid_name(self.ecosystem, name)][:MAX_CONTEXT_NAMES]
        self.stats["requested"] = len(names)
        self.stats["invalid_names"] = len(names) - len([name for name in names if valid_name(self.ecosystem, name)])

        if self.factory is None or not valid:
            return {}

        started = time.monotonic()
        service = self.factory(self.settings)

        try:
            self.stats["offline"] = service.offline
            histories = service.acquire_metadata(
                valid, self.ecosystem, budget_seconds=self.budget_seconds / 2, cancel_event=self.cancel_event,
            )
            remaining = max(self.budget_seconds - (time.monotonic() - started), 0.5)
            downloads = service.acquire_downloads(
                valid, self.ecosystem, budget_seconds=remaining, cancel_event=self.cancel_event,
            )
        finally:
            service.close()

        now = datetime.now(timezone.utc)
        info = {}

        for name in valid:

            history = histories.get(name)
            age = get_package_age_days(history, now) if isinstance(history, PackageHistory) else None
            info[name] = {"downloads": downloads.get(name), "age_days": age}

        self.stats["downloads_available"] = sum(item["downloads"] is not None for item in info.values())
        self.stats["age_available"] = sum(item["age_days"] is not None for item in info.values())

        return info


def count(values) -> dict:

    counts = {}

    for value in values:
        counts[value] = counts.get(value, 0) + 1

    return dict(sorted(counts.items()))


def versions_by_name(metadata: dict) -> dict:

    versions = {}

    for entry in metadata.values():
        name, version = entry.get("name"), entry.get("version")

        if isinstance(name, str) and isinstance(version, str):
            versions.setdefault(name, version)

    return versions


def run_typosquat_engine(ctx, detectors: dict, acquisition_factory):
    """
    Stage body. detectors: {ecosystem: detector or None}. Returns
    {ecosystem: typosquat_stage output + signals/findings}; raises
    TyposquatUnavailable if no ecosystem could be analyzed.
    """

    coverage = ctx.coverage.setdefault("typosquat", {})
    results = {}
    summaries = {}
    details = []

    for ecosystem in ctx.outputs["parse"]:

        detector = detectors.get(ecosystem)
        blast = (ctx.outputs.get("blast") or {}).get(ecosystem)
        names = (
            blast["enrichment"]["typosquat_package_names"] if blast is not None
            # Phase 7 investigation mode: no blast stage, the named packages.
            else sorted({entry["name"] for entry in ctx.outputs["parse"][ecosystem]["package_metadata"].values()})
        )
        provider = RegistryContextProvider(acquisition_factory, ctx.settings, ecosystem, ctx.cancel_event)

        try:
            output = typosquat_stage(
                detector, names, extended_patterns=True, context_provider=provider,
            )
        except EngineUnavailableError as exc:
            coverage[ecosystem] = "unavailable"
            details.append((ecosystem, exc.safe_detail))
            continue
        except PipelineError:
            coverage[ecosystem] = "failed"
            raise

        versions = versions_by_name(ctx.outputs["parse"][ecosystem]["package_metadata"])
        full = output["full_results"]
        signals = [to_package_signal(result) for result in full]
        findings = [
            finding
            for result in full
            if (finding := finding_for(result, versions.get(result["package"], "unknown"))) is not None
        ]

        output["signals"] = signals
        output["findings"] = findings
        results[ecosystem] = output
        coverage[ecosystem] = "completed"

        observed = [signal for signal in signals if signal["status"] == "observed"]

        summaries[ecosystem] = {
            "status": "completed",
            "packages_checked": len(full),
            "suspicious": len(observed),
            "suspicious_v1_view": output["summary"]["suspicious_packages"],
            "contextually_dismissed": sum(signal["status"] == "contextually_dismissed" for signal in signals),
            "dismissed_detections": sum(len(result.get("dismissed_detections") or []) for result in full),
            "context_status": count(result.get("context_status", "not_requested") for result in full),
            "context_lookups": dict(provider.stats),
            "attack_types": count(
                kind
                for result in full
                for detection in result["detections"]
                for kind in detection.get("attack_types") or []
            ),
            "pathways": count(detection.get("pathway") for result in full for detection in result["detections"]),
            "findings": len(findings),
        }

    if not results:
        # One ecosystem: the original message, unchanged.
        if len(details) == 1:
            raise TyposquatUnavailable(details[0][1])

        raise TyposquatUnavailable(
            "; ".join(f"{ecosystem}: {detail}" for ecosystem, detail in details)
            or "No typosquat detector is configured."
        )

    if details:
        ctx.coverage["typosquat_detail"] = "; ".join(f"{ecosystem}: {detail}" for ecosystem, detail in details)

    ctx.coverage["typosquat_summary"] = {
        "ecosystems": summaries,
        "context_budget_seconds": CONTEXT_BUDGET_SECONDS,
        "package_signals": [
            signal for output in results.values() for signal in output["signals"]
            if signal["status"] != "not_observed"
        ],
        "detections": [
            result
            for output in results.values()
            for result in output["full_results"]
            if result["detections"] or result.get("dismissed_detections")
        ],
    }

    ctx.report("; ".join(
        f"{ecosystem}: {summary['packages_checked']} names checked, {summary['suspicious']} suspicious"
        + (f", {summary['contextually_dismissed']} dismissed by context" if summary["contextually_dismissed"] else "")
        for ecosystem, summary in summaries.items()
    ))

    logger.info("Typosquat analysis: %s", ", ".join(
        f"{ecosystem} {summary['packages_checked']}/{summary['suspicious']}" for ecosystem, summary in summaries.items()
    ))

    return results
