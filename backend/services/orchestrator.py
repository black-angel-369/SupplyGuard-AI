"""
Scan orchestration for /api/v2 jobs.

A scan runs an ordered registry of stages. Each StageDefinition has a
name, a callable taking the StageContext, a required/optional flag
and the names of earlier stages whose outputs it needs. Later phases
add engines with ScanOrchestrator.registry.register(...) without
touching the run loop.

Stage outcomes (recorded in the job store after every stage):

    completed    ran and produced output
    unavailable  the engine is not available (StageUnavailable);
                 an optional stage lets the scan continue
    failed       raised; fails the scan if the stage is required
    skipped      a required input stage did not complete, or the
                 scan was cancelled / failed first

Stages: validate, parse, graph, blast, typosquat, package_metadata
and package_acquisition (Phase 2, split in Phase 4 around the
maintainer stage; backend/services/acquisition_stage.py), maintainer
(Phase 4, backend/services/maintainer_stage.py), behavioral (Phase 3,
backend/services/behavioral_stage.py), aggregate, serialize. parse,
graph and blast run once per uploaded ecosystem (npm, pypi) and their
outputs are keyed by ecosystem.

Order of the supply-chain stages: registry metadata -> maintainer
analysis -> deep-scan selection (maintainer-flagged packages first after
typosquat suspects) + sources -> behavioral analysis -> exposure (Phase
6, backend/services/exposure_stage.py: impact reports for flagged
packages, deep-scan targets and the most exposed nodes) -> aggregate
(V1/V2, unchanged) -> unified (Phase 7, backend/services/unified_stage.py)
-> serialize (the result JSON).

Phase 7 final order and the names used in the Phase 7 brief:

    validate, parse, graph, blast, typosquat,
    package_metadata     (acquisition-metadata),
    maintainer,
    package_acquisition  (selection + acquisition-sources),
    behavioral, exposure, aggregate (legacy V1/V2), unified,
    serialize            (report-json)

Every stage records its duration (stage record duration_seconds). A scan
has a soft time budget (Settings.scan_budget_seconds, default 55 s):
stages marked budgeted (behavioral) are skipped once it is spent, the
behavioral stage gets at most the remaining time, and work cut short by
the budget is recorded as a coverage gap; the scan then completes with
status "completed_partial" instead of "completed".

Investigation mode (POST /api/v2/scans with JSON {mode: "investigate"},
backend/services/investigation.py) runs investigation_registry():
typosquat, metadata, maintainer, sources, behavioral and unified on named
packages, without graph or exposure (exposure "not_applicable").

The result also has "graph" (Phase 6): the namespaced v2 graph of every
ecosystem with per-node exposure fields, plus a compact adjacency list
per ecosystem that GET /api/v2/scans/{id}/impact/{node} rebuilds the
graph from. ecosystems.<eco>.dependency_graph is unchanged.
"""

import logging
import time
from dataclasses import dataclass, field
from typing import Callable

from backend.services.acquisition_stage import (
    AcquisitionUnavailable,
    run_package_acquisition,
    run_package_metadata,
)
from backend.services.behavioral_stage import (
    BehavioralUnavailable,
    run_behavioral,
)
from backend.services.exposure_stage import (
    compact_adjacency,
    run_exposure,
)
from backend.services.job_store import SCHEMA_VERSION
from backend.services.unified_stage import (
    TOOL_VERSION,
    UnifiedUnavailable,
    all_findings,
    run_unified,
)
from backend.services.maintainer_stage import (
    MaintainerUnavailable,
    run_maintainer,
)
from backend.services.log_utils import log_exception_without_message
from backend.services.scan_inputs import build_scan_input
from backend.services.scan_pipeline import (
    INTERNAL_ERROR_DETAIL,
    PipelineError,
    aggregation_stage,
    blast_stage,
    build_v1_response,
    empty_typosquat_result,
    enrichment_stage,
    graph_stage,
    parse_stage,
    serialize_graph_stage,
    summarize_unresolved,
    validate_upload,
)
from backend.services.typosquat_engine_stage import (
    TyposquatUnavailable,
    run_typosquat_engine,
)

from ml_engines.python_deps.common import LockfileError
from ml_engines.python_deps.dispatch import parse_python_lockfile
from ml_engines.python_deps.graph_builder import create_python_dependency_graph


logger = logging.getLogger("supplyguard.orchestrator")

# Engines later phases will add; reported as not configured.
FUTURE_ENGINES = ()

INVESTIGATION_NOT_APPLICABLE = "Investigation mode analyzes named packages without a dependency graph."

BUDGET_SKIPPED_DETAIL = "Skipped: scan time budget reached."


class StageUnavailable(Exception):
    """
    Raised by a stage whose engine is not available. detail must be
    safe to store (no lockfile values).
    """

    def __init__(self, detail):

        super().__init__(detail)
        self.detail = detail


@dataclass(frozen=True)
class StageDefinition:

    name: str
    run: Callable
    required: bool = True
    # Stages that must have completed before this one runs.
    depends_on: tuple = ()
    # Stages whose output is used if present.
    optional_depends_on: tuple = ()
    description: str = ""
    # Skipped (as a coverage gap) once the scan's time budget is spent.
    budgeted: bool = False


class StageRegistry:
    """
    Ordered stage list. Dependencies must name earlier stages.
    """

    def __init__(self, stages=()):

        self._stages = []

        for stage in stages:
            self.register(stage)

    def register(self, stage, before=None):
        """
        Append stage, or insert it before the stage named `before`.
        """

        names = [existing.name for existing in self._stages]

        if stage.name in names:
            raise ValueError(f"Stage {stage.name!r} is already registered.")

        position = len(self._stages) if before is None else names.index(before)
        earlier = set(names[:position])

        for dependency in stage.depends_on + stage.optional_depends_on:
            if dependency not in earlier:
                raise ValueError(
                    f"Stage {stage.name!r} depends on {dependency!r}, "
                    "which is not an earlier stage."
                )

        self._stages.insert(position, stage)

    def names(self):
        return [stage.name for stage in self._stages]

    def __iter__(self):
        return iter(list(self._stages))


@dataclass
class EngineServices:
    """
    Providers for the engine singletons, called at run time so the
    current backend.main values (or test replacements) are used.
    """

    typosquat_detector: Callable = lambda: None
    # Phase 5: the PyPI detector (shares the npm detector's model).
    typosquat_detector_pypi: Callable = lambda: None
    risk_aggregator: Callable = lambda: None
    build_npm_graph: Callable = None
    # settings -> AcquisitionService (one per scan); None disables the
    # package_acquisition stage.
    acquisition_factory: Callable = None
    # settings -> BehavioralEngine (one per scan, closed after the
    # stage); None disables the behavioral stage.
    behavioral_factory: Callable = None
    # settings -> MaintainerEngine (one per scan, closed after the
    # stage); None disables the maintainer stage.
    maintainer_factory: Callable = None


@dataclass
class StageContext:

    scan_id: str
    scan_input: object
    settings: object
    services: EngineServices
    cancel_event: object
    outputs: dict = field(default_factory=dict)
    statuses: dict = field(default_factory=dict)
    coverage: dict = field(default_factory=dict)
    detail: str | None = None
    # Phase 7: the job record (created_at, input digest), the scan's
    # soft deadline (time.monotonic()), stage durations and the reasons
    # the scan is only partially complete.
    record: dict = field(default_factory=dict)
    started: float = 0.0
    deadline: float | None = None
    durations: dict = field(default_factory=dict)
    partial_reasons: list = field(default_factory=list)

    def remaining_budget(self):
        """
        Seconds left of the scan budget (None without a budget).
        """

        if self.deadline is None:
            return None

        return max(self.deadline - time.monotonic(), 0.0)

    def report(self, detail):
        """
        Set the current stage's progress detail (counts only).
        """

        self.detail = detail


# ============================================================
# PHASE 1 STAGES
# ============================================================

def run_validate(ctx):

    files = [
        (item.name, item.content)
        for item in ctx.scan_input.files
    ]

    scan_input = build_scan_input(files, ctx.settings.max_upload_bytes)

    npm_lockfile = scan_input.lockfile("npm")
    upload = None

    if npm_lockfile is not None:
        upload = validate_upload(
            npm_lockfile.name,
            npm_lockfile.content,
            ctx.settings,
        )

    ctx.report(
        f"{len(scan_input.files)} files, {scan_input.size:,} bytes"
    )

    return {
        "ecosystems": scan_input.ecosystems,
        "npm_upload": upload,
    }


def run_parse(ctx):

    parsed = {}

    for ecosystem in ctx.outputs["validate"]["ecosystems"]:

        lockfile = ctx.scan_input.lockfile(ecosystem)

        if ecosystem == "npm":
            parsed["npm"] = parse_stage(
                lockfile.content,
                ctx.settings.max_packages,
            )
            continue

        try:
            parsed["pypi"] = parse_python_lockfile(
                lockfile.file_format,
                lockfile.content,
                max_packages=ctx.settings.max_packages,
                manifests=ctx.scan_input.manifests("pypi"),
                display_name=lockfile.name,
            )
        except LockfileError as exc:
            raise PipelineError(400, str(exc)) from None

    ctx.report("; ".join(
        f"{ecosystem}: {len(result['dependencies'])} packages"
        for ecosystem, result in parsed.items()
    ))

    return parsed


def run_graph(ctx):

    graphs = {}

    for ecosystem, parsed in ctx.outputs["parse"].items():

        if ecosystem == "npm":
            graphs["npm"] = graph_stage(parsed, ctx.services.build_npm_graph)
        else:
            graphs[ecosystem] = graph_stage(
                parsed,
                lambda dependencies: create_python_dependency_graph(
                    {"dependencies": dependencies}
                ),
            )

    ctx.report("; ".join(
        f"{ecosystem}: {result['summary']['total_nodes']} nodes, "
        f"{result['summary']['total_dependencies']} edges"
        for ecosystem, result in graphs.items()
    ))

    return graphs


def run_blast(ctx):

    results = {}

    for ecosystem, graph_output in ctx.outputs["graph"].items():

        blast = blast_stage(graph_output["graph"])

        results[ecosystem] = {
            **blast,
            "enrichment": enrichment_stage(
                ctx.outputs["parse"][ecosystem],
                graph_output["summary"],
                blast["blast_results"],
            ),
        }

    ctx.report("; ".join(
        f"{ecosystem}: {len(result['blast_results'])} packages analyzed"
        for ecosystem, result in results.items()
    ))

    return results


def run_typosquat(ctx):
    """
    Phase 5: npm and PyPI, extended attack-type pathways, popularity /
    age context (backend/services/typosquat_engine_stage.py). The v1
    view of each ecosystem ("suspicious") is unchanged and still feeds
    legacy_scan and risk aggregation.
    """

    detectors = {
        "npm": ctx.services.typosquat_detector(),
        "pypi": ctx.services.typosquat_detector_pypi(),
    }

    try:
        return run_typosquat_engine(ctx, detectors, ctx.services.acquisition_factory)
    except TyposquatUnavailable as exc:
        raise StageUnavailable(exc.detail) from None


def run_aggregate(ctx):

    coverage = ctx.coverage.setdefault("risk_aggregation", {})
    aggregator = ctx.services.risk_aggregator()

    if aggregator is None:

        for ecosystem in ctx.outputs["parse"]:
            coverage[ecosystem] = "unavailable"

        raise StageUnavailable(
            "The Risk Aggregation Engine is currently unavailable."
        )

    typosquat = ctx.outputs.get("typosquat", {})
    results = {}

    for ecosystem, blast in ctx.outputs["blast"].items():

        if not ctx.outputs["parse"][ecosystem].get("graph_available", True):
            # Without dependency edges every Blast Radius is 0, which
            # would report a misleadingly low risk.
            coverage[ecosystem] = "not_applicable"
            continue

        suspicious = typosquat.get(ecosystem, empty_typosquat_result())["suspicious"]

        results[ecosystem] = aggregation_stage(
            aggregator,
            blast["blast_results"],
            blast["impact_results"],
            suspicious,
        )
        coverage[ecosystem] = "completed"

    ctx.report("; ".join(
        f"{ecosystem}: {result['risk_summary']['risk_level']}"
        for ecosystem, result in results.items()
    ) or "no ecosystem with a dependency graph")

    return results


def namespace_id(ecosystem, node_id):

    return f"{ecosystem}::{node_id}"


def build_ecosystem_result(ctx, ecosystem, serialized):
    """
    The result.ecosystems[<ecosystem>] section, with node IDs
    namespaced as "<ecosystem>::<node id>".
    """

    parsed = ctx.outputs["parse"][ecosystem]
    graph_summary = ctx.outputs["graph"][ecosystem]["summary"]
    blast = ctx.outputs["blast"][ecosystem]
    enrichment = blast["enrichment"]
    metadata = parsed.get("package_metadata", {})
    lockfile = ctx.scan_input.lockfile(ecosystem)

    direct_known = parsed.get("direct_dependencies_known", True)

    nodes = []

    for node in serialized["nodes"]:

        raw_id = node["id"]
        namespaced = {
            **node,
            "id": namespace_id(ecosystem, raw_id),
            "raw_id": raw_id,
            "ecosystem": ecosystem,
        }

        if ecosystem != "npm":
            # Keep "unknown" (None) instead of coercing to False.
            namespaced["direct"] = metadata.get(raw_id, {}).get("direct")

        nodes.append(namespaced)

    edges = [
        {
            **edge,
            "source": namespace_id(ecosystem, edge["source"]),
            "target": namespace_id(ecosystem, edge["target"]),
        }
        for edge in serialized["edges"]
    ]

    unresolved = [
        {**item, "package": namespace_id(ecosystem, item["package"])}
        for item in serialized["unresolved_dependencies"]
    ]

    typosquat_status = ctx.coverage.get("typosquat", {}).get(ecosystem, "unavailable")
    typosquat = ctx.outputs.get("typosquat", {}).get(ecosystem, empty_typosquat_result())

    aggregation = ctx.outputs.get("aggregate", {}).get(ecosystem)
    risk_status = ctx.coverage.get("risk_aggregation", {}).get(ecosystem, "unavailable")

    return {
        "ecosystem": ecosystem,
        "input": {
            "name": lockfile.name,
            "format": lockfile.file_format,
            "sha256": lockfile.sha256,
            "size": lockfile.size,
            "manifest": parsed.get("manifest"),
        },
        "project": {
            "name": parsed["project_name"],
            "format": parsed.get("format", "package-lock.json"),
            "lockfile_version": parsed["lockfile_version"],
        },
        "graph_available": parsed.get("graph_available", True),
        "direct_dependencies_known": direct_known,
        "dependency_statistics": {
            "total": enrichment["total_packages"],
            "direct": enrichment["direct_dependency_count"] if direct_known else None,
            "transitive": enrichment["transitive_dependency_count"] if direct_known else None,
            "unresolved_dependencies": summarize_unresolved(unresolved),
        },
        "dependency_graph": {
            "total_packages": graph_summary["total_nodes"],
            "total_relationships": graph_summary["total_dependencies"],
            "nodes": nodes,
            "edges": edges,
        },
        "blast_radius": {
            "analysis_method": "bfs",
            "packages_analyzed": len(blast["blast_results"]),
            "risk_distribution": enrichment["risk_distribution"],
            "top_dependencies": [
                {
                    **item,
                    "package_path": namespace_id(ecosystem, item["package_path"]),
                    "direct": (
                        metadata.get(item["package_path"], {}).get("direct")
                        if ecosystem != "npm"
                        else item["direct"]
                    ),
                }
                for item in enrichment["formatted_blast_results"]
            ],
        },
        "impact_analysis": {
            "analysis_method": "reverse_bfs",
            "packages_analyzed": len(blast["impact_results"]),
            "top_impacted_packages": [
                {**item, "package": namespace_id(ecosystem, item["package"])}
                for item in blast["impact_results"][:10]
            ],
        },
        "typosquat": {
            "status": typosquat_status,
            "packages_checked": typosquat["summary"]["packages_checked"],
            "suspicious_packages": typosquat["summary"]["suspicious_packages"],
            "findings": typosquat["suspicious"],
        },
        "risk": {
            "status": risk_status,
            # Typosquat findings were an empty input unless this is
            # "completed".
            "typosquat_coverage": typosquat_status,
            "risk_summary": aggregation["risk_summary"] if aggregation else None,
            "scoring_v2": aggregation["scoring_v2"] if aggregation else None,
        },
        "limitations": list(parsed.get("limitations", [])),
        "unsupported_sources": list(parsed.get("unsupported_sources", [])),
    }


def overall_status(statuses):

    values = set(statuses.values())

    if not values:
        return "not_applicable"

    if len(values) == 1:
        return values.pop()

    return "partial" if "completed" in values else "unavailable"


def build_engine_coverage(ctx):

    ecosystems = list(ctx.outputs["parse"])
    coverage = {}

    for engine, stage in (("dependency_graph", "graph"), ("blast_radius", "blast")):
        statuses = {ecosystem: ctx.statuses.get(stage, "skipped") for ecosystem in ecosystems}
        coverage[engine] = {
            "status": overall_status(statuses),
            "ecosystems": statuses,
            "detail": ctx.coverage.get(f"{stage}_detail"),
        }

    for engine, stage in (("typosquat", "typosquat"), ("risk_aggregation", "aggregate")):
        statuses = {
            ecosystem: ctx.coverage.get(engine, {}).get(
                ecosystem, ctx.statuses.get(stage, "skipped")
            )
            for ecosystem in ecosystems
        }
        coverage[engine] = {
            "status": overall_status(statuses),
            "ecosystems": statuses,
            "detail": ctx.coverage.get(f"{stage}_detail"),
        }

    # Phase 5: full detections (dismissed ones kept), package signals.
    coverage["typosquat"]["coverage"] = ctx.coverage.get("typosquat_summary")

    acquisition = ctx.outputs.get("package_acquisition")
    acquisition_status = ctx.statuses.get("package_acquisition", "skipped")

    if acquisition is not None and acquisition["offline"]:
        acquisition_status = "offline"

    coverage["package_acquisition"] = {
        "status": acquisition_status,
        "ecosystems": {ecosystem: acquisition_status for ecosystem in ecosystems},
        "detail": ctx.coverage.get("package_acquisition_detail"),
        "coverage": ctx.coverage.get("package_acquisition_summary"),
    }

    maintainer_status = ctx.statuses.get("maintainer", "skipped")

    if maintainer_status == "completed" and ctx.outputs["maintainer"]["coverage"]["offline"]:
        maintainer_status = "offline"

    coverage["maintainer"] = {
        "status": maintainer_status,
        "ecosystems": {ecosystem: maintainer_status for ecosystem in ecosystems},
        "detail": ctx.coverage.get("maintainer_detail"),
        "coverage": ctx.coverage.get("maintainer_summary"),
    }

    behavioral_status = ctx.statuses.get("behavioral", "skipped")

    coverage["behavioral"] = {
        "status": behavioral_status,
        "ecosystems": {ecosystem: behavioral_status for ecosystem in ecosystems},
        "detail": ctx.coverage.get("behavioral_detail"),
        "coverage": ctx.coverage.get("behavioral_summary"),
    }

    exposure_stage = ctx.statuses.get("exposure", "skipped")
    exposure = ctx.outputs.get("exposure")

    if exposure is not None:
        exposure_statuses = {
            ecosystem: entry["status"] for ecosystem, entry in exposure["ecosystems"].items()
        }
    else:
        # "error": the analyzer raised; the other engines continued.
        exposure_statuses = {
            ecosystem: "error" if exposure_stage == "failed" else exposure_stage for ecosystem in ecosystems
        }

    coverage["exposure"] = {
        "status": overall_status(exposure_statuses),
        "ecosystems": exposure_statuses,
        "detail": ctx.coverage.get("exposure_detail") or next(
            (entry["detail"] for entry in (exposure or {}).get("ecosystems", {}).values()
             if entry["status"] != "completed"),
            None,
        ),
        "coverage": ctx.coverage.get("exposure_summary"),
    }

    if getattr(ctx.scan_input, "mode", "scan") == "investigate":
        for engine in ("dependency_graph", "blast_radius", "risk_aggregation", "exposure"):
            coverage[engine] = {
                "status": "not_applicable",
                "ecosystems": {ecosystem: "not_applicable" for ecosystem in ecosystems},
                "detail": INVESTIGATION_NOT_APPLICABLE,
            }

    unified_status = ctx.statuses.get("unified", "skipped")

    coverage["unified"] = {
        "status": unified_status,
        "ecosystems": {ecosystem: unified_status for ecosystem in ecosystems},
        "detail": ctx.coverage.get("unified_detail"),
    }

    for engine in FUTURE_ENGINES:
        coverage[engine] = {"status": "not_configured", "ecosystems": {}, "detail": None}

    for entry in coverage.values():
        entry.setdefault("coverage", None)

    return coverage


def run_metadata(ctx):

    try:
        return run_package_metadata(ctx)
    except AcquisitionUnavailable as exc:
        raise StageUnavailable(exc.detail) from None


def run_acquisition(ctx):

    try:
        return run_package_acquisition(ctx)
    except AcquisitionUnavailable as exc:
        raise StageUnavailable(exc.detail) from None


def run_maintainer_stage(ctx):

    try:
        return run_maintainer(ctx)
    except MaintainerUnavailable as exc:
        raise StageUnavailable(exc.detail) from None


def run_behavioral_stage(ctx):

    try:
        return run_behavioral(ctx)
    except BehavioralUnavailable as exc:
        raise StageUnavailable(exc.detail) from None


def run_unified_stage(ctx):

    try:
        return run_unified(ctx)
    except UnifiedUnavailable as exc:
        raise StageUnavailable(exc.detail) from None


def build_v2_graph(ctx, ecosystems) -> dict:
    """
    result.graph: the namespaced graph of every ecosystem (separate
    components, no cross-ecosystem edges) as a superset of
    ecosystems.<eco>.dependency_graph, with per-node exposure fields
    (null when exposure is unavailable) and unified_level (Phase 7),
    plus "adjacency" {ecosystem: compact graph} for the impact endpoint.
    """

    exposure = ctx.outputs.get("exposure", {}).get("ecosystems", {})
    levels = {
        node_id: package["level"]
        for package in (ctx.outputs.get("unified") or {}).get("packages", [])
        for node_id in package["node_ids"]
    }
    nodes, edges, adjacency = [], [], {}

    for ecosystem, section in ecosystems.items():

        overview = (exposure.get(ecosystem) or {}).get("overview") or {}

        for node in section["dependency_graph"]["nodes"]:

            extra = overview.get(node["raw_id"]) or {}

            nodes.append({
                **node,
                "package_name": node["name"],
                "exposure_signal": extra.get("exposure_signal"),
                "exposure_scope": extra.get("exposure_scope"),
                "is_entry_point": extra.get("is_entry_point"),
                "instances_count": extra.get("instances_count"),
                "unified_level": levels.get(node["id"]),
            })

        edges.extend(section["dependency_graph"]["edges"])

        adjacency[ecosystem] = (exposure.get(ecosystem) or {}).get("adjacency") or compact_adjacency(
            ctx.outputs["graph"][ecosystem]["graph"],
            ctx.outputs["parse"][ecosystem].get("package_metadata", {}),
            graph_available=ctx.outputs["parse"][ecosystem].get("graph_available", True),
        )

    return {"nodes": nodes, "edges": edges, "adjacency": adjacency}


def scan_metadata(ctx) -> dict:
    """
    result.scan (Phase 7): what was scanned and when, tool and engine
    versions, the time budget and per-stage durations.
    """

    record = ctx.record or {}
    unified = ctx.outputs.get("unified") or {}
    elapsed = time.monotonic() - ctx.started if ctx.started else 0.0

    return {
        "scan_id": ctx.scan_id,
        "created_at": record.get("created_at"),
        "mode": getattr(ctx.scan_input, "mode", "scan"),
        "input_kind": record.get("input_kind", ctx.scan_input.kind),
        "input_name": record.get("input_name", ctx.scan_input.name),
        "input_sha256": record.get("input_sha256", ctx.scan_input.sha256),
        "tool_version": TOOL_VERSION,
        "engine_versions": unified.get("engine_versions") or {},
        "model_revision": unified.get("model_revision"),
        "as_of": getattr(ctx.scan_input, "as_of_text", None),
        "budget": {
            "seconds": ctx.settings.scan_budget_seconds,
            "elapsed_seconds": round(elapsed, 2),
            "exhausted": ctx.deadline is not None and time.monotonic() >= ctx.deadline,
            "partial": bool(ctx.partial_reasons),
            "reasons": list(ctx.partial_reasons),
        },
        "stage_durations": {name: round(value, 3) for name, value in ctx.durations.items()},
    }


def project_section(ctx, ecosystems) -> dict:
    """
    result.project: what was analyzed, per ecosystem (file names only,
    never contents).
    """

    if getattr(ctx.scan_input, "mode", "scan") == "investigate":
        return {
            "mode": "investigate",
            "name": "Package investigation",
            "ecosystems": {
                ecosystem: {
                    "name": None,
                    "manifests": [],
                    "packages": len(parsed.get("package_metadata", {})),
                    "graph_available": False,
                }
                for ecosystem, parsed in ctx.outputs["parse"].items()
            },
        }

    names = [section["project"]["name"] for section in ecosystems.values() if section["project"]["name"]]

    return {
        "mode": "scan",
        "name": " + ".join(dict.fromkeys(names)) or None,
        "ecosystems": {
            ecosystem: {
                "name": section["project"]["name"],
                "manifests": [section["input"]["name"]] + (
                    [section["input"]["manifest"]] if section["input"]["manifest"] else []
                ),
                "packages": section["dependency_statistics"]["total"],
                "graph_available": section["graph_available"],
            }
            for ecosystem, section in ecosystems.items()
        },
    }


def run_serialize(ctx):

    ecosystems = {}
    legacy_scan = None

    for ecosystem, graph_output in ctx.outputs.get("graph", {}).items():

        blast = ctx.outputs["blast"][ecosystem]

        serialized = serialize_graph_stage(
            graph_output["graph"],
            blast["enrichment"]["package_metadata"],
            blast["blast_results"],
            blast["impact_results"],
            blast["enrichment"]["total_packages"],
        )

        ecosystems[ecosystem] = build_ecosystem_result(ctx, ecosystem, serialized)

        aggregation = ctx.outputs.get("aggregate", {}).get(ecosystem)

        if ecosystem == "npm" and aggregation is not None:

            typosquat_status = ctx.coverage.get("typosquat", {}).get("npm")

            legacy_scan = build_v1_response(
                ctx.outputs["validate"]["npm_upload"],
                graph_output["summary"],
                blast["enrichment"],
                blast,
                ctx.outputs.get("typosquat", {}).get("npm", empty_typosquat_result()),
                aggregation,
                serialized,
                typosquat_status=(
                    "complete"
                    if typosquat_status == "completed"
                    else typosquat_status or "unavailable"
                ),
            )

    ctx.report(f"{len(ctx.outputs['parse'])} ecosystems serialized")

    unified = ctx.outputs.get("unified")
    # Deduplicated by id (unified_stage.all_findings); same order as
    # before Phase 7.
    findings = unified["findings"] if unified is not None else all_findings(ctx)

    return {
        "result": {
            "schema_version": SCHEMA_VERSION,
            "scan_id": ctx.scan_id,
            "scan": scan_metadata(ctx),
            "inputs": ctx.scan_input.records(),
            "project": project_section(ctx, ecosystems),
            "legacy_scan": legacy_scan,
            "ecosystems": ecosystems,
            "graph": build_v2_graph(ctx, ecosystems) if ecosystems else None,
            "engines": build_engine_coverage(ctx),
            "packages": unified["packages"] if unified is not None else [],
            "unified": unified["unified"] if unified is not None else None,
            "findings": findings,
        }
    }


def default_registry():

    return StageRegistry([
        StageDefinition("validate", run_validate, description="Validate uploads"),
        StageDefinition("parse", run_parse, depends_on=("validate",),
                        description="Parse lockfiles"),
        StageDefinition("graph", run_graph, depends_on=("parse",),
                        description="Build dependency graphs"),
        StageDefinition("blast", run_blast, depends_on=("graph",),
                        description="Blast Radius and reverse impact"),
        StageDefinition("typosquat", run_typosquat, required=False,
                        depends_on=("blast",),
                        description="AI typosquat detection"),
        StageDefinition("package_metadata", run_metadata, required=False,
                        depends_on=("blast",),
                        description="Registry metadata and downloads"),
        StageDefinition("maintainer", run_maintainer_stage, required=False,
                        depends_on=("package_metadata",),
                        description="Maintainer trust and publishing analysis"),
        StageDefinition("package_acquisition", run_acquisition, required=False,
                        depends_on=("blast",),
                        optional_depends_on=("typosquat", "package_metadata", "maintainer"),
                        description="Deep-scan selection and package sources"),
        StageDefinition("behavioral", run_behavioral_stage, required=False,
                        depends_on=("package_acquisition",), budgeted=True,
                        description="Behavioral code analysis and version diff"),
        StageDefinition("exposure", run_exposure, required=False,
                        depends_on=("blast",),
                        optional_depends_on=("typosquat", "maintainer", "package_acquisition", "behavioral"),
                        description="Attack-impact exposure (entry points, paths, scope)"),
        StageDefinition("aggregate", run_aggregate, required=False,
                        depends_on=("blast",), optional_depends_on=("typosquat",),
                        description="Risk aggregation"),
        StageDefinition("unified", run_unified_stage, required=False,
                        depends_on=("parse",),
                        optional_depends_on=("typosquat", "package_metadata", "maintainer",
                                             "package_acquisition", "behavioral", "exposure", "aggregate"),
                        description="Unified risk assessment"),
        StageDefinition("serialize", run_serialize,
                        depends_on=("blast",),
                        optional_depends_on=("typosquat", "package_metadata", "maintainer",
                                             "package_acquisition", "behavioral", "exposure", "aggregate",
                                             "unified"),
                        description="Serialize results (report JSON)"),
    ])


def investigation_registry():
    """
    Investigation mode: named packages, no graph, blast, exposure or
    legacy aggregation.
    """

    from backend.services.investigation import run_investigation_parse, run_investigation_validate

    return StageRegistry([
        StageDefinition("validate", run_investigation_validate, description="Validate the package list"),
        StageDefinition("parse", run_investigation_parse, depends_on=("validate",),
                        description="Prepare the named packages"),
        StageDefinition("typosquat", run_typosquat, required=False, depends_on=("parse",),
                        description="AI typosquat detection"),
        StageDefinition("package_metadata", run_metadata, required=False, depends_on=("parse",),
                        description="Registry metadata and downloads"),
        StageDefinition("maintainer", run_maintainer_stage, required=False,
                        depends_on=("package_metadata",),
                        description="Maintainer trust and publishing analysis"),
        StageDefinition("package_acquisition", run_acquisition, required=False,
                        depends_on=("parse",),
                        optional_depends_on=("typosquat", "package_metadata", "maintainer"),
                        description="Package sources (installed and baseline)"),
        StageDefinition("behavioral", run_behavioral_stage, required=False,
                        depends_on=("package_acquisition",), budgeted=True,
                        description="Behavioral code analysis and version diff"),
        StageDefinition("unified", run_unified_stage, required=False,
                        depends_on=("parse",),
                        optional_depends_on=("typosquat", "package_metadata", "maintainer",
                                             "package_acquisition", "behavioral"),
                        description="Unified risk assessment"),
        StageDefinition("serialize", run_serialize, depends_on=("parse",),
                        optional_depends_on=("typosquat", "package_metadata", "maintainer",
                                             "package_acquisition", "behavioral", "unified"),
                        description="Serialize results (report JSON)"),
    ])


# ============================================================
# ORCHESTRATOR
# ============================================================

class ScanOrchestrator:

    def __init__(self, store, settings_provider, services, registry=None, investigation=None):
        """
        settings_provider() returns the Settings to apply (called
        per scan so backend.main's limits are current). investigation
        is the registry for investigation-mode jobs.
        """

        self.store = store
        self.settings_provider = settings_provider
        self.services = services
        self.registry = registry or default_registry()
        self.investigation = investigation or investigation_registry()

    def registry_for(self, scan_input):

        return self.investigation if getattr(scan_input, "mode", "scan") == "investigate" else self.registry

    def stage_names(self, scan_input=None):
        return self.registry_for(scan_input).names()

    def _fail(self, ctx, stage, detail):

        self.store.update_stage(ctx.scan_id, stage.name, "failed", detail)
        self.store.fail(ctx.scan_id, detail)

        return "failed"

    def run(self, scan_id, scan_input, cancel_event=None):
        """
        Execute every stage for a job created in the store. Returns
        the final status: completed, failed or cancelled.
        """

        settings = self.settings_provider()
        started = time.monotonic()

        ctx = StageContext(
            scan_id=scan_id,
            scan_input=scan_input,
            settings=settings,
            services=self.services,
            cancel_event=cancel_event,
            record=self.store.get(scan_id) or {},
            started=started,
            deadline=started + settings.scan_budget_seconds if settings.scan_budget_seconds else None,
        )

        started_at = time.perf_counter()
        logger.info(
            "Scan job started: %d files, %d bytes",
            len(scan_input.files),
            scan_input.size,
        )

        self.store.set_status(scan_id, "running")

        for stage in self.registry_for(scan_input):

            if cancel_event is not None and cancel_event.is_set():
                self.store.cancel(scan_id)
                logger.info("Scan job cancelled before stage %s", stage.name)
                return "cancelled"

            missing = [
                name for name in stage.depends_on
                if ctx.statuses.get(name) != "completed"
            ]

            if missing:

                detail = "Skipped: requires " + ", ".join(missing) + "."

                if stage.required:
                    return self._fail(ctx, stage, detail)

                self.store.update_stage(scan_id, stage.name, "skipped", detail)
                ctx.statuses[stage.name] = "skipped"
                continue

            if stage.budgeted and not stage.required and ctx.remaining_budget() == 0.0:

                ctx.statuses[stage.name] = "skipped"
                ctx.coverage[f"{stage.name}_detail"] = BUDGET_SKIPPED_DETAIL
                ctx.coverage.setdefault("budget_skipped", []).append(stage.name)
                ctx.partial_reasons.append(f"{stage.name}: skipped because the scan time budget was reached")
                self.store.update_stage(scan_id, stage.name, "skipped", BUDGET_SKIPPED_DETAIL, duration_seconds=0.0)
                logger.warning("Stage %s skipped: scan time budget reached", stage.name)
                continue

            self.store.update_stage(scan_id, stage.name, "running")
            ctx.detail = None
            stage_started = time.perf_counter()

            try:
                output = stage.run(ctx)

            except StageUnavailable as exc:

                ctx.durations[stage.name] = time.perf_counter() - stage_started
                ctx.statuses[stage.name] = "unavailable"
                ctx.coverage[f"{stage.name}_detail"] = exc.detail
                logger.warning("Stage %s unavailable", stage.name)

                duration = round(ctx.durations[stage.name], 3)

                if stage.required:
                    self.store.update_stage(scan_id, stage.name, "unavailable", exc.detail, duration_seconds=duration)
                    self.store.fail(scan_id, exc.detail)
                    return "failed"

                self.store.update_stage(scan_id, stage.name, "unavailable", exc.detail, duration_seconds=duration)
                continue

            except PipelineError as exc:

                ctx.durations[stage.name] = time.perf_counter() - stage_started
                ctx.statuses[stage.name] = "failed"
                ctx.coverage[f"{stage.name}_detail"] = exc.safe_detail
                logger.log(
                    logging.ERROR if exc.status_code >= 500 else logging.WARNING,
                    "Stage %s failed with status %d",
                    stage.name,
                    exc.status_code,
                )

                if stage.required:
                    return self._fail(ctx, stage, exc.safe_detail)

                self.store.update_stage(scan_id, stage.name, "failed", exc.safe_detail,
                                        duration_seconds=round(ctx.durations[stage.name], 3))
                continue

            except Exception as exc:

                ctx.durations[stage.name] = time.perf_counter() - stage_started
                ctx.statuses[stage.name] = "failed"
                log_exception_without_message(
                    logger,
                    f"Stage {stage.name} failed unexpectedly",
                    exc,
                )

                if stage.required:
                    return self._fail(ctx, stage, INTERNAL_ERROR_DETAIL)

                detail = f"The {stage.name} stage failed unexpectedly."
                ctx.coverage[f"{stage.name}_detail"] = detail
                self.store.update_stage(scan_id, stage.name, "failed", detail,
                                        duration_seconds=round(ctx.durations[stage.name], 3))
                continue

            ctx.durations[stage.name] = time.perf_counter() - stage_started
            ctx.outputs[stage.name] = output
            ctx.statuses[stage.name] = "completed"
            self.store.update_stage(scan_id, stage.name, "completed", ctx.detail,
                                    duration_seconds=round(ctx.durations[stage.name], 3))

            logger.info(
                "Stage %s completed in %.2fs",
                stage.name,
                ctx.durations[stage.name],
            )

        if cancel_event is not None and cancel_event.is_set():
            self.store.cancel(scan_id)
            return "cancelled"

        status = "completed_partial" if ctx.partial_reasons else "completed"

        self.store.complete(scan_id, ctx.outputs["serialize"]["result"], status=status)

        logger.info(
            "Scan job %s in %.2fs",
            status,
            time.perf_counter() - started_at,
        )

        return status
