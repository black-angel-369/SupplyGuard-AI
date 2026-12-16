"""
SupplyGuard scan pipeline, split into reusable stages.

Each stage takes explicit inputs and returns a dict. Stages raise
PipelineError(status_code, detail) instead of FastAPI's
HTTPException, so the same functions serve /api/v1/scan (which
converts PipelineError to HTTPException with the identical status
and detail) and the /api/v2 job orchestrator.

These functions must not log lockfile contents: log sizes, counts,
durations and exception types only.
"""

import logging
import re
from pathlib import Path

from backend.config import format_byte_size
from backend.services.log_utils import log_exception_without_message

from ml_engines.blast_radius.engine import BlastRadiusEngine
from ml_engines.blast_radius.graph_utils import (
    create_dependency_graph,
    get_dependency_summary,
)
from ml_engines.blast_radius.package_lock_parser import (
    parse_package_lock_bytes,
)


logger = logging.getLogger("supplyguard.pipeline")

# Cap on unresolved dependencies listed in the scan response.
MAX_UNRESOLVED_DEPENDENCIES = 50

TYPOSQUAT_ENGINE_NAME = "all-MiniLM-L6-v2"

TYPOSQUAT_THRESHOLD = 0.85

GENERIC_PARSE_ERROR = (
    "The uploaded dependency file could not be parsed."
)

INTERNAL_ERROR_DETAIL = (
    "An internal error occurred while "
    "analyzing the dependency file."
)

TYPOSQUAT_UNAVAILABLE_DETAIL = (
    "The AI Typosquat Engine is "
    "currently unavailable."
)

RISK_AGGREGATION_UNAVAILABLE_DETAIL = (
    "The Risk Aggregation Engine is "
    "currently unavailable."
)


class PipelineError(Exception):
    """
    A scan failure with the HTTP status and user-facing detail
    /api/v1/scan returns.

    safe_detail is the same message with any lockfile-supplied
    values removed; it is what may be stored in job records.
    """

    def __init__(self, status_code, detail, safe_detail=None):

        super().__init__(detail)

        self.status_code = status_code
        self.detail = detail
        self.safe_detail = (
            safe_detail
            if safe_detail is not None
            else detail
        )


class EngineUnavailableError(PipelineError):
    """
    A required engine was not initialized (HTTP 503 in v1).
    """

    def __init__(self, detail):

        super().__init__(503, detail)


# ============================================================
# ERROR SANITIZATION
# ============================================================
#
# npm parser messages that are safe to store verbatim, or a safe
# replacement for messages that interpolate lockfile values.
# Anything that matches no pattern becomes GENERIC_PARSE_ERROR.
# ============================================================

PARSE_ERROR_PATTERNS = [
    (re.compile(r"^package-lock\.json is not valid UTF-8 text\."), None),
    (re.compile(r"^package-lock\.json must contain a JSON object\.$"), None),
    (
        re.compile(r"^Unsupported lockfileVersion: "),
        "Unsupported lockfileVersion. "
        "This parser currently supports version 3 only.",
    ),
    (re.compile(r"^package-lock\.json is missing the 'packages' section\.$"), None),
    (re.compile(r"^'packages' must be a JSON object\.$"), None),
    (
        re.compile(
            r"^package-lock\.json lists \d+ packages, which exceeds "
            r"the limit of \d+\.$"
        ),
        None,
    ),
    (re.compile(r"^package-lock\.json does not contain any installed packages\."), None),
    # json.JSONDecodeError messages hold only a description and a
    # line/column position, never document text.
    (
        re.compile(
            r"^Invalid package-lock\.json: [A-Za-z ',:]+: "
            r"line \d+ column \d+ \(char \d+\)$"
        ),
        None,
    ),
]


def sanitize_parse_error(exc):
    """
    Return a message for exc that contains no lockfile values.
    """

    # Python lockfile parsers raise LockfileError, whose messages
    # never include file contents.
    if getattr(exc, "safe_message", False):
        return str(exc)

    message = str(exc)

    for pattern, replacement in PARSE_ERROR_PATTERNS:
        if pattern.search(message):
            return message if replacement is None else replacement

    return GENERIC_PARSE_ERROR


# ============================================================
# 1. FILE VALIDATION
# ============================================================

def validate_filename(filename):
    """
    Return the upload's basename; PipelineError(400) unless it is
    package-lock.json (case-insensitive).
    """

    if not filename:
        raise PipelineError(
            400,
            "No file was provided."
        )

    uploaded_filename = Path(
        filename
    ).name

    if uploaded_filename.lower() != "package-lock.json":
        raise PipelineError(
            400,
            (
                "Please upload a file named "
                "package-lock.json."
            )
        )

    return uploaded_filename


def check_upload_size(content, max_upload_bytes):
    """
    PipelineError(413) if content is over the limit, (400) if empty.
    """

    if len(content) > max_upload_bytes:
        raise PipelineError(
            413,
            (
                "Uploaded file is too large. The maximum size is "
                f"{format_byte_size(max_upload_bytes)}."
            )
        )

    if not content:
        raise PipelineError(
            400,
            "Uploaded file is empty."
        )


def validate_upload(filename, content, settings):
    """
    Validate a package-lock.json upload against settings'
    limits. Returns {"filename", "size"}.
    """

    uploaded_filename = validate_filename(filename)

    check_upload_size(content, settings.max_upload_bytes)

    return {
        "filename": uploaded_filename,
        "size": len(content),
    }


# ============================================================
# 2. PARSE
# ============================================================

def parse_stage(content, max_packages):
    """
    Parse package-lock.json bytes in memory.
    """

    try:
        return parse_package_lock_bytes(
            content,
            max_packages=max_packages,
        )

    except ValueError as exc:
        # The message goes back to the uploader only; it can echo
        # lockfile values, so it is not logged.
        raise PipelineError(
            400,
            str(exc),
            safe_detail=sanitize_parse_error(exc),
        ) from None


# ============================================================
# 3. DEPENDENCY GRAPH
# ============================================================

def graph_stage(parsed, build_graph=create_dependency_graph):
    """
    Build the Package -> Dependency graph. build_graph is
    injectable so tests can replace it.
    """

    graph = build_graph(
        parsed["dependencies"]
    )

    return {
        "graph": graph,
        "summary": get_dependency_summary(graph),
    }


# ============================================================
# 4. BLAST RADIUS / REVERSE IMPACT
# ============================================================

def blast_stage(graph):

    blast_engine = BlastRadiusEngine(
        graph=graph
    )

    blast_results = blast_engine.analyze_packages(
        method="bfs"
    )

    # Packages that depend on each installed package.
    impact_results = blast_engine.analyze_impact_packages(
        method="bfs"
    )

    return {
        "blast_results": blast_results,
        "impact_results": impact_results,
    }


def count_risk_bands(blast_results):

    risk_distribution = {
        "Critical": 0,
        "High": 0,
        "Medium": 0,
        "Low": 0,
    }

    for result in blast_results:

        risk_band = result["risk_band"]

        if risk_band in risk_distribution:
            risk_distribution[risk_band] += 1

    return risk_distribution


# ============================================================
# 5. METADATA ENRICHMENT
# ============================================================

def format_blast_result(result, package_metadata):
    """
    One top_dependencies entry: a blast result plus lockfile
    metadata.
    """

    package_path = result.get(
        "package"
    )

    metadata = package_metadata.get(
        package_path,
        {}
    )

    return {
        "package": (
            metadata.get("name")
            or result.get("package_name")
            or package_path
        ),
        "package_path": package_path,
        "version": metadata.get("version", "unknown"),
        "direct": metadata.get("direct", False),
        "dependency_type": metadata.get("dependency_type", "transitive"),
        "dev": metadata.get("dev", False),
        "optional": metadata.get("optional", False),
        "reachable_nodes": result["reachable_nodes"],
        "total_nodes": result["total_nodes"],
        "blast_radius": result["blast_radius"],
        "risk_band": result["risk_band"],
        "method": result["method"],
    }


def unique_package_names(dependencies):
    """
    Installed package names in lockfile order, without duplicates.
    """

    names = []
    seen = set()

    for dependency_info in dependencies.values():

        package_name = dependency_info.get(
            "package_name"
        )

        if package_name and package_name not in seen:
            seen.add(package_name)
            names.append(package_name)

    return names


def enrichment_stage(parsed, graph_summary, blast_results):
    """
    Project information, top-10 Blast Radius entries with metadata,
    direct/transitive counts and the names for typosquat analysis.
    """

    package_metadata = parsed.get(
        "package_metadata",
        {}
    )

    formatted_blast_results = [
        format_blast_result(result, package_metadata)
        for result in blast_results[:10]
    ]

    direct_dependency_count = len(
        parsed.get(
            "direct_dependencies",
            []
        )
    )

    total_packages = graph_summary[
        "total_nodes"
    ]

    transitive_dependency_count = max(
        total_packages - direct_dependency_count,
        0
    )

    project_information = {
        "name": parsed["project_name"],
        "lockfile_version": parsed["lockfile_version"],
        "direct_dependencies": direct_dependency_count,
        "transitive_dependencies": transitive_dependency_count,
    }

    return {
        "package_metadata": package_metadata,
        "formatted_blast_results": formatted_blast_results,
        "risk_distribution": count_risk_bands(blast_results),
        "total_packages": total_packages,
        "direct_dependency_count": direct_dependency_count,
        "transitive_dependency_count": transitive_dependency_count,
        "project_information": project_information,
        "typosquat_package_names": unique_package_names(
            parsed["dependencies"]
        ),
    }


# ============================================================
# 6. AI TYPOSQUAT
# ============================================================

def empty_typosquat_summary():

    return {
        "packages_checked": 0,
        "suspicious_packages": 0,
        "clean_packages": 0,
        "detections": 0,
    }


def empty_typosquat_result():
    """
    Typosquat stage output when the engine did not run.
    """

    return {
        "results": [],
        "summary": empty_typosquat_summary(),
        "suspicious": [],
    }


# backend/schemas.py TyposquatDetection fields, in v1 output order
# (also ml_engines/typosquat/detector.py V1_DETECTION_KEYS; a test keeps
# the three in sync).
V1_DETECTION_KEYS = (
    "package",
    "similar_to",
    "ecosystem",
    "similarity",
    "lexical_similarity",
    "edit_distance",
    "transposition",
    "confidence",
    "reason",
    "suspicious",
)


def v1_typosquat_view(results):
    """
    The /api/v1/scan shape of detect_batch results: the original
    detection pathway only (the "legacy" part of a v2 result) and only
    the detection keys of backend/schemas.py TyposquatDetection, in
    their original order. The Phase 5 keys (attack_types,
    edit_operations, evidence, target_rank, pathway, context) are
    stripped, so v1 stays byte-identical.
    """

    view = []

    for result in results:

        legacy = result.get("legacy") or result

        view.append({
            "package": legacy["package"],
            "suspicious": legacy["suspicious"],
            "detections": [
                {key: detection[key] for key in V1_DETECTION_KEYS}
                for detection in legacy["detections"]
            ],
        })

    return view


def typosquat_stage(detector, names, **detect_options):
    """
    Run TyposquatDetector.detect_batch. EngineUnavailableError(503)
    if detector is None, PipelineError(500) if it fails.

    "results" / "suspicious" are always the v1 view. With
    detect_options (the v2 stage passes extended_patterns and a
    context_provider) the full v2 results are in "full_results".
    """

    if detector is None:
        raise EngineUnavailableError(
            TYPOSQUAT_UNAVAILABLE_DETAIL
        )

    summary = empty_typosquat_summary()

    try:

        full_results = detector.detect_batch(
            names,
            top_k=5,
            **detect_options,
        )

        results = v1_typosquat_view(full_results)

        summary["packages_checked"] = len(results)

        for result in results:

            if result["suspicious"]:
                summary["suspicious_packages"] += 1
                summary["detections"] += len(result["detections"])
            else:
                summary["clean_packages"] += 1

    except Exception as exc:

        log_exception_without_message(
            logger,
            "Typosquat Engine failed",
            exc,
        )

        raise PipelineError(
            500,
            (
                "The AI Typosquat Engine "
                "failed while analyzing "
                "the dependency file."
            )
        ) from None

    output = {
        "results": results,
        "summary": summary,
        "suspicious": [
            result
            for result in results
            if result["suspicious"]
        ],
    }

    if detect_options:
        output["full_results"] = full_results

    return output


# ============================================================
# 7. RISK AGGREGATION
# ============================================================

def aggregation_stage(
    aggregator,
    blast_results,
    impact_results,
    suspicious_typosquats,
):
    """
    Baseline V1 risk summary and experimental V2 comparison.
    """

    if aggregator is None:
        raise EngineUnavailableError(
            RISK_AGGREGATION_UNAVAILABLE_DETAIL
        )

    typosquat_data = {
        "findings": suspicious_typosquats
    }

    try:

        risk_summary = aggregator.analyze(
            top_dependencies=blast_results,
            typosquat_data=typosquat_data,
        )

        scoring_v2 = aggregator.compare_scoring_models(
            blast_results=blast_results,
            impact_results=impact_results,
            typosquat_data=typosquat_data,
        )

    except Exception as exc:

        log_exception_without_message(
            logger,
            "Risk Aggregation Engine failed",
            exc,
        )

        raise PipelineError(
            500,
            (
                "The Risk Aggregation Engine "
                "failed while calculating "
                "the overall security risk."
            )
        ) from None

    return {
        "risk_summary": risk_summary,
        "scoring_v2": scoring_v2,
    }


# ============================================================
# 8. GRAPH SERIALIZATION
# ============================================================

def serialize_graph_stage(
    graph,
    package_metadata,
    blast_results,
    impact_results,
    total_packages,
):
    """
    Every graph node with metadata and Blast Radius / impact values,
    every edge as {source: package, target: dependency, edge_type},
    and the unresolved dependencies.
    """

    blast_lookup = {
        result["package"]: result
        for result in blast_results
    }

    impact_lookup = {
        result["package"]: result
        for result in impact_results
    }

    graph_nodes = []

    for node_path, node_data in graph.nodes(data=True):

        metadata = package_metadata.get(node_path, {})
        blast_result = blast_lookup.get(node_path, {})
        impact_result = impact_lookup.get(node_path, {})

        graph_nodes.append({
            "id": str(node_path),
            "name": (
                metadata.get("name")
                or node_data.get("package_name")
                or blast_result.get("package_name")
                or node_path
            ),
            "version": metadata.get("version", "unknown"),
            "direct": bool(metadata.get("direct", False)),
            "dependency_type": metadata.get("dependency_type", "transitive"),
            "dev": bool(metadata.get("dev", False)),
            "optional": bool(metadata.get("optional", False)),
            "blast_radius": float(blast_result.get("blast_radius", 0.0)),
            "risk_band": blast_result.get("risk_band", "Low"),
            "reachable_nodes": int(blast_result.get("reachable_nodes", 0)),
            "total_nodes": int(
                blast_result.get("total_nodes", total_packages)
            ),
            "impact_radius": float(impact_result.get("impact_radius", 0.0)),
            "impacted_nodes": int(impact_result.get("impacted_nodes", 0)),
            "impact_band": impact_result.get("impact_band", "Low"),
        })

    graph_edges = [
        {
            "source": str(source_node),
            "target": str(target_node),
            "edge_type": edge_data.get("edge_type", "prod"),
        }
        for source_node, target_node, edge_data in graph.edges(data=True)
    ]

    return {
        "nodes": graph_nodes,
        "edges": graph_edges,
        # Dependencies that could not be resolved to an installed
        # package (no edge was created for them).
        "unresolved_dependencies": graph.graph.get(
            "unresolved_dependencies",
            []
        ),
    }


def summarize_unresolved(unresolved_dependencies):

    return {
        "count": len(unresolved_dependencies),
        "items": unresolved_dependencies[:MAX_UNRESOLVED_DEPENDENCIES],
        "truncated": (
            len(unresolved_dependencies)
            > MAX_UNRESOLVED_DEPENDENCIES
        ),
    }


# ============================================================
# 9. V1 RESPONSE
# ============================================================

def build_v1_response(
    upload,
    graph_summary,
    enrichment,
    blast,
    typosquat,
    aggregation,
    serialized,
    typosquat_status="complete",
):
    """
    The POST /api/v1/scan response (backend/schemas.py ScanResponse).

    typosquat_status is "complete" for v1. The v2 orchestrator passes
    "unavailable" when it continued without the typosquat engine.
    """

    typosquat_summary = typosquat["summary"]

    return {

        "status": "success",

        "message": (
            "Supply chain security analysis "
            "completed successfully."
        ),

        "file": {
            "filename": upload["filename"],
            "size": upload["size"],
        },

        "project": enrichment["project_information"],

        "dependency_graph": {
            "total_packages": graph_summary["total_nodes"],
            "total_relationships": graph_summary["total_dependencies"],
            "nodes": serialized["nodes"],
            "edges": serialized["edges"],
        },

        "dependency_statistics": {
            "total": enrichment["total_packages"],
            "direct": enrichment["direct_dependency_count"],
            "transitive": enrichment["transitive_dependency_count"],
            "unresolved_dependencies": summarize_unresolved(
                serialized["unresolved_dependencies"]
            ),
        },

        "blast_radius": {
            "analysis_method": "bfs",
            "packages_analyzed": len(blast["blast_results"]),
            "risk_distribution": enrichment["risk_distribution"],
            "top_dependencies": enrichment["formatted_blast_results"],
        },

        "impact_analysis": {
            "analysis_method": "reverse_bfs",
            "description": (
                "Structural analysis of packages that directly "
                "or transitively depend on each package."
            ),
            "packages_analyzed": len(blast["impact_results"]),
            # The ten packages with the highest reverse impact.
            "top_impacted_packages": blast["impact_results"][:10],
        },

        "typosquat": {
            "engine": TYPOSQUAT_ENGINE_NAME,
            "threshold": TYPOSQUAT_THRESHOLD,
            "packages_checked": typosquat_summary["packages_checked"],
            "suspicious_packages": typosquat_summary["suspicious_packages"],
            "clean_packages": typosquat_summary["clean_packages"],
            "total_detections": typosquat_summary["detections"],
            "findings": typosquat["suspicious"],
        },

        "risk_summary": aggregation["risk_summary"],

        "scoring_v2": aggregation["scoring_v2"],

        "analysis_stage": {
            "file_validation": "complete",
            "package_lock_parser": "complete",
            "dependency_graph": "complete",
            "blast_radius": "complete",
            "package_metadata": "complete",
            "typosquat": typosquat_status,
            "risk_aggregation": "complete",
        },

    }
