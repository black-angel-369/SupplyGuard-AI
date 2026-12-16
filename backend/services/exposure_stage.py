"""
The optional "exposure" orchestrator stage (Phase 6, Engine 4).

It runs after the blast stage and after the engines that produce
findings (typosquat, maintainer, package_acquisition, behavioral), and
computes ImpactReports (ml_engines/blast_radius/impact_paths.py) for:

    - every package with a finding from Phases 3-5 (behavioral,
      maintainer, typosquat), matched to graph nodes by name and version
    - every deep-scan target
    - the top TOP_EXPOSED nodes by exposure_signal

deduplicated, per ecosystem. Ecosystems whose input has no dependency
graph (Pipfile.lock, requirements.txt without "# via") are
"unavailable: input format has no dependency graph": no blast radius
or reverse impact is computed for them, and Phase 7 lowers confidence
instead of treating exposure as zero.

compute_exposure(ctx, extra_nodes) is public so Phase 7 can re-run it
for packages flagged late. compact_adjacency / analyzer_from_adjacency
persist and rebuild the graph for GET /api/v2/scans/{id}/impact/{node}.

Node IDs reveal a project's dependency choices: they are never logged
above DEBUG.
"""

import logging
import re
import time

import networkx as nx

from ml_engines.blast_radius.impact_paths import (
    EXPOSURE_FORMULA,
    STATEMENT,
    TERMINOLOGY,
    ImpactAnalyzer,
)


logger = logging.getLogger("supplyguard.orchestrator")

TOP_EXPOSED = 20

NO_GRAPH_DETAIL = "unavailable: input format has no dependency graph"

NO_GRAPH_RECOMMENDATION = (
    "Upload uv.lock or poetry.lock, or a pip-compile output with '# via' annotations, to get a "
    "dependency graph and exposure analysis."
)

FINDING_STAGES = ("behavioral", "maintainer")


def canonical(ecosystem: str, name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower() if ecosystem == "pypi" else name


# ============================================================
# COMPACT GRAPH (stored in the result for the impact endpoint)
# ============================================================

def compact_adjacency(graph, metadata, graph_available=True) -> dict:
    """
    {"graph_available", "nodes": [raw ids], "edges": [[i, j, type]],
    "metadata": [[package_name, version, direct, dev, dev_optional,
    markers]]}.
    """

    nodes = sorted(graph.nodes)
    position = {node: index for index, node in enumerate(nodes)}

    return {
        "graph_available": graph_available,
        "nodes": nodes,
        "edges": sorted(
            [position[source], position[target], data.get("edge_type", "prod")]
            for source, target, data in graph.edges(data=True)
        ),
        "metadata": [
            [
                graph.nodes[node].get("package_name", node),
                (metadata.get(node) or {}).get("version"),
                (metadata.get(node) or {}).get("direct"),
                (metadata.get(node) or {}).get("dev"),
                (metadata.get(node) or {}).get("dev_optional"),
                (metadata.get(node) or {}).get("markers") or None,
            ]
            for node in nodes
        ],
    }


def analyzer_from_adjacency(adjacency: dict, max_paths=5) -> ImpactAnalyzer:

    graph = nx.DiGraph()
    metadata = {}

    for node, (name, version, direct, dev, dev_optional, markers) in zip(adjacency["nodes"], adjacency["metadata"]):
        graph.add_node(node, package_name=name)
        metadata[node] = {
            "version": version, "direct": direct, "dev": dev, "dev_optional": dev_optional, "markers": markers or "",
        }

    for source, target, edge_type in adjacency["edges"]:
        graph.add_edge(adjacency["nodes"][source], adjacency["nodes"][target], edge_type=edge_type)

    return ImpactAnalyzer(graph, metadata, max_paths=max_paths)


# ============================================================
# TARGET SELECTION
# ============================================================

def finding_nodes(ctx, ecosystem, graph, metadata) -> dict:
    """
    {node: {reasons}} for packages with Phase 3-5 findings.
    """

    findings = [
        finding
        for stage in FINDING_STAGES
        for finding in ctx.outputs.get(stage, {}).get("findings", [])
    ] + list(ctx.outputs.get("typosquat", {}).get(ecosystem, {}).get("findings", []))

    by_name = {}

    for node in graph:
        by_name.setdefault(canonical(ecosystem, graph.nodes[node].get("package_name", node)), []).append(node)

    selected = {}

    for finding in findings:

        if getattr(finding.ecosystem, "value", finding.ecosystem) != ecosystem:
            continue

        for node in by_name.get(canonical(ecosystem, finding.package), []):

            version = (metadata.get(node) or {}).get("version")

            if finding.version in (version, "unknown") or version is None:
                selected.setdefault(node, set()).add(f"finding:{finding.engine.value}")

    return selected


def target_nodes(ctx, ecosystem, graph) -> dict:

    selection = ctx.outputs.get("package_acquisition", {}).get("selections", {}).get(ecosystem)

    if selection is None:
        return {}

    return {target.node_id: {"deep_scan_target"} for target in selection.targets if target.node_id in graph}


# ============================================================
# STAGE
# ============================================================

def compute_exposure(ctx, extra_nodes=None) -> dict:
    """
    Exposure for every ecosystem of the scan. extra_nodes: {ecosystem:
    {node: reason}} added by later phases (Phase 7).
    """

    extra_nodes = extra_nodes or {}
    started = time.monotonic()
    ecosystems = {}
    reports = []

    for ecosystem, parsed in ctx.outputs["parse"].items():

        graph = ctx.outputs["graph"][ecosystem]["graph"]
        metadata = parsed.get("package_metadata", {})
        graph_available = parsed.get("graph_available", True)

        if not graph_available:
            ecosystems[ecosystem] = {
                "status": "unavailable",
                "detail": NO_GRAPH_DETAIL,
                "recommendation": NO_GRAPH_RECOMMENDATION,
                "graph_available": False,
                "direct_known": parsed.get("direct_dependencies_known", True),
                "total_count": graph.number_of_nodes(),
                "direct_count": None,
                "reports": 0,
                "selection_reasons": {},
                "overview": {},
                "adjacency": compact_adjacency(graph, metadata, graph_available=False),
            }
            continue

        analyzer = ImpactAnalyzer(graph, metadata)
        overview = analyzer.exposure_overview()

        selected = {}

        def add(nodes):
            for node, reasons in nodes.items():
                selected.setdefault(node, set()).update(reasons if isinstance(reasons, set) else {reasons})

        add(finding_nodes(ctx, ecosystem, graph, metadata))
        add(target_nodes(ctx, ecosystem, graph))
        add({node: {"top_exposed"} for node in sorted(
            overview, key=lambda node: (-overview[node]["exposure_signal"], node))[:TOP_EXPOSED]})
        add({node: reason for node, reason in (extra_nodes.get(ecosystem) or {}).items() if node in graph})

        reason_counts = {}

        for node in sorted(selected):

            report = analyzer.impact_for(node).to_dict()
            report["id"] = f"{ecosystem}::{node}"
            report["ecosystem"] = ecosystem
            report["selection_reasons"] = sorted(selected[node])
            reports.append(report)

            for reason in selected[node]:
                reason_counts[reason] = reason_counts.get(reason, 0) + 1

        ecosystems[ecosystem] = {
            "status": "completed",
            "detail": None if analyzer.direct_known else (
                "Direct dependency status is unknown (no project manifest): entry points and scope are 'unknown'."
            ),
            "recommendation": None,
            "graph_available": True,
            "direct_known": analyzer.direct_known,
            "total_count": analyzer.total,
            "direct_count": len(analyzer.direct_nodes) if analyzer.direct_known else None,
            "reports": len(selected),
            "selection_reasons": dict(sorted(reason_counts.items())),
            "overview": overview,
            "adjacency": compact_adjacency(graph, metadata),
        }

    duration = time.monotonic() - started
    logger.info("Exposure analysis: %d reports in %.2fs", len(reports), duration)

    return {"ecosystems": ecosystems, "reports": reports, "duration_seconds": round(duration, 3)}


def run_exposure(ctx):
    """
    Stage callable. Per-ecosystem status (completed / unavailable) is
    in the output; an analyzer exception fails only this optional
    stage (engines.exposure.status "error").
    """

    output = compute_exposure(ctx)

    ctx.coverage["exposure_summary"] = coverage_block(output)
    ctx.report("; ".join(
        f"{ecosystem}: {entry['reports']} reports" if entry["status"] == "completed"
        else f"{ecosystem}: {entry['detail']}"
        for ecosystem, entry in output["ecosystems"].items()
    ))

    return output


def coverage_block(output) -> dict:

    return {
        "ecosystems": {
            ecosystem: {key: value for key, value in entry.items() if key not in ("overview", "adjacency")}
            for ecosystem, entry in output["ecosystems"].items()
        },
        "terminology": dict(TERMINOLOGY),
        "exposure_formula": EXPOSURE_FORMULA,
        "statement": STATEMENT,
        "duration_seconds": output["duration_seconds"],
        "reports": output["reports"],
    }
