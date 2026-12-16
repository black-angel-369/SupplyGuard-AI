"""
Pydantic models for the asynchronous /api/v2 scan API.

Phase 7 (schema_version "3.0") adds to the result: "scan" (metadata,
versions, time budget, stage durations), "project", "packages" (one
PackageAssessment per package version) and "unified" (the project
assessment, with the legacy V1/V2 scores unchanged under
unified.legacy). UnifiedScanResult is the result model; ScanResultV2 is
the same class under its earlier name. Results stored before Phase 7
still validate (the new fields default to null / empty).

The Phase 1 result is:

    {
      "schema_version": "2.0-phase6",
      "scan_id": ...,
      "inputs": [...],
      "legacy_scan": <exact /api/v1/scan ScanResponse, or null>,
      "ecosystems": {"npm": {...}, "pypi": {...}},
      "engines": {<engine>: {status, ecosystems, detail, coverage}},
      "findings": [<Finding.to_dict()>]
    }

legacy_scan is null when no package-lock.json was uploaded or risk
aggregation was unavailable. Graph node IDs inside "ecosystems" are
namespaced as "<ecosystem>::<node id>"; legacy_scan keeps the raw
package-lock paths.

Like backend/schemas.py, models allow extra fields;
backend/test_api_v2.py fails if a real result has undeclared ones.
"""

from typing import Dict, List, Literal, Optional, Union

from pydantic import BaseModel, ConfigDict

from backend.schemas import ScanResponse


JobStatus = Literal["queued", "running", "completed", "completed_partial", "failed", "cancelled"]

StageStatus = Literal[
    "pending", "running", "completed", "skipped", "failed", "unavailable"
]

EcosystemName = Literal["npm", "pypi"]

RiskBand = Literal["Critical", "High", "Medium", "Low"]


class ResponseModel(BaseModel):

    model_config = ConfigDict(extra="allow")


# ============================================================
# JOB RECORDS
# ============================================================

class ScanLinks(ResponseModel):

    self: str
    result: str
    cancel: str
    # Phase 7 report downloads (409 until the scan has a result).
    report_json: str
    report_pdf: str


class StageRecord(ResponseModel):

    name: str
    status: StageStatus
    started_at: Optional[str]
    finished_at: Optional[str]
    detail: Optional[str]
    # Phase 7 (absent in records stored earlier).
    duration_seconds: Optional[float] = None


class InputRecord(ResponseModel):
    """
    An uploaded file: name, routing and digest. Contents are never
    stored.
    """

    name: str
    ecosystem: EcosystemName
    role: Literal["lockfile", "manifest"]
    format: str
    sha256: str
    size: int


class ScanAccepted(ResponseModel):
    """
    202 response to POST /api/v2/scans.
    """

    scan_id: str
    status: JobStatus
    links: ScanLinks


class ScanSummary(ResponseModel):
    """
    One entry of GET /api/v2/scans (no stages, no result).
    """

    scan_id: str
    status: JobStatus
    created_at: str
    updated_at: str
    input_kind: str
    input_name: str
    input_sha256: str
    input_size: int
    error_detail: Optional[str]
    schema_version: str
    stages_completed: int
    stages_total: int
    links: ScanLinks


class ScanStatus(ResponseModel):
    """
    GET /api/v2/scans/{scan_id}.
    """

    scan_id: str
    status: JobStatus
    created_at: str
    updated_at: str
    input_kind: str
    input_name: str
    input_sha256: str
    input_size: int
    inputs: List[InputRecord]
    stages: List[StageRecord]
    error_detail: Optional[str]
    schema_version: str
    links: ScanLinks


class ScanHistory(ResponseModel):

    items: List[ScanSummary]
    total: int
    limit: int
    offset: int


class CancelResponse(ResponseModel):

    scan_id: str
    status: JobStatus
    cancel_requested: bool


# ============================================================
# RESULT
# ============================================================

class V2GraphNode(ResponseModel):

    id: str
    raw_id: str
    ecosystem: EcosystemName
    name: str
    version: str
    direct: Optional[bool]
    dependency_type: str
    dev: bool
    optional: bool
    blast_radius: float
    risk_band: RiskBand
    reachable_nodes: int
    total_nodes: int
    impact_radius: float
    impacted_nodes: int
    impact_band: RiskBand


class V2GraphEdge(ResponseModel):
    """
    source (package) -> target (dependency), namespaced IDs.
    """

    source: str
    target: str
    edge_type: Literal["prod", "optional", "peer", "dev"]


class V2DependencyGraph(ResponseModel):

    total_packages: int
    total_relationships: int
    nodes: List[V2GraphNode]
    edges: List[V2GraphEdge]


class V2UnresolvedDependency(ResponseModel):

    package: str
    dependency: str
    edge_type: Literal["prod", "optional", "peer", "dev"]


class V2UnresolvedDependencies(ResponseModel):

    count: int
    items: List[V2UnresolvedDependency]
    truncated: bool


class V2DependencyStatistics(ResponseModel):
    """
    direct / transitive are null when the lockfile cannot tell them
    apart (direct_dependencies_known is false).
    """

    total: int
    direct: Optional[int]
    transitive: Optional[int]
    unresolved_dependencies: V2UnresolvedDependencies


class V2BlastRadiusPackage(ResponseModel):

    package: str
    package_path: str
    version: str
    direct: Optional[bool]
    dependency_type: str
    dev: bool
    optional: bool
    reachable_nodes: int
    total_nodes: int
    blast_radius: float
    risk_band: RiskBand
    method: str


class V2RiskDistribution(ResponseModel):

    Critical: int
    High: int
    Medium: int
    Low: int


class V2BlastRadius(ResponseModel):

    analysis_method: str
    packages_analyzed: int
    risk_distribution: V2RiskDistribution
    top_dependencies: List[V2BlastRadiusPackage]


class V2ImpactedPackage(ResponseModel):

    package: str
    package_name: Optional[str]
    impacted_nodes: int
    total_nodes: int
    impact_radius: float
    impact_band: RiskBand
    method: str


class V2ImpactAnalysis(ResponseModel):

    analysis_method: str
    packages_analyzed: int
    top_impacted_packages: List[V2ImpactedPackage]


class V2Typosquat(ResponseModel):

    status: str
    packages_checked: int
    suspicious_packages: int
    # Same shape as /api/v1/scan typosquat.findings.
    findings: List[dict]


class V2Risk(ResponseModel):
    """
    typosquat_coverage is the typosquat status for this ecosystem;
    anything but "completed" means the score had no typosquat input.
    """

    status: str
    typosquat_coverage: str
    risk_summary: Optional[dict]
    scoring_v2: Optional[dict]


class V2EcosystemInput(ResponseModel):

    name: str
    format: str
    sha256: str
    size: int
    manifest: Optional[str]


class V2Project(ResponseModel):

    name: str
    format: str
    lockfile_version: Union[int, str, None]


class UnsupportedSource(ResponseModel):

    line: int
    kind: str


class EcosystemResult(ResponseModel):

    ecosystem: EcosystemName
    input: V2EcosystemInput
    project: V2Project
    graph_available: bool
    direct_dependencies_known: bool
    dependency_statistics: V2DependencyStatistics
    dependency_graph: V2DependencyGraph
    blast_radius: V2BlastRadius
    impact_analysis: V2ImpactAnalysis
    typosquat: V2Typosquat
    risk: V2Risk
    limitations: List[str]
    unsupported_sources: List[UnsupportedSource]


class AcquisitionMetadataCoverage(ResponseModel):

    names_total: int
    names_capped: int
    requested: int
    fetched: int
    cached: int
    unavailable: int
    unavailable_by_reason: Dict[str, int]


class AcquisitionSourcesCoverage(ResponseModel):
    """
    requested = deep-scan targets; not_selected = fetchable packages
    beyond SUPPLYGUARD_DEEP_SCAN_LIMIT; unfetchable = no concrete
    version.
    """

    requested: int
    not_selected: int
    unfetchable: int
    installed_available: int
    baseline_available: int
    artifacts_fetched: int
    artifacts_cached: int
    unavailable_by_reason: Dict[str, int]


class AcquisitionDownloadsCoverage(ResponseModel):

    requested: int
    available: int


class AcquisitionCacheCoverage(ResponseModel):

    metadata_hits: int
    metadata_misses: int
    artifact_hits: int
    artifact_misses: int


class AcquisitionTarget(ResponseModel):

    ecosystem: EcosystemName
    name: str
    version: str
    reason: Optional[str]
    installed_status: str
    baseline_version: Optional[str]
    baseline_reason: Optional[str]
    baseline_status: str


class AcquisitionCoverage(ResponseModel):
    """
    engines.package_acquisition.coverage (Phase 2).
    """

    offline: bool
    budget_seconds: float
    duration_seconds: float
    metadata: AcquisitionMetadataCoverage
    sources: AcquisitionSourcesCoverage
    downloads: AcquisitionDownloadsCoverage
    unavailable_by_reason: Dict[str, int]
    bytes_downloaded: int
    requests: int
    cache: AcquisitionCacheCoverage
    integrity_findings: int
    targets: List[AcquisitionTarget]


class BehavioralCategoryCount(ResponseModel):

    introduced: int
    pre_existing: int
    no_baseline: int
    total: int


class BehavioralPackageResult(ResponseModel):
    """
    One package's BehavioralResult (ml_engines/behavioral/
    behavioral_engine.py) without its findings; finding_ids point into
    the result's top-level findings list.

    status: analyzed | baseline_unavailable | source_unavailable |
    timeout | error. package_signal is a noisy-OR over introduced or
    no-baseline findings (0-1); confidence drops with parse errors,
    regex fallback, a missing baseline or skipped files.
    """

    key: str
    ecosystem: EcosystemName
    name: str
    version: str
    status: Literal["analyzed", "baseline_unavailable", "source_unavailable", "timeout", "error"]
    baseline_version: Optional[str]
    baseline_reason: Optional[str]
    diff_summary: dict
    capability_summary: Dict[str, BehavioralCategoryCount]
    package_signal: float
    confidence: float
    limitations: List[str]
    analyzer_version: str
    stats: dict
    duration_seconds: float
    finding_ids: List[str]


class BehavioralCoverage(ResponseModel):
    """
    engines.behavioral.coverage (Phase 3).
    """

    targets: int
    analyzed: int
    baseline_unavailable: int
    source_unavailable: int
    timed_out: int
    errors: int
    cached: int
    budget_seconds: float
    per_package_timeout_seconds: float
    duration_seconds: float
    average_package_seconds: Optional[float]
    findings: int
    findings_by_severity: Dict[str, int]
    introduced_findings: int
    packages: List[BehavioralPackageResult]


SignalState = Literal["observed", "not_observed", "unavailable", "uncertain"]


class MaintainerSignal(ResponseModel):
    """
    One of S1-S13 (ml_engines/maintainer/signals.py). evidence items
    have the Evidence.to_dict() shape.
    """

    id: str
    name: str
    status: SignalState
    strength: float
    evidence: List[dict]
    explanation: str
    post_disclosure: bool
    weak: bool
    label: Optional[str]


class MaintainerCombination(ResponseModel):

    id: str
    signals: List[str]
    boost: float
    label: str


class MaintainerPackageResult(ResponseModel):
    """
    One package's MaintainerResult without its findings; finding_ids
    point into the result's top-level findings list.

    status: analyzed | metadata_unavailable | installed_not_in_registry
    | installed_after_as_of. maintainer_risk 0-100, trust_score =
    100 - risk (null when not analyzed); level: low / medium / high /
    critical / unknown.
    """

    key: str
    ecosystem: EcosystemName
    name: str
    version: str
    status: Literal["analyzed", "metadata_unavailable", "installed_not_in_registry", "installed_after_as_of"]
    as_of: Optional[str]
    maintainer_risk: float
    trust_score: Optional[float]
    level: Literal["low", "medium", "high", "critical", "unknown"]
    confidence: float
    baseline_version: Optional[str]
    baseline_reason: Optional[str]
    signals: List[MaintainerSignal]
    applicability: Dict[str, str]
    combinations: List[MaintainerCombination]
    contributions: Dict[str, dict]
    level_capped: bool
    post_disclosure: List[MaintainerSignal]
    publishers_summary: dict
    release_timeline: List[dict]
    context: dict
    data_quality: dict
    limitations: List[str]
    analyzer_version: str
    history_revision: Optional[str]
    finding_ids: List[str]


class MaintainerCoverage(ResponseModel):
    """
    engines.maintainer.coverage (Phase 4). signals: per signal id, the
    count of packages by signal status.
    """

    offline: bool
    packages_total: int
    requested: int
    analyzed: int
    metadata_unavailable: int
    metadata_unavailable_by_reason: Dict[str, int]
    installed_not_in_registry: int
    unversioned: int
    not_requested: int
    cached: int
    errors: int
    duration_seconds: float
    levels: Dict[str, int]
    average_confidence: Optional[float]
    signals: Dict[str, Dict[str, int]]
    flagged_for_deep_scan: int
    findings: int
    packages: List[MaintainerPackageResult]


class TyposquatEcosystemCoverage(ResponseModel):

    status: str
    packages_checked: int
    suspicious: int
    suspicious_v1_view: int
    contextually_dismissed: int
    dismissed_detections: int
    context_status: Dict[str, int]
    context_lookups: dict
    attack_types: Dict[str, int]
    pathways: Dict[str, int]
    findings: int


class TyposquatPackageSignal(ResponseModel):
    """
    ml_engines/typosquat/typosquat_signal.py to_package_signal().
    """

    package: str
    ecosystem: Optional[EcosystemName]
    signal: float
    confidence: float
    top_target: Optional[str]
    attack_types: List[str]
    status: Literal["observed", "not_observed", "contextually_dismissed"]
    context_status: str
    dismissed: int


class TyposquatV2Result(ResponseModel):
    """
    One package's v2 detect_batch result (only packages with a
    detection or a dismissed detection). Detections are dicts with the
    v1 keys plus attack_types, edit_operations, evidence, target_rank,
    pathway and, with context, context / dismissal. legacy is the
    unchanged v1 result.
    """

    package: str
    suspicious: bool
    status: Literal["suspicious", "clean", "dismissed", "contextually_dismissed"]
    detections: List[dict]
    dismissed_detections: List[dict]
    legacy: dict
    ecosystem: EcosystemName
    known_reference: bool
    flags: List[str]
    context_status: str


class TyposquatCoverage(ResponseModel):
    """
    engines.typosquat.coverage (Phase 5).
    """

    ecosystems: Dict[str, TyposquatEcosystemCoverage]
    context_budget_seconds: float
    package_signals: List[TyposquatPackageSignal]
    detections: List[TyposquatV2Result]


class ImpactPath(ResponseModel):
    """
    One shortest path entry point -> ... -> node (Package -> Dependency
    order). edges: [{from, to, edge_type, condition?}]; condition is the
    environment marker of a marker-gated (PyPI) edge. conditional: an
    optional / extra / marker-gated edge is on the path.
    """

    nodes: List[str]
    packages: List[str]
    length: int
    edge_types: List[str]
    edges: List[dict]
    conditional: bool
    entry_point_dev: bool


class ImpactReportRecord(ResponseModel):
    """
    ml_engines/blast_radius/impact_paths.py ImpactReport.to_dict().
    affected_direct_dependencies is "unknown" when the input does not
    tell direct dependencies apart. forward_reach is the dependency
    footprint (Blast Radius) and is NOT part of exposure_signal.
    """

    node: str
    package_name: str
    version: Optional[str]
    reverse_dependents: List[str]
    reverse_dependents_count: int
    reverse_dependents_truncated: bool
    affected_direct_dependencies: Union[List[str], Literal["unknown"]]
    root_paths: List[ImpactPath]
    root_paths_truncated: bool
    exposure_scope: Literal["production", "development_only", "optional_only", "unknown"]
    scope_explanation: str
    instances: List[dict]
    forward_reach: dict
    reverse_impact: dict
    exposure_signal: float
    signal_components: dict
    statement: str


class ExposureReport(ImpactReportRecord):
    """
    An ImpactReport in engines.exposure.coverage.reports.
    """

    id: str
    ecosystem: EcosystemName
    selection_reasons: List[str]


class ImpactResponse(ImpactReportRecord):
    """
    GET /api/v2/scans/{scan_id}/impact/{node_id}.
    """

    id: str
    ecosystem: EcosystemName


class ExposureEcosystemCoverage(ResponseModel):

    status: Literal["completed", "unavailable"]
    detail: Optional[str]
    recommendation: Optional[str]
    graph_available: bool
    direct_known: bool
    total_count: int
    direct_count: Optional[int]
    reports: int
    selection_reasons: Dict[str, int]


class ExposureCoverage(ResponseModel):
    """
    engines.exposure.coverage (Phase 6).
    """

    ecosystems: Dict[str, ExposureEcosystemCoverage]
    terminology: Dict[str, str]
    exposure_formula: str
    statement: str
    duration_seconds: float
    reports: List[ExposureReport]


class EngineCoverage(ResponseModel):
    """
    status: completed / unavailable / failed / skipped / partial /
    offline / not_configured / not_applicable; ecosystems:
    per-ecosystem status. coverage: package_acquisition, maintainer,
    typosquat and behavioral only.
    """

    status: str
    ecosystems: Dict[str, str]
    detail: Optional[str] = None
    coverage: Optional[Union[
        AcquisitionCoverage, MaintainerCoverage, TyposquatCoverage, ExposureCoverage, BehavioralCoverage,
    ]] = None


class EvidenceRecord(ResponseModel):
    """
    ml_engines/common/finding.py Evidence.to_dict().
    """

    kind: str
    description: str
    file: Optional[str]
    line: Optional[int]
    column: Optional[int]
    snippet: Optional[str]
    data: dict


class FindingRecord(ResponseModel):
    """
    ml_engines/common/finding.py Finding.to_dict().
    """

    id: str
    ecosystem: EcosystemName
    engine: Literal["behavioral", "maintainer", "typosquat", "exposure", "integrity"]
    package: str
    version: str
    category: str
    title: str
    description: str
    severity: Literal["info", "low", "medium", "high", "critical"]
    signal_strength: float
    confidence: float
    status: Literal["observed", "not_observed", "unavailable", "error"]
    evidence: List[EvidenceRecord]
    baseline_version: Optional[str]
    introduced: Optional[bool]
    recommendations: List[str]
    limitations: List[str]


class V2GraphOverlayNode(V2GraphNode):
    """
    A result.graph node: the ecosystems.<eco>.dependency_graph node
    plus Phase 6 exposure fields (null when exposure is unavailable)
    and unified_level (Phase 7: the package's unified level - low /
    medium / high / critical / not_analyzed; null when the unified
    stage did not run).
    """

    package_name: str
    exposure_signal: Optional[float]
    exposure_scope: Optional[str]
    is_entry_point: Optional[bool]
    instances_count: Optional[int]
    unified_level: Optional[str]


class CompactAdjacency(ResponseModel):
    """
    The stored graph of one ecosystem for the impact endpoint:
    edges [[source index, target index, edge_type]], metadata
    [[package_name, version, direct, dev, dev_optional, markers]].
    """

    graph_available: bool
    nodes: List[str]
    edges: List[list]
    metadata: List[list]


class V2Graph(ResponseModel):
    """
    result.graph (Phase 6): every ecosystem as a separate component
    with namespaced ids; no cross-ecosystem edges.
    """

    nodes: List[V2GraphOverlayNode]
    edges: List[V2GraphEdge]
    adjacency: Dict[str, CompactAdjacency]


# ============================================================
# PHASE 7: UNIFIED RISK
# ============================================================

UnifiedLevel = Literal["low", "medium", "high", "critical", "not_analyzed"]

EngineRunStatus = Literal["ran", "unavailable", "not_run", "not_applicable", "error"]


class EngineSignalRecord(ResponseModel):
    """
    One engine's input to a package's suspicion. signal / confidence /
    contribution (= weight * signal * confidence) are null unless the
    engine ran; detail says why it did not.
    """

    status: EngineRunStatus
    signal: Optional[float]
    confidence: Optional[float]
    weight: float
    contribution: Optional[float]
    detail: Optional[str]


class ExposureSummary(ResponseModel):
    """
    status: available / unavailable (no graph, stage failed) /
    not_applicable (investigation mode). factor = base + weight *
    exposure (the conservative unknown value when unavailable).
    """

    status: Literal["available", "unavailable", "not_applicable"]
    signal: Optional[float]
    scope: Optional[str]
    is_entry_point: Optional[bool]
    factor: float
    detail: Optional[str]


class CorroborationRecord(ResponseModel):

    id: str
    description: str
    boost: float
    facts: List[str]
    finding_ids: List[str]


class EscalationRecord(ResponseModel):
    """
    The escalation guard: critical_allowed, why, and whether it capped
    the level (applied).
    """

    critical_allowed: bool
    reason: str
    strong_engines: List[str]
    combination_confidence: Optional[float]
    applied: bool


class RecommendedAction(ResponseModel):

    id: str
    action: str
    rationale: str
    finding_ids: List[str]
    effort: Literal["low", "medium", "high"]
    priority: Optional[float]


class PackageAssessment(ResponseModel):
    """
    One package version (ecosystem, normalized name, version).
    status "not_analyzed" (no engine ran) has null suspicion / priority
    and level "not_analyzed" - never "low".
    """

    ecosystem: EcosystemName
    package: str
    version: str
    key: str
    node_ids: List[str]
    status: Literal["analyzed", "not_analyzed"]
    suspicion: Optional[float]
    suspicion_before_corroboration: Optional[float]
    priority: Optional[float]
    level: UnifiedLevel
    level_before_guard: Optional[Literal["low", "medium", "high", "critical"]]
    confidence: float
    engine_signals: Dict[str, EngineSignalRecord]
    findings_ids: List[str]
    corroborations: List[CorroborationRecord]
    escalation: Optional[EscalationRecord]
    interpretation: Optional[Literal["suspicious_indicator", "corroborated_suspicious_change"]]
    recommended_actions: List[RecommendedAction]
    exposure: ExposureSummary
    coverage_gaps: List[str]
    uncertainty_notes: List[str]
    summary: str


class EngineRunCounts(ResponseModel):

    ran: int
    unavailable: int
    not_run: int
    not_applicable: int
    error: int
    percent: Optional[float]


class UnifiedCoverage(ResponseModel):

    packages_total: int
    analyzed: int
    not_analyzed: int
    engines: Dict[str, EngineRunCounts]
    exposure: Dict[str, int]


class UnifiedCounts(ResponseModel):

    findings: int
    by_engine: Dict[str, int]
    by_category: Dict[str, int]


class UnifiedEcosystemSummary(ResponseModel):

    project_score: Optional[float]
    level: UnifiedLevel
    confidence: float
    distribution: Dict[str, int]
    counts: UnifiedCounts
    coverage: UnifiedCoverage
    statements: List[str]


class UnifiedMethodology(ResponseModel):

    model: str
    config_version: str
    actions_version: str
    suspicion: str
    priority: str
    level: str
    escalation_guard: str
    confidence: str
    project_score: str
    engine_weights: Dict[str, float]
    confidence_weights: Dict[str, float]
    corroboration_rules: List[dict]
    weights_origin: str
    disclaimer: str


class LegacyScores(ResponseModel):
    """
    Unchanged RiskAggregator.analyze (v1) and compare_scoring_models
    (v2) outputs per ecosystem with a dependency graph.
    """

    v1: Dict[str, dict]
    v2: Dict[str, dict]


class UnifiedProjectAssessment(ResponseModel):
    """
    result.unified (scoring model "unified-v3").
    """

    project_score: Optional[float]
    level: UnifiedLevel
    confidence: float
    distribution: Dict[str, int]
    counts: UnifiedCounts
    coverage: UnifiedCoverage
    statement: str
    statements: List[str]
    disclaimer: str
    interpretation: Dict[str, str]
    ecosystems: Dict[str, UnifiedEcosystemSummary]
    methodology: UnifiedMethodology
    overrides_used: Dict[str, str]
    legacy: LegacyScores


class ScanBudget(ResponseModel):

    seconds: float
    elapsed_seconds: float
    exhausted: bool
    partial: bool
    reasons: List[str]


class ScanMetadata(ResponseModel):
    """
    result.scan. as_of: maintainer history date (investigation mode).
    """

    scan_id: str
    created_at: Optional[str]
    mode: Literal["scan", "investigate"]
    input_kind: str
    input_name: str
    input_sha256: str
    tool_version: str
    engine_versions: Dict[str, Optional[str]]
    model_revision: Optional[str]
    as_of: Optional[str]
    budget: ScanBudget
    stage_durations: Dict[str, float]


class ProjectEcosystem(ResponseModel):

    name: Optional[str]
    manifests: List[str]
    packages: int
    graph_available: bool


class ProjectSection(ResponseModel):

    mode: Literal["scan", "investigate"]
    name: Optional[str]
    ecosystems: Dict[str, ProjectEcosystem]


class UnifiedScanResult(ResponseModel):
    """
    GET /api/v2/scans/{scan_id}/result (schema_version "3.0").
    """

    schema_version: str
    scan_id: str
    # Phase 7 (absent in results stored by earlier versions).
    scan: Optional[ScanMetadata] = None
    inputs: List[InputRecord]
    project: Optional[ProjectSection] = None
    legacy_scan: Optional[ScanResponse]
    ecosystems: Dict[str, EcosystemResult]
    # Phase 6 (absent in results stored by earlier versions; null in
    # investigation mode).
    graph: Optional[V2Graph] = None
    engines: Dict[str, EngineCoverage]
    # Phase 7.
    packages: List[PackageAssessment] = []
    unified: Optional[UnifiedProjectAssessment] = None
    # Phase 2: integrity findings from package acquisition.
    # Phase 3: behavioral; Phase 4: maintainer; Phase 5: typosquat findings.
    # Deduplicated by id.
    findings: List[FindingRecord] = []


# The earlier name of the result model.
ScanResultV2 = UnifiedScanResult
