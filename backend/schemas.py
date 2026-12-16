"""
Pydantic response models for POST /api/v1/scan.

They mirror the response built in backend/main.py field for field,
using the field names and types from SRS Appendix C (API Response
Contract Matrix) and the node/finding fields from SRS Appendix B
(Logical Data Schema). Field names must not be renamed: the
frontend reads them directly.

Models allow extra fields so nothing is stripped from the response
at runtime if an engine adds a key; backend/test_scan_contract.py
fails if the real response contains any field not declared here.
"""

from typing import List, Literal

from pydantic import BaseModel, ConfigDict


RiskBand = Literal["Critical", "High", "Medium", "Low"]

RiskLevel = Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"]

DependencyType = Literal["production", "development", "optional", "transitive"]

EdgeType = Literal["prod", "optional", "peer"]


class ResponseModel(BaseModel):

    model_config = ConfigDict(extra="allow")


# ============================================================
# FILE / PROJECT
# ============================================================

class FileInfo(ResponseModel):
    """
    SRS Appendix C: file - uploaded file metadata.
    """

    filename: str
    size: int


class ProjectInfo(ResponseModel):
    """
    SRS Appendix C: project - project identification.
    """

    name: str
    lockfile_version: int
    direct_dependencies: int
    transitive_dependencies: int


# ============================================================
# DEPENDENCY GRAPH
# ============================================================

class GraphNode(ResponseModel):
    """
    SRS Appendix B: PackageInstance / node.
    """

    id: str
    name: str
    version: str
    direct: bool
    dependency_type: DependencyType
    dev: bool
    optional: bool
    blast_radius: float
    risk_band: RiskBand
    reachable_nodes: int
    total_nodes: int
    impact_radius: float
    impacted_nodes: int
    impact_band: RiskBand


class GraphEdge(ResponseModel):
    """
    SRS Appendix B: DependencyEdge. Direction is
    source (package) -> target (dependency).
    """

    source: str
    target: str
    edge_type: EdgeType


class DependencyGraph(ResponseModel):
    """
    SRS Appendix C: dependency_graph - serialized nodes, edges, totals.
    """

    total_packages: int
    total_relationships: int
    nodes: List[GraphNode]
    edges: List[GraphEdge]


# ============================================================
# DEPENDENCY STATISTICS
# ============================================================

class UnresolvedDependency(ResponseModel):

    package: str
    dependency: str
    edge_type: EdgeType


class UnresolvedDependencies(ResponseModel):

    count: int
    items: List[UnresolvedDependency]
    truncated: bool


class DependencyStatistics(ResponseModel):
    """
    SRS Appendix C: dependency_statistics - project dependency summary.
    """

    total: int
    direct: int
    transitive: int
    unresolved_dependencies: UnresolvedDependencies


# ============================================================
# BLAST RADIUS / IMPACT ANALYSIS
# ============================================================

class RiskDistribution(ResponseModel):

    Critical: int
    High: int
    Medium: int
    Low: int


class BlastRadiusPackage(ResponseModel):

    package: str
    package_path: str
    version: str
    direct: bool
    dependency_type: DependencyType
    dev: bool
    optional: bool
    reachable_nodes: int
    total_nodes: int
    blast_radius: float
    risk_band: RiskBand
    method: str


class BlastRadiusSection(ResponseModel):
    """
    SRS Appendix C: blast_radius - forward structural analysis.
    """

    analysis_method: str
    packages_analyzed: int
    risk_distribution: RiskDistribution
    top_dependencies: List[BlastRadiusPackage]


class ImpactedPackage(ResponseModel):

    package: str
    package_name: str
    impacted_nodes: int
    total_nodes: int
    impact_radius: float
    impact_band: RiskBand
    method: str


class ImpactAnalysisSection(ResponseModel):
    """
    SRS Appendix C: impact_analysis - reverse dependency analysis.
    """

    analysis_method: str
    description: str
    packages_analyzed: int
    top_impacted_packages: List[ImpactedPackage]


# ============================================================
# TYPOSQUAT
# ============================================================

class TyposquatDetection(ResponseModel):
    """
    SRS Appendix B: one candidate match (similar_to, ecosystem,
    similarity, confidence).
    """

    package: str
    similar_to: str
    ecosystem: str
    similarity: float
    lexical_similarity: float
    edit_distance: int
    transposition: bool
    confidence: float
    reason: str
    suspicious: bool


class TyposquatFinding(ResponseModel):
    """
    SRS Appendix B: TyposquatFinding.
    """

    package: str
    suspicious: bool
    detections: List[TyposquatDetection]


class TyposquatSection(ResponseModel):
    """
    SRS Appendix C: typosquat - package-name analysis summary/findings.
    """

    engine: str
    threshold: float
    packages_checked: int
    suspicious_packages: int
    clean_packages: int
    total_detections: int
    findings: List[TyposquatFinding]


# ============================================================
# RISK SCORING
# ============================================================

class RiskComponent(ResponseModel):

    score: float
    weight: float


class RiskComponents(ResponseModel):

    blast_radius: RiskComponent
    typosquat: RiskComponent


class RiskSummary(ResponseModel):
    """
    SRS Appendix C: risk_summary - baseline V1 score and level.
    """

    overall_score: float
    risk_level: RiskLevel
    components: RiskComponents


class ExperimentalWeights(ResponseModel):

    structural_exposure: float
    typosquat: float
    dependency_reach_within_structural: float
    reverse_impact_within_structural: float


class ExperimentalScore(ResponseModel):

    overall_score: float
    risk_level: RiskLevel
    structural_exposure_score: float
    dependency_reach_score: float
    reverse_impact_score: float
    typosquat_score: float
    weights: ExperimentalWeights


class ScoringV2(ResponseModel):
    """
    SRS Appendix C: scoring_v2 - experimental comparison and
    structural components (baseline = V1, experimental = V2).
    """

    model_version: str
    baseline: RiskSummary
    experimental: ExperimentalScore
    score_difference: float
    methodology_note: str


# ============================================================
# ANALYSIS STAGE
# ============================================================

class AnalysisStage(ResponseModel):
    """
    SRS Appendix C: analysis_stage - processing stage / status context.
    """

    file_validation: str
    package_lock_parser: str
    dependency_graph: str
    blast_radius: str
    package_metadata: str
    typosquat: str
    risk_aggregation: str


# ============================================================
# TOP-LEVEL RESPONSE
# ============================================================

class ScanResponse(ResponseModel):
    """
    SRS Appendix C: complete POST /api/v1/scan success response.
    """

    status: Literal["success"]
    message: str
    file: FileInfo
    project: ProjectInfo
    dependency_graph: DependencyGraph
    dependency_statistics: DependencyStatistics
    blast_radius: BlastRadiusSection
    impact_analysis: ImpactAnalysisSection
    typosquat: TyposquatSection
    risk_summary: RiskSummary
    scoring_v2: ScoringV2
    analysis_stage: AnalysisStage


class ErrorResponse(BaseModel):
    """
    Error body for 4xx/5xx responses (FastAPI HTTPException).
    """

    detail: str
