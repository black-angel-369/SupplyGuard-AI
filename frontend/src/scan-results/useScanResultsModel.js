import { useMemo } from "react";
import { buildChartConfig } from "./chartConfig";
import {
    getRiskPriority,
    getRiskDescription,
    getRiskScoreClass,
} from "./formatters";

/*
 * Every value the results page derives from the backend scan
 * response, computed once and passed to each section as `derived`.
 * Moved unchanged from ScanResults.jsx.
 */
export function useScanResultsModel(data) {

    // ========================================================
    // REAL BACKEND DATA
    // ========================================================

    const scanData = data || {};

    const project =
        scanData.project || {};

    const dependencyGraph =
        scanData.dependency_graph || {};

    const dependencyStatistics =
        scanData.dependency_statistics || {};

    const blastRadius =
        scanData.blast_radius || {};

    // Reverse dependency impact from the backend.
    const impactAnalysis =
        scanData.impact_analysis || {};

    const typosquat =
        scanData.typosquat || {};

    const riskSummary =
        scanData.risk_summary || {};

    // ============================================================
    // STEP 5.10 — RISK SCORING MODEL COMPARISON
    // ============================================================

    // Experimental model is displayed separately;
    // baseline remains the primary score.

    const scoringV2 = scanData.scoring_v2 || {};

    const baselineModel = scoringV2.baseline || {};

    const experimentalModel = scoringV2.experimental || {};

    const hasScoringComparison =
        scoringV2.baseline != null &&
        scoringV2.experimental != null &&
        Number.isFinite(Number(baselineModel.overall_score)) &&
        Number.isFinite(Number(experimentalModel.overall_score));

    const baselineScore = hasScoringComparison
        ? Number(baselineModel.overall_score)
        : null;

    const experimentalScore = hasScoringComparison
        ? Number(experimentalModel.overall_score)
        : null;

    const baselineRiskLevel = String(
        baselineModel.risk_level ||
        riskSummary.risk_level ||
        "UNKNOWN"
    ).toUpperCase();

    const experimentalRiskLevel = experimentalModel.risk_level
        ? String(experimentalModel.risk_level).toUpperCase()
        : "NOT PROVIDED";

    const scoringDifference = hasScoringComparison
        ? Number(
            scoringV2.score_difference ??
            (experimentalScore - baselineScore)
        )
        : null;

    const scoringWeights = experimentalModel.weights || {};

    const analysisStage =
        scanData.analysis_stage || {};


    // ========================================================
    // BASIC VALUES
    // ========================================================

    const totalPackages =
        dependencyStatistics.total ??
        dependencyGraph.total_packages ??
        0;

    const directDependencies =
        dependencyStatistics.direct ??
        project.direct_dependencies ??
        0;

    const transitiveDependencies =
        dependencyStatistics.transitive ??
        project.transitive_dependencies ??
        Math.max(
            totalPackages - directDependencies,
            0
        );

    const totalRelationships =
        dependencyGraph.total_relationships ??
        0;


    // ========================================================
    // RISK DISTRIBUTION
    // ========================================================

    const riskDistribution =
        blastRadius.risk_distribution || {
            Critical: 0,
            High: 0,
            Medium: 0,
            Low: 0,
        };

    const criticalCount =
        Number(riskDistribution.Critical || 0);

    const highCount =
        Number(riskDistribution.High || 0);

    const mediumCount =
        Number(riskDistribution.Medium || 0);

    const lowCount =
        Number(riskDistribution.Low || 0);


    // ========================================================
    // AI TYPOSQUAT RESULTS
    // ========================================================

    const typosquatFindings =
        Array.isArray(typosquat.findings)
            ? typosquat.findings
            : [];

    const typosquatPackagesChecked =
        Number(
            typosquat.packages_checked || 0
        );

    const suspiciousTyposquatPackages =
        Number(
            typosquat.suspicious_packages || 0
        );

    const totalTyposquatDetections =
        Number(
            typosquat.total_detections ||
            typosquatFindings.length ||
            0
        );


    // ========================================================
    // RISK AGGREGATION SUMMARY
    // ========================================================

    const overallScore =
        Number(
            riskSummary.overall_score || 0
        );

    const riskLevelFromBackend =
        String(
            riskSummary.risk_level || "LOW"
        ).toUpperCase();

    const riskComponents =
        riskSummary.components || {};

    const blastRiskScore =
        Number(
            riskComponents.blast_radius?.score || 0
        );

    const blastRiskWeight =
        Number(
            riskComponents.blast_radius?.weight || 0
        );

    const typosquatRiskScore =
        Number(
            riskComponents.typosquat?.score || 0
        );

    const typosquatRiskWeight =
        Number(
            riskComponents.typosquat?.weight || 0
        );

    const weightedBlastContribution =
        blastRiskScore * blastRiskWeight;

    const weightedTyposquatContribution =
        typosquatRiskScore * typosquatRiskWeight;


    // ========================================================
    // TOP BLAST RADIUS PACKAGES
    // ========================================================

    const topDependencies =
        Array.isArray(
            blastRadius.top_dependencies
        )
            ? blastRadius.top_dependencies
            : [];

    const topImpactResults =
        Array.isArray(impactAnalysis.top_impacted_packages)
            ? impactAnalysis.top_impacted_packages
            : [];

    const hasImpactAnalysis =
        Array.isArray(impactAnalysis.top_impacted_packages) &&
        Number(impactAnalysis.packages_analyzed) ===
            Number(totalPackages);


    // ========================================================
    // COMPLETE GRAPH DATA
    // ========================================================

    const graphNodes =
        Array.isArray(
            dependencyGraph.nodes
        )
            ? dependencyGraph.nodes
            : [];

    const graphEdges =
        Array.isArray(
            dependencyGraph.edges
        )
            ? dependencyGraph.edges
            : [];

    // ============================================================
    // COMPLETE PACKAGE INVENTORY + REVERSE IMPACT
    // ============================================================

    const packageInventory = useMemo(() => {

        if (graphNodes.length === 0) {
            return topDependencies.map((pkg) => ({
                ...pkg,
                impact_radius: null,
                impacted_nodes: null,
                impact_band: null,
            }));
        }

        // Match packages by exact lockfile path, not just name.
        const impactLookup = new Map(
            topImpactResults.map((pkg) => [
                pkg.package,
                pkg,
            ])
        );

        return graphNodes.map((node) => {

            const impact = impactLookup.get(node.id);

            return {

                ...node,

                package: node.name || node.id,

                package_path: node.id,

                impact_radius:
                    node.impact_radius ??
                    impact?.impact_radius ??
                    null,

                impacted_nodes:
                    node.impacted_nodes ??
                    impact?.impacted_nodes ??
                    null,

                impact_band:
                    node.impact_band ??
                    impact?.impact_band ??
                    null,

                method: "bfs",

            };

        });

    }, [
        graphNodes,
        topDependencies,
        topImpactResults,
    ]);


    const largestReverseImpact =
        topImpactResults.length > 0
            ? topImpactResults[0]
            : null;


    const getPackageDetails = (packagePath) => {

        return packageInventory.find(
            (pkg) =>
                pkg.package_path === packagePath
        ) || null;

    };


    // ========================================================
    // MAX BLAST RADIUS
    // ========================================================

    const maxBlastRadius =
        topDependencies.length > 0
            ? Math.max(
                ...topDependencies.map(
                    (pkg) =>
                        Number(
                            pkg.blast_radius || 0
                        )
                )
            )
            : 0;


    // ========================================================
    // MAX BLAST RADIUS PACKAGE
    // ========================================================

    const maxBlastPackage =
        topDependencies.length > 0
            ? topDependencies.reduce(
                (max, pkg) => {

                    if (
                        Number(
                            pkg.blast_radius || 0
                        ) >
                        Number(
                            max.blast_radius || 0
                        )
                    ) {
                        return pkg;
                    }

                    return max;
                },
                topDependencies[0]
            )
            : null;


    // ========================================================
    // HIGH IMPACT PACKAGE COUNT
    // ========================================================

    const highImpactPackages =
        criticalCount +
        highCount;


    // ========================================================
    // HEALTHY / LOW IMPACT COUNT
    // ========================================================

    const lowImpactPackages =
        lowCount;


    // ========================================================
    // RISK LEVEL
    // ========================================================

    const overallRisk =
        riskLevelFromBackend.charAt(0) +
        riskLevelFromBackend.slice(1).toLowerCase();


    // ========================================================
    // SECURITY POSTURE METRICS
    // ========================================================

    const riskScoreClass =
        getRiskScoreClass(
            overallScore
        );

    const riskDescription =
        getRiskDescription(
            riskLevelFromBackend
        );

    const riskCoverage =
        totalPackages > 0
            ? (
                (
                    highImpactPackages /
                    totalPackages
                ) * 100
            )
            : 0;

    const typosquatDetectionRate =
        typosquatPackagesChecked > 0
            ? (
                (
                    suspiciousTyposquatPackages /
                    typosquatPackagesChecked
                ) * 100
            )
            : 0;

    const directDependencyRatio =
        totalPackages > 0
            ? (
                (
                    directDependencies /
                    totalPackages
                ) * 100
            )
            : 0;

    const graphDensity =
        totalPackages > 1
            ? (
                totalRelationships /
                (
                    totalPackages *
                    (totalPackages - 1)
                )
            ) * 100
            : 0;


    // ========================================================
    // ENGINE COMPLETION
    // ========================================================

    const engineStatuses = [
        analysisStage.file_validation,
        analysisStage.package_lock_parser,
        analysisStage.dependency_graph,
        analysisStage.blast_radius,
        analysisStage.typosquat,
        analysisStage.risk_aggregation,
    ];

    const completedEngines =
        engineStatuses.filter(
            (status) =>
                status === "complete"
        ).length;

    const totalEngines =
        engineStatuses.length;

    const engineCompletion =
        totalEngines > 0
            ? (
                completedEngines /
                totalEngines
            ) * 100
            : 0;


    // ========================================================
    // RISK PRIORITY LIST
    // ========================================================

    const prioritizedPackages =
        useMemo(() => {

            return [...topDependencies]
                .sort(
                    (a, b) =>
                        getRiskPriority(
                            b.risk_band
                        ) -
                        getRiskPriority(
                            a.risk_band
                        ) ||
                        Number(
                            b.blast_radius || 0
                        ) -
                        Number(
                            a.blast_radius || 0
                        )
                );

        }, [topDependencies]);

    const chartConfig = buildChartConfig({
        criticalCount,
        highCount,
        mediumCount,
        lowCount,
        topDependencies,
    });

    return {
        scanData,
        project,
        dependencyGraph,
        dependencyStatistics,
        blastRadius,
        impactAnalysis,
        typosquat,
        riskSummary,
        scoringV2,
        baselineModel,
        experimentalModel,
        hasScoringComparison,
        baselineScore,
        experimentalScore,
        baselineRiskLevel,
        experimentalRiskLevel,
        scoringDifference,
        scoringWeights,
        analysisStage,
        totalPackages,
        directDependencies,
        transitiveDependencies,
        totalRelationships,
        riskDistribution,
        criticalCount,
        highCount,
        mediumCount,
        lowCount,
        typosquatFindings,
        typosquatPackagesChecked,
        suspiciousTyposquatPackages,
        totalTyposquatDetections,
        overallScore,
        riskLevelFromBackend,
        riskComponents,
        blastRiskScore,
        blastRiskWeight,
        typosquatRiskScore,
        typosquatRiskWeight,
        weightedBlastContribution,
        weightedTyposquatContribution,
        topDependencies,
        topImpactResults,
        hasImpactAnalysis,
        graphNodes,
        graphEdges,
        packageInventory,
        largestReverseImpact,
        getPackageDetails,
        maxBlastRadius,
        maxBlastPackage,
        highImpactPackages,
        lowImpactPackages,
        overallRisk,
        riskScoreClass,
        riskDescription,
        riskCoverage,
        typosquatDetectionRate,
        directDependencyRatio,
        graphDensity,
        engineStatuses,
        completedEngines,
        totalEngines,
        engineCompletion,
        prioritizedPackages,
        ...chartConfig,
    };
}
