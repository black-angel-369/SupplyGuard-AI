/*
 * "Export Report": the downloadable JSON assessment.
 * Report contents and key order are unchanged from ScanResults.jsx.
 */

export function buildScanReport(derived, file) {

    const {
        scanData,
        project,
        blastRadius,
        impactAnalysis,
        typosquat,
        analysisStage,
        totalPackages,
        directDependencies,
        transitiveDependencies,
        totalRelationships,
        riskDistribution,
        typosquatFindings,
        typosquatPackagesChecked,
        suspiciousTyposquatPackages,
        totalTyposquatDetections,
        overallScore,
        riskComponents,
        weightedBlastContribution,
        weightedTyposquatContribution,
        topDependencies,
        graphNodes,
        graphEdges,
        maxBlastRadius,
        maxBlastPackage,
        highImpactPackages,
        overallRisk,
        riskCoverage,
        typosquatDetectionRate,
        directDependencyRatio,
        graphDensity,
        engineCompletion,
    } = derived;

    const reportData = {

        product: "SupplyGuard",

        report_type:
            "Software Supply Chain Security Assessment",

        target:
            file?.name ||
            scanData.file?.filename ||
            "package-lock.json",

        generated_at:
            new Date().toISOString(),

        project: {

            name:
                project.name ||
                "Unknown Project",

            lockfile_version:
                project.lockfile_version ??
                null,

            direct_dependencies:
                directDependencies,

            transitive_dependencies:
                transitiveDependencies,
        },

        dependency_graph: {

            total_packages:
                totalPackages,

            total_relationships:
                totalRelationships,

            nodes:
                graphNodes,

            edges:
                graphEdges,
        },

        risk_distribution:
            riskDistribution,

        security_posture: {

            overall_score:
                overallScore,

            risk_level:
                overallRisk,

            high_impact_packages:
                highImpactPackages,

            risk_coverage_percentage:
                Number(
                    riskCoverage.toFixed(2)
                ),

            direct_dependency_ratio:
                Number(
                    directDependencyRatio.toFixed(2)
                ),

            graph_density:
                Number(
                    graphDensity.toFixed(2)
                ),

            engine_completion:
                Number(
                    engineCompletion.toFixed(2)
                ),
        },

        impact_analysis: impactAnalysis,

        measurement_notes: {

            dependency_reach:
                "Downstream dependencies reachable through package-to-dependency edges.",

            reverse_impact:
                "Installed packages that directly or transitively depend on the selected package.",

            risk_score:
                "The current overall heuristic score uses downstream dependency reach, not reverse impact.",

        },

        blast_radius: {

            analysis_method:
                blastRadius.analysis_method ||
                "bfs",

            packages_analyzed:
                blastRadius.packages_analyzed ||
                0,

            maximum:
                maxBlastRadius,

            maximum_package:
                maxBlastPackage?.package ||
                null,

            top_dependencies:
                topDependencies,
        },

        typosquat: {

            engine:
                typosquat.engine ||
                "all-MiniLM-L6-v2",

            threshold:
                typosquat.threshold ??
                null,

            packages_checked:
                typosquatPackagesChecked,

            suspicious_packages:
                suspiciousTyposquatPackages,

            total_detections:
                totalTyposquatDetections,

            detection_rate:
                Number(
                    typosquatDetectionRate.toFixed(2)
                ),

            findings:
                typosquatFindings,
        },

        risk_summary: {

            overall_score:
                overallScore,

            risk_level:
                overallRisk,

            components:
                riskComponents,

            weighted_contributions: {

                blast_radius:
                    Number(
                        weightedBlastContribution.toFixed(2)
                    ),

                typosquat:
                    Number(
                        weightedTyposquatContribution.toFixed(2)
                    ),
            },
        },

        // Include experimental scoring model in JSON export.

        scoring_v2: scanData.scoring_v2 ?? null,

        analysis_stage:
            analysisStage,
    };

    return reportData;
}


export function downloadScanReport(reportData, project) {

    const jsonContent =
        JSON.stringify(
            reportData,
            null,
            2
        );


    const blob =
        new Blob(
            [jsonContent],
            {
                type:
                    "application/json",
            }
        );


    const url =
        URL.createObjectURL(
            blob
        );


    const anchor =
        document.createElement(
            "a"
        );


    const safeProjectName =
        String(
            project.name ||
            "project"
        )
            .replace(
                /[^a-z0-9-_]/gi,
                "-"
            )
            .toLowerCase();


    anchor.href = url;

    anchor.download =
        `SupplyGuard-${safeProjectName}-report.json`;


    document.body.appendChild(
        anchor
    );

    anchor.click();

    document.body.removeChild(
        anchor
    );

    URL.revokeObjectURL(
        url
    );


}
