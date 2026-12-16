import { useState } from "react";
import "./ScanResults.css";
import { useScanResultsModel } from "./scan-results/useScanResultsModel";
import {
    buildScanReport,
    downloadScanReport,
} from "./scan-results/exportReport";
import ResultsHeader from "./scan-results/ResultsHeader";
import ProjectHero from "./scan-results/summary/ProjectHero";
import SecurityPostureCards from "./scan-results/summary/SecurityPostureCards";
import RiskSummary from "./scan-results/RiskSummary";
import ScoreComparison from "./scan-results/ScoreComparison";
import RiskComponentCards from "./scan-results/summary/RiskComponentCards";
import KeyMetricCards from "./scan-results/summary/KeyMetricCards";
import ExecutiveSnapshot from "./scan-results/ExecutiveSnapshot";
import ResultsTabs from "./scan-results/ResultsTabs";
import SecurityIntelligenceStrip from "./scan-results/overview/SecurityIntelligenceStrip";
import BlastRadiusTable from "./scan-results/overview/BlastRadiusTable";
import ReverseImpactTable from "./scan-results/overview/ReverseImpactTable";
import TyposquatSection from "./scan-results/overview/TyposquatSection";
import DependencyGraphPanel from "./scan-results/overview/DependencyGraphPanel";
import PackagesTab from "./scan-results/PackagesTab";
import EngineStatusTab from "./scan-results/EngineStatusTab";
import PackageDetailModal from "./scan-results/PackageDetailModal";
import NextActionCard from "./scan-results/NextActionCard";


// ============================================================
// MAIN COMPONENT
// ============================================================

/*
 * Scan results page. Owns the UI state (tab, search, selected
 * package, toast) and renders the sections in page order; each
 * section lives in src/scan-results/.
 */
function ScanResults({
    file,
    data,
    onBack,
    onNewScan,
}) {

    // ========================================================
    // STATE
    // ========================================================

    const [selectedTab, setSelectedTab] =
        useState("overview");

    const [searchQuery, setSearchQuery] =
        useState("");

    const [toastMessage, setToastMessage] =
        useState("");

    const [activePackage, setActivePackage] =
        useState(null);


    // ========================================================
    // SCAN DATA (derived once, shared by every section)
    // ========================================================

    const derived = useScanResultsModel(data);

    const { project } = derived;


    // ========================================================
    // TOAST
    // ========================================================

    const showToast = (message) => {

        setToastMessage(
            message
        );

        setTimeout(() => {
            setToastMessage("");
        }, 2500);
    };


    // ========================================================
    // EXPORT REPORT
    // ========================================================

    const handleExport = () => {

        const reportData = buildScanReport(derived, file);

        downloadScanReport(reportData, project);

        showToast(
            "SupplyGuard report exported successfully."
        );
    };


    // ========================================================
    // PACKAGE DETAILS
    // ========================================================

    const handlePackageClick = (
        packageData
    ) => {

        setActivePackage(
            packageData
        );
    };


    // ========================================================
    // RENDER
    // ========================================================

    return (

        <div className="results-page">

            <div className="ambient-glow cyan-glow"></div>

            <div className="ambient-glow purple-glow"></div>

            <div className="cyber-grid-overlay"></div>


            {/* ==================================================
                HEADER
            ================================================== */}

            <ResultsHeader
                onBack={onBack}
                onNewScan={onNewScan}
                handleExport={handleExport}
            />


            {/* ==================================================
                PROJECT INFORMATION
            ================================================== */}

            <ProjectHero
                derived={derived}
                file={file}
            />


            {/* ==================================================
                STEP 4 — SECURITY POSTURE
            ================================================== */}

            <SecurityPostureCards derived={derived} />


            {/* ==================================================
                RISK SUMMARY
            ================================================== */}

            <RiskSummary derived={derived} />


            {/* ==================================================
                STEP 5.10 — RISK MODEL COMPARISON
                Baseline remains the primary displayed risk score.
            ================================================== */}

            <ScoreComparison derived={derived} />


            {/* ==================================================
                RISK COMPONENTS
            ================================================== */}

            <RiskComponentCards derived={derived} />


            {/* ==================================================
                KEY METRICS
            ================================================== */}

            <KeyMetricCards derived={derived} />


            {/* ==================================================
                EXECUTIVE SECURITY INTELLIGENCE
            ================================================== */}

            <ExecutiveSnapshot derived={derived} />


            {/* ==================================================
                TABS
            ================================================== */}

            <ResultsTabs
                selectedTab={selectedTab}
                setSelectedTab={setSelectedTab}
            />


            {/* ==================================================
                OVERVIEW TAB
            ================================================== */}

            {selectedTab === "overview" && (

                <>

                    {/* ==========================================
                        SECURITY INTELLIGENCE STRIP
                    ========================================== */}

                    <SecurityIntelligenceStrip derived={derived} />


                    {/* ==========================================
                        TOP IMPACT + CHART
                    ========================================== */}

                    <BlastRadiusTable
                        derived={derived}
                        handlePackageClick={handlePackageClick}
                    />


                    {/* ==================================================
                        REVERSE DEPENDENCY INTELLIGENCE
                    ================================================== */}

                    <ReverseImpactTable
                        derived={derived}
                        handlePackageClick={handlePackageClick}
                    />


                    {/* ==========================================
                        AI TYPOSQUAT INTELLIGENCE
                    ========================================== */}

                    <TyposquatSection derived={derived} />


                    {/* ==========================================
                        DEPENDENCY GRAPH
                    ========================================== */}

                    <DependencyGraphPanel derived={derived} />

                </>

            )}


            {/* ==================================================
                PACKAGES TAB
            ================================================== */}

            {selectedTab === "packages" && (

                <PackagesTab
                    derived={derived}
                    searchQuery={searchQuery}
                    setSearchQuery={setSearchQuery}
                    handlePackageClick={handlePackageClick}
                />

            )}


            {/* ==================================================
                ENGINE STATUS TAB
            ================================================== */}

            {selectedTab === "engines" && (

                <EngineStatusTab derived={derived} />

            )}


            {/* ==================================================
                PACKAGE DETAIL MODAL
            ================================================== */}

            {activePackage && (

                <PackageDetailModal
                    activePackage={activePackage}
                    setActivePackage={setActivePackage}
                />

            )}


            {/* ==================================================
                NEXT ACTION
            ================================================== */}

            <NextActionCard
                derived={derived}
                onNewScan={onNewScan}
            />


            {/* ==================================================
                TOAST
            ================================================== */}

            {toastMessage && (

                <div className="results-toast">

                    {toastMessage}

                </div>

            )}

        </div>
    );
}

export default ScanResults;
