import { ReverseImpactNote } from "../InterpretationNotes";
import {
    formatNumber,
    formatPercentage,
    getRiskClass,
} from "../formatters";

// Overview: Reverse Impact summary cards and top dependents table.
function ReverseImpactTable({ derived, handlePackageClick }) {

    const {
        impactAnalysis,
        totalPackages,
        topImpactResults,
        hasImpactAnalysis,
        largestReverseImpact,
        getPackageDetails,
    } = derived;

    return (
        <div
            className="panel"
            style={{
                marginTop: "20px",
                marginBottom: "20px",
            }}
        >

            <div className="panel-header">

                <div>

                    <div className="section-label">
                        REVERSE DEPENDENCY INTELLIGENCE
                    </div>

                    <h3>
                        Packages With the Largest Dependent Reach
                    </h3>

                </div>

                <span className="panel-count">

                    {hasImpactAnalysis

                        ? `${formatNumber(
                            impactAnalysis.packages_analyzed
                        )} analyzed`

                        : "NOT AVAILABLE"}

                </span>

            </div>


            <ReverseImpactNote />


            {/* ==============================================
                REVERSE IMPACT SUMMARY CARDS
            ============================================== */}

            {hasImpactAnalysis && largestReverseImpact && (

                <div
                    style={{
                        display: "grid",

                        gridTemplateColumns:
                            "repeat(auto-fit, minmax(170px, 1fr))",

                        gap: "12px",

                        marginBottom: "16px",
                    }}
                >

                    <div className="metric-card">

                        <div className="metric-label">
                            MAX REVERSE IMPACT
                        </div>

                        <div className="metric-value">

                            {formatPercentage(
                                largestReverseImpact.impact_radius
                            )}

                        </div>

                        <div className="metric-subtext">

                            {largestReverseImpact.package_name ||
                                largestReverseImpact.package}

                        </div>

                    </div>


                    <div className="metric-card">

                        <div className="metric-label">
                            DEPENDENT INSTANCES
                        </div>

                        <div className="metric-value">

                            {formatNumber(
                                largestReverseImpact.impacted_nodes
                            )}

                        </div>

                        <div className="metric-subtext">

                            Out of {formatNumber(totalPackages)}
                            {" "}installed instances

                        </div>

                    </div>

                </div>

            )}


            {/* ==============================================
                TOP 10 REVERSE IMPACT PACKAGES
            ============================================== */}

            {hasImpactAnalysis &&
                topImpactResults.length > 0 ? (

                <div className="top-packages-list">

                    {topImpactResults.map((pkg, index) => (

                        <div

                            className="top-package-row"

                            key={pkg.package}

                            role="button"

                            tabIndex={0}

                            style={{
                                cursor: "pointer",
                            }}

                            onClick={() => {

                                const details =
                                    getPackageDetails(
                                        pkg.package
                                    );

                                if (details) {
                                    handlePackageClick(details);
                                }

                            }}

                            onKeyDown={(event) => {

                                if (
                                    event.key === "Enter" ||
                                    event.key === " "
                                ) {

                                    event.preventDefault();

                                    const details =
                                        getPackageDetails(
                                            pkg.package
                                        );

                                    if (details) {
                                        handlePackageClick(details);
                                    }

                                }

                            }}

                        >

                            {/* RANK */}

                            <div className="package-rank">

                                #{index + 1}

                            </div>


                            {/* PACKAGE NAME */}

                            <div className="package-main">

                                <strong>

                                    {pkg.package_name ||
                                        pkg.package}

                                </strong>

                                <span
                                    style={{
                                        overflowWrap: "anywhere",
                                    }}
                                >

                                    {pkg.package}

                                </span>

                            </div>


                            {/* IMPACT */}

                            <div className="package-radius">

                                <strong>

                                    {formatPercentage(
                                        pkg.impact_radius
                                    )}

                                </strong>

                                <span>

                                    {pkg.impacted_nodes}
                                    {" / "}
                                    {pkg.total_nodes}
                                    {" "}
                                    dependents

                                </span>

                            </div>


                            {/* IMPACT BAND */}

                            <div
                                className={`risk-badge ${getRiskClass(
                                    pkg.impact_band
                                )}`}
                            >

                                {pkg.impact_band}

                            </div>

                        </div>

                    ))}

                </div>

            ) : (

                <div className="empty-state">

                    {hasImpactAnalysis

                        ? "No reverse-impact results were returned."

                        : "Run a fresh scan with impact_analysis enabled in the backend."}

                </div>

            )}

        </div>
    );
}

export default ReverseImpactTable;
