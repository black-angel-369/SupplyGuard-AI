import {
    formatNumber,
    formatPercentage,
} from "../formatters";

// Summary cards: Blast Radius and typosquat score components.
function RiskComponentCards({ derived }) {

    const {
        typosquatPackagesChecked,
        suspiciousTyposquatPackages,
        totalTyposquatDetections,
        blastRiskScore,
        blastRiskWeight,
        typosquatRiskScore,
    } = derived;

    return (
        <div className="metrics-grid">

            <div className="metric-card">

                <div className="metric-label">
                    BLAST RADIUS SCORE
                </div>

                <div className="metric-value">
                    {formatPercentage(
                        blastRiskScore
                    )}
                </div>

                <div className="metric-subtext">
                    Weight:
                    {" "}
                    {formatPercentage(
                        blastRiskWeight * 100
                    )}
                </div>

            </div>


            <div className="metric-card">

                <div className="metric-label">
                    AI TYPOSQUAT SCORE
                </div>

                <div className="metric-value">
                    {formatPercentage(
                        typosquatRiskScore
                    )}
                </div>

                <div className="metric-subtext">
                    {formatNumber(
                        suspiciousTyposquatPackages
                    )}{" "}
                    suspicious package(s)
                </div>

            </div>


            <div className="metric-card">

                <div className="metric-label">
                    UNIQUE PACKAGE NAMES CHECKED
                </div>

                <div className="metric-value">
                    {formatNumber(
                        typosquatPackagesChecked
                    )}
                </div>

                <div className="metric-subtext">
                    AI typosquat analysis
                </div>

            </div>


            <div className="metric-card">

                <div className="metric-label">
                    DETECTIONS
                </div>

                <div className="metric-value">
                    {formatNumber(
                        totalTyposquatDetections
                    )}
                </div>

                <div className="metric-subtext">
                    Typosquat findings
                </div>

            </div>

        </div>
    );
}

export default RiskComponentCards;
