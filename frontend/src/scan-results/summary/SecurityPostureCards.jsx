import {
    formatNumber,
    formatPercentage,
} from "../formatters";

// Summary cards: posture, high-impact exposure, typosquat rate, engine coverage.
function SecurityPostureCards({ derived }) {

    const {
        highImpactPackages,
        overallRisk,
        riskCoverage,
        typosquatDetectionRate,
        completedEngines,
        totalEngines,
        engineCompletion,
    } = derived;

    return (
        <div
            style={{
                display: "grid",
                gridTemplateColumns:
                    "repeat(auto-fit, minmax(210px, 1fr))",
                gap: "16px",
                marginBottom: "20px",
            }}
        >

            <div
                className="metric-card"
                style={{
                    position: "relative",
                    overflow: "hidden",
                }}
            >

                <div className="metric-label">
                    SECURITY POSTURE
                </div>

                <div
                    className="metric-value"
                    style={{
                        fontSize: "28px",
                    }}
                >
                    {overallRisk}
                </div>

                <div className="metric-subtext">
                    Backend risk classification
                </div>

            </div>


            <div
                className="metric-card"
                style={{
                    position: "relative",
                    overflow: "hidden",
                }}
            >

                <div className="metric-label">
                    HIGH-IMPACT EXPOSURE
                </div>

                <div className="metric-value">
                    {formatPercentage(
                        riskCoverage
                    )}
                </div>

                <div className="metric-subtext">
                    {formatNumber(
                        highImpactPackages
                    )}{" "}
                    critical/high packages
                </div>

            </div>


            <div
                className="metric-card"
                style={{
                    position: "relative",
                    overflow: "hidden",
                }}
            >

                <div className="metric-label">
                    TYPOSQUAT DETECTION RATE
                </div>

                <div className="metric-value">
                    {formatPercentage(
                        typosquatDetectionRate
                    )}
                </div>

                <div className="metric-subtext">
                    Suspicious packages / checked
                </div>

            </div>


            <div
                className="metric-card"
                style={{
                    position: "relative",
                    overflow: "hidden",
                }}
            >

                <div className="metric-label">
                    ENGINE COVERAGE
                </div>

                <div className="metric-value">
                    {formatPercentage(
                        engineCompletion
                    )}
                </div>

                <div className="metric-subtext">
                    {completedEngines} / {totalEngines} engines complete
                </div>

            </div>

        </div>
    );
}

export default SecurityPostureCards;
