import {
    formatNumber,
    formatPercentage,
} from "../formatters";

// Overview: dependency ratio, density, suspicious packages, hotspot.
function SecurityIntelligenceStrip({ derived }) {

    const {
        suspiciousTyposquatPackages,
        maxBlastRadius,
        maxBlastPackage,
        directDependencyRatio,
        graphDensity,
    } = derived;

    return (
        <div
            style={{
                display: "grid",
                gridTemplateColumns:
                    "repeat(auto-fit, minmax(180px, 1fr))",
                gap: "12px",
                marginBottom: "20px",
            }}
        >

            <div
                className="metric-card"
                style={{
                    padding: "15px",
                }}
            >

                <div className="metric-label">
                    DIRECT DEPENDENCY RATIO
                </div>

                <div className="metric-value">
                    {formatPercentage(
                        directDependencyRatio
                    )}
                </div>

                <div className="metric-subtext">
                    Direct package share
                </div>

            </div>


            <div
                className="metric-card"
                style={{
                    padding: "15px",
                }}
            >

                <div className="metric-label">
                    GRAPH DENSITY
                </div>

                <div className="metric-value">
                    {formatPercentage(
                        graphDensity
                    )}
                </div>

                <div className="metric-subtext">
                    Relationship density
                </div>

            </div>


            <div
                className="metric-card"
                style={{
                    padding: "15px",
                }}
            >

                <div className="metric-label">
                    SUSPICIOUS PACKAGES
                </div>

                <div className="metric-value">
                    {formatNumber(
                        suspiciousTyposquatPackages
                    )}
                </div>

                <div className="metric-subtext">
                    AI typosquat findings
                </div>

            </div>


            <div
                className="metric-card"
                style={{
                    padding: "15px",
                }}
            >

                <div className="metric-label">
                    TOP HOTSPOT
                </div>

                <div
                    className="metric-value"
                    style={{
                        fontSize: "18px",
                        overflow: "hidden",
                        textOverflow: "ellipsis",
                        whiteSpace: "nowrap",
                    }}
                >
                    {maxBlastPackage?.package ||
                        "None"}
                </div>

                <div className="metric-subtext">
                    {formatPercentage(
                        maxBlastRadius
                    )}{" "}
                    blast radius
                </div>

            </div>

        </div>
    );
}

export default SecurityIntelligenceStrip;
