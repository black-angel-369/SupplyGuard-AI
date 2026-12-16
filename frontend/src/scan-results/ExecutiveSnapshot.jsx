import {
    formatNumber,
} from "./formatters";

// Executive Risk Snapshot panel.
function ExecutiveSnapshot({ derived }) {

    const {
        totalPackages,
        totalRelationships,
        overallScore,
        highImpactPackages,
        riskScoreClass,
    } = derived;

    return (
        <div
            className="panel"
            style={{
                marginBottom: "20px",
            }}
        >

            <div className="panel-header">

                <div>

                    <div className="section-label">
                        SECURITY INTELLIGENCE
                    </div>

                    <h3>
                        Executive Risk Snapshot
                    </h3>

                </div>

                <span className="panel-count">
                    LIVE
                </span>

            </div>


            <div
                style={{
                    display: "grid",
                    gridTemplateColumns:
                        "repeat(auto-fit, minmax(220px, 1fr))",
                    gap: "14px",
                }}
            >

                <div
                    style={{
                        padding: "16px",
                        borderRadius: "12px",
                        background:
                            "rgba(255,255,255,0.025)",
                        border:
                            "1px solid rgba(255,255,255,0.07)",
                    }}
                >

                    <div
                        style={{
                            fontSize: "10px",
                            color: "#72859a",
                            letterSpacing: "0.08em",
                            marginBottom: "8px",
                        }}
                    >
                        OVERALL SCORE
                    </div>

                    <strong
                        style={{
                            fontSize: "24px",
                            color:
                                riskScoreClass === "critical"
                                    ? "#ff4d6d"
                                    : riskScoreClass === "high"
                                        ? "#f59e0b"
                                        : riskScoreClass === "medium"
                                            ? "#38bdf8"
                                            : "#10b981",
                        }}
                    >
                        {overallScore.toFixed(2)}
                    </strong>

                    <div
                        style={{
                            marginTop: "5px",
                            fontSize: "12px",
                            color: "#94a3b8",
                        }}
                    >
                        Aggregated backend score
                    </div>

                </div>


                <div
                    style={{
                        padding: "16px",
                        borderRadius: "12px",
                        background:
                            "rgba(255,255,255,0.025)",
                        border:
                            "1px solid rgba(255,255,255,0.07)",
                    }}
                >

                    <div
                        style={{
                            fontSize: "10px",
                            color: "#72859a",
                            letterSpacing: "0.08em",
                            marginBottom: "8px",
                        }}
                    >
                        ATTACK SURFACE
                    </div>

                    <strong
                        style={{
                            fontSize: "24px",
                            color: "#38bdf8",
                        }}
                    >
                        {formatNumber(
                            totalPackages
                        )}
                    </strong>

                    <div
                        style={{
                            marginTop: "5px",
                            fontSize: "12px",
                            color: "#94a3b8",
                        }}
                    >
                        Packages in dependency graph
                    </div>

                </div>


                <div
                    style={{
                        padding: "16px",
                        borderRadius: "12px",
                        background:
                            "rgba(255,255,255,0.025)",
                        border:
                            "1px solid rgba(255,255,255,0.07)",
                    }}
                >

                    <div
                        style={{
                            fontSize: "10px",
                            color: "#72859a",
                            letterSpacing: "0.08em",
                            marginBottom: "8px",
                        }}
                    >
                        DEPENDENCY EXPOSURE
                    </div>

                    <strong
                        style={{
                            fontSize: "24px",
                            color:
                                highImpactPackages > 0
                                    ? "#f59e0b"
                                    : "#10b981",
                        }}
                    >
                        {formatNumber(
                            highImpactPackages
                        )}
                    </strong>

                    <div
                        style={{
                            marginTop: "5px",
                            fontSize: "12px",
                            color: "#94a3b8",
                        }}
                    >
                        Critical + High impact
                    </div>

                </div>


                <div
                    style={{
                        padding: "16px",
                        borderRadius: "12px",
                        background:
                            "rgba(255,255,255,0.025)",
                        border:
                            "1px solid rgba(255,255,255,0.07)",
                    }}
                >

                    <div
                        style={{
                            fontSize: "10px",
                            color: "#72859a",
                            letterSpacing: "0.08em",
                            marginBottom: "8px",
                        }}
                    >
                        GRAPH RELATIONSHIPS
                    </div>

                    <strong
                        style={{
                            fontSize: "24px",
                            color: "#c084fc",
                        }}
                    >
                        {formatNumber(
                            totalRelationships
                        )}
                    </strong>

                    <div
                        style={{
                            marginTop: "5px",
                            fontSize: "12px",
                            color: "#94a3b8",
                        }}
                    >
                        Dependency relationships mapped
                    </div>

                </div>

            </div>

        </div>
    );
}

export default ExecutiveSnapshot;
