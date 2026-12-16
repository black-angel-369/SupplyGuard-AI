import {
    formatNumber,
    formatPercentage,
} from "../formatters";

// Overview: AI typosquat findings.
function TyposquatSection({ derived }) {

    const {
        typosquatFindings,
        typosquatPackagesChecked,
        suspiciousTyposquatPackages,
        totalTyposquatDetections,
        typosquatDetectionRate,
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
                        AI SUPPLY-CHAIN INTELLIGENCE
                    </div>

                    <h3>
                        Typosquat Detection
                    </h3>

                </div>

                <span
                    className={`risk-badge ${suspiciousTyposquatPackages > 0
                        ? "high"
                        : "low"
                        }`}
                >
                    {suspiciousTyposquatPackages > 0
                        ? "ATTENTION"
                        : "CLEAR"}
                </span>

            </div>


            <div
                style={{
                    display: "grid",
                    gridTemplateColumns:
                        "repeat(auto-fit, minmax(200px, 1fr))",
                    gap: "14px",
                }}
            >

                <div
                    style={{
                        padding: "16px",
                        borderRadius: "12px",
                        background:
                            "rgba(168, 85, 247, 0.05)",
                        border:
                            "1px solid rgba(168, 85, 247, 0.12)",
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
                        UNIQUE PACKAGE NAMES CHECKED
                    </div>

                    <strong
                        style={{
                            fontSize: "25px",
                            color: "#c084fc",
                        }}
                    >
                        {formatNumber(
                            typosquatPackagesChecked
                        )}
                    </strong>

                </div>


                <div
                    style={{
                        padding: "16px",
                        borderRadius: "12px",
                        background:
                            "rgba(255, 77, 109, 0.05)",
                        border:
                            "1px solid rgba(255, 77, 109, 0.12)",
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
                        SUSPICIOUS
                    </div>

                    <strong
                        style={{
                            fontSize: "25px",
                            color:
                                suspiciousTyposquatPackages >
                                    0
                                    ? "#ff4d6d"
                                    : "#10b981",
                        }}
                    >
                        {formatNumber(
                            suspiciousTyposquatPackages
                        )}
                    </strong>

                </div>


                <div
                    style={{
                        padding: "16px",
                        borderRadius: "12px",
                        background:
                            "rgba(56, 189, 248, 0.05)",
                        border:
                            "1px solid rgba(56, 189, 248, 0.12)",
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
                        DETECTIONS
                    </div>

                    <strong
                        style={{
                            fontSize: "25px",
                            color: "#38bdf8",
                        }}
                    >
                        {formatNumber(
                            totalTyposquatDetections
                        )}
                    </strong>

                </div>


                <div
                    style={{
                        padding: "16px",
                        borderRadius: "12px",
                        background:
                            "rgba(16, 185, 129, 0.05)",
                        border:
                            "1px solid rgba(16, 185, 129, 0.12)",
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
                        DETECTION RATE
                    </div>

                    <strong
                        style={{
                            fontSize: "25px",
                            color:
                                suspiciousTyposquatPackages >
                                    0
                                    ? "#ff4d6d"
                                    : "#10b981",
                        }}
                    >
                        {formatPercentage(
                            typosquatDetectionRate
                        )}
                    </strong>

                </div>

            </div>


            {typosquatFindings.length > 0 && (

                <div
                    style={{
                        marginTop: "16px",
                        padding: "14px",
                        borderRadius: "10px",
                        background:
                            "rgba(255, 77, 109, 0.05)",
                        border:
                            "1px solid rgba(255, 77, 109, 0.15)",
                    }}
                >

                    <strong
                        style={{
                            display: "block",
                            marginBottom: "8px",
                            color: "#ff8098",
                        }}
                    >
                        Suspicious package findings detected
                    </strong>

                    <span
                        style={{
                            color: "#94a3b8",
                            fontSize: "12px",
                        }}
                    >
                        Review the package-name similarity
                        findings before accepting affected
                        dependencies into the project.
                    </span>

                </div>

            )}

        </div>
    );
}

export default TyposquatSection;
