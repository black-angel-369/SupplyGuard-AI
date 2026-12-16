import { Doughnut } from "react-chartjs-2";
import {
    formatPercentage,
    getRiskClass,
} from "./formatters";

// Overall risk gauge, component contributions and risk doughnut.
function RiskSummary({ derived }) {

    const {
        overallScore,
        weightedBlastContribution,
        weightedTyposquatContribution,
        maxBlastRadius,
        maxBlastPackage,
        overallRisk,
        riskDescription,
        doughnutData,
        doughnutOptions,
    } = derived;

    return (
        <div className="risk-summary-grid">

            <div className="risk-score-card">

                <div className="risk-score-header">

                    <div>

                        <div className="section-label">
                            OVERALL SECURITY RISK
                        </div>

                        <h2>
                            {overallRisk}
                        </h2>

                    </div>


                    <div
                        className={`risk-badge ${getRiskClass(
                            overallRisk
                        )}`}
                    >
                        {overallRisk}
                    </div>

                </div>


                <div className="risk-score-main">

                    <div className="score-circle">

                        <svg
                            className="score-gauge-svg"
                            viewBox="0 0 110 110"
                        >

                            <defs>

                                <linearGradient
                                    id="scoreCircleGrad"
                                    x1="0%"
                                    y1="0%"
                                    x2="100%"
                                    y2="100%"
                                >

                                    <stop
                                        offset="0%"
                                        stopColor="#00d9ff"
                                    />

                                    <stop
                                        offset="60%"
                                        stopColor="#38bdf8"
                                    />

                                    <stop
                                        offset="100%"
                                        stopColor="#ff4d6d"
                                    />

                                </linearGradient>

                            </defs>


                            <circle
                                className="score-gauge-bg"
                                cx="55"
                                cy="55"
                                r="46"
                            />


                            <circle
                                className="score-gauge-val"
                                cx="55"
                                cy="55"
                                r="46"
                                style={{
                                    strokeDasharray: "289",

                                    strokeDashoffset:
                                        `${289 *
                                        (
                                            1 -
                                            Math.min(
                                                overallScore,
                                                100
                                            ) /
                                            100
                                        )
                                        }`,
                                }}
                            />

                        </svg>


                        <div className="score-circle-text">

                            <strong>
                                {overallScore.toFixed(2)}
                            </strong>

                            <span>
                                / 100
                            </span>

                        </div>


                        <div className="score-radar-sweep"></div>

                    </div>


                    <div className="score-explanation">

                        <h3>
                            Aggregated Security Risk
                        </h3>

                        <p>
                            {riskDescription}
                        </p>


                        <div
                            style={{
                                display: "grid",
                                gridTemplateColumns:
                                    "repeat(2, minmax(0, 1fr))",
                                gap: "10px",
                                marginTop: "14px",
                            }}
                        >

                            <div
                                style={{
                                    padding: "11px",
                                    borderRadius: "10px",
                                    background:
                                        "rgba(0, 217, 255, 0.05)",
                                    border:
                                        "1px solid rgba(0, 217, 255, 0.12)",
                                }}
                            >

                                <span
                                    style={{
                                        display: "block",
                                        fontSize: "10px",
                                        color: "#72859a",
                                        letterSpacing:
                                            "0.08em",
                                        marginBottom: "5px",
                                    }}
                                >
                                    BLAST CONTRIBUTION
                                </span>

                                <strong
                                    style={{
                                        color: "#38bdf8",
                                        fontSize: "16px",
                                    }}
                                >
                                    {weightedBlastContribution.toFixed(
                                        2
                                    )}
                                </strong>

                                <small
                                    style={{
                                        color: "#72859a",
                                        marginLeft: "5px",
                                    }}
                                >
                                    / 100
                                </small>

                            </div>


                            <div
                                style={{
                                    padding: "11px",
                                    borderRadius: "10px",
                                    background:
                                        "rgba(168, 85, 247, 0.05)",
                                    border:
                                        "1px solid rgba(168, 85, 247, 0.12)",
                                }}
                            >

                                <span
                                    style={{
                                        display: "block",
                                        fontSize: "10px",
                                        color: "#72859a",
                                        letterSpacing:
                                            "0.08em",
                                        marginBottom: "5px",
                                    }}
                                >
                                    TYPOSQUAT CONTRIBUTION
                                </span>

                                <strong
                                    style={{
                                        color: "#c084fc",
                                        fontSize: "16px",
                                    }}
                                >
                                    {weightedTyposquatContribution.toFixed(
                                        2
                                    )}
                                </strong>

                                <small
                                    style={{
                                        color: "#72859a",
                                        marginLeft: "5px",
                                    }}
                                >
                                    / 100
                                </small>

                            </div>

                        </div>


                        {maxBlastPackage && (

                            <p
                                style={{
                                    marginTop: "14px",
                                }}
                            >

                                Highest dependency impact is
                                {" "}
                                <strong>
                                    {maxBlastPackage.package}
                                </strong>
                                {" "}
                                at
                                {" "}
                                <strong>
                                    {formatPercentage(
                                        maxBlastRadius
                                    )}
                                </strong>.

                            </p>

                        )}

                    </div>

                </div>

            </div>


            <div className="risk-chart-card">

                <div className="section-label">
                    RISK DISTRIBUTION
                </div>

                <div className="chart-container">

                    <Doughnut
                        data={doughnutData}
                        options={doughnutOptions}
                    />

                </div>

            </div>

        </div>
    );
}

export default RiskSummary;
