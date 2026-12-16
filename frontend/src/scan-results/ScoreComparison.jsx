import { ScoringMethodologyNote } from "./InterpretationNotes";
import {
    getRiskClass,
} from "./formatters";

// Risk score comparison: baseline V1 vs experimental V2 model.
function ScoreComparison({ derived }) {

    const {
        experimentalModel,
        hasScoringComparison,
        baselineScore,
        experimentalScore,
        baselineRiskLevel,
        experimentalRiskLevel,
        scoringDifference,
    } = derived;

    return (
        <div
            className="panel"
            style={{
                marginBottom: "20px",
                padding: "24px",
                userSelect: "none",
                WebkitUserSelect: "none",
                cursor: "default",
            }}
        >
            <div className="panel-header">

                <div>

                    <div className="section-label">
                        RISK MODEL INTELLIGENCE
                    </div>

                    <h3>
                        Scoring Methodology Comparison
                    </h3>

                </div>

                <span className="panel-count">
                    V2 EXPERIMENTAL
                </span>

            </div>


            {hasScoringComparison ? (

                <>

                    {/* ==============================================
                        BASELINE AND EXPERIMENTAL MODEL CARDS
                    ============================================== */}

                    <div
                        style={{
                            display: "grid",

                            gridTemplateColumns:
                                "repeat(auto-fit, minmax(220px, 1fr))",

                            gap: "16px",

                            marginBottom: "18px",
                        }}
                    >

                        {[
                            {
                                title: "BASELINE V1",

                                score: baselineScore,

                                level: baselineRiskLevel,

                                accent: "#38bdf8",

                                note:
                                    "Current primary score: dependency reach + typosquat",
                            },

                            {
                                title: "EXPERIMENTAL V2",

                                score: experimentalScore,

                                level: experimentalRiskLevel,

                                accent: "#c084fc",

                                note:
                                    "Structural exposure (reach + reverse impact) + typosquat",
                            },

                        ].map((model) => (

                            <div
                                key={model.title}

                                className="metric-card"

                                style={{
                                    padding: "20px",

                                    border:
                                        `1px solid ${model.accent}55`,

                                    minWidth: 0,
                                }}
                            >

                                <div className="metric-label">

                                    {model.title}

                                </div>


                                <div
                                    className="metric-value"

                                    style={{
                                        color: model.accent,

                                        fontSize: "34px",

                                        marginTop: "10px",
                                    }}
                                >

                                    {model.score.toFixed(2)}

                                    <span
                                        style={{
                                            fontSize: "12px",

                                            color: "#94a3b8",

                                            marginLeft: "6px",
                                        }}
                                    >
                                        / 100
                                    </span>

                                </div>


                                <div
                                    className={`risk-badge ${
                                        model.level === "NOT PROVIDED"
                                            ? ""
                                            : getRiskClass(model.level)
                                    }`}

                                    style={{
                                        display: "inline-block",

                                        marginTop: "10px",
                                    }}
                                >

                                    {model.level}

                                </div>


                                <p
                                    style={{
                                        color: "#94a3b8",

                                        fontSize: "12px",

                                        lineHeight: "1.6",

                                        margin: "12px 0 0",
                                    }}
                                >

                                    {model.note}

                                </p>

                            </div>

                        ))}

                    </div>


                    {/* ==============================================
                        COMPONENT BREAKDOWN
                    ============================================== */}

                    <div
                        style={{
                            display: "grid",

                            gridTemplateColumns:
                                "repeat(auto-fit, minmax(145px, 1fr))",

                            gap: "12px",

                            marginBottom: "16px",
                        }}
                    >

                        {[
                            [
                                "DEPENDENCY REACH",

                                experimentalModel.dependency_reach_score,

                                "#38bdf8",
                            ],

                            [
                                "REVERSE IMPACT",

                                experimentalModel.reverse_impact_score,

                                "#f59e0b",
                            ],

                            [
                                "STRUCTURAL EXPOSURE",

                                experimentalModel.structural_exposure_score,

                                "#c084fc",
                            ],

                            [
                                "TYPOSQUAT",

                                experimentalModel.typosquat_score,

                                "#10b981",
                            ],

                        ].map(([label, score, color]) => (

                            <div
                                key={label}

                                className="metric-card"

                                style={{
                                    padding: "15px",

                                    minWidth: 0,
                                }}
                            >

                                <div className="metric-label">

                                    {label}

                                </div>


                                <div
                                    className="metric-value"

                                    style={{
                                        color,

                                        fontSize: "23px",

                                        marginTop: "8px",
                                    }}
                                >

                                    {score == null ||
                                    !Number.isFinite(Number(score))

                                        ? "—"

                                        : Number(score).toFixed(2)}

                                </div>

                            </div>

                        ))}

                    </div>


                    {/* ==============================================
                        SCORE DIFFERENCE
                    ============================================== */}

                    <div
                        style={{
                            display: "flex",

                            alignItems: "center",

                            justifyContent: "space-between",

                            flexWrap: "wrap",

                            gap: "12px",

                            padding: "15px",

                            borderRadius: "12px",

                            background:
                                "rgba(56, 189, 248, 0.04)",

                            border:
                                "1px solid rgba(56, 189, 248, 0.14)",

                            userSelect: "none",

                            WebkitUserSelect: "none",

                            cursor: "default",
                        }}
                    >

                        <div>

                            <strong
                                style={{
                                    color: "#e2e8f0",

                                    fontSize: "13px",
                                }}
                            >

                                Model Score Difference

                            </strong>


                            <div
                                style={{
                                    color: "#94a3b8",

                                    fontSize: "11px",

                                    marginTop: "4px",
                                }}
                            >

                                Experimental V2 minus Baseline V1

                            </div>

                        </div>


                        <strong
                            style={{
                                color: "#38bdf8",

                                fontSize: "24px",
                            }}
                        >

                            {scoringDifference > 0 ? "+" : ""}

                            {Number(scoringDifference).toFixed(2)}

                        </strong>

                    </div>


                    {/* ==============================================
                        SCORING METHODOLOGY
                    ============================================== */}

                    <ScoringMethodologyNote derived={derived} />

                </>

            ) : (

                <div className="empty-state">

                    Experimental scoring data is unavailable.

                    Run a fresh scan with the updated backend;
                    the existing baseline score remains available.

                </div>

            )}

        </div>
    );
}

export default ScoreComparison;
