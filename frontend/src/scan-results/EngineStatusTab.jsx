// Engine Status tab: pipeline stages and engine coverage.
function EngineStatusTab({ derived }) {

    const {
        analysisStage,
        completedEngines,
        totalEngines,
        engineCompletion,
    } = derived;

    return (
        <div>

            <div
                className="panel"
                style={{
                    marginBottom: "20px",
                }}
            >

                <div className="panel-header">

                    <div>

                        <div className="section-label">
                            PIPELINE HEALTH
                        </div>

                        <h3>
                            Security Engine Coverage
                        </h3>

                    </div>

                    <strong
                        style={{
                            color: "#38bdf8",
                        }}
                    >
                        {completedEngines} / {totalEngines}
                    </strong>

                </div>


                <div
                    style={{
                        height: "7px",
                        borderRadius: "999px",
                        background:
                            "rgba(255,255,255,0.06)",
                        overflow: "hidden",
                    }}
                >

                    <div
                        style={{
                            width:
                                `${engineCompletion}%`,
                            height: "100%",
                            background:
                                "linear-gradient(90deg, #00d9ff, #38bdf8)",
                            borderRadius: "999px",
                            transition:
                                "width 0.5s ease",
                        }}
                    />

                </div>

            </div>


            <div className="engine-grid">

                <div className="engine-card">

                    <div className="engine-card-header">

                        <div>

                            <div className="section-label">
                                ENGINE
                            </div>

                            <h3>
                                File Validation
                            </h3>

                        </div>

                        <span
                            className={
                                analysisStage.file_validation ===
                                    "complete"
                                    ? "engine-status verified"
                                    : "engine-status pending"
                            }
                        >
                            {analysisStage.file_validation ===
                                "complete"
                                ? "Verified"
                                : "Pending"}
                        </span>

                    </div>

                    <p>
                        Uploaded dependency file validation
                        and temporary file processing.
                    </p>

                </div>


                <div className="engine-card">

                    <div className="engine-card-header">

                        <div>

                            <div className="section-label">
                                ENGINE
                            </div>

                            <h3>
                                Package Lock Parser
                            </h3>

                        </div>

                        <span
                            className={
                                analysisStage.package_lock_parser ===
                                    "complete"
                                    ? "engine-status verified"
                                    : "engine-status pending"
                            }
                        >
                            {analysisStage.package_lock_parser ===
                                "complete"
                                ? "Verified"
                                : "Pending"}
                        </span>

                    </div>

                    <p>
                        Extracts package versions,
                        dependencies and package metadata.
                    </p>

                </div>


                <div className="engine-card">

                    <div className="engine-card-header">

                        <div>

                            <div className="section-label">
                                ENGINE
                            </div>

                            <h3>
                                Dependency Graph
                            </h3>

                        </div>

                        <span
                            className={
                                analysisStage.dependency_graph ===
                                    "complete"
                                    ? "engine-status verified"
                                    : "engine-status pending"
                            }
                        >
                            {analysisStage.dependency_graph ===
                                "complete"
                                ? "Verified"
                                : "Pending"}
                        </span>

                    </div>

                    <p>
                        Builds the directed dependency graph
                        from the npm lockfile.
                    </p>

                </div>


                <div className="engine-card">

                    <div className="engine-card-header">

                        <div>

                            <div className="section-label">
                                ENGINE
                            </div>

                            <h3>
                                Blast Radius
                            </h3>

                        </div>

                        <span
                            className={
                                analysisStage.blast_radius ===
                                    "complete"
                                    ? "engine-status verified"
                                    : "engine-status pending"
                            }
                        >
                            {analysisStage.blast_radius ===
                                "complete"
                                ? "Verified"
                                : "Pending"}
                        </span>

                    </div>

                    <p>
                        Calculates dependency reachability
                        using BFS traversal.
                    </p>

                </div>


                <div className="engine-card">

                    <div className="engine-card-header">

                        <div>

                            <div className="section-label">
                                ENGINE
                            </div>

                            <h3>
                                AI Typosquat Detector
                            </h3>

                        </div>

                        <span
                            className={
                                analysisStage.typosquat ===
                                    "complete"
                                    ? "engine-status verified"
                                    : "engine-status pending"
                            }
                        >
                            {analysisStage.typosquat ===
                                "complete"
                                ? "Verified"
                                : "Pending"}
                        </span>

                    </div>

                    <p>
                        AI package-name similarity analysis is
                        active and included in the current
                        security assessment.
                    </p>

                </div>


                <div className="engine-card">

                    <div className="engine-card-header">

                        <div>

                            <div className="section-label">
                                ENGINE
                            </div>

                            <h3>
                                Risk Aggregation
                            </h3>

                        </div>

                        <span
                            className={
                                analysisStage.risk_aggregation ===
                                    "complete"
                                    ? "engine-status verified"
                                    : "engine-status pending"
                            }
                        >
                            {analysisStage.risk_aggregation ===
                                "complete"
                                ? "Verified"
                                : "Pending"}
                        </span>

                    </div>

                    <p>
                        Combines Blast Radius and AI Typosquat
                        scores using the configured weighted
                        risk model.
                    </p>

                </div>

            </div>

        </div>
    );
}

export default EngineStatusTab;
