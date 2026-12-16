import { useEffect, useState } from "react";
import "./ScanProgress.css";

/*
 * Shown while POST /api/v1/scan is in flight. The backend reports no
 * intermediate progress, so this screen is indeterminate: it shows
 * real elapsed time only. App switches to results (or back to the
 * scan page with an error) the moment the response arrives.
 */

// What the server runs for every scan (informational, not timed).
const PIPELINE_STEPS = [
    {
        title: "Dependency file validation",
        description: "Checking the uploaded package-lock.json"
    },
    {
        title: "Dependency graph building",
        description: "Mapping package relationships"
    },
    {
        title: "Blast radius calculation",
        description: "Calculating dependency impact"
    },
    {
        title: "AI Typosquat analysis",
        description: "Checking package-name similarity"
    },
    {
        title: "Security risk aggregation",
        description: "Preparing overall security assessment"
    }
];

function formatElapsed(totalSeconds) {
    const minutes = Math.floor(totalSeconds / 60);
    const seconds = totalSeconds % 60;

    return `${minutes}:${String(seconds).padStart(2, "0")}`;
}

function ScanProgress({ file, onCancel }) {
    const [elapsedSeconds, setElapsedSeconds] = useState(0);

    useEffect(() => {
        const startedAt = Date.now();

        const timer = setInterval(() => {
            setElapsedSeconds(
                Math.floor((Date.now() - startedAt) / 1000)
            );
        }, 1000);

        return () => clearInterval(timer);
    }, []);

    return (
        <div className="progress-page">

            {/* Background decoration */}
            <div className="progress-glow progress-glow-one"></div>
            <div className="progress-glow progress-glow-two"></div>

            {/* Header */}
            <header className="progress-header">

                <div className="progress-brand">
                    <div className="progress-brand-icon">
                        S
                    </div>

                    <div>
                        <h1>
                            SupplyGuard
                        </h1>

                        <span>
                            Supply Chain Security
                        </span>
                    </div>
                </div>

                <div className="progress-security-status">
                    <span className="progress-status-dot"></span>
                    Secure Analysis Environment
                </div>

            </header>


            {/* Main Content */}
            <main className="progress-main" aria-busy="true">

                {/* Top label */}
                <p className="progress-eyebrow">
                    SECURITY ANALYSIS IN PROGRESS
                </p>


                {/* Main heading */}
                <h2>
                    Analyzing your project
                </h2>

                <p className="progress-subtitle">
                    SupplyGuard is analyzing your dependencies
                    for supply-chain security risks. Results open
                    automatically as soon as the analysis finishes.
                </p>


                {/* File Information */}
                <div className="scanning-file">

                    <div className="file-icon">
                        JSON
                    </div>

                    <div className="file-information">

                        <strong>
                            {file?.name || "package-lock.json"}
                        </strong>

                        <span>
                            Uploaded dependency lockfile
                        </span>

                    </div>

                    <div className="file-status">
                        <span></span>
                        Scanning
                    </div>

                </div>


                {/* Progress Card */}
                <section className="progress-card">

                    {/* Scanner Graphic */}
                    <div className="scanner-container">

                        <div className="scanner-ring ring-one"></div>
                        <div className="scanner-ring ring-two"></div>
                        <div className="scanner-ring ring-three"></div>

                        <div className="scanner-core">
                            <span>
                                {formatElapsed(elapsedSeconds)}
                            </span>

                            <small>
                                ELAPSED
                            </small>
                        </div>

                        <div className="scanner-line"></div>

                    </div>


                    {/* Progress Text */}
                    <div className="progress-info">

                        <span className="progress-label">
                            CURRENT OPERATION
                        </span>

                        <h3>
                            Running security analysis
                        </h3>

                        <p>
                            The server is building the dependency graph
                            and running every security engine. Large
                            lockfiles take longer.
                        </p>


                        {/* Indeterminate Progress Bar */}
                        <div className="progress-bar-wrapper">

                            <div
                                className="progress-bar-track indeterminate"
                                role="progressbar"
                                aria-label="Security analysis in progress"
                                aria-valuetext={`Analyzing, ${formatElapsed(elapsedSeconds)} elapsed`}
                            >

                                <div className="progress-bar-fill"></div>

                            </div>

                        </div>

                    </div>

                </section>


                {/* Analysis Pipeline */}
                <section className="analysis-progress">

                    <div className="analysis-progress-header">

                        <div>
                            <span>
                                ANALYSIS PIPELINE
                            </span>

                            <h3>
                                Security engines
                            </h3>
                        </div>

                        <small>
                            Runs on the server
                        </small>

                    </div>


                    <div className="progress-steps">

                        {PIPELINE_STEPS.map((step, index) => (
                            <div
                                className="progress-step"
                                key={step.title}
                            >

                                <div className="step-indicator">
                                    {index + 1}
                                </div>

                                <div className="step-content">

                                    <strong>
                                        {step.title}
                                    </strong>

                                    <span>
                                        {step.description}
                                    </span>

                                </div>

                            </div>
                        ))}

                    </div>

                </section>


                {/* Bottom Information */}
                <div className="progress-footer">

                    <div className="processing-message">

                        <span className="processing-pulse"></span>

                        <p>
                            Please keep this window open while
                            SupplyGuard completes the analysis.
                        </p>

                    </div>

                    <button
                        type="button"
                        className="cancel-scan-button"
                        onClick={onCancel}
                    >
                        Cancel Scan
                    </button>

                </div>

            </main>

        </div>
    );
}

export default ScanProgress;
