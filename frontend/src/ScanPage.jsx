import { useState } from "react";
import "./ScanPage.css";

// The backend only analyzes npm lockfiles (lockfileVersion 3).
const REQUIRED_FILENAME = "package-lock.json";

/*
 * Checked before upload, so a wrong file never reaches the backend.
 * Kept distinct from backend errors, which describe problems inside
 * a correctly named lockfile.
 */
function getFilenameError(file) {
    if (file.name === REQUIRED_FILENAME) {
        return "";
    }

    return (
        `"${file.name}" can't be scanned. SupplyGuard only accepts a ` +
        `file named exactly ${REQUIRED_FILENAME} (npm lockfile v3). ` +
        "Please choose your project's package-lock.json."
    );
}

/*
 * initialFile / initialError: set by App when a scan failed, so the
 * user lands back here with the same file selected and the reason.
 * backendHealth: the useBackendHealth() result, polled once in App.
 */
function ScanPage({
    onBack,
    onStartScan,
    backendHealth,
    initialFile = null,
    initialError = "",
}) {
    const [selectedFile, setSelectedFile] = useState(initialFile);
    const [error, setError] = useState(initialError);
    // "filename" (rejected before upload) or "scan" (backend/network).
    const [errorKind, setErrorKind] = useState("scan");
    const {
        status: backendStatus,
        unavailableEngines,
    } = backendHealth;

    const handleFileChange = (event) => {
        const file = event.target.files[0];

        if (!file) {
            return;
        }

        const filenameError = getFilenameError(file);

        if (filenameError) {
            setSelectedFile(null);
            setErrorKind("filename");
            setError(filenameError);

            // Allow re-selecting the same file after renaming it.
            event.target.value = "";
            return;
        }

        setSelectedFile(file);
        setError("");
    };

    const handleBrowseClick = (event) => {
        event.stopPropagation();

        const fileInput = document.getElementById("dependency-file");

        if (fileInput) {
            fileInput.click();
        }
    };

    const handleStartScan = () => {
        if (!selectedFile) {
            setErrorKind("filename");
            setError(
                `Please select your ${REQUIRED_FILENAME} before starting the scan.`
            );
            return;
        }

        const filenameError = getFilenameError(selectedFile);

        if (filenameError) {
            setErrorKind("filename");
            setError(filenameError);
            return;
        }

        setError("");

        // App uploads the file and shows ScanProgress while the
        // request is in flight.
        if (onStartScan) {
            onStartScan(selectedFile);
        }
    };

    return (
        <div className="scan-page">

            {/* =========================
                PAGE HEADER
            ========================== */}
            <div className="scan-page-header">

                <div>
                    {/* Back Button */}
                    <button
                        className="back-button"
                        onClick={onBack}
                    >
                        ← Back to Dashboard
                    </button>

                    <p className="scan-eyebrow">
                        SUPPLY CHAIN SECURITY
                    </p>

                    <h1>
                        New Security Scan
                    </h1>

                    <p className="scan-description">
                        Analyze your project dependencies for
                        supply-chain security risks.
                    </p>
                </div>

                {/* =========================
                    CENTRAL RADAR GRAPHIC
                ========================== */}
                <div className="header-graphic-center">
                    <div className="radar-scanner">

                        <div className="radar-circle inner"></div>

                        <div className="radar-circle outer"></div>

                        <div className="radar-sweep"></div>

                        <div className="radar-dot dot-1"></div>

                        <div className="radar-dot dot-2"></div>

                        <div className="radar-dot dot-3"></div>

                    </div>
                </div>

                {/* Engine Status */}
                <div className={`scan-engine-status ${backendStatus}`}>
                    <span className={`scan-status-dot ${backendStatus}`}></span>
                    {backendStatus === "online" && "Backend connected · Engines ready"}
                    {backendStatus === "degraded" &&
                        `Backend connected · Unavailable: ${unavailableEngines
                            .map((engine) => engine.label)
                            .join(", ")}`}
                    {backendStatus === "offline" && "Backend offline · Run 'uvicorn backend.main:app'"}
                    {backendStatus === "checking" && "Connecting to backend..."}
                </div>

            </div>


            {/* =========================
                MAIN SCAN LAYOUT
            ========================== */}
            <div className="scan-layout">

                {/* =========================
                    01 — UPLOAD SECTION
                ========================== */}
                <section className="scan-panel">

                    <div className="scan-panel-title">

                        <div>

                            <span className="scan-label">
                                01
                            </span>

                            <div>

                                <h2>
                                    Project Dependency File
                                </h2>

                                <p>
                                    Upload the dependency file you
                                    want SupplyGuard to analyze.
                                </p>

                            </div>

                        </div>

                    </div>


                    {/* =========================
                        FILE UPLOAD AREA
                    ========================== */}
                    <div
                        className="upload-zone"
                        onClick={() => {
                            const fileInput =
                                document.getElementById(
                                    "dependency-file"
                                );

                            if (fileInput) {
                                fileInput.click();
                            }
                        }}
                    >

                        {/* Hidden File Input */}
                        <input
                            id="dependency-file"
                            type="file"
                            accept=".json"
                            style={{
                                display: "none"
                            }}
                            onChange={handleFileChange}
                        />


                        {/* Upload Icon */}
                        <div className="upload-icon">
                            ↑
                        </div>


                        {/* =========================
                            FILE SELECTED
                        ========================== */}
                        {selectedFile ? (
                            <>

                                <h3>
                                    {selectedFile.name}
                                </h3>

                                <p>
                                    File selected successfully
                                </p>

                                <button
                                    type="button"
                                    className="browse-button"
                                    onClick={handleBrowseClick}
                                >
                                    Choose Another File
                                </button>

                            </>
                        ) : (

                            /* =========================
                                NO FILE SELECTED
                            ========================== */
                            <>

                                <h3>
                                    Drop your dependency file here
                                </h3>

                                <p>
                                    or choose a file from your computer
                                </p>

                                <button
                                    type="button"
                                    className="browse-button"
                                    onClick={handleBrowseClick}
                                >
                                    Browse Files
                                </button>

                            </>
                        )}


                        {/* Supported Files */}
                        <div className="supported-files">

                            Supported:

                            <span>
                                package-lock.json (v3)
                            </span>

                        </div>

                    </div>

                    {/* File / Backend Error */}
                    {error && (
                        <div
                            role="alert"
                            data-error-kind={errorKind}
                            style={{
                                marginTop: "14px",
                                padding: "12px 16px",
                                borderRadius: "10px",
                                background: "#fff1f2",
                                border: "1px solid #fecdd3",
                                color: "#be123c",
                                fontSize: "14px",
                            }}
                        >
                            <strong>
                                {errorKind === "filename"
                                    ? "Unsupported file"
                                    : "Scan failed"}
                            </strong>
                            {" "}
                            ⚠ {error}
                        </div>
                    )}

                </section>


                {/* =========================
                    02 — PROJECT INFORMATION
                ========================== */}
                <section className="scan-panel">

                    <div className="scan-panel-title">

                        <div>

                            <span className="scan-label">
                                02
                            </span>

                            <div>

                                <h2>
                                    Project Information
                                </h2>

                                <p>
                                    Provide some context about the
                                    project being scanned.
                                </p>

                            </div>

                        </div>

                    </div>


                    {/* Project Name */}
                    <div className="form-group">

                        <label>
                            Project Name
                        </label>

                        <input
                            type="text"
                            placeholder="e.g. My Web Application"
                        />

                    </div>


                    {/* Project Description */}
                    <div className="form-group">

                        <label>
                            Project Description
                        </label>

                        <textarea
                            rows="6"
                            placeholder="Describe your project and its purpose..."
                        ></textarea>

                    </div>


                    {/* Information Box */}
                    <div className="scan-info-box">

                        <span>
                            ⓘ
                        </span>

                        <p>
                            SupplyGuard will use this information
                            to provide additional context for the
                            security analysis.
                        </p>

                    </div>

                </section>

            </div>


            {/* =========================
                03 — SECURITY ANALYSIS
            ========================== */}
            <section className="analysis-section">

                <div className="analysis-heading">

                    <div>

                        <span className="scan-label">
                            03
                        </span>

                        <div>

                            <h2>
                                Security Analysis
                            </h2>

                            <p>
                                The following SupplyGuard engines
                                will analyze your project.
                            </p>

                        </div>

                    </div>

                </div>


                {/* Analysis Engines */}
                <div className="analysis-engines">

                    {/* AI Typosquat */}
                    <div className="analysis-engine">

                        <div className="analysis-engine-icon">
                            AI
                        </div>

                        <div>

                            <strong>
                                AI Typosquat Detector
                            </strong>

                            <span>
                                Detects suspicious package-name
                                similarities.
                            </span>

                        </div>

                        <div className="ready-badge">
                            Ready
                        </div>

                    </div>


                    {/* Blast Radius */}
                    <div className="analysis-engine">

                        <div className="analysis-engine-icon">
                            BR
                        </div>

                        <div>

                            <strong>
                                Blast Radius Engine
                            </strong>

                            <span>
                                Calculates dependency impact
                                and reachability.
                            </span>

                        </div>

                        <div className="ready-badge">
                            Ready
                        </div>

                    </div>


                    {/* Dependency Graph */}
                    <div className="analysis-engine">

                        <div className="analysis-engine-icon">
                            DG
                        </div>

                        <div>

                            <strong>
                                Dependency Graph
                            </strong>

                            <span>
                                Maps relationships between
                                project dependencies.
                            </span>

                        </div>

                        <div className="ready-badge">
                            Ready
                        </div>

                    </div>

                </div>

            </section>


            {/* =========================
                SCAN ACTION
            ========================== */}
            <section className="scan-action">

                <div>

                    <span className="scan-label">
                        READY TO ANALYZE?
                    </span>

                    <h2>
                        Start your security assessment
                    </h2>

                    <p>
                        SupplyGuard will analyze your dependencies
                        and generate a comprehensive security
                        assessment.
                    </p>

                </div>


                {/* Start Scan Button */}
                <button
                    className="start-scan-button"
                    type="button"
                    onClick={handleStartScan}
                >

                    Start Security Scan

                    <span>
                        →
                    </span>

                </button>

            </section>

        </div>
    );
}

export default ScanPage;