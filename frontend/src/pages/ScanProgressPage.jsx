import { useEffect, useState } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";
import "../ScanProgress.css";
import "./pages.css";
import { cancelScan, isScanId, RESULT_STATUSES } from "../api/scanApiV2";
import { ErrorState, LoadingState } from "../components/States";
import { useScanJob } from "../hooks/useScanJob";
import { formatDuration, humanize } from "../utils/format";

const STAGE_ICONS = {
    pending: "·",
    running: "↻",
    completed: "✓",
    skipped: "–",
    unavailable: "!",
    failed: "✕",
};

// What each backend stage does (names from backend/services/orchestrator.py).
const STAGE_DESCRIPTIONS = {
    validate: "Validate the uploaded files",
    parse: "Parse lockfiles",
    graph: "Build dependency graphs",
    blast: "Blast radius and reverse impact",
    typosquat: "AI typosquat detection",
    package_metadata: "Registry metadata and downloads",
    maintainer: "Maintainer trust and publishing analysis",
    package_acquisition: "Deep-scan selection and package sources",
    behavioral: "Behavioral code analysis and version diff",
    exposure: "Exposure: entry points, paths, scope",
    aggregate: "Legacy V1/V2 risk aggregation",
    unified: "Unified risk assessment",
    serialize: "Report JSON",
};

function formatElapsed(totalSeconds) {
    const seconds = Math.max(0, Math.floor(totalSeconds));

    return `${Math.floor(seconds / 60)}:${String(seconds % 60).padStart(2, "0")}`;
}

function stageDuration(stage) {
    if (typeof stage.duration_seconds === "number") {
        return stage.duration_seconds;
    }

    if (stage.started_at && stage.finished_at) {
        return (new Date(stage.finished_at) - new Date(stage.started_at)) / 1000;
    }

    return null;
}

function useElapsed(job) {
    const [now, setNow] = useState(() => Date.now());
    const running = job && !["completed", "completed_partial", "failed", "cancelled"].includes(job.status);

    useEffect(() => {
        if (!running) {
            return undefined;
        }

        const timer = setInterval(() => setNow(Date.now()), 1000);

        return () => clearInterval(timer);
    }, [running]);

    if (!job?.created_at) {
        return 0;
    }

    const end = running ? now : new Date(job.updated_at || job.created_at).getTime();

    return (end - new Date(job.created_at).getTime()) / 1000;
}

/*
 * #/scans/:scanId/progress: the real stage list of an /api/v2 job,
 * polled until it finishes. Completed scans open their results;
 * completed_partial shows what was skipped and links to the results.
 */
export default function ScanProgressPage() {
    const { scanId } = useParams();
    const navigate = useNavigate();
    const { job, error, polling, refresh } = useScanJob(scanId);
    const [cancelling, setCancelling] = useState(false);
    const [cancelError, setCancelError] = useState("");
    const elapsed = useElapsed(job);

    useEffect(() => {
        if (job?.status === "completed") {
            navigate(`/scans/${scanId}`, { replace: true });
        }
    }, [job?.status, navigate, scanId]);

    if (!isScanId(scanId)) {
        return <ErrorState title="Invalid scan id" message="Scan ids are 32 lowercase hexadecimal characters." />;
    }

    if (!job) {
        return error ? (
            <ErrorState title="Could not load the scan" message={error} onRetry={refresh}>
                <Link className="sg-link" to="/scan/new">Start a new scan</Link>
            </ErrorState>
        ) : (
            <LoadingState label="Loading scan status…" />
        );
    }

    const stages = job.stages || [];
    const finished = stages.filter((stage) => !["pending", "running"].includes(stage.status)).length;
    const percent = stages.length ? Math.round((finished / stages.length) * 100) : 0;
    const active = stages.find((stage) => stage.status === "running");
    const done = !polling;

    const cancel = async () => {
        setCancelling(true);
        setCancelError("");

        try {
            await cancelScan(scanId);
            refresh();
        } catch (err) {
            setCancelError(err.message || "The scan could not be cancelled.");
        } finally {
            setCancelling(false);
        }
    };

    return (
        <div className="sg-page" data-testid="progress-page" data-status={job.status}>
            <header className="sg-page-header">
                <div>
                    <p className="sg-eyebrow">
                        {done ? "Security analysis finished" : "Security analysis in progress"}
                    </p>
                    <h1>{job.input_name}</h1>
                    <p>
                        {job.input_kind === "investigation" ? "Package investigation" : `Input: ${job.input_kind}`} · status{" "}
                        <strong data-testid="job-status">{humanize(job.status)}</strong>
                    </p>
                </div>
                {!done && (
                    <button
                        type="button"
                        className="cancel-scan-button"
                        onClick={cancel}
                        disabled={cancelling}
                        data-testid="cancel-scan"
                    >
                        {cancelling ? "Cancelling…" : "Cancel Scan"}
                    </button>
                )}
            </header>

            {error && <p className="sg-alert" role="status">{error} Still retrying…</p>}
            {cancelError && <p className="sg-alert" role="alert">{cancelError}</p>}

            {job.status === "completed_partial" && (
                <div className="sg-banner" role="status" data-testid="partial-notice">
                    <span className="sg-banner-icon" aria-hidden="true">⚠</span>
                    <div>
                        <strong>Completed with partial coverage: the time budget was reached.</strong>
                        Some analysis was skipped; the results say exactly what.{" "}
                        <Link className="sg-link" to={`/scans/${scanId}`} data-testid="partial-results-link">
                            View partial results
                        </Link>
                    </div>
                </div>
            )}

            {job.status === "failed" && (
                <ErrorState title="The scan failed" message={job.error_detail || "The scan stopped with an error."}>
                    <Link className="sg-button" to="/scan/new">Start a new scan</Link>
                </ErrorState>
            )}

            {job.status === "cancelled" && (
                <ErrorState title="The scan was cancelled" message={job.error_detail || "Cancelled by user."}>
                    <Link className="sg-button" to="/scan/new">Start again</Link>
                </ErrorState>
            )}

            {RESULT_STATUSES.includes(job.status) && job.status === "completed" && (
                <Link className="sg-button primary" to={`/scans/${scanId}`}>View results</Link>
            )}

            <section className="progress-card">
                <div className="scanner-container">
                    {!done && (
                        <>
                            <div className="scanner-ring ring-one"></div>
                            <div className="scanner-ring ring-two"></div>
                            <div className="scanner-ring ring-three"></div>
                        </>
                    )}
                    <div className="scanner-core">
                        <span data-testid="elapsed">{formatElapsed(elapsed)}</span>
                        <small>ELAPSED</small>
                    </div>
                    {!done && <div className="scanner-line"></div>}
                </div>

                <div className="progress-info">
                    <span className="progress-label">CURRENT OPERATION</span>
                    <h3>{active ? STAGE_DESCRIPTIONS[active.name] || humanize(active.name) : humanize(job.status)}</h3>
                    <p>{active?.detail || `${finished} of ${stages.length} stages finished.`}</p>
                    <div className="progress-bar-wrapper">
                        <div
                            className="progress-bar-track"
                            role="progressbar"
                            aria-label="Stages finished"
                            aria-valuemin={0}
                            aria-valuemax={100}
                            aria-valuenow={percent}
                        >
                            <div className="progress-bar-fill" style={{ width: `${percent}%` }}></div>
                        </div>
                    </div>
                </div>
            </section>

            <section className="sg-section" aria-label="Analysis stages">
                <h2>Analysis stages</h2>
                <ol className="sg-stage-list">
                    {stages.map((stage) => {
                        const duration = stageDuration(stage);

                        return (
                            <li
                                key={stage.name}
                                className="sg-stage"
                                data-testid="stage-row"
                                data-stage={stage.name}
                                data-status={stage.status}
                            >
                                <span className="icon" aria-hidden="true">{STAGE_ICONS[stage.status] || "?"}</span>
                                <div>
                                    <strong>{STAGE_DESCRIPTIONS[stage.name] || humanize(stage.name)}</strong>
                                    <small className="sg-mono">{stage.name}</small>
                                    {stage.detail && <small>{stage.detail}</small>}
                                </div>
                                <div className="meta">
                                    <div>{humanize(stage.status)}</div>
                                    <div>{duration === null ? "" : formatDuration(duration)}</div>
                                </div>
                            </li>
                        );
                    })}
                </ol>
            </section>
        </div>
    );
}
