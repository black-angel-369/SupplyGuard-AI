import { useCallback, useEffect, useState } from "react";
import { Link } from "react-router-dom";
import "./pages.css";
import { deleteScan, downloadReport, listScans, RESULT_STATUSES, TERMINAL_STATUSES } from "../api/scanApiV2";
import DisclaimerNote from "../components/DisclaimerNote";
import EcosystemBadge from "../components/EcosystemBadge";
import RiskBadge from "../components/RiskBadge";
import { EmptyState, ErrorState, LoadingState } from "../components/States";
import { buildScanReport, downloadScanReport } from "../scan-results/exportReport";
import { useScanResultsModel } from "../scan-results/useScanResultsModel";
import { formatDate, formatScore, humanize } from "../utils/format";
import { clearLatestScanRef, forgetScanSummary, readLegacyFileName, readLegacyScan, readScanSummaries } from "../utils/storage";

const PAGE_SIZE = 20;

function LegacyExport() {
    const [legacyScan] = useState(readLegacyScan);
    const derived = useScanResultsModel(legacyScan);

    if (!legacyScan) {
        return null;
    }

    const fileName = readLegacyFileName() || "package-lock.json";

    return (
        <section className="sg-card sg-section" data-testid="legacy-export">
            <h2>Export current view (v1)</h2>
            <p className="sg-muted" style={{ margin: 0 }}>
                The latest v1 scan saved in this browser ({derived.project?.name || fileName}) can still be exported
                with the original &quot;Export Report&quot; JSON format.
            </p>
            <div>
                <button
                    type="button"
                    className="sg-button"
                    onClick={() => downloadScanReport(buildScanReport(derived, { name: fileName }), derived.project)}
                    data-testid="export-v1-json"
                >
                    ⤓ Export v1 JSON
                </button>
            </div>
        </section>
    );
}

function ScanRow({ item, summary, onDelete, onDownload }) {
    const [confirming, setConfirming] = useState(false);
    const [busy, setBusy] = useState(false);
    const hasResult = RESULT_STATUSES.includes(item.status);
    const finished = TERMINAL_STATUSES.includes(item.status);

    const remove = async () => {
        setBusy(true);

        try {
            await onDelete(item.scan_id);
        } finally {
            setBusy(false);
            setConfirming(false);
        }
    };

    return (
        <li className="sg-card" data-testid="report-row" data-scan-id={item.scan_id}>
            <div style={{ display: "flex", flexWrap: "wrap", gap: 12, justifyContent: "space-between", alignItems: "center" }}>
                <div style={{ minWidth: 0 }}>
                    <div style={{ display: "flex", flexWrap: "wrap", gap: 8, alignItems: "center" }}>
                        <strong style={{ overflowWrap: "anywhere" }}>{summary?.projectName || item.input_name}</strong>
                        {(summary?.ecosystems || []).map((eco) => <EcosystemBadge key={eco} ecosystem={eco} />)}
                        {summary?.level && <RiskBadge level={summary.level} />}
                        <span className="sg-chip">{humanize(item.status)}</span>
                    </div>
                    <p className="sg-muted" style={{ margin: "4px 0 0", fontSize: 13 }}>
                        {formatDate(item.created_at)} · {item.input_kind} · {item.input_name}
                        {summary ? ` · score ${formatScore(summary.score)}` : ""} · <span className="sg-mono">{item.scan_id.slice(0, 8)}</span>
                    </p>
                </div>
                <div style={{ display: "flex", flexWrap: "wrap", gap: 8 }}>
                    {hasResult ? (
                        <>
                            <Link className="sg-button small" to={`/scans/${item.scan_id}`}>Open</Link>
                            <button className="sg-button small" type="button" onClick={() => onDownload(item.scan_id, "json")} data-testid="report-json-link">
                                ⤓ JSON
                            </button>
                            <button className="sg-button small primary" type="button" onClick={() => onDownload(item.scan_id, "pdf")} data-testid="report-pdf-link">
                                ⤓ PDF
                            </button>
                        </>
                    ) : (
                        <Link className="sg-button small" to={`/scans/${item.scan_id}/progress`}>Progress</Link>
                    )}
                    {finished &&
                        (confirming ? (
                            <>
                                <button type="button" className="sg-button small danger" onClick={remove} disabled={busy} data-testid="confirm-delete">
                                    {busy ? "Deleting…" : "Confirm delete"}
                                </button>
                                <button type="button" className="sg-button small" onClick={() => setConfirming(false)}>Keep</button>
                            </>
                        ) : (
                            <button type="button" className="sg-button small" onClick={() => setConfirming(true)} data-testid="delete-scan">
                                Delete
                            </button>
                        ))}
                </div>
            </div>
        </li>
    );
}

/*
 * #/reports: scan history from the backend with JSON / PDF report
 * downloads, delete, and the v1 JSON export of the legacy scan.
 */
export default function ReportsPage() {
    const [offset, setOffset] = useState(0);
    const [reloadToken, setReloadToken] = useState(0);
    // Keyed by page + reload, so a new request shows "loading" without
    // resetting state inside the effect.
    const key = `${offset}#${reloadToken}`;
    const [loaded, setLoaded] = useState({ key: null, status: "loading", items: [], total: 0, error: "" });
    const state = loaded.key === key ? loaded : { ...loaded, status: "loading" };
    const [actionError, setActionError] = useState("");
    const onDownload = useCallback(async (scanId, format) => {
        setActionError("");
        try {
            await downloadReport(scanId, format);
        } catch (error) {
            setActionError(error.message || "The report could not be downloaded.");
        }
    }, []);
    const summaries = readScanSummaries();

    useEffect(() => {
        const controller = new AbortController();

        listScans({ limit: PAGE_SIZE, offset }, controller.signal)
            .then((page) => setLoaded({ key, status: "ready", items: page.items || [], total: page.total || 0, error: "" }))
            .catch((error) => {
                if (!controller.signal.aborted) {
                    setLoaded({ key, status: "error", items: [], total: 0, error: error.message });
                }
            });

        return () => controller.abort();
    }, [offset, key]);

    const onDelete = useCallback(async (scanId) => {
        setActionError("");

        try {
            await deleteScan(scanId);
            forgetScanSummary(scanId);
            clearLatestScanRef(scanId);
            setReloadToken((value) => value + 1);
        } catch (error) {
            setActionError(error.message || "The scan could not be deleted.");
        }
    }, []);

    return (
        <div className="sg-page">
            <header className="sg-page-header">
                <div>
                    <p className="sg-eyebrow">Security reports</p>
                    <h1>Scan history and reports</h1>
                    <p>
                        Download the structured JSON report or the PDF of any completed scan. Reports state their
                        coverage and limitations; partial scans are labelled.
                    </p>
                </div>
                <Link className="sg-button primary" to="/scan/new">New scan</Link>
            </header>
            <DisclaimerNote compact />

            {actionError && <p className="sg-alert" role="alert">{actionError}</p>}

            {state.status === "loading" && <LoadingState label="Loading scan history…" />}
            {state.status === "error" && (
                <ErrorState title="Scan history unavailable" message={state.error} onRetry={() => setReloadToken((value) => value + 1)} />
            )}
            {state.status === "ready" && state.items.length === 0 && (
                <EmptyState title="No scans stored yet" action={<Link className="sg-button primary" to="/scan/new">Start a scan</Link>}>
                    Completed scans appear here with their JSON and PDF reports. Try the sample
                    <code className="sg-mono"> dependency_test/package-lock.json</code>.
                </EmptyState>
            )}
            {state.status === "ready" && state.items.length > 0 && (
                <>
                    <ul className="sg-list-plain" data-testid="report-list">
                        {state.items.map((item) => (
                            <ScanRow key={item.scan_id} item={item} summary={summaries[item.scan_id]} onDelete={onDelete} onDownload={onDownload} />
                        ))}
                    </ul>
                    {state.total > PAGE_SIZE && (
                        <nav className="sg-pagination" aria-label="History pages" style={{ border: 0 }}>
                            <button type="button" className="sg-button small" disabled={offset === 0} onClick={() => setOffset(Math.max(0, offset - PAGE_SIZE))}>
                                Newer
                            </button>
                            <span>
                                {offset + 1}–{Math.min(offset + PAGE_SIZE, state.total)} of {state.total}
                            </span>
                            <button type="button" className="sg-button small" disabled={offset + PAGE_SIZE >= state.total} onClick={() => setOffset(offset + PAGE_SIZE)}>
                                Older
                            </button>
                        </nav>
                    )}
                </>
            )}

            <LegacyExport />
        </div>
    );
}
