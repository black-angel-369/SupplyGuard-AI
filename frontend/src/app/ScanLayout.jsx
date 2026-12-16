import { useEffect, useState } from "react";
import { Link, Outlet, useParams } from "react-router-dom";
import { useShell } from "./shellContext";
import { downloadReport, isScanId } from "../api/scanApiV2";
import EcosystemBadge from "../components/EcosystemBadge";
import RiskBadge from "../components/RiskBadge";
import { EmptyState, ErrorState, LoadingState } from "../components/States";
import { useScanResult } from "../hooks/useScanJob";
import { useUnifiedResultModel } from "../hooks/useUnifiedResultModel";
import { formatDate, formatScore } from "../utils/format";
import { saveLatestScanRef } from "../utils/storage";
import "../pages/pages.css";

/*
 * Parent route of #/scans/:scanId/*: loads the result once and gives
 * every result page {model, result, reload} through the outlet
 * context. A scan without a result yet (409) links to its progress.
 */
export default function ScanLayout() {
    const [downloadError, setDownloadError] = useState("");
    const { scanId } = useParams();
    const { status, result, error, errorStatus, reload } = useScanResult(scanId);
    const model = useUnifiedResultModel(result);
    const { setCurrentScan } = useShell();

    useEffect(() => {
        if (!model) {
            return;
        }

        setCurrentScan({
            scanId,
            name: model.projectName,
            score: model.unified?.project_score ?? null,
            level: model.unified?.level ?? null,
        });
        saveLatestScanRef(scanId, result, model.partial ? "completed_partial" : "completed");
    }, [model, result, scanId, setCurrentScan]);

    if (!isScanId(scanId)) {
        return (
            <ErrorState title="Invalid scan id" message="Scan ids are 32 lowercase hexadecimal characters.">
                <Link className="sg-button" to="/reports">Open scan history</Link>
            </ErrorState>
        );
    }

    if (status === "loading") {
        return <LoadingState label="Loading scan result…" rows={6} />;
    }

    if (status === "error") {
        if (errorStatus === 409) {
            return (
                <EmptyState
                    title="This scan has no result yet"
                    action={<Link className="sg-button primary" to={`/scans/${scanId}/progress`}>View progress</Link>}
                >
                    {error}
                </EmptyState>
            );
        }

        return (
            <ErrorState
                title={errorStatus === 404 ? "Scan not found" : "Could not load the scan result"}
                message={error}
                onRetry={errorStatus === 404 ? undefined : reload}
            >
                <Link className="sg-link" to="/reports">Open scan history</Link>
            </ErrorState>
        );
    }

    return (
        <div className="sg-page">
            <header className="sg-scan-header">
                <div className="sg-scan-header-main">
                    <p className="sg-eyebrow">{model.mode === "investigate" ? "Package investigation" : "Security scan"}</p>
                    <h1 data-testid="scan-title">{model.projectName}</h1>
                    <div className="sg-scan-header-meta">
                        {model.ecosystems.map((ecosystem) => <EcosystemBadge key={ecosystem} ecosystem={ecosystem} />)}
                        {model.unified && (
                            <>
                                <span className="sg-chip">Score {formatScore(model.unified.project_score)}</span>
                                <RiskBadge level={model.unified.level} />
                            </>
                        )}
                        <span className="sg-muted">{formatDate(model.scan.created_at)}</span>
                    </div>
                </div>
                <div className="sg-scan-header-actions">
                    <button
                        className="sg-button"
                        type="button"
                        onClick={() => downloadReport(scanId, "json").catch((error) => setDownloadError(error.message))}
                        data-testid="download-report-json"
                    >
                        ⤓ JSON report
                    </button>
                    <button
                        className="sg-button primary"
                        type="button"
                        onClick={() => downloadReport(scanId, "pdf").catch((error) => setDownloadError(error.message))}
                        data-testid="download-report-pdf"
                    >
                        ⤓ PDF report
                    </button>
                </div>
            </header>
            {downloadError && <p className="sg-alert" role="alert">{downloadError}</p>}
            <Outlet context={{ model, result, reload }} />
        </div>
    );
}
