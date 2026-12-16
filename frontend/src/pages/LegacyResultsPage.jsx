import { useRef, useState } from "react";
import { useNavigate } from "react-router-dom";
import ScanPage from "../ScanPage";
import ScanProgress from "../ScanProgress";
import ScanResults from "../ScanResults";
import { requestScan } from "../scanApi";
import { useShell } from "../app/shellContext";
import { readLegacyFileName, readLegacyScan, saveLegacyScan } from "../utils/storage";

const NO_SCAN_RETRY = { file: null, error: "" };

/*
 * #/legacy: the v1 flow that App.jsx ran before Phase 8, unchanged:
 * ScanPage (package-lock.json only) -> POST /api/v1/scan with
 * ScanProgress and cancel -> ScanResults, retry on error, and the
 * supplyguard_latest_scan / supplyguard_latest_file restore.
 */
export default function LegacyResultsPage() {
    const navigate = useNavigate();
    const { health } = useShell();
    const [scanResults, setScanResults] = useState(readLegacyScan);
    const [selectedFile, setSelectedFile] = useState(() => {
        const name = readLegacyFileName();

        return name ? { name } : null;
    });
    const [page, setPage] = useState(() => (readLegacyScan() ? "results" : "scan"));
    const [scanningFile, setScanningFile] = useState(null);
    const [scanRetry, setScanRetry] = useState(NO_SCAN_RETRY);
    const scanControllerRef = useRef(null);

    const startScan = async (file) => {
        scanControllerRef.current?.abort();

        const controller = new AbortController();
        scanControllerRef.current = controller;

        setScanningFile(file);
        setScanRetry(NO_SCAN_RETRY);
        setPage("progress");

        try {
            const data = await requestScan(file, controller.signal);

            if (scanControllerRef.current !== controller) {
                return;
            }

            setSelectedFile(file);
            setScanResults(data);
            saveLegacyScan(data, file?.name || "");
            setPage("results");
        } catch (error) {
            if (controller.signal.aborted) {
                return;
            }

            console.error("SupplyGuard Scan API Error:", error);
            setScanRetry({ file, error: error.message || "An unexpected error occurred." });
            setPage("scan");
        } finally {
            if (scanControllerRef.current === controller) {
                scanControllerRef.current = null;
            }
        }
    };

    const cancelScan = () => {
        scanControllerRef.current?.abort();
        scanControllerRef.current = null;
        setScanRetry({ file: scanningFile, error: "" });
        setPage("scan");
    };

    // The v1 screens are dark-only; they keep a dark surface in both themes.
    if (page === "progress") {
        return <div className="sg-legacy-embed sg-legacy-surface"><ScanProgress file={scanningFile} onCancel={cancelScan} /></div>;
    }

    if (page === "results" && scanResults) {
        return (
            <div className="sg-legacy-embed sg-legacy-surface">
            <ScanResults
                file={selectedFile}
                data={scanResults}
                onBack={() => navigate("/")}
                onNewScan={() => setPage("scan")}
            />
            </div>
        );
    }

    return (
        <div className="sg-legacy-embed sg-legacy-surface">
        <ScanPage
            backendHealth={health || { status: "checking", engines: {}, unavailableEngines: [] }}
            initialFile={scanRetry.file}
            initialError={scanRetry.error}
            onBack={() => {
                setScanRetry(NO_SCAN_RETRY);
                navigate("/");
            }}
            onStartScan={startScan}
        />
        </div>
    );
}
