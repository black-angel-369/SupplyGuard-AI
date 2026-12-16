/*
 * Browser storage for the latest scan.
 *
 * supplyguard_latest_scan_ref (v2): {scanId, summary, savedAt} only;
 * the result itself stays on the backend.
 * supplyguard_latest_scan / supplyguard_latest_file (v1): still read
 * for the legacy view and the dashboard fallback, written only by the
 * legacy flow.
 *
 * Every access is wrapped: storage can be blocked (SecurityError) or
 * full (QuotaExceededError); the app works without it.
 */

import { isScanId } from "../api/scanApiV2";

export const LATEST_SCAN_REF_KEY = "supplyguard_latest_scan_ref";

export const LEGACY_SCAN_KEY = "supplyguard_latest_scan";

export const LEGACY_FILE_KEY = "supplyguard_latest_file";

// {scanId: summary} of results viewed in this browser (newest 50).
export const SCAN_SUMMARIES_KEY = "supplyguard_scan_summaries";

const MAX_SUMMARIES = 50;
const ACCOUNT_OWNER_KEY = "supplyguard_account_owner";
const ACCOUNT_SCAN_KEYS = [
    LATEST_SCAN_REF_KEY,
    SCAN_SUMMARIES_KEY,
    LEGACY_SCAN_KEY,
    LEGACY_FILE_KEY,
];

const isPlainObject = (value) => typeof value === "object" && value !== null && !Array.isArray(value);

// The v1 restore rule from App.jsx: an object with a dependency graph object.
export function isSavedScan(value) {
    return isPlainObject(value) && isPlainObject(value.dependency_graph);
}

export function readJson(key) {
    try {
        const raw = localStorage.getItem(key);

        return raw ? JSON.parse(raw) : null;
    } catch (error) {
        console.error(`Failed to read ${key}:`, error);
        return null;
    }
}

export function writeJson(key, value) {
    try {
        localStorage.setItem(key, JSON.stringify(value));
        return true;
    } catch (error) {
        if (error?.name === "QuotaExceededError") {
            console.error(`Browser storage is full; ${key} was not saved.`);
        } else {
            console.error(`Failed to save ${key}:`, error);
        }

        return false;
    }
}

export function readLatestScanRef() {
    const value = readJson(LATEST_SCAN_REF_KEY);

    return isPlainObject(value) && isScanId(value.scanId) ? value : null;
}

/*
 * The small summary kept per scan: project name, score, level,
 * status, package and finding counts, level distribution, coverage.
 */
export function summarizeResult(result, status = "completed") {
    const unified = result?.unified || {};

    return {
        projectName: result?.project?.name || result?.scan?.input_name || "Scan",
        score: typeof unified.project_score === "number" ? unified.project_score : null,
        level: unified.level || null,
        status,
        packages: unified.coverage?.packages_total ?? null,
        behavioralPercent: unified.coverage?.engines?.behavioral?.percent ?? null,
        distribution: unified.distribution || null,
        findings: unified.counts?.findings ?? null,
        ecosystems: Object.keys(result?.project?.ecosystems || {}),
    };
}

/*
 * Store {scanId, summary, savedAt} for a finished v2 scan (and cache
 * its summary for the dashboard's recent-scans list).
 */
export function saveLatestScanRef(scanId, result, status = "completed") {
    if (!isScanId(scanId)) {
        return false;
    }

    const summary = summarizeResult(result, status);

    saveScanSummary(scanId, summary);

    return writeJson(LATEST_SCAN_REF_KEY, { scanId, summary, savedAt: new Date().toISOString() });
}

export function readScanSummaries() {
    const value = readJson(SCAN_SUMMARIES_KEY);

    return isPlainObject(value) ? value : {};
}

export function saveScanSummary(scanId, summary) {
    if (!isScanId(scanId)) {
        return false;
    }

    const all = readScanSummaries();

    delete all[scanId];

    const entries = [[scanId, { ...summary, savedAt: new Date().toISOString() }], ...Object.entries(all)];

    return writeJson(SCAN_SUMMARIES_KEY, Object.fromEntries(entries.slice(0, MAX_SUMMARIES)));
}

export function forgetScanSummary(scanId) {
    const all = readScanSummaries();

    if (all[scanId]) {
        delete all[scanId];
        writeJson(SCAN_SUMMARIES_KEY, all);
    }
}

export function clearLatestScanRef(scanId) {
    try {
        if (!scanId || readLatestScanRef()?.scanId === scanId) {
            localStorage.removeItem(LATEST_SCAN_REF_KEY);
        }
    } catch (error) {
        console.error("Failed to clear the latest scan reference:", error);
    }
}

export function clearAccountScanData() {
    try {
        ACCOUNT_SCAN_KEYS.forEach((key) => localStorage.removeItem(key));
    } catch (error) {
        console.error("Failed to clear account scan data:", error);
    }
}

export function setAccountScanOwner(userId) {
    try {
        if (localStorage.getItem(ACCOUNT_OWNER_KEY) !== userId) {
            clearAccountScanData();
        }
        if (userId) {
            localStorage.setItem(ACCOUNT_OWNER_KEY, userId);
        } else {
            localStorage.removeItem(ACCOUNT_OWNER_KEY);
        }
    } catch (error) {
        console.error("Failed to scope browser scan data to the account:", error);
    }
}

/*
 * The saved v1 scan (validated as App.jsx did), or null. Logs the same
 * messages App.jsx logged, so existing behaviour is unchanged.
 */
export function readLegacyScan() {
    try {
        const saved = localStorage.getItem(LEGACY_SCAN_KEY);
        const parsed = saved ? JSON.parse(saved) : null;

        if (parsed !== null && !isSavedScan(parsed)) {
            console.error("Ignoring saved SupplyGuard scan with an unexpected format.");
            return null;
        }

        return parsed;
    } catch (error) {
        console.error("Failed to restore latest SupplyGuard scan:", error);
        return null;
    }
}

export function readLegacyFileName() {
    try {
        return localStorage.getItem(LEGACY_FILE_KEY) || "";
    } catch (error) {
        console.error("Failed to restore latest SupplyGuard file name:", error);
        return "";
    }
}

export function saveLegacyScan(data, fileName) {
    const saved = writeJson(LEGACY_SCAN_KEY, data);

    if (fileName) {
        try {
            localStorage.setItem(LEGACY_FILE_KEY, fileName);
        } catch (error) {
            console.error("Failed to save latest SupplyGuard file name:", error);
        }
    }

    return saved;
}
