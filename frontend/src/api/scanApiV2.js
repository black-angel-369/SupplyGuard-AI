/*
 * /api/v2 client (asynchronous scan jobs, Phases 1-7).
 *
 * Every function that puts a scan id into a URL validates it against
 * SCAN_ID_PATTERN first, so a URL is never built from an unchecked
 * value. Node ids for the impact endpoint are URL-encoded.
 */

import { ApiError, apiRequest, fetchWithFallback } from "./http";

export const SCAN_ID_PATTERN = /^[0-9a-f]{32}$/;

const BASE = "/api/v2/scans";

// Statuses after which a job never changes again.
export const TERMINAL_STATUSES = ["completed", "completed_partial", "failed", "cancelled"];

// Statuses whose result (and reports) can be fetched.
export const RESULT_STATUSES = ["completed", "completed_partial"];

export function isScanId(value) {
    return typeof value === "string" && SCAN_ID_PATTERN.test(value);
}

function scanPath(scanId, suffix = "") {
    if (!isScanId(scanId)) {
        throw new ApiError("Invalid scan id.", 400);
    }

    return `${BASE}/${scanId}${suffix}`;
}

/*
 * Start a scan. input is an array of File objects (1-5 dependency
 * files, multipart "files" field), a single File, or an investigation
 * request {mode: "investigate", packages: [...], as_of?}.
 */
export function submitScan(input, signal) {
    if (input && !Array.isArray(input) && !(input instanceof Blob) && input.mode === "investigate") {
        return apiRequest(BASE, { method: "POST", json: input, signal });
    }

    const files = Array.isArray(input) ? input : [input];
    const form = new FormData();

    for (const file of files) {
        form.append("files", file, file.name);
    }

    return apiRequest(BASE, { method: "POST", body: form, signal });
}

export function getScan(scanId, signal) {
    return apiRequest(scanPath(scanId), { signal });
}

export function getResult(scanId, signal) {
    return apiRequest(scanPath(scanId, "/result"), { signal });
}

export function listScans({ limit = 20, offset = 0 } = {}, signal) {
    const query = new URLSearchParams({
        limit: String(Math.max(1, Math.min(100, Number(limit) || 20))),
        offset: String(Math.max(0, Number(offset) || 0)),
    });

    return apiRequest(`${BASE}?${query}`, { signal });
}

export function cancelScan(scanId, signal) {
    return apiRequest(scanPath(scanId, "/cancel"), { method: "POST", signal });
}

export function deleteScan(scanId, signal) {
    return apiRequest(scanPath(scanId), { method: "DELETE", signal });
}

export function getImpact(scanId, nodeId, { k = 5 } = {}, signal) {
    if (typeof nodeId !== "string" || !nodeId.includes("::")) {
        return Promise.reject(new ApiError("Invalid node id.", 400));
    }

    return apiRequest(`${scanPath(scanId, `/impact/${encodeURIComponent(nodeId)}`)}?k=${Number(k) || 5}`, {
        signal,
    });
}

/*
 * Same-origin report URL ("json" or "pdf"). Same-origin so the
 * <a download> attribute applies; the Vite dev and preview servers
 * proxy /api to the backend.
 */
export function reportUrl(scanId, format) {
    if (format !== "json" && format !== "pdf") {
        throw new ApiError("Unknown report format.", 400);
    }

    return scanPath(scanId, `/report.${format}`);
}

export async function downloadReport(scanId, format) {
    const path = reportUrl(scanId, format);
    const response = await fetchWithFallback(path);

    if (!response.ok) {
        let detail = "";
        try {
            const data = await response.json();
            detail = typeof data?.detail === "string" ? data.detail : "";
        } catch {
            // Use the status message when the server did not return JSON.
        }
        throw new ApiError(detail || `Backend returned HTTP ${response.status}.`, response.status);
    }

    const blob = await response.blob();
    const url = URL.createObjectURL(blob);
    const anchor = document.createElement("a");
    anchor.href = url;
    anchor.download = `supplyguard-${scanId}.${format}`;
    document.body.appendChild(anchor);
    anchor.click();
    anchor.remove();
    window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}
