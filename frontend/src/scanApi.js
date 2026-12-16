/*
 * SupplyGuard API client: POST /api/v1/scan and GET /api/v1/health.
 *
 * Tries the Vite dev proxy first, then the backend directly. Pass an
 * AbortSignal to cancel: an aborted request rejects with the browser's
 * AbortError (check signal.aborted) and never falls back.
 */

const SCAN_PATH = "/api/v1/scan";

const HEALTH_PATH = "/api/v1/health";

// A health check that takes longer than this counts as offline.
const HEALTH_TIMEOUT_MS = 5000;

// Shared with the v2 client (src/api/http.js); re-exported so existing
// imports of BACKEND_UNREACHABLE_MESSAGE keep working.
import {
    BACKEND_UNREACHABLE_MESSAGE,
    API_BASE_CONFIGURED,
    API_BASE_URL,
    DIRECT_BACKEND_URL,
    fetchWithFallback,
} from "./api/http";

export { BACKEND_UNREACHABLE_MESSAGE };

/*
 * Upload the lockfile and resolve with the scan response JSON.
 * Rejects with an Error whose message is ready to show the user.
 */
export async function requestScan(file, signal) {
    const formData = new FormData();
    formData.append("file", file);

    let response;
    try {
        response = await fetchWithFallback(SCAN_PATH, {
            method: "POST",
            body: formData,
            signal,
        });
    } catch (err) {
        if (signal?.aborted) throw err;
        throw err?.message === BACKEND_UNREACHABLE_MESSAGE
            ? err
            : new Error(err?.message || BACKEND_UNREACHABLE_MESSAGE);
    }

    // Read the body even for errors: FastAPI puts the reason in "detail".
    let data = null;

    try {
        data = await response.json();
    } catch (err) {
        if (signal?.aborted) {
            throw err;
        }
    }

    if (!response.ok) {
        // "detail" is a string for HTTPException, a list for 422s.
        const detail =
            typeof data?.detail === "string" ? data.detail : "";

        throw new Error(
            detail || `Backend returned HTTP ${response.status}.`
        );
    }

    if (!data) {
        throw new Error("Backend returned an unreadable response.");
    }

    return data;
}

async function getHealth(url, signal) {
    try {
        const response = await fetch(url, { signal });

        return response.ok ? await response.json() : null;
    } catch (err) {
        if (signal.aborted) {
            throw err;
        }

        return null;
    }
}

/*
 * Resolve with the /api/v1/health JSON, or null if the backend is
 * unreachable, errors, or doesn't answer within HEALTH_TIMEOUT_MS.
 * Rejects only when the caller's signal aborts.
 */
export async function requestHealth(signal) {
    const controller = new AbortController();
    let timedOut = false;

    const timer = setTimeout(() => {
        timedOut = true;
        controller.abort();
    }, HEALTH_TIMEOUT_MS);

    const abortFromCaller = () => controller.abort();

    signal?.addEventListener("abort", abortFromCaller);

    try {
        if (API_BASE_CONFIGURED) {
            return await getHealth(`${API_BASE_URL}${HEALTH_PATH}`, controller.signal);
        }

        return await getHealth(HEALTH_PATH, controller.signal) ||
            await getHealth(`${DIRECT_BACKEND_URL}${HEALTH_PATH}`, controller.signal);
    } catch (err) {
        if (timedOut && !signal?.aborted) {
            return null;
        }

        throw err;
    } finally {
        clearTimeout(timer);
        signal?.removeEventListener("abort", abortFromCaller);
    }
}
