/*
 * Shared request helper for the SupplyGuard API (v1 and v2).
 *
 * Tries the Vite dev proxy (same origin) first, then the backend
 * directly. An aborted request rejects with the browser's AbortError
 * (check signal.aborted) and never falls back. Errors carry a message
 * ready to show the user: FastAPI's "detail", or
 * BACKEND_UNREACHABLE_MESSAGE when no backend answers.
 */

import { authConfigured, supabase } from "../auth/supabaseClient";

export const DIRECT_BACKEND_URL = "http://127.0.0.1:8000";

export const API_BASE_URL = (import.meta.env.VITE_SUPPLYGUARD_API_URL || "").trim().replace(/\/+$/, "");
export const API_BASE_CONFIGURED = Boolean(API_BASE_URL);
const FALLBACK_API_URL = API_BASE_URL || DIRECT_BACKEND_URL;

export const BACKEND_UNREACHABLE_MESSAGE =
    `Unable to connect to backend server (${FALLBACK_API_URL}). ` +
    "Please verify your FastAPI backend is running: open terminal and " +
    "run 'uvicorn backend.main:app --reload'.";

export class ApiError extends Error {
    constructor(message, status = 0) {
        super(message);
        this.name = "ApiError";
        this.status = status;
    }
}

export function isNetworkError(err) {
    const message = err?.message?.toLowerCase() || "";

    return (
        (err?.name === "TypeError" && message.includes("fetch")) ||
        message.includes("network") ||
        message.includes("failed to fetch")
    );
}

function canUseLocalBackendFallback() {
    return !authConfigured ||
        ["localhost", "127.0.0.1", "::1", "[::1]"].includes(window.location.hostname);
}

/*
 * fetch() through the proxy, then directly. Rejects with the original
 * error when aborted, with ApiError(BACKEND_UNREACHABLE_MESSAGE) when
 * neither answers.
 */
export async function fetchWithFallback(path, init = {}) {
    const { signal } = init;
    const headers = new Headers(init.headers || {});

    if (authConfigured) {
        const { data, error } = await supabase.auth.getSession();
        if (error) {
            throw new ApiError("Could not read the current sign-in session.");
        }
        if (data.session?.access_token) {
            headers.set("Authorization", `Bearer ${data.session.access_token}`);
        }
    }

    const requestInit = { ...init, headers };
    const requestUrl = API_BASE_CONFIGURED ? `${API_BASE_URL}${path}` : path;

    try {
        try {
            return await fetch(requestUrl, requestInit);
        } catch (err) {
            if (signal?.aborted || API_BASE_CONFIGURED || !canUseLocalBackendFallback()) {
                throw err;
            }

            return await fetch(`${DIRECT_BACKEND_URL}${path}`, requestInit);
        }
    } catch (err) {
        if (signal?.aborted || !isNetworkError(err)) {
            throw err;
        }

        throw new ApiError(BACKEND_UNREACHABLE_MESSAGE, 0);
    }
}

/*
 * JSON request. Resolves with the parsed body (null for 204), rejects
 * with ApiError(detail or "Backend returned HTTP <status>.", status).
 */
export async function apiRequest(path, { method = "GET", json, body, signal } = {}) {
    const init = { method, signal };

    if (json !== undefined) {
        init.body = JSON.stringify(json);
        init.headers = { "Content-Type": "application/json" };
    } else if (body !== undefined) {
        init.body = body;
    }

    const response = await fetchWithFallback(path, init);

    if (response.status === 204) {
        return null;
    }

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
        const detail = typeof data?.detail === "string" ? data.detail : "";

        throw new ApiError(detail || `Backend returned HTTP ${response.status}.`, response.status);
    }

    if (data === null) {
        throw new ApiError("Backend returned an unreadable response.", response.status);
    }

    return data;
}

