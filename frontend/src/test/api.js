/*
 * Test helpers: a fetch stub routing /api/... requests to fixture
 * responses, and the real Phase 7 fixtures (src/test/fixtures/).
 */
import { vi } from "vitest";
import mixedResult from "./fixtures/mixedResult.json";
import investigationResult from "./fixtures/investigationResult.json";
import flatResult from "./fixtures/flatResult.json";
import mixedStatus from "./fixtures/mixedStatus.json";
import mixedAccepted from "./fixtures/mixedAccepted.json";
import mixedStatusRunning from "./fixtures/mixedStatusRunning.json";
import history from "./fixtures/history.json";
import health from "./fixtures/health.json";
import v1Scan from "./fixtures/v1Scan.json";

export { mixedResult, investigationResult, flatResult, mixedStatus, mixedAccepted, mixedStatusRunning, history, health, v1Scan };

export const MIXED_ID = mixedResult.scan_id;

export const INVESTIGATION_ID = investigationResult.scan_id;

export const FLAT_ID = flatResult.scan_id;

const RESULTS = { [MIXED_ID]: mixedResult, [INVESTIGATION_ID]: investigationResult, [FLAT_ID]: flatResult };

export function jsonResponse(body, status = 200) {
    return Promise.resolve(
        new Response(status === 204 ? null : JSON.stringify(body), {
            status,
            headers: { "Content-Type": "application/json" },
        })
    );
}

/*
 * Stub global fetch. handlers: [[matcher (RegExp or (url, init) =>
 * bool), responder (url, init) => body | {status, body}]], tried
 * before the default fixture routes. Returns the vi.fn.
 */
export function stubApi(handlers = []) {
    const fetchMock = vi.fn((input, init = {}) => {
        const url = String(input).replace(/^https?:\/\/[^/]+/, "");

        for (const [matcher, respond] of handlers) {
            const hit = matcher instanceof RegExp ? matcher.test(url) : matcher(url, init);

            if (hit) {
                const answer = respond(url, init);

                if (answer && typeof answer === "object" && "status" in answer && "body" in answer) {
                    return jsonResponse(answer.body, answer.status);
                }

                return jsonResponse(answer);
            }
        }

        if (url === "/api/v1/health") {
            return jsonResponse(health);
        }

        const result = url.match(/^\/api\/v2\/scans\/([0-9a-f]{32})\/result$/);

        if (result && RESULTS[result[1]]) {
            return jsonResponse(RESULTS[result[1]]);
        }

        if (url.startsWith("/api/v2/scans?")) {
            return jsonResponse(history);
        }

        return jsonResponse({ detail: "Not found in test stub." }, 404);
    });

    vi.stubGlobal("fetch", fetchMock);

    return fetchMock;
}

// URLs fetch was called with (origin stripped).
export function calledUrls(fetchMock) {
    return fetchMock.mock.calls.map(([input]) => String(input).replace(/^https?:\/\/[^/]+/, ""));
}
