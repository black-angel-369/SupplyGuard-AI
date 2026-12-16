import { useCallback, useEffect, useState } from "react";
import { getResult, getScan, isScanId, TERMINAL_STATUSES } from "../api/scanApiV2";

/*
 * Poll GET /api/v2/scans/{id} until the job is terminal (completed,
 * completed_partial, failed, cancelled). The delay starts at 1 s and
 * grows by 0.5 s per poll up to 3 s. Polling stops on unmount (the
 * in-flight request is aborted) and on a 404 (unknown or deleted scan).
 * A network error keeps polling at the slowest rate and is reported in
 * `error`, so a restarted backend is picked up again.
 *
 * State is keyed by scan id + refresh token, so a new scan id or a
 * refresh starts clean without resetting state inside the effect.
 */

export const POLL_DELAYS_MS = [1000, 1500, 2000, 2500, 3000];

export function pollDelay(attempt) {
    return POLL_DELAYS_MS[Math.min(attempt, POLL_DELAYS_MS.length - 1)];
}

const INVALID_ID = "Invalid scan id.";

export function useScanJob(scanId) {
    const [refreshToken, setRefreshToken] = useState(0);
    const key = `${scanId}#${refreshToken}`;
    const [state, setState] = useState({ key: null, job: null, error: "", stopped: false });

    useEffect(() => {
        if (!isScanId(scanId)) {
            return undefined;
        }

        const controller = new AbortController();
        let timer = null;
        let attempt = 0;

        const poll = async () => {
            try {
                const record = await getScan(scanId, controller.signal);
                const stopped = TERMINAL_STATUSES.includes(record.status);

                setState({ key, job: record, error: "", stopped });

                if (stopped) {
                    return;
                }
            } catch (err) {
                if (controller.signal.aborted) {
                    return;
                }

                const stopped = err.status === 404;

                setState((previous) => ({
                    key,
                    job: previous.key === key || previous.job?.scan_id === scanId ? previous.job : null,
                    error: err.message || "Could not load the scan status.",
                    stopped,
                }));

                if (stopped) {
                    return;
                }

                attempt = POLL_DELAYS_MS.length;
            }

            timer = setTimeout(poll, pollDelay(attempt));
            attempt += 1;
        };

        poll();

        return () => {
            controller.abort();
            clearTimeout(timer);
        };
    }, [scanId, key]);

    const refresh = useCallback(() => setRefreshToken((value) => value + 1), []);

    if (!isScanId(scanId)) {
        return { job: null, error: INVALID_ID, polling: false, terminal: false, refresh };
    }

    // Before the first answer for this key, keep showing the last job of
    // the same scan (a refresh) but report polling.
    const current = state.key === key;
    const job = current || state.job?.scan_id === scanId ? state.job : null;

    return {
        job,
        error: current ? state.error : "",
        polling: !(current && state.stopped),
        terminal: Boolean(job && TERMINAL_STATUSES.includes(job.status)),
        refresh,
    };
}

/*
 * Load GET /api/v2/scans/{id}/result once per scan id. status is
 * "loading" | "ready" | "error"; errorStatus is the HTTP status (409:
 * the scan has no result yet).
 */
export function useScanResult(scanId) {
    const [reloadToken, setReloadToken] = useState(0);
    const key = `${scanId}#${reloadToken}`;
    const [state, setState] = useState({ key: null, status: "loading", result: null, error: "", errorStatus: 0 });

    useEffect(() => {
        if (!isScanId(scanId)) {
            return undefined;
        }

        const controller = new AbortController();

        getResult(scanId, controller.signal)
            .then((result) => setState({ key, status: "ready", result, error: "", errorStatus: 0 }))
            .catch((err) => {
                if (!controller.signal.aborted) {
                    setState({
                        key,
                        status: "error",
                        result: null,
                        error: err.message || "Could not load the scan result.",
                        errorStatus: err.status || 0,
                    });
                }
            });

        return () => controller.abort();
    }, [scanId, key]);

    const reload = useCallback(() => setReloadToken((value) => value + 1), []);

    if (!isScanId(scanId)) {
        return { status: "error", result: null, error: INVALID_ID, errorStatus: 400, reload };
    }

    if (state.key !== key) {
        return { status: "loading", result: null, error: "", errorStatus: 0, reload };
    }

    return { status: state.status, result: state.result, error: state.error, errorStatus: state.errorStatus, reload };
}
