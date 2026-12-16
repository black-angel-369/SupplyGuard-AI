import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { act, fireEvent, render, screen } from "@testing-library/react";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import ScanProgressPage from "./ScanProgressPage";
import { pollDelay } from "../hooks/useScanJob";
import { calledUrls, MIXED_ID, mixedStatus, mixedStatusRunning, stubApi } from "../test/api";

function renderAt(scanId = MIXED_ID) {
    return render(
        <MemoryRouter initialEntries={[`/scans/${scanId}/progress`]}>
            <Routes>
                <Route path="/scans/:scanId/progress" element={<ScanProgressPage />} />
                <Route path="/scans/:scanId" element={<p>results page</p>} />
            </Routes>
        </MemoryRouter>
    );
}

async function flush() {
    // Let pending fetch promises and state updates settle.
    for (let index = 0; index < 5; index += 1) {
        await act(async () => {
            await Promise.resolve();
        });
    }
}

const statusPolls = (fetchMock) => calledUrls(fetchMock).filter((url) => url === `/api/v2/scans/${MIXED_ID}`).length;

beforeEach(() => {
    vi.useFakeTimers({ shouldAdvanceTime: false });
});

afterEach(() => {
    vi.useRealTimers();
});

describe("ScanProgressPage", () => {
    it("polls with 1 s -> 3 s backoff", () => {
        expect([0, 1, 2, 3, 4, 9].map(pollDelay)).toEqual([1000, 1500, 2000, 2500, 3000, 3000]);
    });

    it("renders the real stage states with durations", async () => {
        stubApi([[new RegExp(`/api/v2/scans/${MIXED_ID}$`), () => mixedStatusRunning]]);
        renderAt();
        await flush();

        const rows = screen.getAllByTestId("stage-row");
        const statuses = Object.fromEntries(rows.map((row) => [row.dataset.stage, row.dataset.status]));

        expect(rows).toHaveLength(mixedStatusRunning.stages.length);
        expect(statuses.validate).toBe("completed");
        expect(Object.values(statuses)).toContain("running");
        expect(Object.values(statuses)).toContain("pending");
        expect(screen.getByTestId("cancel-scan")).toBeInTheDocument();
        expect(screen.getByRole("progressbar")).toBeInTheDocument();
    });

    it("stops polling once the job is terminal", async () => {
        const answers = [mixedStatusRunning, mixedStatusRunning, { ...mixedStatus, status: "completed_partial" }];
        const fetchMock = stubApi([[new RegExp(`/api/v2/scans/${MIXED_ID}$`), () => answers.shift() || mixedStatus]]);

        renderAt();
        await flush();
        expect(statusPolls(fetchMock)).toBe(1);

        await act(async () => vi.advanceTimersByTime(1000));
        await flush();
        expect(statusPolls(fetchMock)).toBe(2);

        await act(async () => vi.advanceTimersByTime(1500));
        await flush();
        expect(statusPolls(fetchMock)).toBe(3);
        expect(screen.getByTestId("partial-notice")).toBeInTheDocument();
        expect(screen.getByTestId("partial-results-link")).toHaveAttribute("href", `/scans/${MIXED_ID}`);

        await act(async () => vi.advanceTimersByTime(30000));
        await flush();
        expect(statusPolls(fetchMock)).toBe(3);
        expect(screen.queryByTestId("cancel-scan")).not.toBeInTheDocument();
    });

    it("opens the results when the scan completes", async () => {
        stubApi([[new RegExp(`/api/v2/scans/${MIXED_ID}$`), () => mixedStatus]]);
        renderAt();
        await flush();

        expect(screen.getByText("results page")).toBeInTheDocument();
    });

    it("stops polling on unmount", async () => {
        const fetchMock = stubApi([[new RegExp(`/api/v2/scans/${MIXED_ID}$`), () => mixedStatusRunning]]);
        const view = renderAt();

        await flush();
        view.unmount();
        await act(async () => vi.advanceTimersByTime(30000));
        await flush();

        expect(statusPolls(fetchMock)).toBe(1);
    });

    it("cancels a running scan", async () => {
        let cancelled = false;
        const fetchMock = stubApi([
            [new RegExp(`/api/v2/scans/${MIXED_ID}/cancel$`), () => {
                cancelled = true;
                return { scan_id: MIXED_ID, status: "running", cancel_requested: true };
            }],
            [new RegExp(`/api/v2/scans/${MIXED_ID}$`), () =>
                cancelled ? { ...mixedStatusRunning, status: "cancelled", error_detail: "Cancelled by user." } : mixedStatusRunning],
        ]);

        renderAt();
        await flush();
        fireEvent.click(screen.getByTestId("cancel-scan"));
        await flush();

        const cancelCall = fetchMock.mock.calls.find(([url]) => String(url).endsWith("/cancel"));

        expect(cancelCall[1].method).toBe("POST");
        expect(screen.getByText("The scan was cancelled")).toBeInTheDocument();
    });

    it("shows the failure detail of a failed scan", async () => {
        stubApi([[new RegExp(`/api/v2/scans/${MIXED_ID}$`), () => ({ ...mixedStatus, status: "failed", error_detail: "Lockfile is not valid JSON." })]]);
        renderAt();
        await flush();

        expect(screen.getByRole("alert")).toHaveTextContent("Lockfile is not valid JSON.");
    });
});
