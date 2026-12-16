import { beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen, within } from "@testing-library/react";
import App from "./App";

vi.mock("./auth/supabaseClient", () => ({ authConfigured: false, supabase: null }));
vi.mock("./auth/AuthContext", () => ({
    useAuth: () => ({ authConfigured: false, loading: false, user: null, isAdmin: false, hasAccess: false }),
}));

// The graph is canvas-based; it isn't shown on the dashboard.
vi.mock("react-force-graph-2d", () => ({ default: () => null }));

const SCAN_KEY = "supplyguard_latest_scan";
const FILE_KEY = "supplyguard_latest_file";

// Smallest response the dashboard treats as a real saved scan.
const SAVED_SCAN = {
    status: "success",
    project: { name: "restored-project" },
    dependency_graph: {
        total_packages: 2,
        total_relationships: 1,
        nodes: [
            { id: "node_modules/a", risk_band: "Critical" },
            { id: "node_modules/b", risk_band: "Low" },
        ],
        edges: [{ source: "node_modules/a", target: "node_modules/b" }],
    },
    risk_summary: { overall_score: 72.5, risk_level: "HIGH" },
};

beforeEach(() => {
    // Backend offline: the dashboard must not depend on it.
    vi.stubGlobal("fetch", vi.fn(() => Promise.reject(new TypeError("Failed to fetch"))));
    vi.spyOn(console, "error").mockImplementation(() => {});
});

function latestScanPanel() {
    return screen.getByRole("heading", { name: "Latest Security Scan" }).closest("section");
}

function expectEmptyDashboard() {
    expect(screen.getByRole("heading", { name: "Security Dashboard" })).toBeInTheDocument();

    // Metric cards show placeholders, not zeros that read as "safe".
    expect(screen.getAllByText("No scan yet")).toHaveLength(4);
    expect(screen.getByText("No scan performed yet")).toBeInTheDocument();

    const panel = latestScanPanel();

    expect(within(panel).getByText(/No scans yet\. Upload a package-lock\.json/)).toBeInTheDocument();
    expect(within(panel).getByRole("button", { name: "Start scan" })).toBeInTheDocument();
    expect(within(panel).queryByText("Completed")).not.toBeInTheDocument();
}

describe("Dashboard empty state", () => {
    it("shows placeholders when no scan has been run", () => {
        render(<App />);

        expectEmptyDashboard();
    });

    it("shows no demo data or fake statuses", () => {
        render(<App />);

        for (const text of [
            "SupplyGuard Demo",
            "64 packages",
            "84 / 100",
            "Pending",
            "Protection Active",
            "Security Analyst",
            "Administrator",
        ]) {
            expect(screen.queryByText(text)).not.toBeInTheDocument();
        }

        // Risk score card is neutral (no green "safe" styling).
        const scoreCard = screen.getByText("Overall Risk Score").closest(".metric-card");
        expect(scoreCard).not.toHaveClass("success");
        expect(within(scoreCard).getByText("--")).toBeInTheDocument();
    });
});

describe("Restoring the latest scan from localStorage", () => {
    it("restores a valid saved scan (control)", () => {
        localStorage.setItem(SCAN_KEY, JSON.stringify(SAVED_SCAN));
        localStorage.setItem(FILE_KEY, "package-lock.json");

        render(<App />);

        const panel = latestScanPanel();

        expect(within(panel).getByText("restored-project")).toBeInTheDocument();
        expect(within(panel).getByText("Completed")).toBeInTheDocument();
        expect(within(panel).getByText("72.50 / 100")).toBeInTheDocument();
        expect(screen.getByText("Elevated supply chain risk")).toBeInTheDocument();
    });

    it("falls back to the empty state on invalid JSON", () => {
        localStorage.setItem(SCAN_KEY, "{not valid json");

        render(<App />);

        expectEmptyDashboard();
        expect(console.error).toHaveBeenCalledWith(
            "Failed to restore latest SupplyGuard scan:",
            expect.any(SyntaxError)
        );
    });

    it.each([
        ["null", "null"],
        ["a number", "42"],
        ["a string", '"package-lock.json"'],
        ["an array", "[1, 2, 3]"],
        ["an empty object", "{}"],
        ["an object that is not a scan", '{"status": "success"}'],
        ["a graph that is not an object", '{"status": "success", "dependency_graph": "nodes"}'],
    ])("ignores valid JSON that is %s", (_label, stored) => {
        localStorage.setItem(SCAN_KEY, stored);

        render(<App />);

        expectEmptyDashboard();
    });

    it("still renders when the browser blocks storage access", () => {
        vi.spyOn(Storage.prototype, "getItem").mockImplementation(() => {
            throw new DOMException("The operation is insecure.", "SecurityError");
        });

        render(<App />);

        expectEmptyDashboard();
    });

    it("ignores a saved file name when there is no valid scan", () => {
        localStorage.setItem(SCAN_KEY, "{not valid json");
        localStorage.setItem(FILE_KEY, "old-project.json");

        render(<App />);

        expectEmptyDashboard();
        expect(screen.queryByText("old-project")).not.toBeInTheDocument();
    });
});
