import { beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen, within } from "@testing-library/react";
import App from "../App";
import { calledUrls, FLAT_ID, INVESTIGATION_ID, MIXED_ID, mixedStatus, stubApi, v1Scan } from "../test/api";

vi.mock("../auth/supabaseClient", () => ({ authConfigured: false, supabase: null }));
vi.mock("../auth/AuthContext", () => ({
    useAuth: () => ({ authConfigured: false, loading: false, user: null, isAdmin: false, hasAccess: false }),
}));

// Canvas-based; rendered as a list of node names.
vi.mock("react-force-graph-2d", () => ({
    default: ({ graphData }) => (
        <ul data-testid="force-graph">
            {graphData.nodes.map((node) => <li key={node.id}>{node.name}</li>)}
        </ul>
    ),
}));

function open(hash) {
    window.location.hash = hash;
    return render(<App />);
}

beforeEach(() => {
    vi.spyOn(console, "error").mockImplementation(() => {});
});

describe("routing renders every screen with real v2 data", () => {
    it("shows a sign-in entry and setup instructions when Supabase is not configured", () => {
        stubApi();
        const view = open("#/");

        expect(screen.getByRole("link", { name: "Sign in" })).toHaveAttribute("href", "#/login");

        view.unmount();
        window.location.hash = "#/login";
        render(<App />);
        expect(screen.getByRole("heading", { name: "Sign in" })).toBeInTheDocument();
        expect(screen.getByText(/VITE_SUPABASE_URL/)).toBeInTheDocument();
    });

    it("#/ dashboard", async () => {
        stubApi();
        open("#/");

        expect(screen.getByRole("heading", { name: "Security Dashboard" })).toBeInTheDocument();
        expect(await screen.findAllByTestId("recent-scan")).toHaveLength(3);
    });

    it("#/scan/new", () => {
        stubApi();
        open("#/scan/new");

        expect(screen.getByRole("heading", { name: "New Security Scan" })).toBeInTheDocument();
        expect(screen.getByTestId("upload-input")).toBeInTheDocument();
    });

    it("#/scans/:id/progress", async () => {
        stubApi([[/\/api\/v2\/scans\/[0-9a-f]{32}$/, () => ({ ...mixedStatus, status: "completed_partial" })]]);
        open(`#/scans/${MIXED_ID}/progress`);

        expect(await screen.findAllByTestId("stage-row")).toHaveLength(13);
    });

    it("#/scans/:id overview", async () => {
        stubApi();
        open(`#/scans/${MIXED_ID}`);

        expect(await screen.findByTestId("unified-statement")).toHaveTextContent("Project score 56.69 (medium)");
        expect(screen.getByTestId("score-gauge-value")).toHaveTextContent("56.7");
        expect(screen.getAllByTestId("priority-row")).toHaveLength(10);
        expect(screen.getByTestId("coverage-banner")).toHaveTextContent("Behavioral code analysis covered 31 of 89 packages");
        expect(screen.getAllByTestId("disclaimer-note").length).toBeGreaterThan(0);
        // Per-ecosystem sub-scores.
        expect(screen.getByTestId("ecosystem-card-npm")).toBeInTheDocument();
        expect(screen.getByTestId("ecosystem-card-pypi")).toBeInTheDocument();
    });

    it.each([
        ["behavioral", "Behavioral Code Analysis"],
        ["maintainers", "Maintainer Trust Analysis"],
        ["typosquat", "AI Typosquat Detection"],
        ["risk", "Unified Risk Assessment"],
    ])("#/scans/:id/%s", async (path, heading) => {
        stubApi();
        open(`#/scans/${MIXED_ID}/${path}`);

        expect(await screen.findByRole("heading", { name: heading })).toBeInTheDocument();
    });

    it("#/scans/:id/graph", async () => {
        stubApi();
        open(`#/scans/${MIXED_ID}/graph`);

        expect(await screen.findByRole("heading", { name: "Dependency Graph and Impact Paths" })).toBeInTheDocument();
        expect(await screen.findByTestId("force-graph")).toBeInTheDocument();
    });

    it("#/reports", async () => {
        stubApi();
        open("#/reports");

        expect(await screen.findAllByTestId("report-row")).toHaveLength(3);
    });

    it("#/legacy keeps the v1 results view reachable", async () => {
        stubApi();
        localStorage.setItem("supplyguard_latest_scan", JSON.stringify(v1Scan));
        open("#/legacy");

        expect(await screen.findByText(/Export Report/i)).toBeInTheDocument();
    });

    it("an unknown route shows a not-found state", () => {
        stubApi();
        open("#/nowhere");

        expect(screen.getByText("Page not found")).toBeInTheDocument();
    });
});

describe("result pages handle missing engine sections", () => {
    it("investigation results have no graph and say so", async () => {
        stubApi();
        open(`#/scans/${INVESTIGATION_ID}/graph`);

        const state = await screen.findByTestId("engine-unavailable");

        expect(state).toHaveTextContent("Not applicable");
    });

    it("a flat Python input shows the no-graph banner", async () => {
        stubApi();
        open(`#/scans/${FLAT_ID}`);

        expect(await screen.findByTestId("flat-input-banner")).toHaveTextContent("PyPI input has no dependency graph");
    });

    it("a result missing engine sections renders 'unavailable' states, not a crash", async () => {
        const result = { schema_version: "2.0-phase6", scan_id: MIXED_ID, inputs: [], engines: {}, ecosystems: {}, findings: [] };

        stubApi([[/\/result$/, () => result]]);
        open(`#/scans/${MIXED_ID}/behavioral`);

        expect(await screen.findByTestId("engine-unavailable")).toHaveTextContent("Behavioral code analysis is unavailable for this scan");
    });

    it("a scan without a result links to its progress", async () => {
        stubApi([[/\/result$/, () => ({ status: 409, body: { detail: "Scan is not completed (status: running)." } })]]);
        open(`#/scans/${MIXED_ID}`);

        const empty = await screen.findByTestId("empty-state");

        expect(within(empty).getByRole("link", { name: "View progress" })).toHaveAttribute("href", `#/scans/${MIXED_ID}/progress`);
    });

    it("an invalid scan id never reaches the API", () => {
        const fetchMock = stubApi();

        open("#/scans/not-a-scan-id/risk");

        expect(screen.getByText("Invalid scan id")).toBeInTheDocument();
        expect(calledUrls(fetchMock).filter((url) => url.includes("/api/v2/"))).toEqual([]);
    });
});
