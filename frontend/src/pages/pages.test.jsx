import { beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter, Outlet, Route, Routes } from "react-router-dom";
import App from "../App";
import NewScanPage from "./NewScanPage";
import ReportsPage from "./ReportsPage";
import MaintainerPage from "./MaintainerPage";
import TyposquatPage from "./TyposquatPage";
import BehavioralPage from "./BehavioralPage";
import { buildUnifiedModel } from "../hooks/useUnifiedResultModel";
import { calledUrls, history, investigationResult, mixedAccepted, mixedResult, stubApi, v1Scan } from "../test/api";
import { LATEST_SCAN_REF_KEY, saveLatestScanRef, writeJson } from "../utils/storage";

vi.mock("../auth/supabaseClient", () => ({ authConfigured: false, supabase: null }));
vi.mock("../auth/AuthContext", () => ({
    useAuth: () => ({ authConfigured: false, loading: false, user: null, isAdmin: false, hasAccess: false }),
}));

vi.mock("react-force-graph-2d", () => ({ default: () => null }));

beforeEach(() => {
    vi.spyOn(console, "error").mockImplementation(() => {});
});

function renderRoutes(path, routes) {
    return render(
        <MemoryRouter initialEntries={[path]}>
            <Routes>
                {routes}
                <Route path="/scans/:scanId/progress" element={<p>progress page</p>} />
            </Routes>
        </MemoryRouter>
    );
}

function renderResultPage(model, path, element) {
    return renderRoutes(`/scans/${model.scanId}/${path}`, (
        <Route path="/scans/:scanId" element={<Outlet context={{ model }} />}>
            <Route path={path} element={element} />
        </Route>
    ));
}

const file = (name, content = "{}") => new File([content], name, { type: "application/octet-stream" });

describe("NewScanPage", () => {
    it("uploads several files with an ecosystem chip per file", async () => {
        const user = userEvent.setup();
        const fetchMock = stubApi([[(url, init) => url === "/api/v2/scans" && init.method === "POST", () => ({ status: 202, body: mixedAccepted })]]);

        renderRoutes("/scan/new", <Route path="/scan/new" element={<NewScanPage />} />);

        await user.upload(screen.getByTestId("upload-input"), [file("package-lock.json"), file("uv.lock"), file("pyproject.toml")]);

        const rows = screen.getAllByTestId("selected-file");

        expect(rows).toHaveLength(3);
        expect(within(rows[0]).getByText("npm")).toBeInTheDocument();
        expect(within(rows[1]).getByText("PyPI")).toBeInTheDocument();
        expect(within(rows[1]).getByText(/full dependency graph/)).toBeInTheDocument();

        await user.click(screen.getByTestId("start-scan"));

        expect(await screen.findByText("progress page")).toBeInTheDocument();

        const [, init] = fetchMock.mock.calls.find(([url]) => String(url) === "/api/v2/scans");

        expect(init.body.getAll("files").map((item) => item.name)).toEqual(["package-lock.json", "uv.lock", "pyproject.toml"]);
    });

    it("rejects unsupported names and a manifest without a lockfile before upload", async () => {
        const user = userEvent.setup({ applyAccept: false });
        const fetchMock = stubApi();

        renderRoutes("/scan/new", <Route path="/scan/new" element={<NewScanPage />} />);

        await user.upload(screen.getByTestId("upload-input"), [file("yarn.lock"), file("pyproject.toml")]);

        const errors = screen.getByTestId("upload-errors");

        expect(errors).toHaveTextContent('"yarn.lock" is not a supported file');
        expect(errors).toHaveTextContent("only used together with a Python lockfile");
        expect(screen.getByTestId("start-scan")).toBeDisabled();
        expect(calledUrls(fetchMock).filter((url) => url.startsWith("/api/v2"))).toEqual([]);
    });

    it("shows the backend's message when the scan cannot start", async () => {
        const user = userEvent.setup();

        stubApi([[(url, init) => url === "/api/v2/scans" && init.method === "POST", () => ({ status: 413, body: { detail: "Uploaded files are too large. The maximum total size is 10 MB." } })]]);
        renderRoutes("/scan/new", <Route path="/scan/new" element={<NewScanPage />} />);

        await user.upload(screen.getByTestId("upload-input"), [file("package-lock.json")]);
        await user.click(screen.getByTestId("start-scan"));

        expect(await screen.findByTestId("scan-error")).toHaveTextContent("maximum total size is 10 MB");
    });

    it("validates and submits a mixed-ecosystem investigation", async () => {
        const user = userEvent.setup();
        const fetchMock = stubApi([[(url, init) => url === "/api/v2/scans" && init.method === "POST", () => ({ status: 202, body: mixedAccepted })]]);

        renderRoutes("/scan/new", <Route path="/scan/new" element={<NewScanPage />} />);
        await user.click(screen.getByTestId("tab-investigate"));

        await user.type(screen.getAllByTestId("investigate-name")[0], "../etc/passwd");
        await user.type(screen.getAllByTestId("investigate-version")[0], "latest");
        await user.click(screen.getByTestId("start-investigation"));

        expect(screen.getByText("npm package names cannot contain path components.")).toBeInTheDocument();
        expect(screen.getByText("npm versions must be SemVer, such as 1.2.3.")).toBeInTheDocument();

        await user.clear(screen.getAllByTestId("investigate-name")[0]);
        await user.type(screen.getAllByTestId("investigate-name")[0], "event-stream");
        await user.clear(screen.getAllByTestId("investigate-version")[0]);
        await user.type(screen.getAllByTestId("investigate-version")[0], "3.3.6");

        await user.click(screen.getByTestId("investigate-add-row"));
        await user.selectOptions(screen.getAllByTestId("investigate-ecosystem")[1], "pypi");
        await user.type(screen.getAllByTestId("investigate-name")[1], "Requests_OAuthlib");
        await user.type(screen.getAllByTestId("investigate-version")[1], "1.3.1");
        expect(screen.getByText("Normalized: requests-oauthlib")).toBeInTheDocument();

        await user.type(screen.getByTestId("investigate-as-of"), "2018-11-26");
        await user.click(screen.getByTestId("start-investigation"));

        expect(await screen.findByText("progress page")).toBeInTheDocument();

        const [, init] = fetchMock.mock.calls.find(([url]) => String(url) === "/api/v2/scans");

        expect(JSON.parse(init.body)).toEqual({
            mode: "investigate",
            packages: [
                { ecosystem: "npm", name: "event-stream", version: "3.3.6" },
                { ecosystem: "pypi", name: "Requests_OAuthlib", version: "1.3.1" },
            ],
            as_of: "2018-11-26",
        });
    });
});

describe("ReportsPage", () => {
    it("offers authenticated JSON and PDF report download actions", async () => {
        stubApi();
        renderRoutes("/reports", <Route path="/reports" element={<ReportsPage />} />);

        const rows = await screen.findAllByTestId("report-row");

        expect(rows).toHaveLength(history.items.length);

        for (const row of rows) {
            expect(within(row).getByTestId("report-json-link")).toHaveTextContent("JSON");
            expect(within(row).getByTestId("report-pdf-link")).toHaveTextContent("PDF");
            expect(within(row).getByTestId("report-json-link").tagName).toBe("BUTTON");
            expect(within(row).getByTestId("report-pdf-link").tagName).toBe("BUTTON");
        }
    });

    it("deletes a scan after confirmation", async () => {
        const user = userEvent.setup();
        const target = history.items[0].scan_id;
        const fetchMock = stubApi([[(url, init) => init.method === "DELETE", () => ({ status: 204, body: null })]]);

        renderRoutes("/reports", <Route path="/reports" element={<ReportsPage />} />);

        const row = (await screen.findAllByTestId("report-row"))[0];

        await user.click(within(row).getByTestId("delete-scan"));
        await user.click(within(row).getByTestId("confirm-delete"));

        await waitFor(() => {
            const call = fetchMock.mock.calls.find(([, init]) => init?.method === "DELETE");

            expect(String(call[0])).toBe(`/api/v2/scans/${target}`);
        });
    });
});

describe("Engine pages with real mixed-ecosystem data", () => {
    const mixed = buildUnifiedModel(mixedResult);

    it("labels PyPI signals that PyPI does not expose", () => {
        renderResultPage(mixed, "maintainers", <MaintainerPage />);

        const matrix = screen.getByTestId("signal-matrix");
        const notExposed = matrix.querySelectorAll('[data-state="not_exposed"]');

        expect(notExposed.length).toBeGreaterThan(0);
        expect(notExposed[0]).toHaveAttribute("title", expect.stringContaining("PyPI's public APIs do not publish"));
        expect(within(notExposed[0]).getByText(/Not exposed by PyPI/)).toBeInTheDocument();
        expect(screen.getByTestId("signal-legend")).toHaveTextContent("Not exposed by PyPI");
        expect(screen.getByTestId("release-timeline")).toBeInTheDocument();
    });

    it("filters the behavioral findings by ecosystem and shows Python vectors", async () => {
        const user = userEvent.setup();

        renderResultPage(mixed, "behavioral", <BehavioralPage />);

        expect(screen.getByTestId("python-vectors")).toBeInTheDocument();

        await user.click(screen.getByTestId("filter-eco-pypi"));

        const cards = screen.getAllByTestId("finding-card");

        expect(cards.length).toBeGreaterThan(0);
        expect(cards.every((card) => within(card).queryByText("PyPI"))).toBe(true);
    });

    it("shows the candidate / target diff, attack types and PyPI normalization", () => {
        const investigation = buildUnifiedModel(investigationResult);

        renderResultPage(investigation, "typosquat", <TyposquatPage />);

        const cards = screen.getAllByTestId("typosquat-detection");
        const cross = cards.find((card) => within(card).queryByRole("heading", { name: "crossenv" }));
        const pypi = cards.find((card) => within(card).queryByRole("heading", { name: "reqeusts" }));

        expect(within(cross).getByTestId("name-diff-target").querySelector("mark")).toHaveTextContent("-");
        expect(within(cross).getByTestId("attack-type")).toHaveTextContent("Delimiter confusion");
        expect(within(cross).getByTestId("popularity-context")).toHaveTextContent("weekly downloads");
        expect(within(pypi).getByTestId("pypi-normalized")).toHaveTextContent("reqeusts");
        expect(within(pypi).getByText(/delimiter variants/)).toBeInTheDocument();
        expect(screen.getByTestId("dismissed-detections")).toBeInTheDocument();
    });
});

describe("latest-scan storage", () => {
    it("migrates: an old v1 scan with no v2 reference still fills the dashboard and the legacy view", async () => {
        stubApi();
        localStorage.setItem("supplyguard_latest_scan", JSON.stringify(v1Scan));
        localStorage.setItem("supplyguard_latest_file", "package-lock.json");

        expect(localStorage.getItem(LATEST_SCAN_REF_KEY)).toBeNull();

        window.location.hash = "#/";
        const view = render(<App />);
        const panel = screen.getByRole("heading", { name: "Latest Security Scan" }).closest("section");

        expect(within(panel).getByText(v1Scan.project.name)).toBeInTheDocument();
        expect(within(panel).getByText(`${Number(v1Scan.risk_summary.overall_score).toFixed(2)} / 100`)).toBeInTheDocument();
        view.unmount();

        window.location.hash = "#/legacy";
        render(<App />);

        expect(await screen.findByText(/Export Report/i)).toBeInTheDocument();
        // The old key is kept as it was; nothing new is written for it.
        expect(JSON.parse(localStorage.getItem("supplyguard_latest_scan")).project.name).toBe(v1Scan.project.name);
        expect(localStorage.getItem(LATEST_SCAN_REF_KEY)).toBeNull();
    });

    it("prefers the v2 reference, which stores only {scanId, summary, savedAt}", () => {
        stubApi();
        saveLatestScanRef(mixedResult.scan_id, mixedResult);

        const stored = JSON.parse(localStorage.getItem(LATEST_SCAN_REF_KEY));

        expect(Object.keys(stored)).toEqual(["scanId", "summary", "savedAt"]);
        expect(JSON.stringify(stored).length).toBeLessThan(2000);

        window.location.hash = "#/";
        render(<App />);

        const panel = screen.getByRole("heading", { name: "Latest Security Scan" }).closest("section");

        expect(within(panel).getByText(`${mixedResult.unified.project_score.toFixed(2)} / 100`)).toBeInTheDocument();
    });

    it("survives a full storage quota", () => {
        vi.spyOn(Storage.prototype, "setItem").mockImplementation(() => {
            throw new DOMException("The quota has been exceeded.", "QuotaExceededError");
        });

        expect(writeJson("anything", { a: 1 })).toBe(false);
        expect(console.error).toHaveBeenCalledWith("Browser storage is full; anything was not saved.");
    });
});
