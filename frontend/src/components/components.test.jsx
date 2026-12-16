import { describe, expect, it, vi } from "vitest";
import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter, Outlet, Route, Routes, useLocation } from "react-router-dom";
import ConfidenceMeter from "./ConfidenceMeter";
import EvidenceViewer from "./EvidenceViewer";
import FindingCard from "./FindingCard";
import PackageDrawer from "./PackageDrawer";
import RiskBadge from "./RiskBadge";
import RiskAssessmentPage from "../pages/RiskAssessmentPage";
import { buildUnifiedModel } from "../hooks/useUnifiedResultModel";
import { investigationResult, mixedResult } from "../test/api";

const mixed = buildUnifiedModel(mixedResult);
const investigation = buildUnifiedModel(investigationResult);

describe("EvidenceViewer", () => {
    it("renders package-controlled markup as literal text", () => {
        const { container } = render(
            <EvidenceViewer
                evidence={[{
                    kind: "code",
                    description: "<img src=x onerror=alert(2)> description",
                    file: "lib/<b>evil</b>.js",
                    line: 3,
                    column: null,
                    snippet: "<script>alert(1)</script>",
                    data: { rule_id: "js.net.http" },
                }]}
            />
        );

        expect(screen.getByText("<script>alert(1)</script>")).toBeInTheDocument();
        expect(screen.getByText("<script>alert(1)</script>").closest("pre")).not.toBeNull();
        expect(screen.getByText("lib/<b>evil</b>.js:3")).toBeInTheDocument();
        expect(screen.getByText("<img src=x onerror=alert(2)> description")).toBeInTheDocument();
        expect(container.querySelector("script")).toBeNull();
        expect(container.querySelector("img")).toBeNull();
        expect(container.querySelector("b")).toBeNull();
    });

    it("collapses long snippets", async () => {
        const user = userEvent.setup();
        const snippet = Array.from({ length: 20 }, (_, index) => `line ${index}`).join("\n");

        render(<EvidenceViewer evidence={[{ kind: "code", description: "long", file: "a.js", line: 1, snippet, data: {} }]} />);

        expect(screen.queryByText(/line 19/)).not.toBeInTheDocument();
        await user.click(screen.getByRole("button", { name: "Show full snippet" }));
        expect(screen.getByText(/line 19/)).toBeInTheDocument();
    });

    it("shows the sdist / wheel artifact a PyPI finding recorded", () => {
        const finding = mixedResult.findings.find((item) => item.evidence.some((evidence) => evidence.data?.wheel));

        render(<EvidenceViewer evidence={finding.evidence} />);

        expect(screen.getAllByText(/Artifact: wheel .*\.whl · sdist .*\.tar\.gz/).length).toBeGreaterThan(0);
    });
});

describe("FindingCard and badges", () => {
    it("shows engine, category, severity, introduced status and ecosystem as text", async () => {
        const user = userEvent.setup();
        const finding = mixedResult.findings.find((item) => item.engine === "behavioral" && item.introduced === true);

        render(<FindingCard finding={finding} />);

        const card = screen.getByTestId("finding-card");

        expect(within(card).getByText("Introduced")).toBeInTheDocument();
        expect(within(card).getByText("Behavioral code analysis")).toBeInTheDocument();
        expect(within(card).getByText(finding.ecosystem === "pypi" ? "PyPI" : "npm")).toBeInTheDocument();
        await user.click(within(card).getByRole("button", { name: /Show evidence/ }));
        expect(within(card).getByTestId("evidence-viewer")).toBeInTheDocument();
    });

    it("never conveys a level by colour alone", () => {
        render(<RiskBadge level="not_analyzed" />);

        expect(screen.getByText("Not analyzed")).toBeInTheDocument();
    });

    it("explains confidence with the coverage gaps", async () => {
        const user = userEvent.setup();

        render(<ConfidenceMeter value={0.44} gaps={["behavioral: not selected for deep scan"]} />);

        await user.click(screen.getByRole("button", { name: "why?" }));
        expect(screen.getByRole("note")).toHaveTextContent("behavioral: not selected for deep scan");
    });
});

describe("PackageDrawer", () => {
    it("shows every engine's view of a fully analyzed package", () => {
        const pkg = mixed.packages.find((item) => {
            const views = mixed.viewsFor(item);

            return views.behavioral?.status === "analyzed" && views.maintainer?.status === "analyzed" && views.exposure.length && item.findings_ids.length;
        });

        render(<PackageDrawer pkg={pkg} model={mixed} onClose={() => {}} />);

        const drawer = screen.getByTestId("package-drawer");

        expect(within(drawer).getByRole("heading", { name: `${pkg.package}@${pkg.version}` })).toBeInTheDocument();

        for (const section of ["drawer-unified", "drawer-behavioral", "drawer-maintainer", "drawer-typosquat", "drawer-exposure", "drawer-actions", "drawer-findings"]) {
            expect(within(drawer).getByTestId(section)).toBeInTheDocument();
        }

        expect(within(screen.getByTestId("drawer-behavioral")).queryByTestId("drawer-engine-unavailable")).toBeNull();
        expect(within(screen.getByTestId("drawer-maintainer")).getByText(/trust score/)).toBeInTheDocument();
        expect(within(screen.getByTestId("drawer-exposure")).getByText(/Reverse impact \(dependents\)/)).toBeInTheDocument();
        expect(within(drawer).getAllByTestId("finding-card").length).toBeGreaterThan(0);
        expect(within(drawer).getByTestId("disclaimer-note")).toBeInTheDocument();
    });

    it("labels the missing engines of an investigation package as coverage gaps", () => {
        const pkg = investigation.packages.find((item) => item.package === "crossenv");

        render(<PackageDrawer pkg={pkg} model={investigation} onClose={() => {}} />);

        const behavioral = screen.getByTestId("drawer-behavioral");
        const exposure = screen.getByTestId("drawer-exposure");

        expect(within(behavioral).getByTestId("drawer-engine-unavailable")).toHaveTextContent("coverage gap, not a clean result");
        expect(within(exposure).getByTestId("drawer-engine-unavailable")).toHaveTextContent("Not applicable");
        expect(within(screen.getByTestId("drawer-typosquat")).getByText("cross-env")).toBeInTheDocument();
    });

    it("closes on Escape", async () => {
        const user = userEvent.setup();
        const onClose = vi.fn();

        render(<PackageDrawer pkg={mixed.packages[0]} model={mixed} onClose={onClose} />);
        await user.keyboard("{Escape}");

        expect(onClose).toHaveBeenCalled();
    });
});

function LocationProbe() {
    const location = useLocation();

    return <output data-testid="location">{location.search}</output>;
}

function renderRiskPage(search = "") {
    return render(
        <MemoryRouter initialEntries={[`/scans/${mixed.scanId}/risk${search}`]}>
            <Routes>
                <Route path="/scans/:scanId" element={<><Outlet context={{ model: mixed }} /><LocationProbe /></>}>
                    <Route path="risk" element={<RiskAssessmentPage />} />
                </Route>
            </Routes>
        </MemoryRouter>
    );
}

describe("FilterBar", () => {
    it("filters the table by ecosystem and syncs the URL", async () => {
        const user = userEvent.setup();

        renderRiskPage();

        const before = screen.getByTestId("filter-bar").textContent;

        expect(before).toContain(`${mixed.packages.length} shown`);

        await user.click(screen.getByTestId("filter-eco-pypi"));

        const pypi = mixed.packages.filter((item) => item.ecosystem === "pypi").length;

        expect(screen.getByTestId("location")).toHaveTextContent("eco=pypi");
        expect(screen.getByTestId("filter-bar")).toHaveTextContent(`${pypi} shown`);
        expect(screen.getAllByTestId("risk-row").every((row) => within(row).getByText("PyPI"))).toBe(true);

        await user.selectOptions(screen.getByLabelText("Level"), "medium");
        expect(screen.getByTestId("location")).toHaveTextContent("level=medium");
        expect(screen.getAllByTestId("risk-row").length).toBe(
            mixed.packages.filter((item) => item.ecosystem === "pypi" && item.level === "medium").length
        );

        await user.click(screen.getByRole("button", { name: "Clear filters" }));
        expect(screen.getByTestId("location")).toHaveTextContent(/^$/);
    });

    it("restores filters from the URL", () => {
        renderRiskPage("?eco=npm&q=router");

        const rows = screen.getAllByTestId("risk-row");

        expect(rows).toHaveLength(1);
        expect(rows[0]).toHaveTextContent("router@2.2.0");
        expect(screen.getByLabelText("Search")).toHaveValue("router");
    });

    it("groups recommended actions and shows the methodology and legacy comparison", () => {
        renderRiskPage();

        expect(screen.getByTestId("action-plan")).toBeInTheDocument();
        expect(screen.getByTestId("methodology")).toHaveTextContent("unified-v3");
        expect(screen.getByTestId("legacy-comparison")).toBeInTheDocument();
    });
});
