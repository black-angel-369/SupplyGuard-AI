import { describe, expect, it, vi } from "vitest";
import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter, Outlet, Route, Routes } from "react-router-dom";
import GraphPage from "./GraphPage";
import { buildUnifiedModel } from "../hooks/useUnifiedResultModel";
import { calledUrls, mixedResult, stubApi } from "../test/api";

/*
 * react-force-graph-2d is canvas-based: the mock renders each node as
 * a button (calling onNodeClick) and each link with the colour, width,
 * dash and tooltip that DependencyGraph computes for it.
 */
vi.mock("react-force-graph-2d", () => ({
    default: ({ graphData, onNodeClick, linkColor, linkWidth, linkLineDash, linkLabel }) => (
        <div data-testid="force-graph">
            {graphData.nodes.map((node) => (
                <button key={node.id} type="button" data-node={node.id} onClick={() => onNodeClick(node)}>
                    {node.name}
                </button>
            ))}
            <ul>
                {graphData.links.map((link) => (
                    <li
                        key={`${link.source}->${link.target}`}
                        data-link={`${link.source}->${link.target}`}
                        data-color={linkColor(link)}
                        data-width={linkWidth(link)}
                        data-dash={String(linkLineDash(link))}
                        data-label={linkLabel(link)}
                    />
                ))}
            </ul>
        </div>
    ),
}));

const model = buildUnifiedModel(mixedResult);

const PATH_COLOR = "rgba(232, 121, 249, 0.98)";

function renderGraph() {
    return render(
        <MemoryRouter initialEntries={[`/scans/${model.scanId}/graph`]}>
            <Routes>
                <Route path="/scans/:scanId" element={<Outlet context={{ model }} />}>
                    <Route path="graph" element={<GraphPage />} />
                </Route>
            </Routes>
        </MemoryRouter>
    );
}

function link(id) {
    return document.querySelector(`[data-link="${id}"]`);
}

describe("GraphPage", () => {
    it("loads the impact report of a clicked node and highlights the chosen root path", async () => {
        const user = userEvent.setup();
        const report = mixedResult.engines.exposure.coverage.reports.find((item) => item.id === "npm::node_modules/accepts");
        const fetchMock = stubApi([[/\/impact\//, () => report]]);

        renderGraph();

        await user.click(screen.getByRole("button", { name: "accepts" }));

        await waitFor(() => expect(screen.getByTestId("graph-node-panel")).toBeInTheDocument());
        expect(calledUrls(fetchMock)).toContain(
            `/api/v2/scans/${model.scanId}/impact/npm%3A%3Anode_modules%2Faccepts?k=5`
        );

        const panel = screen.getByTestId("graph-node-panel");

        expect(within(panel).getByTestId("reverse-dependents")).toHaveTextContent(String(report.reverse_dependents_count));
        expect(within(panel).getByText("Reverse impact (dependents)")).toBeInTheDocument();
        expect(within(panel).getByText("Dependency footprint (forward)")).toBeInTheDocument();

        const pathLink = "npm::node_modules/express->npm::node_modules/accepts";

        expect(link(pathLink).dataset.color).not.toBe(PATH_COLOR);

        await user.click(within(panel).getAllByTestId("path-crumb")[0]);

        expect(link(pathLink).dataset.color).toBe(PATH_COLOR);
        expect(link(pathLink).dataset.width).toBe("4");
        // Arrows stay Package -> Dependency: the link runs express -> accepts.
        expect(link("npm::node_modules/accepts->npm::node_modules/express")).toBeNull();
    });

    it("selects a node from the keyboard-accessible package list", async () => {
        const user = userEvent.setup();
        const report = mixedResult.engines.exposure.coverage.reports.find((item) => item.id === "npm::node_modules/accepts");
        const fetchMock = stubApi([[/\/impact\//, () => report]]);

        renderGraph();

        await user.selectOptions(screen.getByTestId("graph-node-select"), "npm::node_modules/accepts");

        await waitFor(() => expect(screen.getByTestId("graph-node-panel")).toBeInTheDocument());
        expect(calledUrls(fetchMock)).toContain(
            `/api/v2/scans/${model.scanId}/impact/npm%3A%3Anode_modules%2Faccepts?k=5`
        );
        expect(screen.getByTestId("graph-node-select")).toHaveValue("npm::node_modules/accepts");
    });

    it("draws marker-gated PyPI edges dashed with the escaped marker in the tooltip", async () => {
        const user = userEvent.setup();

        stubApi();
        renderGraph();

        await user.click(screen.getByTestId("graph-eco-pypi"));

        const gated = link("pypi::pytest->pypi::colorama");
        const plain = link("pypi::requests->pypi::certifi");

        expect(gated.dataset.dash).toBe("4,3");
        expect(gated.dataset.label).toContain("sys_platform == &#39;win32&#39;");
        expect(plain.dataset.dash).toBe("null");
    });

    it("filters to flagged nodes and their neighbours", async () => {
        const user = userEvent.setup();

        stubApi();
        renderGraph();
        await user.click(screen.getByTestId("graph-eco-pypi"));

        const all = screen.getByTestId("force-graph").querySelectorAll("[data-node]").length;

        await user.click(screen.getByTestId("graph-flagged-only"));

        const shown = screen.getByTestId("force-graph").querySelectorAll("[data-node]").length;
        const flagged = model.graph.nodes.filter((node) => node.ecosystem === "pypi" && ["critical", "high", "medium"].includes(node.unified_level));

        expect(flagged.length).toBeGreaterThan(0);
        expect(shown).toBeGreaterThanOrEqual(flagged.length);
        expect(shown).toBeLessThanOrEqual(all);
    });

    it("defaults to the flagged 2-hop view for graphs over 1,500 nodes", async () => {
        const nodes = Array.from({ length: 1600 }, (_, index) => ({
            ...model.graph.nodes[0],
            id: `npm::node_modules/p${index}`,
            raw_id: `node_modules/p${index}`,
            name: `p${index}`,
            unified_level: index === 0 ? "high" : "low",
        }));
        const edges = nodes.slice(1).map((node, index) => ({ source: nodes[index].id, target: node.id, edge_type: "prod" }));
        const big = buildUnifiedModel({ ...mixedResult, graph: { nodes, edges, adjacency: {} } });

        stubApi();
        render(
            <MemoryRouter initialEntries={[`/scans/${big.scanId}/graph`]}>
                <Routes>
                    <Route path="/scans/:scanId" element={<Outlet context={{ model: big }} />}>
                        <Route path="graph" element={<GraphPage />} />
                    </Route>
                </Routes>
            </MemoryRouter>
        );

        expect(screen.getByTestId("large-graph-warning")).toHaveTextContent("Large graph (1600 nodes)");
        // p0 (flagged) + 2 hops along the chain.
        expect(screen.getByTestId("force-graph").querySelectorAll("[data-node]")).toHaveLength(3);
        await userEvent.setup().click(screen.getByTestId("graph-show-all"));
        expect(screen.getByTestId("force-graph").querySelectorAll("[data-node]")).toHaveLength(1600);
    });
});
