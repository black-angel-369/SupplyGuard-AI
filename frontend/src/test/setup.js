// Vitest setup: jest-dom matchers, and a clean DOM and storage
// between tests.
import "@testing-library/jest-dom/vitest";
import { cleanup } from "@testing-library/react";
import { afterEach, vi } from "vitest";

// Chart.js needs a real canvas (jsdom has none). Charts render as a
// labelled placeholder; every chart also shows its values as text.
vi.mock("react-chartjs-2", async () => {
    const { createElement } = await import("react");

    const chart = (type) => {
        const Chart = ({ data }) =>
            createElement("div", {
                "data-testid": `chart-${type}`,
                "data-points": (data?.datasets || []).reduce((sum, set) => sum + (set.data?.length || 0), 0),
            });

        return Chart;
    };

    return { Bar: chart("bar"), Doughnut: chart("doughnut"), Scatter: chart("scatter"), Line: chart("line") };
});

afterEach(() => {
    cleanup();
    localStorage.clear();
    window.location.hash = "";
    document.documentElement.removeAttribute("data-theme");
    vi.restoreAllMocks();
    vi.unstubAllGlobals();
});
