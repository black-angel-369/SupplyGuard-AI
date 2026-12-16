import { describe, expect, it, vi } from "vitest";
import { createElement } from "react";
import { render } from "@testing-library/react";
import { escapeHtml } from "./escapeHtml";

// Capture the props DependencyGraph passes to the (canvas-based)
// force graph, so the tooltip builder can be called directly.
const forceGraphProps = vi.hoisted(() => ({ current: null }));

vi.mock("react-force-graph-2d", () => ({
    default: (props) => {
        forceGraphProps.current = props;
        return null;
    },
}));

const XSS_NAME = "<img src=x onerror=alert(1)>";

// Parse HTML the way the browser would for a tooltip.
function parse(html) {
    const container = document.createElement("div");
    container.innerHTML = html;
    return container;
}

describe("escapeHtml", () => {
    it("escapes an <img onerror> payload so it stays text", () => {
        const escaped = escapeHtml(XSS_NAME);

        expect(escaped).toBe("&lt;img src=x onerror=alert(1)&gt;");

        const parsed = parse(escaped);
        expect(parsed.querySelector("img")).toBeNull();
        expect(parsed.textContent).toBe(XSS_NAME);
    });

    it("escapes all five HTML-significant characters", () => {
        expect(escapeHtml(`&<>"'`)).toBe("&amp;&lt;&gt;&quot;&#39;");
    });

    it("cannot break out of a quoted attribute", () => {
        const payload = `x" onmouseover="alert(1)`;
        const parsed = parse(`<span title="${escapeHtml(payload)}">a</span>`);
        const span = parsed.querySelector("span");

        expect(span.getAttribute("onmouseover")).toBeNull();
        expect(span.getAttribute("title")).toBe(payload);
    });

    it("escapes already-escaped text again (no double decoding)", () => {
        expect(escapeHtml("&lt;b&gt;")).toBe("&amp;lt;b&amp;gt;");
    });

    it.each(["__proto__", "constructor", "toString", "hasOwnProperty", "prototype"])(
        "returns the prototype-ish name %s unchanged",
        (name) => {
            expect(escapeHtml(name)).toBe(name);
        }
    );

    it("does not pollute Object.prototype", () => {
        escapeHtml("__proto__");
        escapeHtml('{"__proto__": {"polluted": true}}');

        expect({}.polluted).toBeUndefined();
        expect(Object.prototype).not.toHaveProperty("polluted");
    });

    it.each([
        [null, ""],
        [undefined, ""],
        [0, "0"],
        [42, "42"],
        [false, "false"],
        ["", ""],
    ])("converts %p to %p", (value, expected) => {
        expect(escapeHtml(value)).toBe(expected);
    });
});

describe("DependencyGraph tooltip", () => {
    async function tooltipFor(node) {
        const { default: DependencyGraph } = await import("./DependencyGraph");

        render(
            createElement(DependencyGraph, {
                dependencyGraph: {
                    total_packages: 1,
                    total_relationships: 0,
                    nodes: [node],
                    edges: [],
                },
                onPackageSelect: () => {},
            })
        );

        expect(forceGraphProps.current?.nodeLabel).toBeTypeOf("function");

        return parse(forceGraphProps.current.nodeLabel(node));
    }

    it("renders a malicious package name and version as text", async () => {
        const tooltip = await tooltipFor({
            id: "node_modules/evil",
            name: XSS_NAME,
            version: '"><script>alert(2)</script>',
            risk_band: "Low",
            direct: true,
        });

        expect(tooltip.querySelector("img, script")).toBeNull();
        expect(tooltip.querySelector(".tooltip-name").textContent.trim()).toBe(XSS_NAME);
        expect(tooltip.textContent).toContain('"><script>alert(2)</script>');
    });

    it("handles a package named __proto__", async () => {
        const tooltip = await tooltipFor({
            id: "node_modules/__proto__",
            name: "__proto__",
            version: "1.0.0",
            risk_band: "__proto__",
        });

        expect(tooltip.querySelector(".tooltip-name").textContent.trim()).toBe("__proto__");
        // Unknown risk bands fall back to Low.
        expect(tooltip.textContent).toContain("Low");
        expect({}.polluted).toBeUndefined();
    });

    it("escapes numeric fields too, e.g. from a tampered saved scan", async () => {
        const tooltip = await tooltipFor({
            id: "node_modules/a",
            name: "a",
            version: "1.0.0",
            reachable_nodes: XSS_NAME,
            total_nodes: XSS_NAME,
            impacted_nodes: XSS_NAME,
        });

        expect(tooltip.querySelector("img")).toBeNull();
    });
});
