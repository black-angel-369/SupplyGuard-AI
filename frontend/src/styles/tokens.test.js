import { describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";

// Vitest runs from frontend/ (package.json scripts).
const css = readFileSync(resolve(process.cwd(), "src/styles/tokens.css"), "utf8");

/*
 * Severity, ecosystem and status colour pairs in tokens.css must meet
 * WCAG AA (contrast >= 4.5:1) in both themes.
 */

function block(selector) {
    const start = css.indexOf(selector);
    const open = css.indexOf("{", start);
    let depth = 0;

    for (let index = open; index < css.length; index += 1) {
        if (css[index] === "{") depth += 1;
        if (css[index] === "}") depth -= 1;
        if (depth === 0) return css.slice(open + 1, index);
    }

    throw new Error(`block ${selector} not closed`);
}

function variables(text) {
    return Object.fromEntries([...text.matchAll(/(--sg-[\w-]+):\s*(#[0-9a-fA-F]{6})/g)].map((match) => [match[1], match[2]]));
}

function luminance(hex) {
    const channels = [1, 3, 5].map((index) => parseInt(hex.slice(index, index + 2), 16) / 255);
    const [r, g, b] = channels.map((value) => (value <= 0.03928 ? value / 12.92 : ((value + 0.055) / 1.055) ** 2.4));

    return 0.2126 * r + 0.7152 * g + 0.0722 * b;
}

function contrast(a, b) {
    const [light, dark] = [luminance(a), luminance(b)].sort((x, y) => y - x);

    return (light + 0.05) / (dark + 0.05);
}

const PAIRS = [
    ...["critical", "high", "medium", "low", "info", "none"].map((key) => [`--sg-sev-${key}-fg`, `--sg-sev-${key}-bg`]),
    ["--sg-eco-npm-fg", "--sg-eco-npm-bg"],
    ["--sg-eco-pypi-fg", "--sg-eco-pypi-bg"],
    ["--sg-text", "--sg-bg"],
    ["--sg-text", "--sg-surface"],
    ["--sg-text-muted", "--sg-surface"],
    ["--sg-text-faint", "--sg-surface"],
    ["--sg-accent-contrast", "--sg-accent"],
];

describe("design tokens meet WCAG AA", () => {
    const dark = variables(block(":root {"));
    const light = { ...dark, ...variables(block(':root[data-theme="light"]')) };

    it.each(PAIRS)("dark theme: %s on %s", (fg, bg) => {
        expect(contrast(dark[fg], dark[bg])).toBeGreaterThanOrEqual(4.5);
    });

    it.each(PAIRS)("light theme: %s on %s", (fg, bg) => {
        expect(contrast(light[fg], light[bg])).toBeGreaterThanOrEqual(4.5);
    });

    it("defines the light theme for prefers-color-scheme too", () => {
        const media = variables(block("@media (prefers-color-scheme: light)"));

        for (const [name, value] of Object.entries(variables(block(':root[data-theme="light"]')))) {
            expect(media[name]).toBe(value);
        }
    });
});
