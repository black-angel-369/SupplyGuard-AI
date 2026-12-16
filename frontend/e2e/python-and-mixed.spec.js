// Python and mixed npm + PyPI scans against the offline demo backend
// (Phase 10 addendum): per-ecosystem results, the ecosystem filter, the
// graph's ecosystem switch and the PDF report.

import { expect, test } from "@playwright/test";
import { readFileSync } from "node:fs";
import { NPM_LOCKFILE, PYPROJECT, UV_LOCKFILE, startScan, waitForResults } from "./helpers.js";

test.describe.configure({ mode: "serial" });

test("Python project alone: results show only PyPI packages", async ({ page }) => {
    const scanId = await startScan(page, [UV_LOCKFILE, PYPROJECT]);

    await waitForResults(page, scanId);

    await expect(page.getByTestId("ecosystem-card-pypi")).toBeVisible();
    await expect(page.getByTestId("ecosystem-card-npm")).toHaveCount(0);

    await page.getByTestId("subnav-risk").click();
    await expect(page.getByTestId("risk-row").first()).toBeVisible();
    await expect(page.getByTestId("risk-row").filter({ hasText: "flask" }).first()).toBeVisible();
});

test("mixed npm + PyPI: per-ecosystem views, filter, graph switch and PDF", async ({ page }) => {
    const scanId = await startScan(page, [NPM_LOCKFILE, UV_LOCKFILE, PYPROJECT]);

    await waitForResults(page, scanId);

    await expect(page.getByTestId("ecosystem-card-npm")).toBeVisible();
    await expect(page.getByTestId("ecosystem-card-pypi")).toBeVisible();

    // Ecosystem filter on the risk page (kept in the URL).
    await page.getByTestId("subnav-risk").click();

    const rows = page.getByTestId("risk-row");
    await expect(rows.first()).toBeVisible();

    await page.getByTestId("filter-eco-pypi").click();
    await expect(page).toHaveURL(/eco=pypi/);
    await expect(rows.filter({ hasText: "flask" }).first()).toBeVisible();
    // Demo data: 13 PyPI and 80 npm packages.
    await expect(page.getByTestId("filter-bar")).toContainText("13 shown");

    await page.getByTestId("filter-eco-npm").click();
    await expect(page.getByTestId("filter-bar")).toContainText("80 shown");
    await expect(rows.filter({ hasText: "flask" })).toHaveCount(0);

    // Graph: switch to the PyPI component and open a node there.
    await page.getByTestId("subnav-graph").click();
    await page.getByTestId("graph-eco-pypi").click();

    const select = page.getByTestId("graph-node-select");
    const flask = await select.locator("option", { hasText: /^flask@/ }).first().getAttribute("value");

    expect(flask).toMatch(/^pypi::/);
    await select.selectOption(flask);
    await expect(page.getByTestId("graph-node-panel")).toContainText("flask");

    // The PDF covers both ecosystems.
    const [download] = await Promise.all([page.waitForEvent("download"), page.getByTestId("download-report-pdf").click()]);
    const pdf = readFileSync(await download.path());

    expect(pdf.subarray(0, 5).toString("latin1")).toBe("%PDF-");
    expect(pdf.length).toBeGreaterThan(10_000);

    const report = await (await page.request.get(`/api/v2/scans/${scanId}/report.json`)).json();

    expect(Object.keys(report.executive_summary.ecosystems).sort()).toEqual(["npm", "pypi"]);
});
