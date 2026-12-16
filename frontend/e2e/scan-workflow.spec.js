// End-to-end workflow against the offline demo backend (Phase 10):
// dashboard -> upload -> progress -> results -> engine pages -> graph
// -> report downloads; then cancel and invalid uploads.

import { expect, test } from "@playwright/test";
import { readFileSync } from "node:fs";
import { NPM_LOCKFILE, PYPROJECT, UV_LOCKFILE, startScan, waitForResults } from "./helpers.js";

test.describe.configure({ mode: "serial" });

let scanId = null;

test("1. dashboard loads with engine health", async ({ page }) => {
    await page.goto("/#/");

    const pills = page.getByTestId("health-pills");

    await expect(page.getByTestId("backend-health")).toContainText(/Backend online|Engines degraded/);
    // The per-engine pills open from the top-bar status button.
    await page.getByTestId("backend-health").click();
    await expect(pills).toBeVisible();
    // Every engine pill settles on a real status (not "checking").
    await expect(pills.locator("li")).not.toHaveCount(0);
    await expect(pills).not.toContainText(/checking/i);
});

test("2. upload the demo lockfile, watch the stages and see the results", async ({ page }) => {
    scanId = await startScan(page, [NPM_LOCKFILE]);

    await expect(page.getByTestId("stage-row").first()).toBeVisible();
    // Stages advance: at least one stage completes before the hand-over.
    await expect(page.locator('[data-testid="stage-row"][data-status="completed"]').first()).toBeVisible();

    await waitForResults(page, scanId);

    await expect(page.getByTestId("score-gauge-value")).toHaveText(/\d/);
    await expect(page.getByTestId("coverage-banner")).toBeVisible();
    await expect(page.getByTestId("disclaimer-note").first()).toBeVisible();
});

test("3. every engine page opens", async ({ page }) => {
    test.skip(!scanId, "needs the scan from test 2");
    await page.goto(`/#/scans/${scanId}`);

    for (const [item, heading] of [
        ["behavioral", /Behavioral/i],
        ["maintainers", /Maintainer/i],
        ["typosquat", /Typosquat/i],
        ["graph", /Graph/i],
        ["risk", /Risk/i],
        ["overview", /./],
    ]) {
        const suffix = item === "overview" ? "" : `/${item}`;

        await page.getByTestId(`subnav-${item}`).click();
        await expect(page).toHaveURL(new RegExp(`#/scans/${scanId}${suffix}$`));
        await expect(page.getByRole("heading", { name: heading }).first()).toBeVisible();
        await expect(page.getByTestId("error-state")).toHaveCount(0);
    }
});

test("4. graph page: open a node's impact panel", async ({ page }) => {
    test.skip(!scanId, "needs the scan from test 2");
    await page.goto(`/#/scans/${scanId}/graph`);

    await expect(page.getByTestId("graph-container")).toBeVisible();

    const select = page.getByTestId("graph-node-select");
    const express = await select.locator("option", { hasText: /^express@/ }).first().getAttribute("value");

    await select.selectOption(express);

    const panel = page.getByTestId("graph-node-panel");

    await expect(panel).toBeVisible();
    await expect(panel).toContainText("express");
    await expect(panel.getByTestId("reverse-dependents")).toBeVisible();
});

test("5. download the PDF and JSON reports", async ({ page }) => {
    test.skip(!scanId, "needs the scan from test 2");
    await page.goto(`/#/scans/${scanId}`);

    for (const [testId, extension, magic] of [
        ["download-report-pdf", ".pdf", "%PDF-"],
        ["download-report-json", ".json", "{"],
    ]) {
        const [download] = await Promise.all([page.waitForEvent("download"), page.getByTestId(testId).click()]);

        expect(download.suggestedFilename().endsWith(extension)).toBe(true);

        const file = await download.path();
        const content = readFileSync(file);

        expect(content.length).toBeGreaterThan(0);
        expect(content.subarray(0, magic.length).toString("latin1")).toBe(magic);

        if (extension === ".json") {
            expect(JSON.parse(content.toString("utf8")).report_format).toMatch(/^supplyguard-report\//);
        }
    }
});

test("6. cancel a running scan", async ({ page }) => {
    // The mixed npm + PyPI scan is the longest demo input.
    const cancelledId = await startScan(page, [NPM_LOCKFILE, UV_LOCKFILE, PYPROJECT]);

    await page.getByTestId("cancel-scan").click();

    await expect(page.getByTestId("job-status")).toContainText(/cancel/i);

    const job = await (await page.request.get(`/api/v2/scans/${cancelledId}`)).json();

    expect(job.status).toBe("cancelled");
});

test("7a. an unsupported file shows the upload error", async ({ page }) => {
    await page.goto("/#/scan/new");
    await page.getByTestId("upload-input").setInputFiles({
        name: "notes.txt",
        mimeType: "text/plain",
        buffer: Buffer.from("not a lockfile"),
    });

    await expect(page.getByTestId("upload-errors")).toBeVisible();
    await expect(page.getByTestId("start-scan")).toBeDisabled();
});

test("7b. a malformed lockfile fails with a clear message", async ({ page }) => {
    const failedId = await startScan(page, [
        { name: "package-lock.json", mimeType: "application/json", buffer: Buffer.from("{ this is not json") },
    ]);

    await expect(page.getByTestId("job-status")).toContainText(/failed/i);
    await expect(page.getByTestId("progress-page")).toContainText("Invalid package-lock.json");
    // The message names the problem and position, never file content.
    await expect(page.getByTestId("progress-page")).not.toContainText("this is not json");

    const job = await (await page.request.get(`/api/v2/scans/${failedId}`)).json();

    expect(job.status).toBe("failed");
});
