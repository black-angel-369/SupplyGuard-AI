// Shared steps for the E2E specs.

import { expect } from "@playwright/test";
import path from "node:path";
import { fileURLToPath } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));

export const PROJECT_ROOT = path.resolve(here, "..", "..");

export const NPM_LOCKFILE = path.join(PROJECT_ROOT, "dependency_test", "package-lock.json");

export const UV_LOCKFILE = path.join(PROJECT_ROOT, "dependency_test_python", "uv.lock");

export const PYPROJECT = path.join(PROJECT_ROOT, "dependency_test_python", "pyproject.toml");

export const SCAN_ID = /#\/scans\/([0-9a-f]{32})/;

// Upload files on #/scan/new and start the scan; returns the scan id
// read from the progress page URL.
export async function startScan(page, files) {
    await page.goto("/#/scan/new");
    await page.getByTestId("upload-input").setInputFiles(files);
    await expect(page.getByTestId("selected-file")).toHaveCount(files.length);
    await page.getByTestId("start-scan").click();
    await expect(page).toHaveURL(/#\/scans\/[0-9a-f]{32}\/progress/);

    return page.url().match(SCAN_ID)[1];
}

// Wait for the progress page to hand over to the results overview.
export async function waitForResults(page, scanId) {
    await expect(page).toHaveURL(new RegExp(`#/scans/${scanId}$`), { timeout: 90_000 });
    await expect(page.getByTestId("score-gauge")).toBeVisible();
}
