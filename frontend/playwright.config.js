// Playwright end-to-end tests (Phase 10). One-time setup:
//
//   npx playwright install chromium
//
// Then `npm run test:e2e` starts an offline backend on :8010 (demo cache,
// e2e/start-backend.mjs) and the Vite dev server on :5180 (proxying /api
// to that backend), and runs e2e/*.spec.js in Chromium.

import { defineConfig, devices } from "@playwright/test";

const BACKEND_PORT = process.env.SUPPLYGUARD_E2E_BACKEND_PORT || "8010";
const FRONTEND_PORT = process.env.SUPPLYGUARD_E2E_FRONTEND_PORT || "5180";

export default defineConfig({
    testDir: "./e2e",
    testMatch: "*.spec.js",
    timeout: 120_000,
    expect: { timeout: 30_000 },
    fullyParallel: false,
    workers: 1,
    retries: 0,
    reporter: [["list"], ["html", { open: "never", outputFolder: "e2e-report" }]],
    outputDir: "e2e-results",
    use: {
        baseURL: `http://localhost:${FRONTEND_PORT}`,
        acceptDownloads: true,
        trace: "retain-on-failure",
        screenshot: "only-on-failure",
    },
    projects: [{ name: "chromium", use: { ...devices["Desktop Chrome"] } }],
    webServer: [
        {
            command: "node e2e/start-backend.mjs",
            url: `http://127.0.0.1:${BACKEND_PORT}/api/v1/health`,
            env: { SUPPLYGUARD_E2E_BACKEND_PORT: BACKEND_PORT },
            timeout: 180_000,
            reuseExistingServer: false,
            stdout: "ignore",
            stderr: "pipe",
        },
        {
            command: `npm run dev -- --port ${FRONTEND_PORT} --strictPort`,
            url: `http://localhost:${FRONTEND_PORT}`,
            env: { SUPPLYGUARD_API_URL: `http://127.0.0.1:${BACKEND_PORT}` },
            timeout: 120_000,
            reuseExistingServer: false,
        },
    ],
});
