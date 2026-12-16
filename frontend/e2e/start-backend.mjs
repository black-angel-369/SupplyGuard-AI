// Starts the SupplyGuard backend for the Playwright E2E tests, offline,
// on a private copy of the committed demo cache (demo/offline_cache), so
// test runs never modify the committed files. Cross-platform (Node only).
//
//   node e2e/start-backend.mjs            (run by playwright.config.js)

import { spawn } from "node:child_process";
import { cpSync, existsSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const projectRoot = path.resolve(here, "..", "..");
const port = process.env.SUPPLYGUARD_E2E_BACKEND_PORT || "8010";

const python = [
    path.join(projectRoot, ".venv", "Scripts", "python.exe"),
    path.join(projectRoot, ".venv", "bin", "python"),
].find((candidate) => existsSync(candidate)) || "python";

const demoCache = path.join(projectRoot, "demo", "offline_cache");

if (!existsSync(path.join(demoCache, "metadata.db"))) {
    console.error(`Demo cache not found at ${demoCache}; see demo/README.md.`);
    process.exit(1);
}

const workDir = mkdtempSync(path.join(tmpdir(), "supplyguard-e2e-"));
const cacheDir = path.join(workDir, "cache");

cpSync(demoCache, cacheDir, { recursive: true });

const child = spawn(
    python,
    ["-m", "uvicorn", "backend.main:app", "--host", "127.0.0.1", "--port", port],
    {
        cwd: projectRoot,
        stdio: "inherit",
        env: {
            ...process.env,
            SUPPLYGUARD_OFFLINE: "1",
            SUPPLYGUARD_CACHE_DIR: cacheDir,
            SUPPLYGUARD_DATA_DIR: path.join(workDir, "data"),
            SUPPLYGUARD_LOG_LEVEL: process.env.SUPPLYGUARD_LOG_LEVEL || "WARNING",
            SUPPLYGUARD_CORS_ORIGINS: "http://localhost:5180,http://127.0.0.1:5180",
        },
    }
);

function cleanUp() {
    try {
        rmSync(workDir, { recursive: true, force: true });
    } catch {
        // The database may still be open on Windows; the OS temp cleanup removes it later.
    }
}

for (const signal of ["SIGINT", "SIGTERM"]) {
    process.on(signal, () => {
        child.kill();
    });
}

child.on("exit", (code) => {
    cleanUp();
    process.exit(code ?? 0);
});
