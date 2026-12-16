import { describe, expect, it, vi } from "vitest";
import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import ScanPage from "./ScanPage";

const ONLINE = {
    status: "online",
    engines: {},
    unavailableEngines: [],
};

function renderScanPage(props = {}) {
    const onStartScan = vi.fn();

    const view = render(
        <ScanPage
            onBack={() => {}}
            onStartScan={onStartScan}
            backendHealth={ONLINE}
            {...props}
        />
    );

    // The browser's accept=".json" filter can be bypassed ("All files"
    // in the file dialog), so test the app's own validation.
    const user = userEvent.setup({ applyAccept: false });

    const fileInput = view.container.querySelector("#dependency-file");

    const choose = (name) =>
        user.upload(fileInput, new File(["{}"], name, { type: "application/json" }));

    const startScan = () =>
        user.click(screen.getByRole("button", { name: /start security scan/i }));

    return { onStartScan, choose, startScan, fileInput };
}

describe("ScanPage filename validation", () => {
    it("restricts the file picker to .json", () => {
        const { fileInput } = renderScanPage();

        expect(fileInput).toHaveAttribute("accept", ".json");
    });

    it("lists only package-lock.json (v3) as supported", () => {
        renderScanPage();

        expect(screen.getByText("package-lock.json (v3)")).toBeInTheDocument();
        expect(screen.queryByText("requirements.txt")).not.toBeInTheDocument();
        expect(screen.queryByText("package.json")).not.toBeInTheDocument();
    });

    it("accepts a file named exactly package-lock.json and starts the scan", async () => {
        const { choose, startScan, onStartScan } = renderScanPage();

        await choose("package-lock.json");

        expect(screen.getByText("package-lock.json")).toBeInTheDocument();
        expect(screen.queryByRole("alert")).not.toBeInTheDocument();

        await startScan();

        expect(onStartScan).toHaveBeenCalledTimes(1);
        expect(onStartScan.mock.calls[0][0].name).toBe("package-lock.json");
    });

    it.each([
        "requirements.txt",
        "package.json",
        "Package-Lock.json",
        "PACKAGE-LOCK.JSON",
        "package-lock.json.bak",
        "my-package-lock.json",
        "package-lock (1).json",
        " package-lock.json",
        "yarn.lock",
    ])("rejects %j before upload with a filename error", async (name) => {
        const { choose, startScan, onStartScan } = renderScanPage();

        await choose(name);

        const alert = screen.getByRole("alert");

        expect(alert).toHaveAttribute("data-error-kind", "filename");
        expect(alert).toHaveTextContent("Unsupported file");
        expect(alert).toHaveTextContent(`"${name}" can't be scanned`);
        expect(alert).toHaveTextContent("file named exactly package-lock.json");

        // Nothing is selected, so nothing can be uploaded.
        expect(screen.getByText("Drop your dependency file here")).toBeInTheDocument();

        await startScan();

        expect(onStartScan).not.toHaveBeenCalled();
    });

    it("asks for a file when Start is clicked with nothing selected", async () => {
        const { startScan, onStartScan } = renderScanPage();

        await startScan();

        const alert = screen.getByRole("alert");

        expect(alert).toHaveAttribute("data-error-kind", "filename");
        expect(alert).toHaveTextContent("Please select your package-lock.json");
        expect(onStartScan).not.toHaveBeenCalled();
    });

    it("clears the filename error once a valid file is chosen", async () => {
        const { choose, startScan, onStartScan } = renderScanPage();

        await choose("requirements.txt");
        expect(screen.getByRole("alert")).toBeInTheDocument();

        await choose("package-lock.json");
        expect(screen.queryByRole("alert")).not.toBeInTheDocument();

        await startScan();
        expect(onStartScan).toHaveBeenCalledTimes(1);
    });

    it("lets the same wrong file be chosen again (input is reset)", async () => {
        const { choose, fileInput } = renderScanPage();

        await choose("requirements.txt");

        expect(fileInput.value).toBe("");
    });

    it("shows backend errors as 'Scan failed', distinct from filename errors", () => {
        renderScanPage({
            initialFile: new File(["{}"], "package-lock.json"),
            initialError: "package-lock.json is missing the 'packages' section.",
        });

        const alert = screen.getByRole("alert");

        expect(alert).toHaveAttribute("data-error-kind", "scan");
        expect(alert).toHaveTextContent("Scan failed");
        expect(alert).not.toHaveTextContent("Unsupported file");
        expect(alert).toHaveTextContent("missing the 'packages' section");

        // The previously chosen file stays selected for a retry.
        expect(screen.getByText("package-lock.json")).toBeInTheDocument();
    });
});
