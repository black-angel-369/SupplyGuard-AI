import { afterEach, describe, expect, it, vi } from "vitest";

vi.mock("../auth/supabaseClient", () => ({
    authConfigured: true,
    supabase: {
        auth: {
            getSession: vi.fn(async () => ({
                data: { session: { access_token: "test-access-token" } },
                error: null,
            })),
        },
    },
}));

import { downloadReport } from "./scanApiV2";

describe("authenticated report downloads", () => {
    afterEach(() => {
        vi.restoreAllMocks();
        vi.unstubAllGlobals();
    });

    it("sends the session token and downloads a report through fetch", async () => {
        const fetchMock = vi.fn(async () => new Response("%PDF", {
            status: 200,
            headers: { "Content-Type": "application/pdf" },
        }));
        const downloads = [];

        vi.stubGlobal("fetch", fetchMock);
        vi.stubGlobal("URL", {
            createObjectURL: vi.fn(() => "blob:supplyguard-report"),
            revokeObjectURL: vi.fn(),
        });
        vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(function click() {
            downloads.push({ href: this.href, filename: this.download });
        });

        await downloadReport("a".repeat(32), "pdf");

        expect(fetchMock.mock.calls[0][0]).toBe("/api/v2/scans/" + "a".repeat(32) + "/report.pdf");
        expect(fetchMock.mock.calls[0][1].headers.get("Authorization")).toBe("Bearer test-access-token");
        expect(downloads).toEqual([{
            href: "blob:supplyguard-report",
            filename: `supplyguard-${"a".repeat(32)}.pdf`,
        }]);
    });
});
