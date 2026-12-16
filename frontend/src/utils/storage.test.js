import { describe, expect, it } from "vitest";
import {
    LATEST_SCAN_REF_KEY,
    LEGACY_SCAN_KEY,
    SCAN_SUMMARIES_KEY,
    setAccountScanOwner,
} from "./storage";

describe("account-scoped scan storage", () => {
    it("clears cached scan information when the signed-in user changes", () => {
        setAccountScanOwner("user-a");
        localStorage.setItem(LATEST_SCAN_REF_KEY, JSON.stringify({ scanId: "a".repeat(32) }));
        localStorage.setItem(SCAN_SUMMARIES_KEY, JSON.stringify({ old: "summary" }));
        localStorage.setItem(LEGACY_SCAN_KEY, JSON.stringify({ old: "result" }));

        setAccountScanOwner("user-b");

        expect(localStorage.getItem(LATEST_SCAN_REF_KEY)).toBeNull();
        expect(localStorage.getItem(SCAN_SUMMARIES_KEY)).toBeNull();
        expect(localStorage.getItem(LEGACY_SCAN_KEY)).toBeNull();
        expect(localStorage.getItem("supplyguard_account_owner")).toBe("user-b");
    });

    it("keeps the same user's cached scans during a session restore", () => {
        setAccountScanOwner("user-a");
        localStorage.setItem(SCAN_SUMMARIES_KEY, JSON.stringify({ owned: "summary" }));

        setAccountScanOwner("user-a");

        expect(JSON.parse(localStorage.getItem(SCAN_SUMMARIES_KEY))).toEqual({ owned: "summary" });
    });
});
