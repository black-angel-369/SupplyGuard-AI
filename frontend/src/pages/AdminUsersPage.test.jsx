import { beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";

const mocks = vi.hoisted(() => ({
    from: vi.fn(),
    order: vi.fn(),
    update: vi.fn(),
}));

vi.mock("../auth/supabaseClient", () => ({
    supabase: { from: mocks.from },
}));

import AdminUsersPage from "./AdminUsersPage";

describe("AdminUsersPage", () => {
    beforeEach(() => {
        vi.clearAllMocks();
        mocks.order.mockResolvedValue({
            data: [{
                id: "user-1",
                email: "user@example.com",
                display_name: "Test User",
                role: "user",
                subscription_status: "pending",
                subscription_plan: null,
                subscription_expires_at: null,
            }],
            error: null,
        });
        mocks.update.mockReturnValue({
            eq: vi.fn().mockResolvedValue({ error: null }),
        });
        mocks.from.mockReturnValue({
            select: vi.fn(() => ({ order: mocks.order })),
            update: mocks.update,
        });
    });

    it("lets administrators assign a plan and activate a user without changing roles", async () => {
        const user = userEvent.setup();
        render(<AdminUsersPage />);

        expect(await screen.findByText("user@example.com")).toBeInTheDocument();
        expect(screen.getByRole("cell", { name: "User" })).toBeInTheDocument();
        expect(screen.queryByLabelText(/Role/)).not.toBeInTheDocument();

        await user.selectOptions(screen.getByLabelText("Subscription plan for user@example.com"), "pro");
        await waitFor(() => expect(mocks.update).toHaveBeenCalledWith({ subscription_plan: "pro" }));

        await user.selectOptions(screen.getByLabelText("Subscription status for user@example.com"), "active");
        await waitFor(() => expect(mocks.update).toHaveBeenCalledWith({ subscription_status: "active" }));
    });
});
