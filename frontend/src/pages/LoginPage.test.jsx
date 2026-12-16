import { beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";

const mocks = vi.hoisted(() => ({
    signInWithPassword: vi.fn(),
    signUp: vi.fn(),
    auth: {
        authConfigured: true,
        user: null,
        profile: null,
        profileError: "",
        hasAccess: false,
        loading: false,
        refreshProfile: vi.fn(),
        signOut: vi.fn(),
    },
}));

vi.mock("../auth/AuthContext", () => ({ useAuth: () => mocks.auth }));
vi.mock("../auth/supabaseClient", () => ({
    authConfigured: true,
    supabase: {
        auth: {
            signInWithPassword: mocks.signInWithPassword,
            signUp: mocks.signUp,
        },
    },
}));

import LoginPage from "./LoginPage";

describe("LoginPage", () => {
    beforeEach(() => {
        vi.clearAllMocks();
        mocks.auth.user = null;
        mocks.auth.profileError = "";
    });

    it("creates an account and tells the user that an administrator activates access", async () => {
        const user = userEvent.setup();
        mocks.signUp.mockResolvedValue({ error: null });
        render(<MemoryRouter><LoginPage /></MemoryRouter>);

        await user.click(screen.getByRole("button", { name: "New user? Create account" }));
        await user.type(screen.getByLabelText("Name (optional)"), "SupplyGuard User");
        await user.type(screen.getByLabelText("Email"), "user@example.com");
        await user.type(screen.getByLabelText("Password"), "correct-horse-battery");
        await user.click(screen.getByRole("button", { name: "Create account" }));

        expect(mocks.signUp).toHaveBeenCalledWith({
            email: "user@example.com",
            password: "correct-horse-battery",
            options: { data: { display_name: "SupplyGuard User" } },
        });
        expect(await screen.findByRole("status")).toHaveTextContent("wait for an administrator to activate your subscription");
    });
});
