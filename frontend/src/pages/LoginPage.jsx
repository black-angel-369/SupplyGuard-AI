import { useState } from "react";
import { Link, Navigate, useLocation } from "react-router-dom";
import { useAuth } from "../auth/AuthContext";
import { supabase } from "../auth/supabaseClient";
import "./LoginPage.css";

export default function LoginPage() {
    const auth = useAuth();
    const location = useLocation();
    const [mode, setMode] = useState("login");
    const [email, setEmail] = useState("");
    const [password, setPassword] = useState("");
    const [displayName, setDisplayName] = useState("");
    const [message, setMessage] = useState("");
    const [busy, setBusy] = useState(false);
    const [refreshing, setRefreshing] = useState(false);

    if (!auth.authConfigured) {
        return (
            <main className="login-page">
                <section className="login-card">
                    <div className="login-brand"><span>S</span><strong>SupplyGuard</strong></div>
                    <h1>Sign in</h1>
                    <p>Sign-in is not configured yet. Add <code>VITE_SUPABASE_URL</code> and <code>VITE_SUPABASE_ANON_KEY</code> to <code>frontend/.env.local</code>, then restart the frontend.</p>
                    <Link className="sg-button primary" to="/">Back to dashboard</Link>
                </section>
            </main>
        );
    }
    if (auth.user && auth.profile && auth.hasAccess) {
        return <Navigate to={location.state?.from?.pathname || "/"} replace />;
    }

    async function submit(event) {
        event.preventDefault();
        setBusy(true);
        setMessage("");

        try {
            const result = mode === "login"
                ? await supabase.auth.signInWithPassword({ email, password })
                : await supabase.auth.signUp({
                    email,
                    password,
                    options: { data: { display_name: displayName.trim() } },
                });

            if (result.error) {
                setMessage(result.error.message);
            } else if (mode === "signup") {
                setMessage("Account created. Confirm your email if prompted, then wait for an administrator to activate your subscription.");
            }
        } catch {
            setMessage("The account service is unavailable. Please try again.");
        } finally {
            setBusy(false);
        }
    }

    async function refreshAccess() {
        setRefreshing(true);
        setMessage("");
        try {
            await auth.refreshProfile();
        } finally {
            setRefreshing(false);
        }
    }

    async function signOut() {
        try {
            const { error } = await auth.signOut();
            if (error) setMessage(error.message);
        } catch {
            setMessage("Could not sign out. Please try again.");
        }
    }

    return (
        <main className="login-page">
            <form className="login-card" onSubmit={submit}>
                <div className="login-brand"><span>S</span><strong>SupplyGuard</strong></div>
                <h1>{mode === "login" ? "Sign in" : "Create account"}</h1>
                <p>{auth.user
                    ? auth.profileError || "Your account exists, but it has no active subscription."
                    : "Secure access to the supply-chain security dashboard."}</p>
                {mode === "signup" && (
                    <label>Name (optional)<input autoComplete="name" value={displayName} onChange={(event) => setDisplayName(event.target.value)} /></label>
                )}
                <label>Email<input type="email" required value={email} onChange={(event) => setEmail(event.target.value)} /></label>
                <label>Password<input type="password" required minLength={8} value={password} onChange={(event) => setPassword(event.target.value)} /></label>
                {message && <div className="login-message" role="status">{message}</div>}
                <button className="sg-button primary" type="submit" disabled={busy}>
                    {busy ? "Please wait…" : mode === "login" ? "Sign in" : "Create account"}
                </button>
                <button className="login-switch" type="button" onClick={() => setMode(mode === "login" ? "signup" : "login")}>
                    {mode === "login" ? "New user? Create account" : "Already have an account? Sign in"}
                </button>
                {auth.user && (
                    <div className="login-account-actions">
                        <button className="login-switch" type="button" onClick={refreshAccess} disabled={refreshing}>
                            {refreshing ? "Checking…" : "Check subscription status"}
                        </button>
                        <button className="login-switch" type="button" onClick={signOut}>Sign out</button>
                    </div>
                )}
            </form>
        </main>
    );
}
