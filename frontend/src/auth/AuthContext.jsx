import { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState } from "react";
import { authConfigured, supabase } from "./supabaseClient";
import { setAccountScanOwner } from "../utils/storage";

const AuthContext = createContext(null);

export function AuthProvider({ children }) {
    const [session, setSession] = useState(null);
    const [profile, setProfile] = useState(null);
    const [profileError, setProfileError] = useState("");
    const [loading, setLoading] = useState(authConfigured);
    const profileRequest = useRef(0);

    const loadProfile = useCallback(async (user) => {
        const requestId = ++profileRequest.current;
        if (!supabase || !user) {
            setProfile(null);
            setProfileError("");
            return null;
        }

        try {
            const { data, error } = await supabase
                .from("profiles")
                .select("id,email,display_name,role,subscription_status,subscription_plan,subscription_expires_at")
                .eq("id", user.id)
                .maybeSingle();

            if (requestId === profileRequest.current) {
                setProfile(error ? null : data);
                setProfileError(error?.message || "");
            }
            return error ? null : data;
        } catch {
            if (requestId === profileRequest.current) {
                setProfile(null);
                setProfileError("Could not load your account profile. Please try again.");
            }
            return null;
        }
    }, []);

    useEffect(() => {
        if (!authConfigured) {
            return undefined;
        }

        let mounted = true;

        supabase.auth.getSession().then(({ data }) => {
            if (!mounted) return;
            setSession(data.session);
            setAccountScanOwner(data.session?.user?.id || null);
            loadProfile(data.session?.user).finally(() => setLoading(false));
        });

        const { data: listener } = supabase.auth.onAuthStateChange((_event, nextSession) => {
            const nextUserId = nextSession?.user?.id || null;
            setAccountScanOwner(nextUserId);
            setSession(nextSession);
            setLoading(true);
            loadProfile(nextSession?.user).finally(() => setLoading(false));
        });

        return () => {
            mounted = false;
            listener.subscription.unsubscribe();
        };
    }, [loadProfile]);

    const hasAccess = Boolean(profile?.role === "admin" || (
        profile?.subscription_status === "active" &&
        ["free", "pro", "enterprise"].includes(profile?.subscription_plan) &&
        (!profile.subscription_expires_at ||
            new Date(profile.subscription_expires_at) > new Date())
    ));

    const value = useMemo(() => ({
        authConfigured,
        session,
        user: session?.user || null,
        profile,
        profileError,
        loading,
        isAdmin: profile?.role === "admin",
        hasAccess,
        refreshProfile: () => loadProfile(session?.user),
        signOut: () => supabase?.auth.signOut(),
    }), [session, profile, profileError, loading, hasAccess, loadProfile]);

    return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth() {
    return useContext(AuthContext);
}
