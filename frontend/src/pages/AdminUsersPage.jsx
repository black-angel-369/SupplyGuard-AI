import { useEffect, useState } from "react";
import { supabase } from "../auth/supabaseClient";
import "./AdminUsersPage.css";

function fetchUserProfiles() {
    return supabase
        .from("profiles")
        .select("id,email,display_name,role,subscription_status,subscription_plan,subscription_expires_at,updated_at")
        .order("email");
}

export default function AdminUsersPage() {
    const [users, setUsers] = useState(null);
    const [message, setMessage] = useState("");
    const [updating, setUpdating] = useState(false);

    async function loadUsers() {
        try {
            const { data, error } = await fetchUserProfiles();
            setUsers(error ? [] : data || []);
            setMessage(error?.message || "");
        } catch {
            setUsers([]);
            setMessage("Could not load users. Check the Supabase connection and try again.");
        }
    }

    useEffect(() => {
        let mounted = true;
        fetchUserProfiles()
            .then(({ data, error }) => {
                if (!mounted) return;
                setUsers(error ? [] : data || []);
                setMessage(error?.message || "");
            })
            .catch(() => {
                if (!mounted) return;
                setUsers([]);
                setMessage("Could not load users. Check the Supabase connection and try again.");
            });
        return () => { mounted = false; };
    }, []);

    async function updateUser(id, changes) {
        setMessage("");
        setUpdating(true);
        try {
            const { error } = await supabase.from("profiles").update(changes).eq("id", id);
            if (error) setMessage(error.message);
            await loadUsers();
        } catch {
            setMessage("Could not update this account. Please try again.");
        } finally {
            setUpdating(false);
        }
    }

    return (
        <section className="admin-users">
            <div className="page-heading"><div><span className="eyebrow">Administration</span><h1>User subscriptions</h1></div></div>
            {message && <div className="admin-message" role="alert">{message}</div>}
            {users === null || updating ? <p>Loading users…</p> : (
                <div className="admin-table-wrap">
                    <table className="admin-table">
                        <thead><tr><th>User</th><th>Role</th><th>Plan</th><th>Status</th><th>Expiry</th><th>Actions</th></tr></thead>
                        <tbody>
                            {users.map((user) => (
                                <tr key={user.id}>
                                    <td>{user.email || user.id}<small>{user.display_name || ""}</small></td>
                                    <td>{user.role === "admin" ? "Admin" : "User"}</td>
                                    <td><select value={user.subscription_plan || "none"} aria-label={`Subscription plan for ${user.email}`} onChange={(event) => {
                                        const plan = event.target.value === "none" ? null : event.target.value;
                                        updateUser(user.id, {
                                            subscription_plan: plan,
                                            ...(!plan ? { subscription_status: "pending" } : {}),
                                        });
                                    }}><option value="none">None</option><option value="free">Free</option><option value="pro">Pro</option><option value="enterprise">Enterprise</option></select></td>
                                    <td><select value={user.subscription_status} aria-label={`Subscription status for ${user.email}`} onChange={(event) => updateUser(user.id, { subscription_status: event.target.value })}><option value="pending">Pending</option><option value="active">Active</option><option value="suspended">Suspended</option></select></td>
                                    <td><input type="date" aria-label={`Subscription expiry for ${user.email}`} value={user.subscription_expires_at?.slice(0, 10) || ""} onChange={(event) => updateUser(user.id, { subscription_expires_at: event.target.value ? new Date(`${event.target.value}T23:59:59Z`).toISOString() : null })} /></td>
                                    <td><button type="button" className="sg-button small" onClick={() => updateUser(user.id, { subscription_status: "suspended" })}>Suspend</button></td>
                                </tr>
                            ))}
                        </tbody>
                    </table>
                </div>
            )}
        </section>
    );
}
