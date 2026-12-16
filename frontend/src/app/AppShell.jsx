import { useCallback, useEffect, useMemo, useState } from "react";
import { Link, NavLink, Outlet, useLocation, useMatch } from "react-router-dom";
import "./AppShell.css";
import { ShellContext } from "./shellContext";
import ErrorBoundary from "../components/ErrorBoundary";
import RiskBadge from "../components/RiskBadge";
import { isScanId } from "../api/scanApiV2";
import { ENGINES, EXTRA_ENGINES, useBackendHealth } from "../useBackendHealth";
import { formatScore } from "../utils/format";
import { readJson, readLatestScanRef, writeJson } from "../utils/storage";
import { useAuth } from "../auth/AuthContext";

const THEME_KEY = "supplyguard_theme";

const COLLAPSE_KEY = "supplyguard_sidebar_collapsed";

const MAIN_NAV = [
    { to: "/", label: "Dashboard", icon: "⌂", end: true },
    { to: "/scan/new", label: "New Security Scan", icon: "＋" },
    { to: "/reports", label: "Security Reports", icon: "▤" },
    { to: "/legacy", label: "Legacy v1 view", icon: "↺" },
];

const SCAN_NAV = [
    { path: "", label: "Overview", icon: "◎", end: true },
    { path: "/behavioral", label: "Behavioral Code Analysis", icon: "⟨⟩" },
    { path: "/maintainers", label: "Maintainer Trust", icon: "☺" },
    { path: "/typosquat", label: "AI Typosquat Detection", icon: "Aa" },
    { path: "/graph", label: "Dependency Graph", icon: "⬡" },
    { path: "/risk", label: "Unified Risk Assessment", icon: "◆" },
    { path: "/progress", label: "Scan progress", icon: "⏱" },
];

const HEALTH_TONE = { ready: "ok", offline: "warn", checking: "neutral", unavailable: "bad" };

const HEALTH_TEXT = { ready: "ready", offline: "offline (cache)", checking: "checking", unavailable: "unavailable" };

function backendSummary(health) {
    if (health.status === "online") return { tone: "ok", text: "Backend online" };
    if (health.status === "degraded") return { tone: "warn", text: "Engines degraded" };
    if (health.status === "offline") return { tone: "bad", text: "Backend offline" };

    return { tone: "neutral", text: "Checking backend" };
}

function initialTheme() {
    const saved = readJson(THEME_KEY);

    return saved === "light" || saved === "dark" ? saved : null;
}

function HealthPills({ health }) {
    const pills = [
        ...ENGINES.map(({ key, label }) => ({ key, label, status: health.engines[key] })),
        ...EXTRA_ENGINES.map(({ key, label }) => ({ key, label, status: health.extraEngines?.[key] || "checking" })),
    ];

    return (
        <ul className="sg-health-pills" aria-label="Engine health" data-testid="health-pills">
            {pills.map((pill) => (
                <li
                    key={pill.key}
                    className={`sg-health-pill ${HEALTH_TONE[pill.status] || "neutral"}`}
                    title={pill.key === "unified_risk" && health.unifiedRiskDetail ? health.unifiedRiskDetail : undefined}
                    data-engine={pill.key}
                    data-status={pill.status}
                >
                    <span aria-hidden="true" className="dot" />
                    {pill.label}: {HEALTH_TEXT[pill.status] || pill.status}
                </li>
            ))}
        </ul>
    );
}

/*
 * Application shell: collapsible left sidebar (a drawer below 768 px)
 * with the main routes and the current scan's sub-navigation, and a
 * top bar with backend health per engine, the current scan's name and
 * score, and the theme toggle. Every page renders inside an error
 * boundary reset on navigation.
 */
export default function AppShell() {
    const auth = useAuth();
    const health = useBackendHealth();
    const location = useLocation();
    const scanMatch = useMatch("/scans/:scanId/*");
    const [currentScan, setCurrentScan] = useState(null);
    const [theme, setTheme] = useState(initialTheme);
    const [collapsed, setCollapsed] = useState(() => readJson(COLLAPSE_KEY) === true);
    const [drawerOpen, setDrawerOpen] = useState(false);
    const [showHealth, setShowHealth] = useState(false);

    useEffect(() => {
        if (theme) {
            document.documentElement.setAttribute("data-theme", theme);
        } else {
            document.documentElement.removeAttribute("data-theme");
        }
    }, [theme]);

    const toggleTheme = useCallback(() => {
        const prefersLight = window.matchMedia?.("(prefers-color-scheme: light)")?.matches;
        const current = theme || (prefersLight ? "light" : "dark");
        const next = current === "dark" ? "light" : "dark";

        setTheme(next);
        writeJson(THEME_KEY, next);
    }, [theme]);

    const toggleCollapsed = () => {
        setCollapsed((previous) => {
            writeJson(COLLAPSE_KEY, !previous);
            return !previous;
        });
    };

    const routeScanId = scanMatch?.params?.scanId;
    const latestRef = readLatestScanRef();
    const navScanId = isScanId(routeScanId) ? routeScanId : latestRef?.scanId;
    const shown = currentScan && currentScan.scanId === routeScanId ? currentScan : null;
    const summary = backendSummary(health);

    const context = useMemo(() => ({ health, currentScan, setCurrentScan }), [health, currentScan]);

    return (
        <ShellContext.Provider value={context}>
            <div className={`sg-shell${collapsed ? " collapsed" : ""}${drawerOpen ? " drawer-open" : ""}`}>
                <a className="sg-skip-link" href="#sg-main">Skip to content</a>

                <aside className="sg-sidebar" aria-label="Main navigation">
                    <div className="sg-brand">
                        <div className="sg-brand-icon" aria-hidden="true">S</div>
                        <div className="sg-brand-text">
                            <strong>SupplyGuard</strong>
                            <span>Supply chain security</span>
                        </div>
                    </div>

                    <nav className="sg-nav">
                        {MAIN_NAV.map((item) => (
                            <NavLink key={item.to} to={item.to} end={item.end} className="sg-nav-link" title={item.label} onClick={() => setDrawerOpen(false)}>
                                <span className="sg-nav-icon" aria-hidden="true">{item.icon}</span>
                                <span className="sg-nav-text">{item.label}</span>
                            </NavLink>
                        ))}
                        {auth?.isAdmin && (
                            <NavLink to="/admin/users" className="sg-nav-link" title="Manage users" onClick={() => setDrawerOpen(false)}>
                                <span className="sg-nav-icon" aria-hidden="true">⚙</span>
                                <span className="sg-nav-text">Manage users</span>
                            </NavLink>
                        )}
                    </nav>

                    {navScanId && (
                        <nav className="sg-nav sg-subnav" aria-label="Current scan">
                            <p className="sg-nav-heading">
                                {routeScanId ? "This scan" : "Latest scan"}
                            </p>
                            {SCAN_NAV.map((item) => (
                                <NavLink
                                    key={item.path}
                                    to={`/scans/${navScanId}${item.path}`}
                                    end={item.end}
                                    className="sg-nav-link"
                                    title={item.label}
                                    onClick={() => setDrawerOpen(false)}
                                    data-testid={`subnav-${item.path.replace("/", "") || "overview"}`}
                                >
                                    <span className="sg-nav-icon" aria-hidden="true">{item.icon}</span>
                                    <span className="sg-nav-text">{item.label}</span>
                                </NavLink>
                            ))}
                        </nav>
                    )}

                    <button type="button" className="sg-collapse-toggle" onClick={toggleCollapsed} aria-pressed={collapsed}>
                        <span aria-hidden="true">{collapsed ? "»" : "«"}</span>
                        <span className="sg-nav-text">{collapsed ? "Expand" : "Collapse"} sidebar</span>
                    </button>
                </aside>

                <button
                    type="button"
                    className="sg-drawer-backdrop"
                    aria-label="Close navigation"
                    tabIndex={-1}
                    onClick={() => setDrawerOpen(false)}
                />

                <div className="sg-main-column">
                    <header className="sg-topbar">
                        <button
                            type="button"
                            className="sg-button small sg-menu-button"
                            aria-label="Open navigation"
                            aria-expanded={drawerOpen}
                            onClick={() => setDrawerOpen(true)}
                        >
                            ☰
                        </button>

                        <div className="sg-topbar-scan" data-testid="topbar-scan">
                            {shown ? (
                                <>
                                    <span className="sg-topbar-name" title={shown.name}>{shown.name}</span>
                                    {typeof shown.score === "number" && (
                                        <span className="sg-chip">Score {formatScore(shown.score)}</span>
                                    )}
                                    {shown.level && <RiskBadge level={shown.level} />}
                                </>
                            ) : (
                                <span className="sg-muted">SupplyGuard security dashboard</span>
                            )}
                        </div>

                        <div className="sg-topbar-actions">
                            {!auth?.authConfigured && (
                                <Link className="sg-button small" to="/login">Sign in</Link>
                            )}
                            {auth?.authConfigured && (
                                <button type="button" className="sg-button small" onClick={() => auth.signOut()}>
                                    Sign out
                                </button>
                            )}
                            <button
                                type="button"
                                className={`sg-health-summary ${summary.tone}`}
                                aria-expanded={showHealth}
                                onClick={() => setShowHealth((previous) => !previous)}
                                data-testid="backend-health"
                                role="status"
                            >
                                <span aria-hidden="true" className="dot" />
                                {summary.text}
                            </button>
                            <button type="button" className="sg-button small" onClick={toggleTheme} aria-label="Toggle colour theme">
                                ◐ Theme
                            </button>
                        </div>
                    </header>

                    <div className={`sg-health-row${showHealth ? " open" : ""}`}>
                        <HealthPills health={health} />
                        {health.unifiedRiskDetail && <p className="sg-health-detail">{health.unifiedRiskDetail}</p>}
                    </div>

                    <main id="sg-main" className="sg-content" tabIndex={-1}>
                        <ErrorBoundary label="page" resetKey={location.pathname}>
                            <Outlet />
                        </ErrorBoundary>
                    </main>
                </div>
            </div>
        </ShellContext.Provider>
    );
}
