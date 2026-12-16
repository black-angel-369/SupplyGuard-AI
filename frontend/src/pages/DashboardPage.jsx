import { useEffect, useMemo, useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import "../App.css";
import "./pages.css";
import { getResult, listScans, RESULT_STATUSES } from "../api/scanApiV2";
import { useShell } from "../app/shellContext";
import DisclaimerNote from "../components/DisclaimerNote";
import EcosystemBadge from "../components/EcosystemBadge";
import RiskBadge from "../components/RiskBadge";
import { EmptyState, ErrorState, LoadingState } from "../components/States";
import { ENGINES, EXTRA_ENGINES } from "../useBackendHealth";
import { formatDate, formatPercent, formatScore, humanize } from "../utils/format";
import {
    readLatestScanRef,
    readLegacyFileName,
    readLegacyScan,
    readScanSummaries,
    saveScanSummary,
    summarizeResult,
} from "../utils/storage";

// Short codes shown in each engine's icon tile.
const ENGINE_DETAILS = {
    typosquat: { icon: "AI", description: "Package similarity analysis" },
    blast_radius: { icon: "BR", description: "Dependency impact analysis" },
    dependency_graph: { icon: "DG", description: "Relationship mapping" },
    risk_aggregation: { icon: "RA", description: "Overall risk scoring" },
    behavioral: { icon: "BC", description: "Static code analysis and version diff" },
    maintainer: { icon: "MT", description: "Publisher and release history" },
    package_acquisition: { icon: "PA", description: "Registry metadata and sources" },
    typosquat_npm: { icon: "T1", description: "npm name similarity" },
    typosquat_pypi: { icon: "T2", description: "PyPI name similarity" },
    unified_risk: { icon: "UR", description: "Unified suspicion and priority" },
};

const ENGINE_STATUS_LABELS = {
    checking: "Checking",
    ready: "Ready",
    unavailable: "Unavailable",
    offline: "Offline",
};

// How many recent completed scans may be fetched to fill in a
// missing summary (results can be large).
const SUMMARY_FETCH_LIMIT = 5;

function describeBackend(health) {
    if (health.status === "online") {
        return { badge: "Backend online" };
    }

    if (health.status === "degraded") {
        return { badge: health.unifiedRiskDetail ? "Unified risk config invalid" : "Engines degraded" };
    }

    if (health.status === "offline") {
        return { badge: "Backend offline" };
    }

    return { badge: "Checking backend" };
}

/*
 * The figures shown on the metric cards: the latest v2 scan (unified
 * levels) when one was viewed in this browser, otherwise the saved v1
 * scan (blast radius bands), as before Phase 8.
 */
function latestFigures(ref, legacyScan, legacyFileName) {
    if (ref?.summary) {
        const summary = ref.summary;
        const distribution = summary.distribution || {};

        return {
            kind: "v2",
            to: `/scans/${ref.scanId}`,
            projectName: summary.projectName || "Scan",
            totalPackages: summary.packages ?? 0,
            counts: {
                Critical: distribution.critical || 0,
                High: distribution.high || 0,
                Medium: distribution.medium || 0,
                Low: distribution.low || 0,
            },
            score: Number(summary.score || 0),
            levelKey: String(summary.level || "N/A").toUpperCase(),
            levelLabel: humanize(summary.level || "N/A"),
            highImpactNote: "Critical + High unified level",
            scoreNote: "Unified suspicion / priority score",
            status: summary.status === "completed_partial" ? "Partial" : "Completed",
        };
    }

    if (legacyScan) {
        const nodes = legacyScan.dependency_graph?.nodes || [];
        const counts = { Critical: 0, High: 0, Medium: 0, Low: 0 };

        for (const node of nodes) {
            const risk = node.risk_band || "Low";

            if (counts[risk] === undefined) {
                counts.Low += 1;
            } else {
                counts[risk] += 1;
            }
        }

        const level = legacyScan.risk_summary?.risk_level || "N/A";

        return {
            kind: "v1",
            to: "/legacy",
            projectName:
                legacyScan.project?.name || legacyFileName.replace(".json", "") || "No scan yet",
            totalPackages: legacyScan.dependency_graph?.total_packages || 0,
            counts,
            score: Number(legacyScan.risk_summary?.overall_score || 0),
            levelKey: String(level).toUpperCase(),
            levelLabel: level,
            highImpactNote: "Critical + High blast radius",
            scoreNote: "Backend aggregated risk score",
            status: "Completed",
        };
    }

    return null;
}

function postureText(levelKey) {
    if (levelKey === "CRITICAL") return "Critical risk detected";
    if (levelKey === "HIGH") return "Elevated supply chain risk";
    if (levelKey === "MEDIUM") return "Moderate security posture";
    if (levelKey === "LOW") return "Good security posture";

    return "Risk level unavailable";
}

function useRecentScans() {
    const [state, setState] = useState({ status: "loading", items: [], error: "" });
    const [summaries, setSummaries] = useState(readScanSummaries);

    useEffect(() => {
        const controller = new AbortController();

        listScans({ limit: 10 }, controller.signal)
            .then((page) => setState({ status: "ready", items: page.items || [], error: "" }))
            .catch((error) => {
                if (!controller.signal.aborted) {
                    setState({ status: "error", items: [], error: error.message });
                }
            });

        return () => controller.abort();
    }, []);

    // Fill in summaries of the few most recent finished scans.
    useEffect(() => {
        const controller = new AbortController();
        const missing = state.items
            .filter((item) => RESULT_STATUSES.includes(item.status) && !summaries[item.scan_id])
            .slice(0, SUMMARY_FETCH_LIMIT);

        missing.forEach((item) => {
            getResult(item.scan_id, controller.signal)
                .then((result) => {
                    const summary = summarizeResult(result, item.status);

                    saveScanSummary(item.scan_id, summary);
                    setSummaries((previous) => ({ ...previous, [item.scan_id]: summary }));
                })
                .catch(() => {});
        });

        return () => controller.abort();
        // summaries is read, not tracked: refetching on every update would loop.
        // eslint-disable-next-line react-hooks/exhaustive-deps
    }, [state.items]);

    return { ...state, summaries };
}

function RecentScansPanel({ recent }) {
    const totals = useMemo(() => {
        const values = recent.items.map((item) => recent.summaries[item.scan_id]).filter(Boolean);

        return {
            scans: recent.items.length,
            assessed: values.length,
            packages: values.reduce((sum, item) => sum + (item.packages || 0), 0),
            elevated: values.reduce(
                (sum, item) => sum + (item.distribution?.critical || 0) + (item.distribution?.high || 0),
                0
            ),
            findings: values.reduce((sum, item) => sum + (item.findings || 0), 0),
        };
    }, [recent]);

    return (
        <section className="sg-card sg-section" data-testid="recent-scans">
            <div className="sg-section-head">
                <div>
                    <p className="sg-eyebrow">Scan history</p>
                    <h2>Recent scans</h2>
                </div>
                <Link className="sg-link" to="/reports">All scans and reports</Link>
            </div>

            {recent.status === "loading" && <LoadingState label="Loading recent scans…" rows={3} />}

            {recent.status === "error" && (
                <ErrorState title="Scan history unavailable" message={recent.error} />
            )}

            {recent.status === "ready" && recent.items.length === 0 && (
                <EmptyState
                    title="The backend has no stored scans"
                    action={<Link className="sg-button primary" to="/scan/new">New security scan</Link>}
                >
                    Try the sample project: upload <code className="sg-mono">dependency_test/package-lock.json</code>{" "}
                    from the repository.
                </EmptyState>
            )}

            {recent.status === "ready" && recent.items.length > 0 && (
                <>
                    <div className="sg-grid cols-4">
                        <div className="sg-stat"><strong>{totals.scans}</strong><span>Recent scans</span></div>
                        <div className="sg-stat"><strong>{totals.packages}</strong><span>Packages assessed (in {totals.assessed} scans with a summary)</span></div>
                        <div className="sg-stat"><strong>{totals.elevated}</strong><span>High or critical packages</span></div>
                        <div className="sg-stat"><strong>{totals.findings}</strong><span>Findings</span></div>
                    </div>
                    <ul className="sg-list-plain">
                        {recent.items.map((item) => {
                            const summary = recent.summaries[item.scan_id];
                            const done = RESULT_STATUSES.includes(item.status);
                            const to = done ? `/scans/${item.scan_id}` : `/scans/${item.scan_id}/progress`;

                            return (
                                <li key={item.scan_id} className="sg-file-list">
                                    <Link to={to} className="sg-engine-card sg-card" data-testid="recent-scan">
                                        <span style={{ display: "flex", flexWrap: "wrap", gap: 8, alignItems: "center" }}>
                                            <strong>{summary?.projectName || item.input_name}</strong>
                                            {(summary?.ecosystems || []).map((eco) => <EcosystemBadge key={eco} ecosystem={eco} />)}
                                            {summary?.level && <RiskBadge level={summary.level} />}
                                            <span className="sg-chip">{humanize(item.status)}</span>
                                        </span>
                                        <span className="sg-muted" style={{ fontSize: 13 }}>
                                            {formatDate(item.created_at)} · {item.input_kind}
                                            {summary
                                                ? ` · score ${formatScore(summary.score)} · ${summary.packages ?? "?"} packages · behavioral coverage ${formatPercent(summary.behavioralPercent, 1)}`
                                                : done
                                                    ? " · open to load the score"
                                                    : ` · ${item.stages_completed}/${item.stages_total} stages`}
                                        </span>
                                    </Link>
                                </li>
                            );
                        })}
                    </ul>
                    <DisclaimerNote compact />
                </>
            )}
        </section>
    );
}

/*
 * Main dashboard (moved from App.jsx in Phase 8). The original
 * sections keep their markup and wording; the figures come from the
 * latest v2 scan when there is one (else the saved v1 scan), and a
 * recent-scans panel and the Phase 3-7 engines were added.
 */
export default function DashboardPage() {
    const navigate = useNavigate();
    const { health } = useShell();
    const backendHealth = health || { status: "checking", engines: {}, extraEngines: {} };
    const backendDescription = describeBackend(backendHealth);
    const recent = useRecentScans();

    const [latest] = useState(() => latestFigures(readLatestScanRef(), readLegacyScan(), readLegacyFileName()));

    const hasScan = Boolean(latest);
    const totalPackages = latest?.totalPackages || 0;
    const riskCounts = latest?.counts || { Critical: 0, High: 0, Medium: 0, Low: 0 };
    const highImpactPackages = riskCounts.Critical + riskCounts.High;
    const overallRiskScore = latest?.score || 0;
    const riskLevelKey = latest?.levelKey || "N/A";

    const riskScoreCard = !hasScan
        ? { className: "", icon: "–" }
        : riskLevelKey === "LOW"
            ? { className: "success", icon: "✓" }
            : riskLevelKey === "MEDIUM"
                ? { className: "warning", icon: "⚠" }
                : { className: "danger", icon: "!" };

    const openLatest = () => navigate(hasScan ? latest.to : "/scan/new");

    const engineRows = [
        ...ENGINES.map(({ key, label }) => ({ key, label, status: backendHealth.engines?.[key] || "checking" })),
        ...EXTRA_ENGINES.map(({ key, label }) => ({ key, label, status: backendHealth.extraEngines?.[key] || "checking" })),
    ];

    return (
        <div className="dashboard-page sg-page">
            {/* The original dashboard sections (App.css) are dark-only: they
                keep a dark surface in both themes. */}
            <div className="sg-legacy-embed sg-legacy-surface">
            <header className="topbar">
                <div>
                    <p className="eyebrow">SECURITY OPERATIONS</p>
                    <h2>Security Dashboard</h2>
                    <p className="subtitle">Monitor and analyze your software supply chain.</p>
                </div>

                <div className="topbar-right">
                    <div className={`scan-status ${backendHealth.status}`}>
                        <span className={`status-dot ${backendHealth.status}`}></span>
                        {backendDescription.badge}
                    </div>

                    {/* No accounts: scans run locally. */}
                    <div className="profile">
                        <div className="avatar">S</div>
                        <div>
                            <strong>Local session</strong>
                            <small>Results stay on this machine</small>
                        </div>
                    </div>
                </div>
            </header>

            <section className="scan-card">
                <div className="scan-content">
                    <div className="scan-icon">⌁</div>
                    <div>
                        <span className="card-label">NEW SECURITY SCAN</span>
                        <h3>Analyze your project dependencies</h3>
                        <p>
                            Upload npm and Python dependency files, or investigate named packages, to detect
                            suspicious packages, risky changes and dependency impact.
                        </p>
                    </div>
                </div>

                <button className="scan-button" data-testid="dashboard-new-scan" onClick={() => navigate("/scan/new")}>
                    + Start New Scan
                </button>
            </section>

            <section className="metrics">
                <div
                    className="metric-card"
                    style={{ cursor: hasScan ? "pointer" : "default" }}
                    onClick={() => hasScan && openLatest()}
                    title={hasScan ? "Click to view scan results" : ""}
                >
                    <div className="metric-header">
                        <span>Total Packages</span>
                        <div className="metric-icon">◈</div>
                    </div>
                    <strong>{hasScan ? totalPackages : "--"}</strong>
                    <small>{hasScan ? "Packages analyzed" : "No scan yet"}</small>
                </div>

                <div
                    className="metric-card warning"
                    style={{ cursor: hasScan ? "pointer" : "default" }}
                    onClick={() => hasScan && openLatest()}
                    title={hasScan ? "Click to view scan results" : ""}
                >
                    <div className="metric-header">
                        <span>High-Impact Packages</span>
                        <div className="metric-icon">⚠</div>
                    </div>
                    <strong>{hasScan ? highImpactPackages : "--"}</strong>
                    <small>{hasScan ? latest.highImpactNote : "No scan yet"}</small>
                </div>

                <div
                    className="metric-card danger"
                    style={{ cursor: hasScan ? "pointer" : "default" }}
                    onClick={() => hasScan && openLatest()}
                    title={hasScan ? "Click to view scan results" : ""}
                >
                    <div className="metric-header">
                        <span>{latest?.kind === "v2" ? "Critical Packages" : "Critical Blast Packages"}</span>
                        <div className="metric-icon">!</div>
                    </div>
                    <strong>{hasScan ? riskCounts.Critical : "--"}</strong>
                    <small>
                        {!hasScan
                            ? "No scan yet"
                            : riskCounts.Critical > 0
                                ? "Review these packages first"
                                : "No critical packages"}
                    </small>
                </div>

                <div
                    className={`metric-card ${riskScoreCard.className}`}
                    style={{ cursor: hasScan ? "pointer" : "default" }}
                    onClick={() => hasScan && openLatest()}
                    title={hasScan ? "Click to view scan results" : ""}
                >
                    <div className="metric-header">
                        <span>Overall Risk Score</span>
                        <div className="metric-icon">{riskScoreCard.icon}</div>
                    </div>
                    <strong>
                        {hasScan ? overallRiskScore.toFixed(2) : "--"}
                        <span>/100</span>
                    </strong>
                    <small>{hasScan ? `${riskLevelKey} · ${latest.scoreNote}` : "No scan yet"}</small>
                </div>
            </section>

            <section className="dashboard-grid">
                <div className="panel risk-panel">
                    <div className="panel-heading">
                        <div>
                            <span className="card-label">RISK OVERVIEW</span>
                            <h3>Dependency Security Posture</h3>
                        </div>
                        <span className="view-link" style={{ cursor: "pointer" }} onClick={openLatest}>
                            {hasScan ? "View details →" : "Start scan →"}
                        </span>
                    </div>

                    <div className="risk-layout">
                        <div className="risk-score">
                            <div className="score-circle">
                                <strong>{hasScan ? overallRiskScore.toFixed(0) : "--"}</strong>
                                <span>/100</span>
                            </div>
                            <p>{hasScan ? postureText(riskLevelKey) : "No scan performed yet"}</p>
                        </div>

                        <div className="risk-bars">
                            {[
                                ["Critical", "critical-bar"],
                                ["High", "high-bar"],
                                ["Medium", "medium-bar"],
                                ["Low", "low-bar"],
                            ].map(([label, barClass]) => (
                                <div className="risk-row" key={label}>
                                    <span>{label}</span>
                                    <div className="bar">
                                        <i
                                            className={barClass}
                                            style={{
                                                width: totalPackages ? `${(riskCounts[label] / totalPackages) * 100}%` : "0%",
                                            }}
                                        ></i>
                                    </div>
                                    <strong>{riskCounts[label]}</strong>
                                </div>
                            ))}
                        </div>
                    </div>
                </div>

                <div className="panel">
                    <div className="panel-heading">
                        <div>
                            <span className="card-label">AI SECURITY ENGINES</span>
                            <h3>SupplyGuard Analysis</h3>
                        </div>
                    </div>

                    {/* One row per engine reported by /api/v1/health */}
                    {engineRows.map(({ key, label, status }) => (
                        <div className="engine" key={key}>
                            <div className="engine-icon">{ENGINE_DETAILS[key].icon}</div>
                            <div className="engine-info">
                                <strong>{label}</strong>
                                <span>{ENGINE_DETAILS[key].description}</span>
                            </div>
                            <span className={`engine-status ${status}`}>{ENGINE_STATUS_LABELS[status] || humanize(status)}</span>
                        </div>
                    ))}
                </div>
            </section>

            <section className="panel activity-panel">
                <div className="panel-heading">
                    <div>
                        <span className="card-label">RECENT ACTIVITY</span>
                        <h3>Latest Security Scan</h3>
                    </div>
                    <button className="secondary-button" onClick={openLatest}>
                        {hasScan ? "View results" : "Start scan"}
                    </button>
                </div>

                <div className="activity-table">
                    <div className="table-head">
                        <span>Project</span>
                        <span>Dependencies</span>
                        <span>Risk Level</span>
                        <span>Risk Score</span>
                        <span>Status</span>
                    </div>

                    {hasScan ? (
                        <div className="table-row" style={{ cursor: "pointer" }} onClick={openLatest} title="Click to view scan results">
                            <strong>{latest.projectName}</strong>
                            <span>{`${totalPackages} packages`}</span>
                            <span className={`risk-${riskLevelKey.toLowerCase()}`}>{latest.levelLabel}</span>
                            <span>{`${overallRiskScore.toFixed(2)} / 100`}</span>
                            <span className="completed">{latest.status}</span>
                        </div>
                    ) : (
                        <div className="table-empty">
                            No scans yet. Upload a package-lock.json to see its results here.
                        </div>
                    )}
                </div>
            </section>
            </div>

            <RecentScansPanel recent={recent} />
        </div>
    );
}
