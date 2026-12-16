import "./Badges.css";
import { ENGINE_LABELS, humanize } from "../utils/format";

/*
 * Status of one engine, from /api/v1/health ("ready", "offline",
 * "unavailable", "checking") or from a result's engines section
 * ("completed", "partial", "skipped", "failed", "not_applicable", ...).
 */
const STATE = {
    ready: ["ok", "✓", "Ready"],
    completed: ["ok", "✓", "Completed"],
    ran: ["ok", "✓", "Ran"],
    partial: ["warn", "◐", "Partial"],
    offline: ["warn", "◐", "Offline (cache only)"],
    checking: ["neutral", "…", "Checking"],
    skipped: ["warn", "–", "Skipped"],
    not_run: ["neutral", "–", "Not run"],
    not_applicable: ["neutral", "–", "Not applicable"],
    not_configured: ["neutral", "–", "Not configured"],
    missing: ["neutral", "–", "Not in this result"],
    unavailable: ["bad", "✕", "Unavailable"],
    failed: ["bad", "✕", "Failed"],
    error: ["bad", "✕", "Error"],
};

export default function EngineStatusChip({ engine, status, detail, showLabel = true }) {
    const [tone, icon, text] = STATE[status] || ["neutral", "?", humanize(status) || "Unknown"];
    const label = ENGINE_LABELS[engine] || humanize(engine);

    return (
        <span
            className={`sg-badge state-${tone}`}
            title={detail || undefined}
            data-engine={engine}
            data-status={status}
        >
            <span className="sg-badge-icon" aria-hidden="true">{icon}</span>
            {showLabel && label ? `${label}: ` : ""}
            {text}
        </span>
    );
}
