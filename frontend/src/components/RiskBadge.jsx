import "./Badges.css";
import { LEVEL_LABELS, levelKey, SEVERITY_LABELS, severityKey } from "../utils/format";

// Shape + text, so the level never depends on colour alone.
const LEVEL_ICONS = { critical: "▲", high: "◆", medium: "●", low: "▽", not_analyzed: "○" };

/*
 * Unified level (critical / high / medium / low / not_analyzed) with
 * colour, icon and text label.
 */
export default function RiskBadge({ level, size, prefix = "" }) {
    const key = levelKey(level);

    return (
        <span className={`sg-badge sev-${key}${size === "lg" ? " lg" : ""}`} data-level={key}>
            <span className="sg-badge-icon" aria-hidden="true">{LEVEL_ICONS[key]}</span>
            {prefix}
            {LEVEL_LABELS[key]}
        </span>
    );
}

export function SeverityBadge({ severity }) {
    const key = severityKey(severity);

    return (
        <span className={`sg-badge sev-${key}`} data-severity={key}>
            <span className="sg-badge-icon" aria-hidden="true">{LEVEL_ICONS[key] || "ⓘ"}</span>
            {SEVERITY_LABELS[key]}
        </span>
    );
}

/*
 * Behavioral introduced status: true = new in this version, false =
 * already in the baseline, null = no baseline to compare with.
 */
export function IntroducedBadge({ introduced }) {
    const key = introduced === true ? "introduced" : introduced === false ? "pre_existing" : "no_baseline";
    const label = { introduced: "Introduced", pre_existing: "Pre-existing", no_baseline: "No baseline" }[key];

    return (
        <span className={`sg-badge intro-${key}`} data-introduced={key}>
            <span className="sg-badge-icon" aria-hidden="true">{key === "introduced" ? "+" : "="}</span>
            {label}
        </span>
    );
}
