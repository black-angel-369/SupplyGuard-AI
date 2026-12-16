import "./Badges.css";
import { ECOSYSTEM_LABELS } from "../utils/format";

// Icon + text label (never colour-only).
const ICONS = { npm: "⬢", pypi: "🐍" };

export default function EcosystemBadge({ ecosystem }) {
    const key = ecosystem === "pypi" ? "pypi" : "npm";

    return (
        <span className={`sg-badge eco-${key}`} data-ecosystem={key}>
            <span className="sg-badge-icon" aria-hidden="true">{ICONS[key]}</span>
            {ECOSYSTEM_LABELS[key]}
        </span>
    );
}
