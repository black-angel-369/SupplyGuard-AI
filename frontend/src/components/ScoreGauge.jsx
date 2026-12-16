import { Doughnut } from "react-chartjs-2";
// Registers the Chart.js elements (ArcElement, Tooltip, ...) once.
import "../scan-results/chartConfig";
import "./ScoreGauge.css";
import RiskBadge from "./RiskBadge";
import { formatScore, levelKey } from "../utils/format";

// Same thresholds as the backend (RiskAggregator / unified-v3).
const BANDS = [
    { to: 40, varName: "--sg-sev-low-solid" },
    { to: 70, varName: "--sg-sev-medium-solid" },
    { to: 90, varName: "--sg-sev-high-solid" },
    { to: 100, varName: "--sg-sev-critical-solid" },
];

function cssVar(name, fallback) {
    if (typeof window === "undefined" || !window.getComputedStyle) {
        return fallback;
    }

    return window.getComputedStyle(document.documentElement).getPropertyValue(name).trim() || fallback;
}

/*
 * Half-doughnut 0-100 gauge (Chart.js) with the value and level as
 * text, so the score is readable without the chart.
 */
export default function ScoreGauge({ score, level, label = "Unified project score", size = 220 }) {
    const value = typeof score === "number" && Number.isFinite(score) ? Math.max(0, Math.min(100, score)) : null;
    const key = levelKey(level);
    const band = BANDS.find((item) => (value ?? 0) <= item.to) || BANDS[BANDS.length - 1];
    const color = value === null ? cssVar("--sg-sev-none-solid", "#8792a6") : cssVar(band.varName, "#5eb3ff");

    const data = {
        labels: ["Score", "Remaining"],
        datasets: [
            {
                data: [value ?? 0, 100 - (value ?? 0)],
                backgroundColor: [color, cssVar("--sg-surface-2", "#16213a")],
                borderWidth: 0,
            },
        ],
    };

    const options = {
        rotation: -90,
        circumference: 180,
        cutout: "72%",
        responsive: true,
        maintainAspectRatio: false,
        animation: false,
        plugins: { legend: { display: false }, tooltip: { enabled: false } },
    };

    return (
        <figure
            className="sg-gauge"
            style={{ maxWidth: size }}
            data-testid="score-gauge"
            aria-label={`${label}: ${value === null ? "not available" : `${formatScore(value)} of 100`}, level ${key}`}
        >
            <div className="sg-gauge-chart" style={{ height: size / 2 }}>
                <Doughnut data={data} options={options} />
            </div>
            <figcaption>
                <strong data-testid="score-gauge-value">{value === null ? "—" : formatScore(value)}</strong>
                <span className="sg-muted">/ 100</span>
                <div><RiskBadge level={level} /></div>
                <small className="sg-muted">{label}</small>
            </figcaption>
        </figure>
    );
}
