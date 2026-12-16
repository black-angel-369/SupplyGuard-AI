import { Chart as ChartJS, Legend, LinearScale, PointElement, Tooltip } from "chart.js";
// The shared registration (ArcElement, CategoryScale, BarElement, ...).
import "../scan-results/chartConfig";

// Scatter charts (maintainer release timeline) need PointElement.
ChartJS.register(PointElement, LinearScale, Tooltip, Legend);

// Distinct, colour-blind-friendly series colours (Okabe-Ito).
export const SERIES_COLORS = ["#56B4E9", "#E69F00", "#009E73", "#F0E442", "#0072B2", "#D55E00", "#CC79A7", "#999999"];

export function cssVar(name, fallback) {
    if (typeof window === "undefined" || !window.getComputedStyle) {
        return fallback;
    }

    return window.getComputedStyle(document.documentElement).getPropertyValue(name).trim() || fallback;
}
