/*
 * Labels and formatting shared by the Phase 8 pages. Text labels always
 * accompany colours (levels, severities, ecosystems), so nothing is
 * conveyed by colour alone.
 */

export const LEVELS = ["critical", "high", "medium", "low", "not_analyzed"];

export const LEVEL_LABELS = {
    critical: "Critical",
    high: "High",
    medium: "Medium",
    low: "Low",
    not_analyzed: "Not analyzed",
};

export const SEVERITIES = ["critical", "high", "medium", "low", "info"];

export const SEVERITY_LABELS = {
    critical: "Critical",
    high: "High",
    medium: "Medium",
    low: "Low",
    info: "Info",
};

export const ENGINE_LABELS = {
    behavioral: "Behavioral code analysis",
    maintainer: "Maintainer trust",
    typosquat: "AI typosquat detection",
    integrity: "Artifact integrity",
    exposure: "Exposure (impact paths)",
    dependency_graph: "Dependency graph",
    blast_radius: "Blast radius",
    risk_aggregation: "Legacy risk aggregation",
    package_acquisition: "Package acquisition",
    unified: "Unified risk",
};

export const ECOSYSTEM_LABELS = { npm: "npm", pypi: "PyPI" };

export const DISCLAIMER_TEXT =
    "Heuristic suspicion indicators. Not a CVSS score, not a confirmed vulnerability, " +
    "not proof of malicious intent.";

export function levelKey(value) {
    const key = String(value || "").toLowerCase();

    return LEVELS.includes(key) ? key : "not_analyzed";
}

export function severityKey(value) {
    const key = String(value || "").toLowerCase();

    return SEVERITIES.includes(key) ? key : "info";
}

export function formatScore(value, digits = 1) {
    return typeof value === "number" && Number.isFinite(value) ? value.toFixed(digits) : "—";
}

export function formatUnit(value, digits = 2) {
    return typeof value === "number" && Number.isFinite(value) ? value.toFixed(digits) : "—";
}

export function formatPercent(value, digits = 0) {
    return typeof value === "number" && Number.isFinite(value) ? `${value.toFixed(digits)}%` : "—";
}

export function formatDate(value) {
    if (!value) {
        return "—";
    }

    const date = new Date(value);

    return Number.isNaN(date.getTime())
        ? String(value)
        : date.toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" });
}

export function formatDay(value) {
    if (!value) {
        return "—";
    }

    const date = new Date(value);

    return Number.isNaN(date.getTime()) ? String(value) : date.toISOString().slice(0, 10);
}

export function formatDuration(seconds) {
    if (typeof seconds !== "number" || !Number.isFinite(seconds)) {
        return "—";
    }

    if (seconds < 1) {
        return `${Math.round(seconds * 1000)} ms`;
    }

    if (seconds < 60) {
        return `${seconds.toFixed(1)} s`;
    }

    return `${Math.floor(seconds / 60)}m ${Math.round(seconds % 60)}s`;
}

export function formatBytes(bytes) {
    if (typeof bytes !== "number" || !Number.isFinite(bytes)) {
        return "—";
    }

    if (bytes < 1024) {
        return `${bytes} B`;
    }

    if (bytes < 1024 * 1024) {
        return `${(bytes / 1024).toFixed(1)} KB`;
    }

    return `${(bytes / 1024 / 1024).toFixed(1)} MB`;
}

export function humanize(value) {
    const text = String(value ?? "").replace(/[_:]+/g, " ").trim();

    return text ? text[0].toUpperCase() + text.slice(1) : "";
}

// PEP 503 normalization (same as the backend's normalize_name).
export function normalizePypiName(name) {
    return String(name || "").replace(/[-_.]+/g, "-").toLowerCase();
}

export function packageKey(ecosystem, name, version) {
    const normalized = ecosystem === "pypi" ? normalizePypiName(name) : name;

    return `${ecosystem}::${normalized}@${version}`;
}
