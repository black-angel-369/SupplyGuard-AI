import { useEffect, useState } from "react";
import { requestHealth } from "./scanApi";

/*
 * Polls GET /api/v1/health and reports backend and per-engine status.
 *
 * status:
 *   "checking"  first check not finished yet
 *   "online"    backend up, every engine ready
 *   "degraded"  backend up, at least one engine unavailable
 *   "offline"   backend unreachable, erroring or timing out
 *
 * engines[key]: "checking" | "ready" | "unavailable" | "offline"
 *
 * Phase 8 (additive): extraEngines[key] for the engines added in
 * Phases 3-7 (behavioral, maintainer, package_acquisition,
 * typosquat_npm / typosquat_pypi, unified_risk), with the backend's own
 * value ("ready", "offline" = cache only, "unavailable"), and
 * unifiedRiskDetail (why the unified configuration is invalid). They
 * do not change "status", which still follows the four original
 * engines. A backend reporting "degraded" (Phase 7: invalid unified
 * configuration) is reachable, so it is "degraded", not "offline".
 */

// Engines reported by /api/v1/health, in display order.
export const ENGINES = [
    { key: "typosquat", label: "AI Typosquat Detector" },
    { key: "blast_radius", label: "Blast Radius Engine" },
    { key: "dependency_graph", label: "Dependency Graph" },
    { key: "risk_aggregation", label: "Risk Aggregation" },
];

// Phase 3-7 engines reported by /api/v1/health, in display order.
export const EXTRA_ENGINES = [
    { key: "behavioral", label: "Behavioral Code Analysis" },
    { key: "maintainer", label: "Maintainer Trust" },
    { key: "package_acquisition", label: "Package Acquisition" },
    { key: "typosquat_npm", label: "Typosquat (npm)" },
    { key: "typosquat_pypi", label: "Typosquat (PyPI)" },
    { key: "unified_risk", label: "Unified Risk" },
];

const EXTRA_VALUES = ["ready", "offline", "unavailable"];

const DEFAULT_INTERVAL_MS = 8000;

function engineStatuses(value) {
    return Object.fromEntries(
        ENGINES.map(({ key }) => [key, value])
    );
}

function extraStatuses(value) {
    return Object.fromEntries(
        EXTRA_ENGINES.map(({ key }) => [key, value])
    );
}

const CHECKING = {
    status: "checking",
    engines: engineStatuses("checking"),
    unavailableEngines: [],
    extraEngines: extraStatuses("checking"),
    unifiedRiskDetail: null,
};

const OFFLINE = {
    status: "offline",
    engines: engineStatuses("offline"),
    unavailableEngines: [],
    extraEngines: extraStatuses("offline"),
    unifiedRiskDetail: null,
};

export function interpretHealth(health) {
    if (!health || (health.status !== "healthy" && health.status !== "degraded")) {
        return OFFLINE;
    }

    const extraEngines = Object.fromEntries(
        EXTRA_ENGINES.map(({ key }) => [
            key,
            EXTRA_VALUES.includes(health.engines?.[key]) ? health.engines[key] : "unavailable",
        ])
    );

    // Anything other than "ready" (or a missing engine) is unavailable.
    const engines = Object.fromEntries(
        ENGINES.map(({ key }) => [
            key,
            health.engines?.[key] === "ready" ? "ready" : "unavailable",
        ])
    );

    const unavailableEngines = ENGINES.filter(
        ({ key }) => engines[key] !== "ready"
    );

    return {
        status: unavailableEngines.length || health.status === "degraded" ? "degraded" : "online",
        engines,
        unavailableEngines,
        extraEngines,
        unifiedRiskDetail: typeof health.unified_risk_detail === "string" ? health.unified_risk_detail : null,
    };
}

export function useBackendHealth(intervalMs = DEFAULT_INTERVAL_MS) {
    const [health, setHealth] = useState(CHECKING);

    useEffect(() => {
        const controller = new AbortController();
        let timer = null;

        // Schedule the next check only after this one finishes, so a
        // slow backend never gets overlapping requests.
        const check = async () => {
            try {
                const response = await requestHealth(controller.signal);

                setHealth(interpretHealth(response));
            } catch {
                // Aborted on unmount; nothing to update.
                return;
            }

            timer = setTimeout(check, intervalMs);
        };

        check();

        return () => {
            controller.abort();
            clearTimeout(timer);
        };
    }, [intervalMs]);

    return health;
}
