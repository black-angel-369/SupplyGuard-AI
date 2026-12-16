/*
 * Pure helpers shared by the result pages (kept out of the component
 * files so React fast refresh works and they can be unit-tested).
 */

import { validateNpmName, validateNpmVersion } from "./npmName";
import { validatePypiName, validatePypiVersion } from "./pypiName";

// ---------------------------------------------------------------
// Evidence
// ---------------------------------------------------------------

// Artifact names a behavioral evidence item records (PyPI sdist /
// wheel divergence and similar): shown when present, never guessed.
export function evidenceArtifacts(item) {
    const data = item?.data || {};

    return ["artifact", "wheel", "sdist"]
        .filter((key) => typeof data[key] === "string" && data[key])
        .map((key) => ({ kind: key, name: data[key] }));
}

// ---------------------------------------------------------------
// Unified risk
// ---------------------------------------------------------------

export const SUSPICION_ENGINES = ["behavioral", "integrity", "maintainer", "typosquat"];

export function contributingEngines(pkg) {
    return SUSPICION_ENGINES.filter((engine) => (pkg.engine_signals?.[engine]?.contribution || 0) > 0);
}

/*
 * Actions of every package grouped by action id, ordered by the
 * highest priority they address.
 */
export function groupActions(packages) {
    const groups = new Map();

    for (const pkg of packages) {
        for (const action of pkg.recommended_actions || []) {
            const group = groups.get(action.id) || {
                id: action.id,
                effort: action.effort,
                rationale: action.rationale,
                priority: 0,
                items: [],
            };

            group.priority = Math.max(group.priority, action.priority || 0);
            group.items.push({ pkg, action });
            groups.set(action.id, group);
        }
    }

    return [...groups.values()]
        .map((group) => ({ ...group, items: group.items.sort((a, b) => (b.pkg.priority || 0) - (a.pkg.priority || 0)) }))
        .sort((a, b) => b.priority - a.priority || a.id.localeCompare(b.id));
}

// ---------------------------------------------------------------
// Maintainer signals
// ---------------------------------------------------------------

export const SIGNAL_IDS = ["S1", "S2", "S3", "S4", "S5", "S6", "S7", "S8", "S9", "S10", "S11", "S12", "S13"];

// Distinct icon + text per state (never colour-only).
export const SIGNAL_STATES = {
    observed: { icon: "!", label: "Observed" },
    not_observed: { icon: "✓", label: "Not observed" },
    unavailable: { icon: "–", label: "Unavailable (no data)" },
    uncertain: { icon: "?", label: "Uncertain" },
    not_exposed: { icon: "∅", label: "Not exposed by PyPI" },
};

export const NOT_EXPOSED_TOOLTIP =
    "PyPI's public APIs do not publish this information (for example, who uploaded a release), so this " +
    "signal cannot be evaluated. It lowers confidence; it is not a clean result.";

/*
 * The display state of one signal: PyPI signals that are unavailable
 * because PyPI does not expose the data (the backend's APPLICABILITY
 * text says "not exposed") are "not_exposed".
 */
export function signalState(pkg, signal) {
    if (!signal) {
        return "unavailable";
    }

    if (pkg.ecosystem === "pypi" && signal.status === "unavailable") {
        const source = String(pkg.applicability?.[signal.id] || "").toLowerCase();

        if (source.includes("not exposed")) {
            return "not_exposed";
        }
    }

    return SIGNAL_STATES[signal.status] ? signal.status : "unavailable";
}

// ---------------------------------------------------------------
// Graph
// ---------------------------------------------------------------

export const LARGE_GRAPH_NODES = 1500;

/*
 * Node ids within `hops` steps of `seeds`, following edges in both
 * directions (dependencies and dependents).
 */
export function neighbourhood(seeds, edges, hops) {
    const adjacent = new Map();

    for (const edge of edges) {
        if (!adjacent.has(edge.source)) adjacent.set(edge.source, []);
        if (!adjacent.has(edge.target)) adjacent.set(edge.target, []);
        adjacent.get(edge.source).push(edge.target);
        adjacent.get(edge.target).push(edge.source);
    }

    const seen = new Set(seeds);
    let frontier = [...seeds];

    for (let step = 0; step < hops && frontier.length; step += 1) {
        const next = [];

        for (const id of frontier) {
            for (const other of adjacent.get(id) || []) {
                if (!seen.has(other)) {
                    seen.add(other);
                    next.push(other);
                }
            }
        }

        frontier = next;
    }

    return seen;
}

/*
 * One ecosystem's nodes and edges of result.graph, with each edge's
 * environment marker (stored adjacency metadata of its target) as
 * `condition`.
 */
export function ecosystemGraph(graph, ecosystem) {
    const prefix = `${ecosystem}::`;
    const nodes = graph.nodes.filter((node) => node.ecosystem === ecosystem);
    const adjacency = graph.adjacency?.[ecosystem];
    const markers = new Map();

    if (adjacency) {
        adjacency.nodes.forEach((raw, index) => {
            const marker = adjacency.metadata?.[index]?.[5];

            if (marker) markers.set(`${prefix}${raw}`, marker);
        });
    }

    const edges = graph.edges
        .filter((edge) => edge.source.startsWith(prefix))
        .map((edge) => ({ ...edge, condition: markers.get(edge.target) || null }));

    return { nodes, edges, graphAvailable: adjacency ? adjacency.graph_available !== false : nodes.length > 0 };
}

// ---------------------------------------------------------------
// Investigation form
// ---------------------------------------------------------------

export const MAX_INVESTIGATION_PACKAGES = 25;

/*
 * Field errors for one investigation row (same rules as the backend:
 * Phase 2 name validators, SemVer / PEP 440 versions).
 */
export function rowErrors(row) {
    const npm = row.ecosystem === "npm";
    const errors = {};
    const name = npm ? validateNpmName(row.name) : validatePypiName(row.name);
    const version = npm ? validateNpmVersion(row.version) : validatePypiVersion(row.version);

    if (name) errors.name = name;
    if (version) errors.version = version;

    if (row.baseline) {
        const baseline = npm ? validateNpmVersion(row.baseline) : validatePypiVersion(row.baseline);

        if (baseline) {
            errors.baseline = baseline;
        } else if (row.baseline === row.version) {
            errors.baseline = "The baseline must differ from the version.";
        }
    }

    return errors;
}
