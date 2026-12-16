import { useCallback, useMemo, useState } from "react";
import { useOutletContext } from "react-router-dom";
import "./pages.css";
import DependencyGraph from "../DependencyGraph";
import { getImpact } from "../api/scanApiV2";
import DisclaimerNote from "../components/DisclaimerNote";
import EcosystemBadge from "../components/EcosystemBadge";
import PackageDrawer from "../components/PackageDrawer";
import RiskBadge from "../components/RiskBadge";
import { EmptyState, EngineUnavailable, ErrorState, LoadingState } from "../components/States";
import GraphErrorBoundary from "../scan-results/GraphErrorBoundary";
import { ECOSYSTEM_LABELS, formatPercent, formatUnit, humanize } from "../utils/format";
import { ecosystemGraph, LARGE_GRAPH_NODES, neighbourhood } from "../utils/results";

const FLAGGED_LEVELS = ["critical", "high", "medium"];

function ImpactPanel({ state, onSelectPath, activePath, onOpenPackage, pkg }) {
    if (!state) {
        return (
            <EmptyState title="Select a node">
                Click a package in the graph to load its entry points and root paths.
            </EmptyState>
        );
    }

    if (state.status === "loading") {
        return <LoadingState label="Loading impact report…" rows={4} />;
    }

    if (state.status === "error") {
        return <ErrorState title="Impact report unavailable" message={state.error} />;
    }

    const report = state.report;
    const entryPoints = Array.isArray(report.affected_direct_dependencies) ? report.affected_direct_dependencies : null;

    return (
        <aside className="sg-card sg-section" data-testid="graph-node-panel" aria-live="polite">
            <div style={{ display: "flex", gap: 8, flexWrap: "wrap", alignItems: "center" }}>
                <EcosystemBadge ecosystem={report.ecosystem} />
                <h3 className="sg-mono" style={{ margin: 0 }}>{report.package_name}@{report.version || "?"}</h3>
                {pkg && <RiskBadge level={pkg.level} />}
            </div>
            <p className="sg-muted" style={{ margin: 0 }}>
                Exposure {formatUnit(report.exposure_signal)} · scope {humanize(report.exposure_scope)}
            </p>

            <section>
                <h4 style={{ margin: "4px 0" }}>Reverse impact (dependents)</h4>
                <p style={{ margin: 0 }}>
                    <strong data-testid="reverse-dependents">{report.reverse_dependents_count}</strong> package(s) depend on it
                    directly or transitively ({formatPercent(report.reverse_impact?.impact_radius, 1)} of the graph).
                </p>
                <p className="sg-muted" style={{ margin: "4px 0 0" }}>
                    Entry points: {entryPoints ? entryPoints.join(", ") || "none (not reachable from a direct dependency)" : "unknown (no manifest)"}
                </p>
            </section>

            <section>
                <h4 style={{ margin: "4px 0" }}>Root paths (entry point → package)</h4>
                {report.root_paths.length === 0 ? (
                    <p className="sg-muted">No path from a direct dependency.</p>
                ) : (
                    <ol className="sg-list-plain">
                        {report.root_paths.map((path) => {
                            const ids = path.nodes.map((node) => `${report.ecosystem}::${node}`);
                            const pressed = activePath.join(">") === ids.join(">");

                            return (
                                <li key={ids.join(">")}>
                                    <ol className="sg-breadcrumb" aria-label="Dependency path">
                                        {path.packages.map((name, index) => (
                                            <li key={`${name}-${index}`}>
                                                <button
                                                    type="button"
                                                    className="sg-path-button"
                                                    aria-pressed={pressed}
                                                    onClick={() => onSelectPath(pressed ? [] : ids)}
                                                    data-testid="path-crumb"
                                                >
                                                    {name}
                                                </button>
                                            </li>
                                        ))}
                                    </ol>
                                    {path.conditional && <small className="sg-muted">Conditional: an optional, extra or marker-gated edge is on this path.</small>}
                                </li>
                            );
                        })}
                    </ol>
                )}
                {report.root_paths_truncated && <p className="sg-muted">More paths exist; showing the shortest.</p>}
            </section>

            <section>
                <h4 style={{ margin: "4px 0" }}>Dependency footprint (forward)</h4>
                <p className="sg-muted" style={{ margin: 0 }}>
                    Pulls in {report.forward_reach?.reachable_nodes ?? "?"} package(s) ({formatPercent(report.forward_reach?.blast_radius, 1)} blast
                    radius). Forward reach is not part of the exposure signal.
                </p>
            </section>

            <p className="sg-muted" style={{ fontSize: 12, margin: 0 }}>{report.statement}</p>
            {pkg && (
                <button type="button" className="sg-button" onClick={() => onOpenPackage(pkg)}>
                    Open package details
                </button>
            )}
        </aside>
    );
}

/*
 * #/scans/:scanId/graph: the dependency graph of one ecosystem at a
 * time (arrows Package -> Dependency), coloured by unified level,
 * exposure or legacy blast radius, with flagged nodes ringed and the
 * selected root path emphasized.
 */
export default function GraphPage() {
    const { model } = useOutletContext();
    const graph = model.graph;
    const ecosystems = useMemo(
        () => (graph ? [...new Set(graph.nodes.map((node) => node.ecosystem))] : []),
        [graph]
    );
    const allEcosystems = model.ecosystems.length ? model.ecosystems : ecosystems;
    const [ecosystem, setEcosystem] = useState(() => ecosystems[0] || allEcosystems[0] || "npm");
    const [colorMode, setColorMode] = useState("unified");
    const [hideDev, setHideDev] = useState(false);
    const [depth, setDepth] = useState("all");
    const [impact, setImpact] = useState(null);
    const [selectedId, setSelectedId] = useState(null);
    const [focusPath, setFocusPath] = useState([]);
    const [drawerPkg, setDrawerPkg] = useState(null);

    const full = useMemo(() => (graph ? ecosystemGraph(graph, ecosystem) : null), [graph, ecosystem]);
    const large = (full?.nodes.length || 0) > LARGE_GRAPH_NODES;
    const [flaggedOnly, setFlaggedOnly] = useState(large);
    const [showAll, setShowAll] = useState(false);

    // Switching ecosystem starts a fresh view of the other component.
    const changeEcosystem = (next) => {
        const nextLarge = graph ? ecosystemGraph(graph, next).nodes.length > LARGE_GRAPH_NODES : false;

        setEcosystem(next);
        setFlaggedOnly(nextLarge);
        setShowAll(false);
        setImpact(null);
        setSelectedId(null);
        setFocusPath([]);
    };

    const flaggedIds = useMemo(
        () =>
            (full?.nodes || [])
                .filter((node) => FLAGGED_LEVELS.includes(node.unified_level))
                .map((node) => node.id),
        [full]
    );

    const visible = useMemo(() => {
        if (!full) {
            return null;
        }

        let nodes = full.nodes;

        if (hideDev) {
            nodes = nodes.filter((node) => !node.dev);
        }

        const ids = new Set(nodes.map((node) => node.id));
        let edges = full.edges.filter((edge) => ids.has(edge.source) && ids.has(edge.target));

        const keep = (allowed) => {
            nodes = nodes.filter((node) => allowed.has(node.id));
            edges = edges.filter((edge) => allowed.has(edge.source) && allowed.has(edge.target));
        };

        if (large && !showAll) {
            keep(neighbourhood(flaggedIds, edges, 2));
        } else if (flaggedOnly) {
            keep(neighbourhood(flaggedIds, edges, 1));
        }

        if (depth !== "all" && selectedId && nodes.some((node) => node.id === selectedId)) {
            keep(neighbourhood([selectedId], edges, Number(depth)));
        }

        return { nodes, edges, total_packages: nodes.length, total_relationships: edges.length };
    }, [full, hideDev, flaggedOnly, large, showAll, flaggedIds, depth, selectedId]);

    const onSelect = useCallback(
        (node) => {
            if (!node) {
                setSelectedId(null);
                return;
            }

            setSelectedId(node.id);
            setFocusPath([]);
            setImpact({ status: "loading", nodeId: node.id });

            getImpact(model.scanId, node.id, { k: 5 })
                .then((report) =>
                    setImpact((previous) => (previous?.nodeId === node.id ? { status: "ready", nodeId: node.id, report } : previous))
                )
                .catch((error) =>
                    setImpact((previous) =>
                        previous?.nodeId === node.id ? { status: "error", nodeId: node.id, error: error.message } : previous
                    )
                );
        },
        [model.scanId]
    );

    if (!graph) {
        return (
            <EngineUnavailable
                engine="dependency_graph"
                status={model.mode === "investigate" ? "not_applicable" : model.engines.dependency_graph?.status || "missing"}
                detail={
                    model.mode === "investigate"
                        ? "Investigation mode analyzes named packages without a dependency graph."
                        : "This result has no graph section."
                }
            />
        );
    }

    const selectedPkg = selectedId ? model.packageByNode.get(selectedId) : null;

    return (
        <>
            <div className="sg-page-header">
                <div>
                    <h2>Dependency Graph and Impact Paths</h2>
                    <p>
                        Arrows point from a package to the package it depends on (Package → Dependency). Rings mark
                        flagged packages (unified level medium or above); dashed edges are conditional on an environment
                        marker. Structural reachability only: it does not show that code runs or is exploitable.
                    </p>
                </div>
            </div>
            <DisclaimerNote compact />

            <div className="sg-filterbar" role="group" aria-label="Graph options">
                {allEcosystems.length > 1 && (
                    <div className="sg-filter" role="radiogroup" aria-label="Ecosystem">
                        <span>Ecosystem</span>
                        <div className="sg-segmented">
                            {allEcosystems.map((eco) => (
                                <button
                                    key={eco}
                                    type="button"
                                    role="radio"
                                    aria-checked={eco === ecosystem}
                                    className={eco === ecosystem ? "active" : ""}
                                    onClick={() => changeEcosystem(eco)}
                                    data-testid={`graph-eco-${eco}`}
                                >
                                    {ECOSYSTEM_LABELS[eco]}
                                </button>
                            ))}
                        </div>
                    </div>
                )}
                <label className="sg-filter" htmlFor="graph-color">
                    <span>Colour by</span>
                    <select id="graph-color" value={colorMode} onChange={(event) => setColorMode(event.target.value)} data-testid="graph-color-mode">
                        <option value="unified">Unified level</option>
                        <option value="exposure">Exposure</option>
                        <option value="legacy">Legacy blast radius</option>
                    </select>
                </label>
                <label className="sg-filter checkbox">
                    <input type="checkbox" checked={flaggedOnly} onChange={(event) => setFlaggedOnly(event.target.checked)} data-testid="graph-flagged-only" />
                    <span>Flagged + neighbours only</span>
                </label>
                <label className="sg-filter checkbox">
                    <input type="checkbox" checked={hideDev} onChange={(event) => setHideDev(event.target.checked)} />
                    <span>Hide dev-only</span>
                </label>
                <label className="sg-filter" htmlFor="graph-depth">
                    <span>Depth from selected node</span>
                    <select id="graph-depth" value={depth} onChange={(event) => setDepth(event.target.value)}>
                        <option value="all">No limit</option>
                        <option value="1">1 hop</option>
                        <option value="2">2 hops</option>
                        <option value="3">3 hops</option>
                    </select>
                </label>
                {/* Keyboard / screen-reader alternative to clicking a node on the canvas. */}
                <label className="sg-filter" htmlFor="graph-node-select">
                    <span>Package</span>
                    <select
                        id="graph-node-select"
                        value={selectedId && visible?.nodes.some((node) => node.id === selectedId) ? selectedId : ""}
                        onChange={(event) => onSelect(visible?.nodes.find((node) => node.id === event.target.value) || null)}
                        data-testid="graph-node-select"
                    >
                        <option value="">Select a package…</option>
                        {[...(visible?.nodes || [])]
                            .sort((left, right) => String(left.package_name || left.id).localeCompare(String(right.package_name || right.id)))
                            .map((node) => (
                                <option key={node.id} value={node.id}>
                                    {node.package_name || node.id}
                                    {node.version ? `@${node.version}` : ""}
                                </option>
                            ))}
                    </select>
                </label>
                <span className="sg-muted" style={{ marginLeft: "auto", fontSize: 12 }}>
                    {visible?.nodes.length ?? 0} of {full?.nodes.length ?? 0} nodes shown
                </span>
            </div>

            {large && (
                <div className="sg-banner" role="status" data-testid="large-graph-warning">
                    <span className="sg-banner-icon" aria-hidden="true">⚠</span>
                    <div>
                        <strong>Large graph ({full.nodes.length} nodes).</strong>
                        {showAll
                            ? "Showing every node; the layout may be slow."
                            : "Showing flagged packages and their 2-hop neighbourhood."}{" "}
                        <button type="button" className="sg-link" onClick={() => {
                                const next = !showAll;

                                // Show all = no node filter; back = the flagged default.
                                setShowAll(next);
                                setFlaggedOnly(!next);
                            }} data-testid="graph-show-all">
                            {showAll ? "Back to the flagged view" : "Show all"}
                        </button>
                    </div>
                </div>
            )}

            {!full.graphAvailable ? (
                <EngineUnavailable
                    engine="dependency_graph"
                    status="unavailable"
                    detail={`The ${ECOSYSTEM_LABELS[ecosystem]} input format has no dependency graph (Pipfile.lock, or requirements.txt without "# via" annotations)`}
                />
            ) : (
                <div className="sg-graph-layout">
                    <GraphErrorBoundary resetKey={ecosystem}>
                        <div data-testid="graph-container">
                            <DependencyGraph
                                key={ecosystem}
                                dependencyGraph={visible}
                                onPackageSelect={onSelect}
                                colorMode={colorMode}
                                highlightNodeIds={flaggedIds}
                                focusPath={focusPath}
                            />
                        </div>
                    </GraphErrorBoundary>
                    <ImpactPanel
                        state={impact}
                        onSelectPath={setFocusPath}
                        activePath={focusPath}
                        onOpenPackage={setDrawerPkg}
                        pkg={selectedPkg}
                    />
                </div>
            )}

            <PackageDrawer pkg={drawerPkg} model={model} onClose={() => setDrawerPkg(null)} />
        </>
    );
}
