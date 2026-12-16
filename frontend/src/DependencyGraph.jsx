import React, {
    useCallback,
    useMemo,
    useRef,
    useState,
} from "react";
import ForceGraph2D from "react-force-graph-2d";
import { escapeHtml } from "./escapeHtml";
import "./DependencyGraph.css";

// ============================================================
// SUPPLYGUARD — DEPENDENCY ATTACK SURFACE
// ============================================================

const RISK_CONFIG = {
    Critical: {
        color: "#ff2a5f",
        glow: "rgba(255, 42, 95, 0.65)",
        bg: "rgba(255, 42, 95, 0.18)",
        border: "rgba(255, 42, 95, 0.5)",
    },
    High: {
        color: "#ff7b1a",
        glow: "rgba(255, 123, 26, 0.6)",
        bg: "rgba(255, 123, 26, 0.18)",
        border: "rgba(255, 123, 26, 0.5)",
    },
    Medium: {
        color: "#f5c451",
        glow: "rgba(245, 196, 81, 0.5)",
        bg: "rgba(245, 196, 81, 0.18)",
        border: "rgba(245, 196, 81, 0.5)",
    },
    Low: {
        color: "#00f0a8",
        glow: "rgba(0, 240, 168, 0.55)",
        bg: "rgba(0, 240, 168, 0.18)",
        border: "rgba(0, 240, 168, 0.5)",
    },
};

// Phase 8: nodes without a unified level / exposure value.
const UNKNOWN_CONFIG = {
    color: "#8792a6",
    glow: "rgba(135, 146, 166, 0.45)",
    bg: "rgba(135, 146, 166, 0.18)",
    border: "rgba(135, 146, 166, 0.5)",
};

const EMPTY_LIST = [];

// Phase 8 colorMode "exposure": exposure_signal (0-1) in four bands.
const exposureBand = (value) => {
    if (typeof value !== "number" || !Number.isFinite(value)) return "Unknown";
    if (value >= 0.75) return "Critical";
    if (value >= 0.5) return "High";
    if (value >= 0.25) return "Medium";

    return "Low";
};

const normalizeRisk = (risk) => {
    if (!risk) return "Low";

    const value = String(risk).toLowerCase();

    if (value === "critical") return "Critical";
    if (value === "high") return "High";
    if (value === "medium") return "Medium";

    return "Low";
};

const getNodeSize = (node) => {
    const radius = Number(node?.blast_radius ?? 0);

    return Math.max(
        5,
        Math.min(22, 6 + Math.sqrt(Math.max(0, radius)) * 1.6)
    );
};

const getEndpointId = (endpoint) => {
    if (!endpoint) return "";

    if (typeof endpoint === "object") {
        return String(endpoint.id ?? "");
    }

    return String(endpoint);
};

/*
 * Phase 8 additive props (defaults keep the original behaviour):
 *   colorMode        "legacy" (blast radius band, default), "unified"
 *                    (node.unified_level) or "exposure"
 *                    (node.exposure_signal bands)
 *   highlightNodeIds node ids drawn with a flagged ring
 *   focusPath        node ids of one path (Package -> Dependency
 *                    order), drawn as emphasized links
 * Edges with a "condition" (PyPI environment marker) are dashed and
 * show the marker in their (escaped) tooltip.
 */
export default function DependencyGraph({
    dependencyGraph,
    onPackageSelect,
    colorMode = "legacy",
    highlightNodeIds = EMPTY_LIST,
    focusPath = EMPTY_LIST,
}) {
    const graphRef = useRef(null);

    const [selectedNode, setSelectedNode] = useState(null);
    const [hoverNode, setHoverNode] = useState(null);
    const [searchTerm, setSearchTerm] = useState("");
    const [activeRiskFilter, setActiveRiskFilter] = useState("ALL");
    const [directOnlyFilter, setDirectOnlyFilter] = useState(false);
    const [labelMode, setLabelMode] = useState("smart");
    const [isFullscreen, setIsFullscreen] = useState(false);

    const rawNodes = useMemo(
        () => (Array.isArray(dependencyGraph?.nodes) ? dependencyGraph.nodes : []),
        [dependencyGraph]
    );

    const rawEdges = useMemo(
        () => (Array.isArray(dependencyGraph?.edges) ? dependencyGraph.edges : []),
        [dependencyGraph]
    );

    // The band that colours a node in the current colorMode.
    const bandOf = useCallback(
        (node) => {
            if (colorMode === "unified") {
                const level = String(node?.unified_level || "").toLowerCase();

                return ["critical", "high", "medium", "low"].includes(level) ? normalizeRisk(level) : "Unknown";
            }

            if (colorMode === "exposure") {
                return exposureBand(node?.exposure_signal);
            }

            return normalizeRisk(node?.risk_band);
        },
        [colorMode]
    );

    const highlightSet = useMemo(() => new Set(highlightNodeIds.map(String)), [highlightNodeIds]);

    // "source->target" keys of the focus path's consecutive pairs.
    const focusPathLinks = useMemo(() => {
        const keys = new Set();

        for (let index = 1; index < focusPath.length; index += 1) {
            keys.add(`${focusPath[index - 1]}->${focusPath[index]}`);
        }

        return keys;
    }, [focusPath]);

    const isPathLink = useCallback(
        (link) => focusPathLinks.has(`${getEndpointId(link?.source)}->${getEndpointId(link?.target)}`),
        [focusPathLinks]
    );

    // ============================================================
    // GRAPH DATA
    // ============================================================

    const { graphData, neighborsMap, outgoingMap, incomingMap } = useMemo(() => {
        const validNodeIds = new Set(
            rawNodes.map((node) => String(node.id))
        );

        const nodes = rawNodes.map((node) => ({
            ...node,
            id: String(node.id),
        }));

        const links = rawEdges
            .filter(
                (edge) =>
                    validNodeIds.has(String(edge.source)) &&
                    validNodeIds.has(String(edge.target))
            )
            .map((edge) => ({
                source: String(edge.source),
                target: String(edge.target),
                edge_type: edge.edge_type,
                condition: edge.condition || null,
            }));

        const neighbors = new Map();
        const outgoing = new Map();
        const incoming = new Map();

        nodes.forEach((node) => {
            neighbors.set(node.id, new Set());
            outgoing.set(node.id, new Set());
            incoming.set(node.id, new Set());
        });

        links.forEach((link) => {
            const source = getEndpointId(link.source);
            const target = getEndpointId(link.target);

            if (neighbors.has(source)) {
                neighbors.get(source).add(target);
            }

            if (neighbors.has(target)) {
                neighbors.get(target).add(source);
            }

            if (outgoing.has(source)) {
                outgoing.get(source).add(target);
            }

            if (incoming.has(target)) {
                incoming.get(target).add(source);
            }
        });

        return {
            graphData: {
                nodes,
                links,
            },
            neighborsMap: neighbors,
            outgoingMap: outgoing,
            incomingMap: incoming,
        };
    }, [rawNodes, rawEdges]);

    // ============================================================
    // CURRENT FOCUS
    // ============================================================

    // Keep the selected package in focus even when
    // the mouse moves over another node.
    const focusNode = selectedNode || hoverNode;

    // ============================================================
    // ATTACK-SURFACE / DEPENDENCY-CHAIN HIGHLIGHTING
    //
    // Selected package:
    //
    // express
    //   ↓
    // body-parser
    //   ↓
    // bytes
    //
    // The complete reachable dependency chain is highlighted.
    // ============================================================

    const {
        highlightNodes,
        highlightLinks,
        downstreamNodes,
        upstreamNodes,
    } = useMemo(() => {
        const highlightedNodes = new Set();
        const highlightedLinks = new Set();
        const downstream = new Set();
        const upstream = new Set();

        if (!focusNode || focusNode.id === undefined) {
            return {
                highlightNodes: highlightedNodes,
                highlightLinks: highlightedLinks,
                downstreamNodes: downstream,
                upstreamNodes: upstream,
            };
        }

        const focusId = String(focusNode.id);

        highlightedNodes.add(focusId);

        // --------------------------------------------------------
        // Downstream traversal
        // Package -> dependency -> dependency -> ...
        // --------------------------------------------------------

        const downstreamQueue = [focusId];
        const downstreamVisited = new Set([focusId]);

        while (downstreamQueue.length) {
            const current = downstreamQueue.shift();

            const children = outgoingMap.get(current);

            if (!children) continue;

            children.forEach((child) => {
                if (!downstreamVisited.has(child)) {
                    downstreamVisited.add(child);
                    downstream.add(child);
                    highlightedNodes.add(child);
                    downstreamQueue.push(child);
                }
            });
        }

        // --------------------------------------------------------
        // Upstream traversal
        // Packages depending on the selected package.
        //
        // This is useful for blast-radius analysis because it
        // shows which packages may be affected by the selected
        // dependency.
        // --------------------------------------------------------

        const upstreamQueue = [focusId];
        const upstreamVisited = new Set([focusId]);

        while (upstreamQueue.length) {
            const current = upstreamQueue.shift();

            const parents = incomingMap.get(current);

            if (!parents) continue;

            parents.forEach((parent) => {
                if (!upstreamVisited.has(parent)) {
                    upstreamVisited.add(parent);
                    upstream.add(parent);
                    highlightedNodes.add(parent);
                    upstreamQueue.push(parent);
                }
            });
        }

        // --------------------------------------------------------
        // Highlight every relationship belonging to the selected
        // package's attack surface.
        // --------------------------------------------------------

        graphData.links.forEach((link) => {
            const source = getEndpointId(link.source);
            const target = getEndpointId(link.target);

            const isDownstreamLink =
                (
                    source === focusId ||
                    downstream.has(source)
                ) &&
                downstream.has(target);

            const isUpstreamLink =
                upstream.has(source) &&
                (
                    target === focusId ||
                    upstream.has(target)
                );

            if (
                isDownstreamLink ||
                isUpstreamLink
            ) {
                highlightedLinks.add(link);
            }
        });

        return {
            highlightNodes: highlightedNodes,
            highlightLinks: highlightedLinks,
            downstreamNodes: downstream,
            upstreamNodes: upstream,
        };
    }, [
        focusNode,
        graphData.links,
        outgoingMap,
        incomingMap,
    ]);

    // ============================================================
    // FILTERED NODES
    // ============================================================

    const filteredNodeIds = useMemo(() => {
        const query = searchTerm.trim().toLowerCase();

        return new Set(
            graphData.nodes
                .filter((node) => {
                    if (
                        query &&
                        !String(node.name || "")
                            .toLowerCase()
                            .includes(query)
                    ) {
                        return false;
                    }

                    if (activeRiskFilter !== "ALL") {
                        const nodeRisk = bandOf(node);

                        if (nodeRisk !== activeRiskFilter) {
                            return false;
                        }
                    }

                    if (directOnlyFilter && !node.direct) {
                        return false;
                    }

                    return true;
                })
                .map((node) => node.id)
        );
    }, [
        graphData.nodes,
        searchTerm,
        activeRiskFilter,
        directOnlyFilter,
        bandOf,
    ]);

    // ============================================================
    // RISK COUNTS
    // ============================================================

    const riskCounts = useMemo(() => {
        const counts = {
            Critical: 0,
            High: 0,
            Medium: 0,
            Low: 0,
        };

        graphData.nodes.forEach((node) => {
            const risk = bandOf(node);

            counts[risk] = (counts[risk] || 0) + 1;
        });

        return counts;
    }, [graphData.nodes, bandOf]);

    // ============================================================
    // SELECTED PACKAGE DETAILS
    // ============================================================

    const selectedConnections = useMemo(() => {

        if (!selectedNode) {
            return {
                directDependencies: 0,
                downstreamDependencies: 0,
                impactedPackages: 0,
                reverseImpact: null,
                impactBand: null,
                totalAttackSurface: 0,
            };
        }

        const selectedId = String(selectedNode.id);

        // Backend is the authoritative source for reverse impact.
        // Traversal is used as a fallback when metadata is absent.

        const backendImpacted = Number(
            selectedNode.impacted_nodes
        );

        const impactedPackages =
            selectedNode.impacted_nodes != null &&
            Number.isFinite(backendImpacted)
                ? backendImpacted
                : upstreamNodes.size;

        const backendImpactRadius = Number(
            selectedNode.impact_radius
        );

        const reverseImpact =
            selectedNode.impact_radius != null &&
            Number.isFinite(backendImpactRadius)
                ? backendImpactRadius
                : null;

        const completeSurface = new Set([
            ...downstreamNodes,
            ...upstreamNodes,
        ]);

        return {

            directDependencies:
                outgoingMap.get(selectedId)?.size || 0,

            downstreamDependencies:
                downstreamNodes.size,

            impactedPackages,

            reverseImpact,

            impactBand:
                selectedNode.impact_band ?? null,

            totalAttackSurface:
                completeSurface.size,

        };

    }, [
        selectedNode,
        outgoingMap,
        downstreamNodes,
        upstreamNodes,
    ]);

    // ============================================================
    // NODE CLICK
    // ============================================================

    const handleNodeClick = useCallback(
        (node) => {
            if (!node) return;

            setSelectedNode(node);

            if (onPackageSelect) {
                onPackageSelect(node);
            }

            if (
                graphRef.current &&
                typeof node.x === "number" &&
                typeof node.y === "number" &&
                Number.isFinite(node.x) &&
                Number.isFinite(node.y)
            ) {
                graphRef.current.centerAt(
                    node.x,
                    node.y,
                    600
                );

                graphRef.current.zoom(2.8, 600);
            }
        },
        [onPackageSelect]
    );

    // ============================================================
    // ZOOM CONTROLS
    // ============================================================

    const handleZoomIn = () => {
        if (!graphRef.current) return;

        const currentZoom = graphRef.current.zoom();

        graphRef.current.zoom(
            currentZoom * 1.35,
            350
        );
    };

    const handleZoomOut = () => {
        if (!graphRef.current) return;

        const currentZoom = graphRef.current.zoom();

        graphRef.current.zoom(
            currentZoom / 1.35,
            350
        );
    };

    const handleCenterGraph = () => {
        if (!graphRef.current) return;

        graphRef.current.zoomToFit(
            700,
            60
        );
    };

    // ============================================================
    // RESET
    // ============================================================

    const handleReset = () => {
        setSelectedNode(null);
        setHoverNode(null);
        setSearchTerm("");
        setActiveRiskFilter("ALL");
        setDirectOnlyFilter(false);
        setLabelMode("smart");

        if (onPackageSelect) {
            onPackageSelect(null);
        }

        if (graphRef.current) {
            graphRef.current.zoomToFit(
                700,
                60
            );
        }
    };

    // ============================================================
    // FULLSCREEN
    // ============================================================

    const toggleFullscreen = () => {
        setIsFullscreen((previous) => !previous);
    };

    // ============================================================
    // NODE CANVAS RENDERER
    // ============================================================

    const renderNode = useCallback(
        (node, ctx, globalScale) => {
            if (
                !node ||
                typeof node.x !== "number" ||
                typeof node.y !== "number" ||
                !Number.isFinite(node.x) ||
                !Number.isFinite(node.y)
            ) {
                return;
            }

            const baseRadius = getNodeSize(node);

            const risk = bandOf(node);

            const config =
                RISK_CONFIG[risk] ||
                UNKNOWN_CONFIG;

            const nodeId = String(
                node.id ?? ""
            );

            const isFlagged =
                highlightSet.has(nodeId);

            const isSelected =
                selectedNode &&
                String(selectedNode.id) === nodeId;

            const isHovered =
                hoverNode &&
                String(hoverNode.id) === nodeId;

            const isTarget =
                Boolean(isSelected || isHovered);

            const isHighlighted =
                highlightNodes.has(nodeId);

            const isMatch =
                filteredNodeIds.has(nodeId);

            const isDirect =
                Boolean(node.direct);

            const isHighRisk =
                risk === "Critical" ||
                risk === "High";

            const isDownstream =
                downstreamNodes.has(nodeId);

            const isUpstream =
                upstreamNodes.has(nodeId);

            const blastRadiusNum =
                Number(node.blast_radius || 0);

            // ----------------------------------------------------
            // OPACITY
            // ----------------------------------------------------

            let alpha = 1;

            if (!isMatch) {
                alpha = 0.08;
            } else if (focusNode) {
                if (isTarget) {
                    alpha = 1;
                } else if (isHighlighted) {
                    alpha = 0.95;
                } else {
                    alpha = 0.12;
                }
            }

            ctx.globalAlpha = alpha;

            const radius = isTarget
                ? baseRadius * 1.28
                : isHighlighted
                    ? baseRadius * 1.08
                    : baseRadius;

            // ----------------------------------------------------
            // ATTACK-SURFACE GLOW
            // ----------------------------------------------------

            if (
                isTarget ||
                isHighRisk ||
                isDownstream ||
                isUpstream
            ) {
                const auraRadius =
                    isTarget
                        ? radius * 2.3
                        : isDownstream
                            ? radius * 1.8
                            : radius * 1.6;

                try {
                    const glowGrad =
                        ctx.createRadialGradient(
                            node.x,
                            node.y,
                            radius * 0.35,
                            node.x,
                            node.y,
                            auraRadius
                        );

                    glowGrad.addColorStop(
                        0,
                        config.glow
                    );

                    glowGrad.addColorStop(
                        1,
                        "rgba(0, 0, 0, 0)"
                    );

                    ctx.beginPath();

                    ctx.arc(
                        node.x,
                        node.y,
                        auraRadius,
                        0,
                        2 * Math.PI
                    );

                    ctx.fillStyle =
                        glowGrad;

                    ctx.fill();
                } catch {
                    // Safe fallback
                }
            }

            // ----------------------------------------------------
            // SELECTED RING
            // ----------------------------------------------------

            if (isTarget) {
                ctx.save();

                ctx.beginPath();

                ctx.arc(
                    node.x,
                    node.y,
                    radius + 5,
                    0,
                    2 * Math.PI
                );

                ctx.strokeStyle =
                    isSelected
                        ? "#ffffff"
                        : "#38bdf8";

                ctx.lineWidth =
                    isSelected
                        ? 2.5
                        : 2;

                ctx.shadowColor =
                    isSelected
                        ? "#ffffff"
                        : "#38bdf8";

                ctx.shadowBlur = 12;

                ctx.stroke();

                ctx.restore();
            }

            // ----------------------------------------------------
            // DOWNSTREAM CHAIN RING
            // ----------------------------------------------------

            if (
                focusNode &&
                isDownstream &&
                !isTarget
            ) {
                ctx.save();

                ctx.beginPath();

                ctx.arc(
                    node.x,
                    node.y,
                    radius + 3,
                    0,
                    2 * Math.PI
                );

                ctx.strokeStyle =
                    "rgba(0, 240, 255, 0.75)";

                ctx.lineWidth = 1.5;

                ctx.stroke();

                ctx.restore();
            }

            // ----------------------------------------------------
            // UPSTREAM IMPACT RING
            // ----------------------------------------------------

            if (
                focusNode &&
                isUpstream &&
                !isTarget
            ) {
                ctx.save();

                ctx.beginPath();

                ctx.arc(
                    node.x,
                    node.y,
                    radius + 3.8,
                    0,
                    2 * Math.PI
                );

                ctx.strokeStyle =
                    "rgba(255, 123, 26, 0.65)";

                ctx.lineWidth = 1.2;

                ctx.setLineDash([
                    3,
                    3,
                ]);

                ctx.stroke();

                ctx.restore();
            }

            // ----------------------------------------------------
            // DIRECT PACKAGE ORBIT
            // ----------------------------------------------------

            if (
                isDirect &&
                !isTarget &&
                !isDownstream &&
                !isUpstream
            ) {
                ctx.save();

                ctx.beginPath();

                ctx.arc(
                    node.x,
                    node.y,
                    radius + 3.8,
                    0,
                    2 * Math.PI
                );

                ctx.strokeStyle =
                    "rgba(192, 132, 252, 0.65)";

                ctx.lineWidth = 1.2;

                ctx.setLineDash([
                    3,
                    3,
                ]);

                ctx.stroke();

                ctx.restore();
            }

            // ----------------------------------------------------
            // FLAGGED RING (Phase 8 highlightNodeIds)
            // ----------------------------------------------------

            if (isFlagged) {
                ctx.save();
                ctx.beginPath();
                ctx.arc(node.x, node.y, radius + 6.5, 0, 2 * Math.PI);
                ctx.strokeStyle = "#ff4d61";
                ctx.lineWidth = 2.2;
                ctx.stroke();
                ctx.restore();
            }

            // ----------------------------------------------------
            // MAIN CYBER ORB
            // ----------------------------------------------------

            ctx.save();

            ctx.beginPath();

            ctx.arc(
                node.x,
                node.y,
                radius,
                0,
                2 * Math.PI
            );

            try {
                const orbGrad =
                    ctx.createRadialGradient(
                        node.x -
                        radius * 0.35,
                        node.y -
                        radius * 0.35,
                        radius * 0.1,
                        node.x,
                        node.y,
                        radius
                    );

                orbGrad.addColorStop(
                    0,
                    "#ffffff"
                );

                orbGrad.addColorStop(
                    0.35,
                    config.color
                );

                orbGrad.addColorStop(
                    1,
                    "#070c18"
                );

                ctx.fillStyle =
                    orbGrad;
            } catch {
                ctx.fillStyle =
                    config.color;
            }

            ctx.shadowColor =
                config.color;

            ctx.shadowBlur =
                isTarget
                    ? 18
                    : isHighlighted
                        ? 12
                        : 8;

            ctx.fill();

            ctx.strokeStyle =
                isTarget
                    ? "#ffffff"
                    : config.color;

            ctx.lineWidth =
                isTarget
                    ? 2
                    : 1.2;

            ctx.stroke();

            ctx.restore();

            // ----------------------------------------------------
            // LABEL
            // ----------------------------------------------------

            let shouldShowLabel = false;

            if (labelMode === "all") {
                shouldShowLabel = isMatch;
            } else if (labelMode === "none") {
                shouldShowLabel = isTarget;
            } else {
                shouldShowLabel =
                    isTarget ||
                    isHighlighted ||
                    isDirect ||
                    isHighRisk ||
                    blastRadiusNum >= 15 ||
                    (globalScale &&
                        globalScale >= 0.85);
            }

            if (
                shouldShowLabel &&
                isMatch
            ) {
                const nameStr =
                    String(node.name || "");

                const displayName =
                    isTarget
                        ? nameStr.length > 26
                            ? `${nameStr.slice(
                                0,
                                24
                            )}…`
                            : nameStr
                        : nameStr.length > 18
                            ? `${nameStr.slice(
                                0,
                                16
                            )}…`
                            : nameStr;

                const subTag =
                    isTarget
                        ? `${blastRadiusNum.toFixed(
                            1
                        )}%`
                        : blastRadiusNum > 10
                            ? `${blastRadiusNum.toFixed(
                                0
                            )}%`
                            : "";

                ctx.save();

                const fontSize =
                    isTarget
                        ? 10.5
                        : 9.5;

                ctx.font = isTarget
                    ? `bold ${fontSize}px system-ui, -apple-system, sans-serif`
                    : `600 ${fontSize}px system-ui, -apple-system, sans-serif`;

                const nameMetrics =
                    ctx.measureText(
                        displayName
                    );

                const nameWidth =
                    nameMetrics.width;

                let subTagWidth = 0;

                if (subTag) {
                    ctx.font =
                        "bold 8px system-ui, -apple-system, sans-serif";

                    subTagWidth =
                        ctx.measureText(
                            subTag
                        ).width + 6;
                }

                ctx.font = isTarget
                    ? `bold ${fontSize}px system-ui, -apple-system, sans-serif`
                    : `600 ${fontSize}px system-ui, -apple-system, sans-serif`;

                const dotRadius = 2.8;
                const padLeft = 8;
                const padRight = 8;
                const dotToTextGap = 6;
                const pillHeight = 18;

                const totalPillWidth =
                    padLeft +
                    dotRadius * 2 +
                    dotToTextGap +
                    nameWidth +
                    (subTag
                        ? subTagWidth + 4
                        : 0) +
                    padRight;

                const pillX =
                    node.x -
                    totalPillWidth / 2;

                const pillY =
                    node.y +
                    radius +
                    5;

                // Shadow
                ctx.shadowColor =
                    "rgba(0, 0, 0, 0.75)";

                ctx.shadowBlur = 8;
                ctx.shadowOffsetY = 2;

                // Background
                ctx.beginPath();

                if (ctx.roundRect) {
                    ctx.roundRect(
                        pillX,
                        pillY,
                        totalPillWidth,
                        pillHeight,
                        5
                    );
                } else {
                    ctx.rect(
                        pillX,
                        pillY,
                        totalPillWidth,
                        pillHeight
                    );
                }

                ctx.fillStyle =
                    isTarget
                        ? "rgba(10, 18, 36, 0.96)"
                        : "rgba(8, 14, 26, 0.92)";

                ctx.fill();

                // Border
                ctx.shadowColor =
                    "transparent";

                ctx.strokeStyle =
                    isTarget
                        ? "#ffffff"
                        : isDownstream
                            ? "rgba(0, 240, 255, 0.7)"
                            : isUpstream
                                ? "rgba(255, 123, 26, 0.65)"
                                : isDirect
                                    ? "rgba(192, 132, 252, 0.6)"
                                    : config.border;

                ctx.lineWidth =
                    isTarget
                        ? 1.5
                        : 1;

                ctx.stroke();

                // Indicator
                const dotX =
                    pillX +
                    padLeft +
                    dotRadius;

                const dotY =
                    pillY +
                    pillHeight / 2;

                ctx.beginPath();

                ctx.arc(
                    dotX,
                    dotY,
                    dotRadius,
                    0,
                    2 * Math.PI
                );

                ctx.fillStyle =
                    config.color;

                ctx.shadowColor =
                    config.color;

                ctx.shadowBlur = 4;

                ctx.fill();

                ctx.shadowColor =
                    "transparent";

                // Name
                const textX =
                    dotX +
                    dotRadius +
                    dotToTextGap;

                const textY =
                    pillY +
                    pillHeight / 2;

                ctx.textAlign = "left";
                ctx.textBaseline =
                    "middle";

                ctx.fillStyle =
                    isTarget
                        ? "#ffffff"
                        : "#f1f5f9";

                ctx.fillText(
                    displayName,
                    textX,
                    textY
                );

                // Blast radius tag
                if (subTag) {
                    const tagX =
                        textX +
                        nameWidth +
                        4;

                    const tagY =
                        pillY + 3;

                    const tagH =
                        pillHeight - 6;

                    ctx.beginPath();

                    if (ctx.roundRect) {
                        ctx.roundRect(
                            tagX,
                            tagY,
                            subTagWidth,
                            tagH,
                            3
                        );
                    } else {
                        ctx.rect(
                            tagX,
                            tagY,
                            subTagWidth,
                            tagH
                        );
                    }

                    ctx.fillStyle =
                        config.bg;

                    ctx.fill();

                    ctx.strokeStyle =
                        config.border;

                    ctx.lineWidth =
                        0.8;

                    ctx.stroke();

                    ctx.font =
                        "bold 8px system-ui, -apple-system, sans-serif";

                    ctx.fillStyle =
                        config.color;

                    ctx.textAlign =
                        "center";

                    ctx.textBaseline =
                        "middle";

                    ctx.fillText(
                        subTag,
                        tagX +
                        subTagWidth / 2,
                        tagY +
                        tagH / 2
                    );
                }

                ctx.restore();
            }

            ctx.globalAlpha = 1;
        },
        [
            selectedNode,
            hoverNode,
            highlightNodes,
            filteredNodeIds,
            focusNode,
            labelMode,
            downstreamNodes,
            upstreamNodes,
            bandOf,
            highlightSet,
        ]
    );

    // ============================================================
    // LINK COLOR
    // ============================================================

    const getLinkColor = useCallback(
        (link) => {
            if (!link) {
                return "rgba(70, 110, 160, 0.3)";
            }

            const source =
                getEndpointId(link.source);

            const target =
                getEndpointId(link.target);

            if (isPathLink(link)) {
                return "rgba(232, 121, 249, 0.98)";
            }

            if (focusNode) {
                if (
                    highlightLinks.has(link)
                ) {
                    if (
                        downstreamNodes.has(
                            target
                        )
                    ) {
                        return "rgba(0, 240, 255, 0.92)";
                    }

                    if (
                        upstreamNodes.has(
                            source
                        )
                    ) {
                        return "rgba(255, 123, 26, 0.82)";
                    }

                    return "rgba(255, 255, 255, 0.75)";
                }

                return "rgba(255, 255, 255, 0.035)";
            }

            return "rgba(70, 110, 160, 0.3)";
        },
        [
            focusNode,
            highlightLinks,
            downstreamNodes,
            upstreamNodes,
            isPathLink,
        ]
    );

    // ============================================================
    // LINK WIDTH
    // ============================================================

    const getLinkWidth = useCallback(
        (link) => {
            if (!link) return 1.1;

            if (isPathLink(link)) {
                return 4;
            }

            if (focusNode) {
                if (
                    highlightLinks.has(link)
                ) {
                    return 2.4;
                }

                return 0.6;
            }

            return 1.1;
        },
        [
            focusNode,
            highlightLinks,
            isPathLink,
        ]
    );

    // ============================================================
    // EMPTY STATE
    // ============================================================

    if (
        !dependencyGraph ||
        !graphData.nodes.length
    ) {
        return (
            <section className="dependency-graph-card">
                <div className="dependency-graph-empty">
                    <div className="dependency-graph-empty-icon">
                        ⬡
                    </div>

                    <h3>
                        Dependency Attack Surface
                    </h3>

                    <p>
                        {dependencyGraph
                            ? "No dependency nodes were returned by the SupplyGuard analysis engine."
                            : "Dependency graph data is not available for this scan."}
                    </p>
                </div>
            </section>
        );
    }

    const selectedRiskConfig = selectedNode
        ? RISK_CONFIG[
        bandOf(selectedNode)
        ] || UNKNOWN_CONFIG
        : null;

    // ============================================================
    // MAIN UI
    // ============================================================

    return (
        <section
            className={`dependency-graph-card ${isFullscreen
                ? "is-fullscreen"
                : ""
                }`}
        >
            {/* ==================================================
                HEADER
            ================================================== */}

            <div className="dependency-graph-header">
                <div className="header-left">
                    <div className="cyber-pulse-badge">
                        <span className="pulse-dot"></span>

                        <span className="pulse-text">
                            LIVE ATTACK SURFACE
                            TOPOLOGY
                        </span>
                    </div>

                    <h2>
                        Interactive Dependency
                        Graph
                    </h2>

                    <p>
                        Real-time blast radius
                        visualization, transitive
                        dependency analysis, and
                        package impact mapping.
                    </p>
                </div>

                <div className="dependency-graph-stats">
                    <div className="graph-stat stat-packages">
                        <span className="stat-label">
                            TOTAL PACKAGES
                        </span>

                        <strong className="stat-value">
                            {
                                graphData.nodes
                                    .length
                            }
                        </strong>
                    </div>

                    <div className="graph-stat stat-relations">
                        <span className="stat-label">
                            RELATIONSHIPS
                        </span>

                        <strong className="stat-value">
                            {
                                graphData.links
                                    .length
                            }
                        </strong>
                    </div>

                    <div className="graph-stat stat-critical">
                        <span className="stat-label">
                            {colorMode === "unified"
                                ? "CRITICAL (UNIFIED LEVEL)"
                                : colorMode === "exposure"
                                    ? "HIGHEST EXPOSURE BAND"
                                    : "CRITICAL BLAST PACKAGES"}
                        </span>

                        <strong className="stat-value critical-text">
                            {
                                riskCounts.Critical
                            }
                        </strong>
                    </div>
                </div>
            </div>

            {/* ==================================================
                TOOLBAR
            ================================================== */}

            <div className="dependency-graph-toolbar">
                <div className="toolbar-left">
                    <div className="graph-search">
                        <span className="search-icon">
                            🔍
                        </span>

                        <input
                            type="text"
                            placeholder="Filter by package name..."
                            value={searchTerm}
                            onChange={(event) =>
                                setSearchTerm(
                                    event.target
                                        .value
                                )
                            }
                        />

                        {searchTerm && (
                            <button
                                className="search-clear-btn"
                                onClick={() =>
                                    setSearchTerm(
                                        ""
                                    )
                                }
                                title="Clear search"
                            >
                                ×
                            </button>
                        )}
                    </div>

                    <div className="risk-filter-group">
                        <button
                            type="button"
                            className={`filter-chip ${activeRiskFilter ===
                                "ALL"
                                ? "active"
                                : ""
                                }`}
                            onClick={() =>
                                setActiveRiskFilter(
                                    "ALL"
                                )
                            }
                        >
                            All (
                            {
                                graphData.nodes
                                    .length
                            }
                            )
                        </button>

                        {Object.entries(
                            RISK_CONFIG
                        ).map(
                            ([
                                risk,
                                cfg,
                            ]) => (
                                <button
                                    key={
                                        risk
                                    }
                                    type="button"
                                    className={`filter-chip chip-${risk.toLowerCase()} ${activeRiskFilter ===
                                        risk
                                        ? "active"
                                        : ""
                                        }`}
                                    onClick={() =>
                                        setActiveRiskFilter(
                                            (
                                                previous
                                            ) =>
                                                previous ===
                                                    risk
                                                    ? "ALL"
                                                    : risk
                                        )
                                    }
                                >
                                    <span
                                        className="chip-dot"
                                        style={{
                                            backgroundColor:
                                                cfg.color,
                                        }}
                                    />

                                    {risk}

                                    <span className="chip-count">
                                        {
                                            riskCounts[
                                            risk
                                            ]
                                        }
                                    </span>
                                </button>
                            )
                        )}

                        <button
                            type="button"
                            className={`filter-chip chip-direct ${directOnlyFilter
                                ? "active"
                                : ""
                                }`}
                            onClick={() =>
                                setDirectOnlyFilter(
                                    (
                                        previous
                                    ) =>
                                        !previous
                                )
                            }
                            title="Show only direct dependencies"
                        >
                            <span className="orbit-icon">
                                ◎
                            </span>

                            Direct Only
                        </button>

                        <button
                            type="button"
                            className={`filter-chip chip-label-mode ${labelMode ===
                                "all"
                                ? "active"
                                : ""
                                }`}
                            onClick={() => {
                                setLabelMode(
                                    (
                                        previous
                                    ) => {
                                        if (
                                            previous ===
                                            "smart"
                                        )
                                            return "all";

                                        if (
                                            previous ===
                                            "all"
                                        )
                                            return "none";

                                        return "smart";
                                    }
                                );
                            }}
                            title="Smart → All → Off"
                        >
                            <span className="label-icon">
                                🏷️
                            </span>

                            <span>
                                Labels:{" "}
                                <strong>
                                    {labelMode ===
                                        "smart"
                                        ? "Smart"
                                        : labelMode ===
                                            "all"
                                            ? "All (Visible)"
                                            : "Off"}
                                </strong>
                            </span>
                        </button>
                    </div>
                </div>

                <div className="graph-controls">
                    <button
                        type="button"
                        onClick={
                            handleZoomOut
                        }
                        title="Zoom Out"
                    >
                        −
                    </button>

                    <button
                        type="button"
                        onClick={
                            handleZoomIn
                        }
                        title="Zoom In"
                    >
                        +
                    </button>

                    <button
                        type="button"
                        onClick={
                            handleCenterGraph
                        }
                        title="Fit to Screen"
                    >
                        ⛶
                    </button>

                    <button
                        type="button"
                        onClick={
                            handleReset
                        }
                        title="Reset Graph & Filters"
                    >
                        ↻
                    </button>

                    <button
                        type="button"
                        className={`fullscreen-btn ${isFullscreen
                            ? "active"
                            : ""
                            }`}
                        onClick={
                            toggleFullscreen
                        }
                        title={
                            isFullscreen
                                ? "Exit Fullscreen"
                                : "Fullscreen View"
                        }
                    >
                        {isFullscreen
                            ? "✕"
                            : "⛶"}
                    </button>
                </div>
            </div>

            {/* ==================================================
                GRAPH STAGE
            ================================================== */}

            <div className="dependency-graph-stage">
                <div className="hud-corner top-left">
                    ┌
                </div>

                <div className="hud-corner top-right">
                    ┐
                </div>

                <div className="hud-corner bottom-left">
                    └
                </div>

                <div className="hud-corner bottom-right">
                    ┘
                </div>

                <ForceGraph2D
                    ref={graphRef}
                    graphData={graphData}
                    backgroundColor="rgba(0,0,0,0)"
                    nodeCanvasObject={
                        renderNode
                    }
                    nodeCanvasObjectMode={() =>
                        "after"
                    }
                    nodeLabel={(node) => {
                        if (
                            !node ||
                            !node.name
                        ) {
                            return "";
                        }

                        const safeName = escapeHtml(node.name);
                        const safeVersion = escapeHtml(node.version || "unknown");

                        const risk =
                            normalizeRisk(
                                node.risk_band
                            );

                        const cfg =
                            RISK_CONFIG[
                            risk
                            ] ||
                            RISK_CONFIG.Low;

                        return `
                            <div class="cyber-graph-tooltip">
                                <div class="tooltip-title">
                                    <span
                                        class="tooltip-dot"
                                        style="background:${cfg.color};box-shadow:0 0 8px ${cfg.color};"
                                    ></span>

                                    <span class="tooltip-name">
                                        ${safeName}
                                    </span>

                                    <span class="tooltip-tag ${node.direct
                                ? "direct"
                                : "transitive"
                            }">
                                        ${node.direct
                                ? "Direct"
                                : "Transitive"
                            }
                                    </span>
                                </div>

                                <div class="tooltip-row">
                                    <span>Version:</span>
                                    <strong>
                                        ${safeVersion}
                                    </strong>
                                </div>

                                <div class="tooltip-row">
                                    <span>Risk Band:</span>
                                    <strong style="color:${cfg.color}">
                                        ${risk}
                                    </strong>
                                </div>

                                ${node.unified_level !== undefined ? `
                                <div class="tooltip-row">
                                    <span>Unified Level:</span>
                                    <strong>${escapeHtml(node.unified_level ?? "—")}</strong>
                                </div>
                                <div class="tooltip-row">
                                    <span>Exposure:</span>
                                    <strong>${node.exposure_signal == null ? "—" : escapeHtml(Number(node.exposure_signal).toFixed(2))} (${escapeHtml(node.exposure_scope ?? "—")})</strong>
                                </div>` : ""}

                                <div class="tooltip-row">
                                    <span>Blast Radius:</span>
                                    <strong style="color:#38bdf8">
                                        ${Number(
                                node.blast_radius ||
                                0
                            ).toFixed(
                                2
                            )}%
                                    </strong>
                                </div>

                                <div class="tooltip-row">
                                    <span>Reachable Nodes:</span>
                                    <strong>
                                        ${escapeHtml(
                                            node.reachable_nodes ?? 0
                                        )}
                                        /
                                        ${escapeHtml(
                                            node.total_nodes ??
                                            graphData.nodes.length
                                        )}
                                    </strong>
                                </div>

                                <div class="tooltip-row">
                                    <span>Reverse Impact:</span>

                                    <strong style="color:#ff9b45">

                                        ${node.impact_radius == null
                                            ? "—"
                                            : `${Number(
                                                node.impact_radius
                                            ).toFixed(2)}%`
                                        }

                                    </strong>
                                </div>

                                <div class="tooltip-row">
                                    <span>Dependent Packages:</span>

                                    <strong style="color:#ff9b45">

                                        ${escapeHtml(
                                            node.impacted_nodes ?? "—"
                                        )}

                                        /

                                        ${escapeHtml(
                                            node.total_nodes ??
                                            graphData.nodes.length
                                        )}

                                    </strong>
                                </div>

                                <div class="tooltip-row">
                                    <span>Impact Band:</span>

                                    <strong>

                                        ${node.impact_band
                                            ? normalizeRisk(node.impact_band)
                                            : "—"}

                                    </strong>
                                </div>

                                <div class="tooltip-row">
                                    <span>Dependency Type:</span>
                                    <strong>
                                        ${node.direct
                                ? "Direct"
                                : "Transitive"
                            }
                                    </strong>
                                </div>
                            </div>
                        `;
                    }}
                    nodeVal={(node) =>
                        getNodeSize(node)
                    }
                    nodeRelSize={1}
                    linkColor={
                        getLinkColor
                    }
                    linkLineDash={(link) =>
                        link?.condition ? [4, 3] : null
                    }
                    linkLabel={(link) => {
                        if (!link) return "";

                        const parts = [
                            `<div class="cyber-graph-tooltip"><div class="tooltip-row"><span>Edge:</span><strong>${escapeHtml(link.edge_type || "prod")}</strong></div>`,
                        ];

                        if (link.condition) {
                            parts.push(
                                `<div class="tooltip-row"><span>Marker:</span><strong>${escapeHtml(link.condition)}</strong></div>`
                            );
                        }

                        parts.push("</div>");

                        return parts.join("");
                    }}
                    linkWidth={
                        getLinkWidth
                    }
                    linkDirectionalParticles={(
                        link
                    ) =>
                        highlightLinks.has(
                            link
                        )
                            ? 4
                            : 1
                    }
                    linkDirectionalParticleWidth={(
                        link
                    ) =>
                        highlightLinks.has(
                            link
                        )
                            ? 2.8
                            : 1.4
                    }
                    linkDirectionalParticleSpeed={(
                        link
                    ) =>
                        highlightLinks.has(
                            link
                        )
                            ? 0.012
                            : 0.003
                    }
                    linkDirectionalParticleColor={(
                        link
                    ) => {
                        if (
                            !highlightLinks.has(
                                link
                            )
                        ) {
                            return "#60a5fa";
                        }

                        const target =
                            getEndpointId(
                                link.target
                            );

                        if (
                            downstreamNodes.has(
                                target
                            )
                        ) {
                            return "#00f0ff";
                        }

                        return "#ff7b1a";
                    }}
                    linkDirectionalArrowLength={
                        5
                    }
                    linkDirectionalArrowRelPos={
                        1
                    }
                    cooldownTicks={120}
                    d3AlphaDecay={0.022}
                    d3VelocityDecay={0.3}
                    onNodeClick={
                        handleNodeClick
                    }
                    onNodeHover={(node) =>
                        setHoverNode(
                            node || null
                        )
                    }
                    onBackgroundClick={() => {
                        setSelectedNode(
                            null
                        );

                        if (
                            onPackageSelect
                        ) {
                            onPackageSelect(
                                null
                            );
                        }
                    }}
                />

                {/* ==================================================
                    SELECTED PACKAGE PANEL
                ================================================== */}

                {selectedNode &&
                    selectedRiskConfig && (
                        <div className="graph-selected-panel">
                            <div
                                className="panel-cyber-glow"
                                style={{
                                    background:
                                        selectedRiskConfig.glow,
                                }}
                            />

                            <div className="graph-selected-header">
                                <div className="selected-title-wrap">
                                    <span className="selected-tag">
                                        INSPECTED
                                        DEPENDENCY
                                    </span>

                                    <h3
                                        title={
                                            selectedNode.name
                                        }
                                    >
                                        {
                                            selectedNode.name
                                        }
                                    </h3>
                                </div>

                                <button
                                    type="button"
                                    className="close-panel-btn"
                                    onClick={() => {
                                        setSelectedNode(
                                            null
                                        );

                                        if (
                                            onPackageSelect
                                        ) {
                                            onPackageSelect(
                                                null
                                            );
                                        }
                                    }}
                                >
                                    ×
                                </button>
                            </div>

                            {/* Risk */}
                            <div
                                className="graph-selected-risk"
                                style={{
                                    borderColor:
                                        selectedRiskConfig.border,
                                    backgroundColor:
                                        selectedRiskConfig.bg,
                                }}
                            >
                                <span
                                    className="graph-risk-dot pulse-animation"
                                    style={{
                                        backgroundColor:
                                            selectedRiskConfig.color,
                                        boxShadow: `0 0 10px ${selectedRiskConfig.color}`,
                                    }}
                                />

                                <div className="risk-text-wrap">
                                    <strong>
                                        {
                                            normalizeRisk(
                                                selectedNode.risk_band
                                            )
                                        }{" "}
                                        Reach Band
                                    </strong>

                                    <span>
                                        Dependency Reach
                                        Classification
                                    </span>
                                </div>
                            </div>

                            {/* Blast Radius */}
                            <div className="blast-radius-meter">
                                <div className="meter-label">
                                    <span>
                                        Dependency
                                        Reach
                                    </span>

                                    <strong
                                        style={{
                                            color:
                                                selectedRiskConfig.color,
                                        }}
                                    >
                                        {Number(
                                            selectedNode.blast_radius ||
                                            0
                                        ).toFixed(
                                            2
                                        )}
                                        %
                                    </strong>
                                </div>

                                <div className="meter-bar-track">
                                    <div
                                        className="meter-bar-fill"
                                        style={{
                                            width: `${Math.min(
                                                100,
                                                Math.max(
                                                    0,
                                                    Number(selectedNode.blast_radius ?? 0)
                                                )
                                            )}%`,
                                            background: `linear-gradient(90deg,#38bdf8,${selectedRiskConfig.color})`,
                                            boxShadow: `0 0 12px ${selectedRiskConfig.color}`,
                                        }}
                                    />
                                </div>
                            </div>

                            {/* ==================================================
                                REVERSE IMPACT INTELLIGENCE
                            ================================================== */}

                            <div
                                className="blast-radius-meter"
                                style={{
                                    marginTop: "14px",
                                }}
                            >

                                <div className="meter-label">

                                    <span>
                                        Reverse Dependency Impact
                                    </span>

                                    <strong
                                        style={{
                                            color: "#ff9b45",
                                        }}
                                    >

                                        {selectedConnections.reverseImpact == null

                                            ? "—"

                                            : `${selectedConnections.reverseImpact.toFixed(2)}%`}

                                    </strong>

                                </div>


                                <div className="meter-bar-track">

                                    <div
                                        className="meter-bar-fill"
                                        style={{

                                            width: `${Math.min(
                                                100,
                                                Math.max(
                                                    0,
                                                    selectedConnections.reverseImpact ?? 0
                                                )
                                            )}%`,

                                            background:
                                                "linear-gradient(90deg, #f59e0b, #ff7b1a)",

                                            boxShadow:
                                                "0 0 12px rgba(255, 123, 26, 0.35)",

                                        }}
                                    />

                                </div>


                                <div
                                    style={{
                                        display: "flex",
                                        justifyContent: "space-between",
                                        alignItems: "center",
                                        gap: "10px",
                                        marginTop: "10px",
                                        flexWrap: "wrap",
                                    }}
                                >

                                    <span
                                        style={{
                                            color: "#94a3b8",
                                            fontSize: "11px",
                                        }}
                                    >
                                        Dependent Packages
                                    </span>

                                    <strong
                                        style={{
                                            color: "#ff9b45",
                                            fontSize: "12px",
                                        }}
                                    >

                                        {selectedConnections.impactedPackages}

                                        {" / "}

                                        {graphData.nodes.length}

                                    </strong>

                                </div>


                                <div
                                    style={{
                                        display: "flex",
                                        justifyContent: "space-between",
                                        alignItems: "center",
                                        marginTop: "8px",
                                        gap: "10px",
                                    }}
                                >

                                    <span
                                        style={{
                                            color: "#94a3b8",
                                            fontSize: "11px",
                                        }}
                                    >
                                        Impact Band
                                    </span>

                                    <span
                                        className={`risk-badge ${String(
                                            selectedConnections.impactBand || "low"
                                        ).toLowerCase()}`}
                                    >

                                        {selectedConnections.impactBand ||
                                            "Not available"}

                                    </span>

                                </div>


                                <p
                                    style={{
                                        color: "#72859a",
                                        fontSize: "10px",
                                        lineHeight: "1.6",
                                        marginTop: "12px",
                                        marginBottom: 0,
                                    }}
                                >

                                    Measures installed package instances that
                                    directly or transitively depend on this
                                    package. Structural impact does not indicate
                                    a confirmed vulnerability.

                                </p>

                            </div>

                            {/* Details */}
                            <div className="graph-selected-grid">
                                <div className="grid-cell">
                                    <span className="cell-label">
                                        VERSION
                                    </span>

                                    <strong className="cell-value">
                                        {
                                            selectedNode.version ||
                                            "unknown"
                                        }
                                    </strong>
                                </div>

                                <div className="grid-cell">
                                    <span className="cell-label">
                                        TYPE
                                    </span>

                                    <strong className="cell-value">
                                        <span
                                            className={`type-tag ${selectedNode.direct
                                                ? "is-direct"
                                                : "is-transitive"
                                                }`}
                                        >
                                            {selectedNode.direct
                                                ? "Direct"
                                                : "Transitive"}
                                        </span>
                                    </strong>
                                </div>

                                <div className="grid-cell">
                                    <span className="cell-label">
                                        REACHABLE
                                        NODES
                                    </span>

                                    <strong className="cell-value">
                                        {
                                            selectedNode.reachable_nodes ??
                                            0
                                        }

                                        <span className="sub-val">
                                            {" "}
                                            /
                                            {
                                                selectedNode.total_nodes ??
                                                graphData
                                                    .nodes
                                                    .length
                                            }
                                        </span>
                                    </strong>
                                </div>

                                <div className="grid-cell">
                                    <span className="cell-label">
                                        DIRECT
                                        DEPENDENCIES
                                    </span>

                                    <strong className="cell-value">
                                        {
                                            selectedConnections.directDependencies
                                        }
                                    </strong>
                                </div>
                            </div>

                            {/* ==================================================
                                IMPACT INTELLIGENCE
                            ================================================== */}

                            <div className="graph-impact-summary">
                                <div className="impact-summary-header">
                                    <span>
                                        ⚡
                                    </span>

                                    <strong>
                                        Attack Surface
                                        Intelligence
                                    </strong>
                                </div>

                                <div className="impact-summary-grid">
                                    <div className="impact-item">
                                        <span>
                                            DEPENDENCY
                                            CHAIN
                                        </span>

                                        <strong>
                                            {
                                                selectedConnections.downstreamDependencies
                                            }
                                        </strong>

                                        <small>
                                            reachable
                                            packages
                                        </small>
                                    </div>

                                    <div className="impact-item">
                                        <span>
                                            IMPACTED
                                            UPSTREAM
                                        </span>

                                        <strong>
                                            {
                                                selectedConnections.impactedPackages
                                            }
                                        </strong>

                                        <small>
                                            dependent
                                            packages
                                        </small>
                                    </div>
                                </div>
                            </div>

                            {/* Center */}
                            <button
                                type="button"
                                className="focus-node-btn"
                                onClick={() => {
                                    if (
                                        graphRef.current &&
                                        typeof selectedNode.x ===
                                        "number" &&
                                        typeof selectedNode.y ===
                                        "number"
                                    ) {
                                        graphRef.current.centerAt(
                                            selectedNode.x,
                                            selectedNode.y,
                                            500
                                        );

                                        graphRef.current.zoom(
                                            3.2,
                                            500
                                        );
                                    }
                                }}
                            >
                                🎯 Center on Node
                            </button>
                        </div>
                    )}

                {/* ==================================================
                    GRAPH LEGEND
                ================================================== */}

                <div className="stage-mini-guide">
                    <span className="guide-item">
                        <span className="guide-bullet bullet-direct"></span>
                        Direct
                        <span>
                            (Purple Ring)
                        </span>
                    </span>

                    <span className="guide-item">
                        <span className="guide-bullet bullet-size"></span>
                        Size =
                        Blast
                        Radius
                    </span>

                    <span className="guide-item">
                        <span className="guide-bullet bullet-glow"></span>
                        Glow =
                        Threat
                    </span>

                    {selectedNode && (
                        <>
                            <span className="guide-item">
                                <span
                                    className="guide-bullet"
                                    style={{
                                        background:
                                            "#00f0ff",
                                    }}
                                ></span>
                                Cyan =
                                Dependency
                                Chain
                            </span>

                            <span className="guide-item">
                                <span
                                    className="guide-bullet"
                                    style={{
                                        background:
                                            "#ff7b1a",
                                    }}
                                ></span>
                                Orange =
                                Impacted
                                Packages
                            </span>
                        </>
                    )}
                </div>
            </div>

            {/* ==================================================
                FOOTER
            ================================================== */}

            <div className="dependency-graph-footer">
                <div className="footer-tip">
                    <span className="tip-icon">
                        ✦
                    </span>

                    <span>
                        Hover to inspect
                        connections • Click a
                        package to reveal its
                        complete dependency
                        attack surface
                    </span>
                </div>

                <div className="footer-actions">
                    <span>
                        Double click canvas to
                        recenter
                    </span>
                </div>
            </div>
        </section>
    );
}