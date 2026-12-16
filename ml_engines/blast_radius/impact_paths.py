"""
Attack-impact investigation on the dependency graph (Phase 6, Engine 4).

Terminology (graph direction is always Package -> Dependency):

    Dependency footprint (forward reach)
        What a package pulls in: its successors, transitively. This is
        the existing Blast Radius (BlastRadiusEngine.calculate_blast_radius).
    Reverse impact (who depends on it)
        Who is affected if the package is compromised: its
        predecessors, transitively (calculate_impact_radius).

ImpactAnalyzer(graph, package_metadata).impact_for(node) -> ImpactReport:

    reverse_dependents           every package that depends on node, transitively
    affected_direct_dependencies the project's direct dependencies among them
                                 (plus node itself when it is direct): the
                                 "entry points" through which it enters the project
    root_paths                   up to K shortest paths entry point -> ... -> node,
                                 in Package -> Dependency order, with edge types
    exposure_scope               production | development_only | optional_only | unknown
    instances                    every installed instance of the same package name
    forward_reach / reverse_impact  the existing SRS metrics, unchanged
    exposure_signal              0-1 (see EXPOSURE_FORMULA); forward reach does NOT
                                 enter it
    statement                    the fixed structural-only caveat

The lockfile root ("") is not a graph node: direct dependencies are the
nodes whose package_metadata says direct=True (npm: listed by the root
entry and installed at the top level; PyPI: declared in the manifest).
When direct status is unknown (poetry.lock or Pipfile.lock without a
manifest, direct=None), entry points and scope are "unknown" and the
report says why.

ReachabilityIndex computes, for every node at once, exact reverse-reach
sets as Python-int bitsets over the condensation DAG (nx.condensation
handles cycles). It gives the same sets as the BFS functions in
graph_utils.py (tests assert equality) and is used to rank all nodes by
exposure (top_exposed) without one BFS per node.

Structural reachability only: none of this establishes that code
executes, is exploitable, or has been compromised.
"""

from collections import deque
from dataclasses import dataclass, field

import networkx as nx

try:
    from .engine import BlastRadiusEngine
    from .graph_utils import get_reverse_reachable_nodes_bfs
except (ImportError, ValueError):
    from engine import BlastRadiusEngine
    from graph_utils import get_reverse_reachable_nodes_bfs


STATEMENT = (
    "Structural reachability only; does not establish that compromised code executes, "
    "is exploitable, or has been compromised."
)

DEFAULT_MAX_PATHS = 5

MAX_PATHS_LIMIT = 20

MAX_PATH_LENGTH = 30

MAX_EXPLORED_NODES = 50_000

SCOPE_FACTORS = {
    "production": 1.0,
    "optional_only": 0.6,
    "development_only": 0.3,
    "unknown": 0.5,
}

EXPOSURE_FORMULA = (
    "0.5 x reverse impact (impacted / max(1, total - 1)) "
    "+ 0.3 x min(1, entry points / max(1, direct dependencies)) "
    "+ 0.2 x scope factor (production 1.0, optional_only 0.6, development_only 0.3, unknown 0.5); "
    "forward reach (dependency footprint) is not part of it"
)

PRODUCTION_EDGES = frozenset({"prod", "peer"})

OPTIONAL_EDGES = frozenset({"optional"})

TERMINOLOGY = {
    "dependency_footprint": (
        "Dependency footprint (forward reach): the packages a package pulls in, transitively "
        "(Package -> Dependency successors). This is the Blast Radius metric."
    ),
    "reverse_impact": (
        "Reverse impact (who depends on it): the packages, and through them the project, that would "
        "load a compromised version of the package (predecessors, transitively)."
    ),
    "entry_point": "A direct dependency of the project through which the package enters the dependency tree.",
    "exposure_signal": EXPOSURE_FORMULA,
    "statement": STATEMENT,
}


# ============================================================
# BITSET REACHABILITY
# ============================================================

class ReachabilityIndex:
    """
    Exact reverse-reach bitsets for every node of a graph (optionally
    restricted to edges whose edge_type is in allowed_edges).

    reverse(node) is the set of nodes u != node with a path u -> node,
    i.e. exactly get_reverse_reachable_nodes_bfs(graph, node) on the
    (restricted) graph.
    """

    def __init__(self, graph, allowed_edges=None):

        if allowed_edges is None:
            view = graph
        else:
            view = nx.subgraph_view(
                graph,
                filter_edge=lambda u, v: graph.edges[u, v].get("edge_type") in allowed_edges,
            )

        self.nodes = list(graph.nodes)
        self.bit = {node: 1 << index for index, node in enumerate(self.nodes)}

        condensation = nx.condensation(view)
        members = condensation.graph["mapping"]
        component_bits = {}

        for component, data in condensation.nodes(data=True):
            bits = 0
            for node in data["members"]:
                bits |= self.bit[node]
            component_bits[component] = bits

        # ancestors_with_self[c]: every node with a path into component c,
        # plus c's own members.
        ancestors = {}

        for component in nx.topological_sort(condensation):
            bits = component_bits[component]
            for parent in condensation.predecessors(component):
                bits |= ancestors[parent]
            ancestors[component] = bits

        self._ancestors = ancestors
        self._component = members
        self._sizes = {component: len(data["members"]) for component, data in condensation.nodes(data=True)}

    def reverse_bits(self, node) -> int:

        component = self._component[node]
        bits = self._ancestors[component]

        # A node never counts as its own dependent (graph_utils discards
        # the start node, also in cycles and self-loops).
        return bits & ~self.bit[node]

    def reverse(self, node) -> set:
        return self.to_set(self.reverse_bits(node))

    def to_set(self, bits) -> set:
        return {node for node in self.nodes if bits & self.bit[node]}

    def mask(self, nodes) -> int:

        bits = 0

        for node in nodes:
            bits |= self.bit[node]

        return bits


# ============================================================
# REPORT
# ============================================================

@dataclass
class ImpactReport:

    node: str
    package_name: str
    version: str | None
    reverse_dependents: list = field(default_factory=list)
    reverse_dependents_count: int = 0
    affected_direct_dependencies: object = field(default_factory=list)   # list or "unknown"
    root_paths: list = field(default_factory=list)
    root_paths_truncated: bool = False
    exposure_scope: str = "unknown"
    scope_explanation: str = ""
    instances: list = field(default_factory=list)
    forward_reach: dict = field(default_factory=dict)
    reverse_impact: dict = field(default_factory=dict)
    exposure_signal: float = 0.0
    signal_components: dict = field(default_factory=dict)
    statement: str = STATEMENT

    def to_dict(self, max_dependents: int = 200) -> dict:

        return {
            "node": self.node,
            "package_name": self.package_name,
            "version": self.version,
            "reverse_dependents": self.reverse_dependents[:max_dependents],
            "reverse_dependents_count": self.reverse_dependents_count,
            "reverse_dependents_truncated": len(self.reverse_dependents) > max_dependents,
            "affected_direct_dependencies": self.affected_direct_dependencies,
            "root_paths": self.root_paths,
            "root_paths_truncated": self.root_paths_truncated,
            "exposure_scope": self.exposure_scope,
            "scope_explanation": self.scope_explanation,
            "instances": self.instances,
            "forward_reach": self.forward_reach,
            "reverse_impact": self.reverse_impact,
            "exposure_signal": self.exposure_signal,
            "signal_components": self.signal_components,
            "statement": self.statement,
        }


# ============================================================
# ANALYZER
# ============================================================

class ImpactAnalyzer:

    def __init__(self, graph, package_metadata, max_paths=DEFAULT_MAX_PATHS):

        self.graph = graph
        self.metadata = package_metadata or {}
        self.max_paths = max_paths
        self.reverse_view = graph.reverse(copy=False)
        self.total = graph.number_of_nodes()
        self.engine = BlastRadiusEngine(graph)

        directs = {node: self._meta(node).get("direct") for node in graph}

        self.direct_nodes = {node for node, value in directs.items() if value is True}
        # None anywhere (poetry / Pipfile without a manifest) means the
        # direct/transitive split is unknown for this graph.
        self.direct_known = bool(graph) and all(value is not None for value in directs.values())

        self.dev_nodes = {
            node for node in graph
            if self._meta(node).get("dev") is True or self._meta(node).get("dev_optional") is True
        }

        self.instances_by_name = {}

        for node in sorted(graph):
            self.instances_by_name.setdefault(self.package_name(node), []).append(node)

        self._indices = {}

    # --------------------------------------------------------
    # HELPERS
    # --------------------------------------------------------

    def _meta(self, node) -> dict:
        return self.metadata.get(node) or {}

    def package_name(self, node) -> str:
        return self.graph.nodes[node].get("package_name", node) if node in self.graph else node

    def version(self, node):
        return self._meta(node).get("version")

    def index(self, kind: str) -> ReachabilityIndex:
        """
        Lazily built bitset indices: all edges, production edges
        (prod/peer), non-optional edges.
        """

        if kind not in self._indices:
            allowed = {
                "all": None,
                "production": PRODUCTION_EDGES,
                "non_optional": set(self.edge_types()) - OPTIONAL_EDGES,
            }[kind]
            self._indices[kind] = ReachabilityIndex(self.graph, allowed)

        return self._indices[kind]

    def edge_types(self) -> set:
        return {data.get("edge_type", "prod") for _, _, data in self.graph.edges(data=True)} | {"prod"}

    # --------------------------------------------------------
    # SCOPE
    # --------------------------------------------------------

    def scope_for(self, node, reverse_bits=None) -> tuple:
        """
        (exposure_scope, explanation).
        """

        if not self.direct_known:
            return "unknown", (
                "Direct dependency status is unknown for this input (no project manifest), so the entry "
                "points and the production/development split cannot be determined."
            )

        all_index = self.index("all")
        entries = self.entry_points(node, reverse_bits)

        if not entries:
            return "unknown", "No direct dependency of the project leads to this package in the lockfile graph."

        non_dev_direct = all_index.mask(self.direct_nodes - self.dev_nodes)
        production_reach = self.index("production").reverse_bits(node) | self.index("production").bit[node]

        if production_reach & non_dev_direct:
            return "production", (
                "Reachable from a non-development direct dependency through production/peer edges only."
            )

        if all(entry in self.dev_nodes for entry in entries):
            return "development_only", "Every entry point is a development dependency."

        non_optional_reach = self.index("non_optional").reverse_bits(node) | self.index("non_optional").bit[node]

        if not non_optional_reach & all_index.mask(entries):
            return "optional_only", (
                "Every path from an entry point contains an optional or condition-gated edge (optional "
                "dependency, extra or environment marker)."
            )

        return "unknown", "The paths mix development and optional edges; no single scope applies."

    def entry_points(self, node, reverse_bits=None) -> set:

        index = self.index("all")
        bits = index.reverse_bits(node) if reverse_bits is None else reverse_bits
        entries = {entry for entry in self.direct_nodes if bits & index.bit[entry]}

        if node in self.direct_nodes:
            entries.add(node)

        return entries

    # --------------------------------------------------------
    # PATHS
    # --------------------------------------------------------

    def root_paths(self, node, max_paths) -> tuple:
        """
        (paths, truncated): up to max_paths shortest paths from entry
        points to node, each entry point -> ... -> node.
        """

        if not self.direct_nodes:
            return [], False

        distance = {node: 0}
        queue = deque([node])
        explored = 1
        truncated = False

        # BFS on the reverse graph (predecessors) until the explored-node
        # or path-length cap.
        while queue:

            current = queue.popleft()

            if distance[current] >= MAX_PATH_LENGTH - 1:
                truncated = True
                continue

            for parent in self.reverse_view.successors(current):

                if parent in distance:
                    continue

                explored += 1

                if explored > MAX_EXPLORED_NODES:
                    truncated = True
                    queue.clear()
                    break

                distance[parent] = distance[current] + 1
                queue.append(parent)

        entries = sorted(
            (entry for entry in self.direct_nodes if entry in distance),
            key=lambda entry: (distance[entry], entry),
        )

        paths = []

        for entry in entries:

            # Walk forward from the entry point along edges that get one
            # step closer to node: every such walk is a shortest path.
            stack = [(entry, [entry])]

            while stack and len(paths) < max_paths + 1:

                current, path = stack.pop()

                if current == node:
                    paths.append(path)
                    continue

                steps = sorted(
                    (child for child in self.graph.successors(current)
                     if distance.get(child) == distance[current] - 1),
                    reverse=True,
                )

                for child in steps:
                    stack.append((child, path + [child]))

            if len(paths) > max_paths:
                break

        if len(paths) > max_paths:
            truncated = True
            paths = paths[:max_paths]

        return [self.describe_path(path) for path in paths], truncated

    def describe_path(self, path) -> dict:

        edges = []

        for source, target in zip(path, path[1:]):

            edge_type = self.graph.edges[source, target].get("edge_type", "prod")
            entry = {"from": source, "to": target, "edge_type": edge_type}
            markers = self._meta(target).get("markers")

            if edge_type == "optional" and markers:
                entry["condition"] = markers

            edges.append(entry)

        return {
            "nodes": list(path),
            "packages": [self.package_name(node) for node in path],
            "length": len(path) - 1,
            "edge_types": [edge["edge_type"] for edge in edges],
            "edges": edges,
            "conditional": any(edge["edge_type"] == "optional" for edge in edges),
            "entry_point_dev": path[0] in self.dev_nodes,
        }

    # --------------------------------------------------------
    # SIGNAL
    # --------------------------------------------------------

    def exposure_signal(self, impacted_count: int, entries_count, scope: str) -> tuple:

        impact_part = impacted_count / max(1, self.total - 1)

        if entries_count is None:
            entry_part = 0.0
        else:
            entry_part = min(1.0, entries_count / max(1, len(self.direct_nodes)))

        scope_part = SCOPE_FACTORS[scope]
        signal = 0.5 * impact_part + 0.3 * entry_part + 0.2 * scope_part

        return round(min(max(signal, 0.0), 1.0), 4), {
            "reverse_impact_share": round(impact_part, 4),
            "entry_point_share": None if entries_count is None else round(entry_part, 4),
            "scope_factor": scope_part,
            "weights": {"reverse_impact": 0.5, "entry_points": 0.3, "scope": 0.2},
            "note": None if entries_count is not None else (
                "Entry points unknown (direct status unavailable); their share counts as 0 and the result "
                "should be read with lower confidence."
            ),
        }

    # --------------------------------------------------------
    # PUBLIC API
    # --------------------------------------------------------

    def impact_for(self, node, max_paths=None) -> ImpactReport:

        if node not in self.graph:
            raise KeyError("node is not in the dependency graph")

        max_paths = min(max(1, max_paths or self.max_paths), MAX_PATHS_LIMIT)

        dependents = get_reverse_reachable_nodes_bfs(self.graph, node)
        bits = self.index("all").mask(dependents)
        scope, explanation = self.scope_for(node, bits)

        if self.direct_known:
            entries = sorted(self.entry_points(node, bits))
            affected = entries
            entries_count = len(entries)
        else:
            entries = []
            affected = "unknown"
            entries_count = None

        paths, truncated = self.root_paths(node, max_paths) if self.direct_known else ([], False)
        signal, components = self.exposure_signal(len(dependents), entries_count, scope)

        name = self.package_name(node)

        return ImpactReport(
            node=node,
            package_name=name,
            version=self.version(node),
            reverse_dependents=sorted(dependents),
            reverse_dependents_count=len(dependents),
            affected_direct_dependencies=affected,
            root_paths=paths,
            root_paths_truncated=truncated,
            exposure_scope=scope,
            scope_explanation=explanation,
            instances=[
                {"node": instance, "version": self.version(instance)}
                for instance in self.instances_by_name.get(name, [node])
            ],
            forward_reach=self.engine.calculate_blast_radius(node),
            reverse_impact=self.engine.calculate_impact_radius(node),
            exposure_signal=signal,
            signal_components=components,
        )

    def exposure_overview(self) -> dict:
        """
        {node: {exposure_signal, exposure_scope, is_entry_point,
        instances_count}} for every node, from the bitset indices (no
        per-node BFS).
        """

        index = self.index("all")
        overview = {}

        for node in self.graph:

            bits = index.reverse_bits(node)
            impacted = bin(bits).count("1")
            scope, _ = self.scope_for(node, bits)
            entries = len(self.entry_points(node, bits)) if self.direct_known else None
            signal, _ = self.exposure_signal(impacted, entries, scope)

            overview[node] = {
                "exposure_signal": signal,
                "exposure_scope": scope,
                "is_entry_point": node in self.direct_nodes,
                "instances_count": len(self.instances_by_name.get(self.package_name(node), [node])),
            }

        return overview

    def top_exposed(self, n=20) -> list:
        """
        The n nodes with the highest exposure_signal (ties by node id),
        for investigation priority when nothing was flagged.
        """

        overview = self.exposure_overview()

        return sorted(overview, key=lambda node: (-overview[node]["exposure_signal"], node))[:n]
