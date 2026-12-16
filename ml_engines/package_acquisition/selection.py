"""
Deep-scan target selection.

Only up to SUPPLYGUARD_DEEP_SCAN_LIMIT packages get their sources
downloaded. Targets are chosen in a fixed priority order, so the same
lockfile always selects the same packages:

    1. typosquat-suspicious names
    2. maintainer-flagged versions (Phase 4: level medium or above)
    3. packages with an install script (lockfile hasInstallScript)
    4. direct dependencies
    5. highest reverse impact (impact_radius > 0)
    6. highest forward reach (blast_radius > 0)
    7. everything else, alphabetically

Within a tier, ties are broken by name and version. Targets are
deduplicated by (name, version). Packages without a concrete version
("unknown", "unresolved") cannot be fetched; they are counted as
unfetchable, not silently dropped.
"""

from dataclasses import dataclass, field


UNFETCHABLE_VERSIONS = ("", "unknown", "unresolved")

TIER_REASONS = (
    "typosquat_suspicious",
    "maintainer_flagged",
    "install_script",
    "direct_dependency",
    "reverse_impact",
    "forward_reach",
    "remaining",
)


@dataclass(frozen=True)
class DeepScanTarget:

    node_id: str
    name: str
    version: str
    reason: str

    def to_dict(self) -> dict:
        return {"node_id": self.node_id, "name": self.name, "version": self.version, "reason": self.reason}


@dataclass
class DeepScanSelection:

    targets: list = field(default_factory=list)
    not_selected: int = 0
    unfetchable: int = 0
    candidates: int = 0
    limit: int = 0

    def to_dict(self) -> dict:

        return {
            "targets": [target.to_dict() for target in self.targets],
            "not_selected": self.not_selected,
            "unfetchable": self.unfetchable,
            "candidates": self.candidates,
            "limit": self.limit,
        }


def select_deep_scan_targets(
    package_metadata: dict,
    blast_results: list,
    impact_results: list,
    typosquat_findings: list,
    limit: int,
    maintainer_flagged=(),
) -> DeepScanSelection:
    """
    Ordered deep-scan targets plus honest counts of what was left out.
    maintainer_flagged: (name, version) pairs the maintainer engine
    rated medium or above.
    """

    entries = {}

    for node_id, metadata in package_metadata.items():

        name = metadata.get("name")
        version = metadata.get("version")

        if isinstance(name, str) and name:
            entries[node_id] = (name, version if isinstance(version, str) else "")

    suspicious = {
        finding.get("package")
        for finding in typosquat_findings or []
        if isinstance(finding, dict)
    }

    flagged = {tuple(item) for item in maintainer_flagged or ()}

    def by_name(node_ids):
        return sorted(node_ids, key=lambda node_id: (*entries[node_id], node_id))

    tiers = [
        by_name(n for n, (name, _) in entries.items() if name in suspicious),
        by_name(n for n, entry in entries.items() if entry in flagged),
        by_name(n for n in entries if package_metadata[n].get("has_install_script") is True),
        by_name(n for n in entries if package_metadata[n].get("direct") is True),
        [
            result["package"]
            for result in sorted(
                impact_results,
                key=lambda item: (-item.get("impact_radius", 0), str(item.get("package"))),
            )
            if result.get("package") in entries and result.get("impact_radius", 0) > 0
        ],
        [
            result["package"]
            for result in sorted(
                blast_results,
                key=lambda item: (-item.get("blast_radius", 0), str(item.get("package"))),
            )
            if result.get("package") in entries and result.get("blast_radius", 0) > 0
        ],
        by_name(entries),
    ]

    seen_nodes = set()
    seen_packages = set()
    targets = []
    unfetchable = set()

    for reason, node_ids in zip(TIER_REASONS, tiers):

        for node_id in node_ids:

            if node_id in seen_nodes:
                continue

            seen_nodes.add(node_id)
            name, version = entries[node_id]

            if version in UNFETCHABLE_VERSIONS:
                unfetchable.add((name, version))
                continue

            if (name, version) in seen_packages:
                continue

            seen_packages.add((name, version))
            targets.append(DeepScanTarget(node_id, name, version, reason))

    return DeepScanSelection(
        targets=targets[:limit],
        not_selected=max(len(targets) - limit, 0),
        unfetchable=len(unfetchable),
        candidates=len(targets),
        limit=limit,
    )
