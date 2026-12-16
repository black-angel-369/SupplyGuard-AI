"""
Engine 2: maintainer trust and publishing analysis (facade).

    MaintainerEngine.analyze(name, installed_version, history, downloads,
                             as_of=None, ecosystem=None) -> MaintainerResult
    MaintainerEngine.analyze_many(requests)                  -> {key: MaintainerResult}

Everything is derived from registry metadata the acquisition layer
already fetched (Phase 2 PackageHistory, weekly downloads); the engine
makes no network calls. It never invents history: a signal the
metadata cannot establish is "unavailable" or "uncertain", and the
availability matrix is part of every result.

Results are cached in the Phase 2 analysis table under

    maintainer@<ANALYZER_VERSION>:<ecosystem>:<name>@<version>|<history revision>|<as_of>|<downloads>

The history revision is a sha256 of the normalized history (it changes
whenever the packument / project data changes, including its ETag-
visible content); bumping ANALYZER_VERSION invalidates every entry.
"""

import hashlib
import json
import logging
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime

from ml_engines.common.finding import Engine, Evidence, Finding, SignalStatus
from ml_engines.maintainer.history_view import HistoryView, build_view, clean, utc
from ml_engines.maintainer.signals import (
    APPLICABILITY,
    OBSERVED,
    SIGNAL_IDS,
    UNAVAILABLE,
    compute_signals,
)
from ml_engines.maintainer.trust_scorer import load_config, score
from ml_engines.package_acquisition.models import PackageHistory, iso


logger = logging.getLogger("supplyguard.maintainer")

ANALYZER = "maintainer"

ANALYZER_VERSION = "1.0.0"

FINDING_MIN_STRENGTH = 0.2

TIMELINE_LIMIT = 50

MAX_WORKERS = 4

GENERAL_LIMITATIONS = [
    "Registry metadata cannot prove an account takeover: a new publisher or maintainer can be a legitimate handover.",
    "There is no access to registry audit logs; ownership changes are inferred from per-version snapshots.",
]

ECOSYSTEM_LIMITATIONS = {
    "npm": [
        "npm per-version maintainer lists are snapshots at publish time and only approximate when ownership changed.",
        "Weekly downloads describe the present day only.",
    ],
    "pypi": [
        "PyPI does not publish who uploaded a release or the history of project owners; publisher signals need "
        "PEP 740 attestations and are otherwise unavailable.",
        "Self-declared author/maintainer names are free text (weak evidence).",
        "pypistats downloads describe the present day only.",
    ],
}

SEVERITY_BY_SIGNAL = {
    "S11": "info",
    "S6": "low",
    "S10": "low",
    "S5": "medium",
}


@dataclass(frozen=True)
class MaintainerRequest:

    ecosystem: str
    name: str
    version: str
    history: object
    downloads: int | None = None
    as_of: datetime | None = None

    @property
    def key(self) -> str:
        return f"{self.ecosystem}::{self.name}@{self.version}"


@dataclass
class MaintainerResult:
    """
    status: analyzed | metadata_unavailable | installed_not_in_registry
    | installed_after_as_of
    """

    key: str
    ecosystem: str
    name: str
    version: str
    status: str
    as_of: str | None = None
    maintainer_risk: float = 0.0
    trust_score: float | None = None
    level: str = "unknown"
    confidence: float = 0.0
    baseline_version: str | None = None
    baseline_reason: str | None = None
    signals: list = field(default_factory=list)
    applicability: dict = field(default_factory=dict)
    combinations: list = field(default_factory=list)
    contributions: dict = field(default_factory=dict)
    level_capped: bool = False
    post_disclosure: list = field(default_factory=list)
    findings: list = field(default_factory=list)
    publishers_summary: dict = field(default_factory=dict)
    release_timeline: list = field(default_factory=list)
    context: dict = field(default_factory=dict)
    data_quality: dict = field(default_factory=dict)
    limitations: list = field(default_factory=list)
    analyzer_version: str = ANALYZER_VERSION
    history_revision: str | None = None

    def signal(self, signal_id: str) -> dict:
        return next(item for item in self.signals if item["id"] == signal_id)

    def to_dict(self, include_findings: bool = True) -> dict:

        data = {
            "key": self.key,
            "ecosystem": self.ecosystem,
            "name": self.name,
            "version": self.version,
            "status": self.status,
            "as_of": self.as_of,
            "maintainer_risk": self.maintainer_risk,
            "trust_score": self.trust_score,
            "level": self.level,
            "confidence": self.confidence,
            "baseline_version": self.baseline_version,
            "baseline_reason": self.baseline_reason,
            "signals": self.signals,
            "applicability": self.applicability,
            "combinations": self.combinations,
            "contributions": self.contributions,
            "level_capped": self.level_capped,
            "post_disclosure": self.post_disclosure,
            "publishers_summary": self.publishers_summary,
            "release_timeline": self.release_timeline,
            "context": self.context,
            "data_quality": self.data_quality,
            "limitations": list(self.limitations),
            "analyzer_version": self.analyzer_version,
            "history_revision": self.history_revision,
            "finding_ids": [finding.id for finding in self.findings],
        }

        if include_findings:
            data["findings"] = [finding.to_dict() for finding in self.findings]

        return data

    @classmethod
    def from_dict(cls, data: dict) -> "MaintainerResult":

        values = {key: value for key, value in data.items() if key not in ("findings", "finding_ids")}

        return cls(**values, findings=[Finding.from_dict(item) for item in data.get("findings", [])])


# ============================================================
# HELPERS
# ============================================================

def history_revision(history: PackageHistory) -> str:
    """
    sha256 of the normalized history (without the fetch source).
    """

    data = history.to_dict()
    data.pop("source", None)

    return hashlib.sha256(json.dumps(data, sort_keys=True, default=str).encode("utf-8")).hexdigest()


def publishers_summary(view: HistoryView) -> dict:

    publishers = {}
    unknown = 0

    for record in view.ordered:

        if not record.publisher:
            unknown += 1
            continue

        name = clean(record.publisher, 100)
        entry = publishers.setdefault(name, {"versions": 0, "first_published": None, "last_published": None})
        entry["versions"] += 1
        moment = iso(utc(record.published_at))
        entry["first_published"] = entry["first_published"] or moment
        entry["last_published"] = moment

    return {
        "publishers": dict(sorted(publishers.items())),
        "versions_without_publisher": unknown,
        "publisher_field": "_npmUser.name" if view.ecosystem == "npm" else None,
        "note": None if view.ecosystem == "npm" else "PyPI does not publish the uploader of a release.",
    }


def release_timeline(view: HistoryView) -> list:

    return [
        {
            "version": clean(record.version, 60),
            "published_at": iso(utc(record.published_at)),
            "publisher": clean(record.publisher, 100),
            "maintainers_count": len(record.maintainers or []) if view.ecosystem == "npm" else None,
            "has_install_scripts": record.has_install_scripts,
            "has_provenance": record.has_provenance,
            "deprecated": bool(record.deprecated),
        }
        for record in view.ordered[-TIMELINE_LIMIT:][::-1]
    ]


def context_for(view: HistoryView) -> dict:
    """
    Present-day context (never used for change detection).
    """

    context = {
        "weekly_downloads": view.downloads,
        "downloads_status": view.downloads_status,
        "created": iso(view.created),
        "modified": iso(view.modified),
    }

    if view.current_maintainers is not None:
        context["current_maintainers"] = sorted(
            clean(item.get("name") if isinstance(item, dict) else item, 100)
            for item in view.current_maintainers
            if isinstance(item, str) or (isinstance(item, dict) and isinstance(item.get("name"), str))
        )
        context["current_maintainers_note"] = "today's maintainers; not used for change detection"

    ownership = view.registry_ownership

    if isinstance(ownership, dict):
        context["current_roles_today"] = {
            "organization": clean(ownership.get("organization"), 100),
            "roles": [
                {"role": clean(role.get("role"), 40), "user": clean(role.get("user"), 100)}
                for role in ownership.get("roles", [])[:20]
                if isinstance(role, dict)
            ],
            "note": "PyPI ownership roles as served today; not used for change detection (no history).",
        }

    return context


def finding_for(signal, view: HistoryView, result: MaintainerResult) -> Finding:

    signal_id = signal.id
    severity = SEVERITY_BY_SIGNAL.get(signal_id, "medium")

    if signal.weak:
        severity = "low"

    if signal.post_disclosure:
        severity = "high" if signal.label in ("unpublished", "tombstoned", "installed_not_in_registry") else "low"

    introduced = True if signal_id in ("S1", "S2", "S3", "S7", "S8", "S9", "S13") else None
    title_prefix = "Post-disclosure: " if signal.post_disclosure else ""

    return Finding(
        engine=Engine.MAINTAINER,
        package=view.name,
        version=view.installed_version,
        category=signal.name,
        title=f"{title_prefix}{signal.name.replace('_', ' ').capitalize()} ({view.installed_version})",
        description=f"{signal.explanation} Registry metadata is a signal for review, not proof of compromise.",
        severity=severity,
        signal_strength=signal.strength,
        confidence=result.confidence,
        status=SignalStatus.OBSERVED,
        evidence=signal.evidence or [Evidence(kind="registry_metadata", description=signal.explanation[:300])],
        baseline_version=result.baseline_version,
        introduced=introduced,
        recommendations=recommendations_for(signal, view, result),
        limitations=list(ECOSYSTEM_LIMITATIONS[view.ecosystem][:1]) + [GENERAL_LIMITATIONS[0]],
        ecosystem=view.ecosystem,
    )


def recommendations_for(signal, view, result) -> list:

    name, version, baseline = view.name, view.installed_version, result.baseline_version
    items = []

    if signal.id in ("S1", "S2", "S3", "S7", "S9"):
        items.append(
            f"Check the project's repository and changelog for an announced maintainer, publisher or CI change "
            f"before trusting {name}@{version}."
        )

    if signal.id in ("S8", "S13"):
        items.append(f"Review what {version} adds (install scripts, new dependencies) before installing it.")

    if signal.id == "S12":
        items.append(f"Replace {name}@{version}; the registry no longer serves it as a normal release.")
    elif baseline:
        items.append(f"Pin {name} to {baseline} until the change is reviewed.")

    if not items:
        items.append(f"Review the release history of {name} around {version}.")

    return items


def combination_finding(combination, view: HistoryView, result: MaintainerResult, signals: dict) -> Finding:

    members = [signals[member] for member in combination["signals"]]

    return Finding(
        engine=Engine.MAINTAINER,
        package=view.name,
        version=view.installed_version,
        category=f"combination:{combination['id']}",
        title=f"Combination: {combination['label'].rstrip('.')} ({view.installed_version})",
        description=(
            f"{combination['label']} Signals {', '.join(combination['signals'])} were observed together. "
            "Registry metadata is a signal for review, not proof of compromise."
        ),
        severity="high",
        signal_strength=min(1.0, sum(member.strength for member in members) / len(members)),
        confidence=result.confidence,
        status=SignalStatus.OBSERVED,
        evidence=[
            Evidence(
                kind="combination",
                description=combination["label"][:300],
                data={"combination": combination["id"], "signals": combination["signals"], "boost": combination["boost"]},
            )
        ] + [item for member in members for item in member.evidence][:5],
        baseline_version=result.baseline_version,
        introduced=True,
        recommendations=recommendations_for(members[0], view, result),
        limitations=[GENERAL_LIMITATIONS[0]],
        ecosystem=view.ecosystem,
    )


# ============================================================
# ENGINE
# ============================================================

class MaintainerEngine:

    def __init__(self, cache=None, max_workers: int = MAX_WORKERS):

        self.cache = cache
        self.max_workers = max_workers
        self.stats = {"cache_hits": 0, "cache_misses": 0, "errors": 0}

    def close(self):

        if self.cache is not None:
            self.cache.close()

    @staticmethod
    def cache_key(ecosystem, name, version, revision, as_of, downloads) -> str:
        return (
            f"{ANALYZER}@{ANALYZER_VERSION}:{ecosystem}:{name}@{version}|{revision}|"
            f"{iso(utc(as_of)) if as_of else 'now'}|{downloads if downloads is not None else '-'}"
        )

    def analyze(
        self,
        name: str,
        installed_version: str,
        history,
        downloads: int | None = None,
        as_of: datetime | None = None,
        ecosystem: str | None = None,
    ) -> MaintainerResult:

        ecosystem = ecosystem or (history.ecosystem if isinstance(history, PackageHistory) else "npm")
        key = f"{ecosystem}::{name}@{installed_version}"
        as_of = utc(as_of)

        if not isinstance(history, PackageHistory):
            reason = getattr(history, "reason", None) or "missing"
            return MaintainerResult(
                key=key, ecosystem=ecosystem, name=clean(name, 214), version=clean(installed_version, 60),
                status="metadata_unavailable", as_of=iso(as_of), confidence=0.0,
                limitations=[f"Registry metadata unavailable ({reason}); no maintainer signal could be computed."],
            )

        revision = history_revision(history)
        cache_key = self.cache_key(ecosystem, name, installed_version, revision, as_of, downloads)
        cached = self._cached(cache_key)

        if cached is not None:
            return cached

        result = self._analyze(key, name, installed_version, history, downloads, as_of, revision)
        self._store(cache_key, result)

        return result

    def _analyze(self, key, name, installed_version, history, downloads, as_of, revision) -> MaintainerResult:

        ecosystem = history.ecosystem
        config = load_config(ecosystem)
        view = build_view(history, installed_version, as_of=as_of, downloads=downloads)
        signals = compute_signals(view, config["thresholds"])

        base = dict(
            key=key, ecosystem=ecosystem, name=clean(name, 214), version=clean(installed_version, 60),
            as_of=iso(as_of), history_revision=revision,
            baseline_version=clean(view.previous.version, 60) if view.previous is not None else None,
            baseline_reason=view.baseline_reason,
            applicability={signal_id: APPLICABILITY[ecosystem][signal_id] for signal_id in SIGNAL_IDS},
            publishers_summary=publishers_summary(view),
            release_timeline=release_timeline(view),
            context=context_for(view),
            data_quality=view.data_quality,
            limitations=list(GENERAL_LIMITATIONS) + list(ECOSYSTEM_LIMITATIONS[ecosystem]),
        )

        if as_of is not None:
            base["limitations"].append(
                "as_of mode: versions published after as_of, current maintainers, downloads and post-disclosure "
                "signals (removal, deprecation, yanks) are excluded."
            )

        if view.data_quality.get("versions_without_timestamp"):
            base["limitations"].append(
                f"{view.data_quality['versions_without_timestamp']} version(s) have no valid publish time and were "
                "excluded from cadence statistics."
            )

        if view.installed is None:

            in_registry = installed_version in history.versions
            status = "installed_after_as_of" if in_registry and as_of is not None else "installed_not_in_registry"

            result = MaintainerResult(
                **base, status=status, confidence=0.0,
                signals=[signals[signal_id].to_dict() for signal_id in SIGNAL_IDS],
                post_disclosure=[signals["S12"].to_dict()] if signals["S12"].status == OBSERVED else [],
            )

            if signals["S12"].status == OBSERVED:
                result.findings = [finding_for(signals["S12"], view, result)]

            return result

        scored = score(signals, config, view.data_quality_issues())

        result = MaintainerResult(
            **base,
            status="analyzed",
            maintainer_risk=scored.maintainer_risk,
            trust_score=scored.trust_score,
            level=scored.level,
            confidence=scored.confidence,
            signals=[signals[signal_id].to_dict() for signal_id in SIGNAL_IDS],
            combinations=scored.combinations,
            contributions=scored.contributions,
            level_capped=scored.level_capped,
            post_disclosure=[signals["S12"].to_dict()] if signals["S12"].status == OBSERVED else [],
        )

        findings = [
            finding_for(signal, view, result)
            for signal_id, signal in signals.items()
            if signal.status == OBSERVED and signal.strength >= FINDING_MIN_STRENGTH
        ]
        findings.extend(combination_finding(item, view, result, signals) for item in scored.combinations)
        result.findings = findings

        return result

    # --------------------------------------------------------
    # CACHE
    # --------------------------------------------------------

    def _cached(self, key):

        if self.cache is None:
            return None

        try:
            body = self.cache.get_analysis(key)
        except Exception as exc:
            logger.warning("Maintainer cache read failed: %s", type(exc).__name__)
            return None

        if body is None:
            self.stats["cache_misses"] += 1
            return None

        self.stats["cache_hits"] += 1

        return MaintainerResult.from_dict(body)

    def _store(self, key, result):

        if self.cache is None or result.status == "metadata_unavailable":
            return

        try:
            self.cache.put_analysis(key, ANALYZER, ANALYZER_VERSION, result.to_dict())
        except Exception as exc:
            logger.warning("Maintainer cache write failed: %s", type(exc).__name__)

    # --------------------------------------------------------
    # MANY
    # --------------------------------------------------------

    def analyze_many(self, requests) -> dict:
        """
        {request.key: MaintainerResult}; one bad package never fails
        the others.
        """

        unique = {request.key: request for request in requests}

        def work(request):
            try:
                return self.analyze(request.name, request.version, request.history, request.downloads,
                                    request.as_of, request.ecosystem)
            except Exception as exc:
                logger.error("Maintainer analysis failed: %s", type(exc).__name__)
                self.stats["errors"] += 1
                return MaintainerResult(
                    key=request.key, ecosystem=request.ecosystem, name=clean(request.name, 214),
                    version=clean(request.version, 60), status="metadata_unavailable",
                    limitations=[f"Analysis failed ({type(exc).__name__})."],
                )

        if not unique:
            return {}

        with ThreadPoolExecutor(max_workers=self.max_workers, thread_name_prefix="supplyguard-maintainer") as pool:
            results = list(pool.map(work, unique.values()))

        return {request.key: result for request, result in zip(unique.values(), results)}
