"""
Engine 1: behavioral code analysis and version diffing (facade).

    BehavioralEngine.analyze(source_pair, metadata=None) -> BehavioralResult
    BehavioralEngine.analyze_many(pairs, ...)            -> {key: BehavioralResult}
    BehavioralEngine.analyze_snapshots(...)              explicit snapshots (Phase 9)
    snapshot_from_tarball_bytes(data)                    offline snapshots from
                                                         user-supplied archives

Each package is analyzed by analyze_payload(), a top-level function
that receives plain dicts of strings (never tree objects) and runs in a
ProcessPoolExecutor ("spawn" context, so it behaves the same on
Windows). A package that exceeds the per-package timeout (default 20 s)
gets status "timeout": the pool's worker processes are terminated, the
other in-flight packages are re-queued on a fresh pool, and the scan
continues. A worker crash gives status "error" for the packages it
held (each is retried once). One worker holds one package's text at a
time.

Results are cached in the Phase 2 analysis table, keyed by the
installed artifact integrity + baseline artifact integrity +
ANALYZER_VERSION; bumping ANALYZER_VERSION invalidates every entry.

Static indicators are suspicious signals, never verdicts: findings say
what the code can do and whether it is new, not that it is malicious.
Analyzed code is never executed, imported or installed.
"""

import logging
import multiprocessing
import os
import time
from collections import deque
from concurrent.futures import FIRST_COMPLETED, ProcessPoolExecutor, wait
from concurrent.futures.process import BrokenProcessPool
from dataclasses import dataclass, field

from ml_engines.behavioral import capability_extractor, context_filter, package_diff
from ml_engines.behavioral.capability_rules import RULES_BY_ID, SEVERITY_ORDER
from ml_engines.behavioral.models import SnapshotView
from ml_engines.common.finding import Engine, Evidence, Finding, SignalStatus
from ml_engines.package_acquisition.archive_reader import (
    ArchiveLimits,
    SafeArchiveReader,
    SafeZipReader,
)


logger = logging.getLogger("supplyguard.behavioral")

ANALYZER = "behavioral"

ANALYZER_VERSION = "1.2.0"

DEFAULT_TIMEOUT_SECONDS = 20.0

MAX_WORKERS = 4

MAX_FINDINGS = 60

MAX_EVIDENCE = 5

MAX_MERGED_EVIDENCE = 10

STATUS_INTRODUCED = {"introduced": True, "pre_existing": False, "pre_existing_moved": False, "no_baseline": None}

CATEGORY_PHRASES = {
    "network_access": "outbound network access",
    "process_execution": "operating-system command execution",
    "filesystem_destructive": "destructive or sensitive file system access",
    "env_access": "environment variable access",
    "credential_access": "credential file references",
    "dynamic_code_execution": "dynamic code execution",
    "obfuscation": "obfuscated code",
    "minified_code": "minified code",
    "install_script": "install-time script behavior",
    "import_time_execution": "import-time code execution",
    "native_binary": "native binary",
    "compiled_bytecode": "compiled bytecode",
    "archive_anomaly": "archive anomaly",
    "dependency_change": "dependency",
    "entry_point_change": "entry point to a new file",
    "release_artifact": "release artifact anomaly",
    "combination": "combination pattern",
}

GENERAL_LIMITATION = (
    "Static analysis only: the code was not run, so behavior that is assembled at run time "
    "(dynamically constructed module names, downloaded code, data flow across files) can be missed."
)

CATEGORY_LIMITATIONS = {
    "dynamic_code_execution": "Static analysis cannot resolve dynamically constructed module names or evaluated strings.",
    "obfuscation": "Obfuscation indicators are heuristics; legitimate bundlers and generated code can trigger them.",
    "network_access": "Hosts built at run time are not visible to static analysis.",
    "combination": "Co-occurrence in one file is not proof of data flow between the parts.",
    "release_artifact": "Generated or build-time modules can legitimately differ between wheel and sdist.",
}


# ============================================================
# RESULT
# ============================================================

@dataclass
class BehavioralResult:

    key: str
    ecosystem: str
    name: str
    version: str
    status: str
    baseline_version: str | None = None
    baseline_reason: str | None = None
    findings: list = field(default_factory=list)
    diff_summary: dict = field(default_factory=dict)
    capability_summary: dict = field(default_factory=dict)
    package_signal: float = 0.0
    confidence: float = 0.0
    limitations: list = field(default_factory=list)
    analyzer_version: str = ANALYZER_VERSION
    stats: dict = field(default_factory=dict)
    duration_seconds: float = 0.0

    def to_dict(self, include_findings: bool = True) -> dict:

        data = {
            "key": self.key,
            "ecosystem": self.ecosystem,
            "name": self.name,
            "version": self.version,
            "status": self.status,
            "baseline_version": self.baseline_version,
            "baseline_reason": self.baseline_reason,
            "diff_summary": self.diff_summary,
            "capability_summary": self.capability_summary,
            "package_signal": self.package_signal,
            "confidence": self.confidence,
            "limitations": list(self.limitations),
            "analyzer_version": self.analyzer_version,
            "stats": self.stats,
            "duration_seconds": self.duration_seconds,
            "finding_ids": [finding.id for finding in self.findings],
        }

        if include_findings:
            data["findings"] = [finding.to_dict() for finding in self.findings]

        return data

    @classmethod
    def from_dict(cls, data: dict) -> "BehavioralResult":

        return cls(
            key=data["key"],
            ecosystem=data["ecosystem"],
            name=data["name"],
            version=data["version"],
            status=data["status"],
            baseline_version=data.get("baseline_version"),
            baseline_reason=data.get("baseline_reason"),
            findings=[Finding.from_dict(item) for item in data.get("findings", [])],
            diff_summary=data.get("diff_summary", {}),
            capability_summary=data.get("capability_summary", {}),
            package_signal=data.get("package_signal", 0.0),
            confidence=data.get("confidence", 0.0),
            limitations=list(data.get("limitations", [])),
            analyzer_version=data.get("analyzer_version", ANALYZER_VERSION),
            stats=data.get("stats", {}),
            duration_seconds=data.get("duration_seconds", 0.0),
        )


def unavailable_result(key, ecosystem, name, version, status, limitation, baseline_version=None, baseline_reason=None):

    return BehavioralResult(
        key=key, ecosystem=ecosystem, name=name, version=version, status=status,
        baseline_version=baseline_version, baseline_reason=baseline_reason,
        limitations=[limitation],
    )


# ============================================================
# SNAPSHOTS
# ============================================================

def snapshot_from_tarball_bytes(data: bytes, filename: str = "", limits: ArchiveLimits | None = None):
    """
    ArchiveSnapshot of a user-supplied package archive (npm .tgz,
    .tar.gz / .tar.bz2 sdist, .whl / .zip), read in memory with the
    Phase 2 safe readers. Raises ArchiveError subclasses.
    """

    limits = limits or ArchiveLimits()
    lower = filename.lower()

    if data.startswith(b"PK"):
        archive_format = "whl" if lower.endswith(".whl") else "zip"
        snapshot = SafeZipReader(limits).read(data, archive_format=archive_format, strip_root=archive_format == "zip")
    else:
        archive_format = (
            "tar.bz2" if data.startswith(b"BZh") else "tar.xz" if data.startswith(b"\xfd7zXZ\x00") else "tgz"
        )
        is_npm = not lower.endswith((".tar.gz", ".tar.bz2", ".tar.xz")) or not lower
        snapshot = SafeArchiveReader(limits).read(
            data,
            archive_format=archive_format,
            manifest="package.json" if is_npm else None,
            strip_root=True,
        )

        if not is_npm or snapshot.package_json is None:
            # An sdist: no package.json is expected.
            snapshot.anomalies = [anomaly for anomaly in snapshot.anomalies if anomaly.kind != "manifest_missing"]

    return snapshot


def artifact_name(artifact) -> str:
    return getattr(artifact.fetch, "filename", None) or ""


def side_payload(side) -> tuple:
    """
    ([view payloads], [integrities]) of the readable artifacts of a
    SourceSide.
    """

    views, integrities = [], []

    for artifact in side.artifacts:

        if artifact.snapshot is None:
            continue

        views.append(SnapshotView.from_snapshot(artifact.snapshot, artifact_name(artifact)).to_payload())
        integrities.append(getattr(artifact.fetch, "integrity", None))

    return views, integrities


# ============================================================
# WORKER (runs in the process pool; plain data in, plain data out)
# ============================================================

def wheel_rank(view) -> int:

    name = (view.artifact or "").lower()

    if not name.endswith(".whl"):
        return 9

    if name.endswith("-py3-none-any.whl"):
        return 0

    if name.endswith("-none-any.whl"):
        return 1

    return 2


def python_view(views: list):
    """
    The analyzed Python view: the preferred wheel (what pip installs)
    plus the sdist's build files (setup.py, setup.cfg, pyproject.toml),
    or the sdist alone.
    """

    if not views:
        return None

    ordered = sorted(views, key=wheel_rank)
    primary = ordered[0]
    files = {path: {**entry, "artifact": primary.artifact} for path, entry in primary.files.items()}
    text = dict(primary.text)
    sdist = next((view for view in views if not package_diff.is_wheel(view)), None)

    if sdist is not None and sdist is not primary:
        for path in ("setup.py", "setup.cfg", "pyproject.toml"):
            if path in sdist.files and path not in files:
                files[path] = {**sdist.files[path], "artifact": sdist.artifact}

                if path in sdist.text:
                    text[path] = sdist.text[path]

    return SnapshotView(
        files=files,
        text=text,
        anomalies=[anomaly for view in views for anomaly in view.anomalies],
        package_json=None,
        artifact=primary.artifact,
        archive_format=primary.archive_format,
        total_size=primary.total_size,
    )


def package_words(view, ecosystem) -> tuple:
    """
    (description, keywords) from package.json or wheel/sdist metadata.
    """

    if ecosystem == "npm":
        manifest = view.package_json or {}
        description = manifest.get("description") if isinstance(manifest.get("description"), str) else None
        keywords = manifest.get("keywords") if isinstance(manifest.get("keywords"), list) else []
        return description, keywords

    for path in sorted(view.files):
        if path.endswith(".dist-info/METADATA") or path.endswith("PKG-INFO"):
            text = view.text.get(path, "")
            summary = next((line[8:].strip() for line in text.splitlines() if line.startswith("Summary:")), None)
            keywords = next((line[9:].strip() for line in text.splitlines() if line.startswith("Keywords:")), "")
            return summary, [item.strip() for item in keywords.replace(",", " ").split() if item.strip()]

    return None, []


def setup_py_changed(installed_views, baseline_views) -> bool:

    def digest(views):
        for view in views:
            if not package_diff.is_wheel(view) and "setup.py" in view.files:
                return view.files["setup.py"].get("sha256")
        return None

    new, old = digest(installed_views), digest(baseline_views)

    return new is not None and old is not None and new != old


def line_range(items) -> str:

    lines = sorted(item["hit"].line for item in items if item["hit"].line)

    if not lines:
        return ""

    return f" line {lines[0]}" if lines[0] == lines[-1] else f" lines {lines[0]}-{lines[-1]}"


def recommendations_for(group, status, payload) -> list:

    name, version = payload["name"], payload["version"]
    baseline = payload.get("baseline_version")
    category = group[0]["hit"].category
    files = sorted({item["hit"].file for item in group})
    where = f"{files[0]}{line_range([item for item in group if item['hit'].file == files[0]])}"
    ecosystem = payload["ecosystem"]
    severe = SEVERITY_ORDER.index(max((item["severity"] for item in group), key=SEVERITY_ORDER.index)) >= SEVERITY_ORDER.index("high")
    recommendations = []

    if status == "introduced":
        recommendations.append(f"Review {where} (see the evidence) before trusting {name}@{version}.")
        recommendations.append(f"Pin {name} to {baseline} until this change is reviewed.")
        recommendations.append(
            f"Compare the {version} release with the upstream repository tag; code that is not in the repository is a strong warning sign."
        )
    elif status == "no_baseline":
        recommendations.append(f"Review {where} (see the evidence) before trusting {name}@{version}.")
        recommendations.append(
            "There is no earlier version to compare with; check the package's repository, maintainers and publish history before relying on it."
        )
    else:
        recommendations.append(
            f"This behavior was already present in {baseline}; review it only if the package's stated purpose does not explain it."
        )

    if category in ("install_script", "combination") and ecosystem == "npm" and status != "pre_existing":
        recommendations.append(f"Install with --ignore-scripts until {name} is reviewed.")

    if category in ("install_script", "import_time_execution", "release_artifact") and ecosystem == "pypi" and status != "pre_existing":
        recommendations.append(
            "Prefer a reviewed wheel (pip install --only-binary :all:) and inspect setup.py, pyproject.toml and any .pth files before installing."
        )

    if severe and status in ("introduced", "no_baseline") and category in ("env_access", "credential_access", "combination"):
        recommendations.append(
            "If this version already ran in CI or on a developer machine, rotate the tokens and credentials that were available to it."
        )

    return recommendations


def title_for(category, status, api, payload) -> str:

    phrase = CATEGORY_PHRASES.get(category, category.replace("_", " "))
    version, baseline = payload["version"], payload.get("baseline_version")
    label = f": {api}" if api else ""

    if status == "introduced":
        if category == "dependency_change":
            return f"New dependency added in {version}{label}"
        return f"New {phrase} introduced in {version}{label}"

    capitalized = phrase[:1].upper() + phrase[1:]

    if status == "no_baseline":
        return f"{capitalized} present in {version} (no baseline version to compare){label}"

    if status == "pre_existing_moved":
        return f"{capitalized} already present in {baseline} (moved to another file){label}"

    return f"{capitalized} already present in {baseline}{label}"


def evidence_for(item) -> Evidence:

    hit = item["hit"]
    rule = RULES_BY_ID[hit.rule_id]
    data = {key: value for key, value in hit.data.items() if key not in ("severity",)}

    return Evidence(
        kind={"ast": "code", "regex": "code", "metric": "metric", "manifest": "manifest",
              "archive": "archive", "combination": "combination"}.get(hit.source, "code"),
        description=f"{rule.description} [{hit.api}]",
        file=hit.file,
        line=hit.line if isinstance(hit.line, int) and hit.line >= 0 else None,
        column=hit.column if isinstance(hit.column, int) and hit.column >= 0 else None,
        snippet=hit.snippet,
        data={
            "rule_id": hit.rule_id,
            "api": hit.api,
            "source": hit.source,
            "introduced_status": item["status"],
            "moved_from": item["moved_from"],
            "modifiers": item["modifiers"],
            "signal_strength": item["signal"],
            "confidence": item["confidence"],
            **data,
        },
    )


def build_findings(scored: list, payload: dict) -> tuple:
    """
    ([Finding], truncated). Active behavior (introduced / no baseline)
    is grouped per rule and file; pre-existing behavior per rule.
    """

    groups = {}

    for item in scored:

        hit = item["hit"]
        status = item["status"]

        if status in ("introduced", "no_baseline"):
            key = (hit.rule_id, status, hit.file)
        else:
            key = (hit.rule_id, "pre_existing" if status == "pre_existing" else status, None)

        groups.setdefault(key, []).append(item)

    findings = []

    for (rule_id, status, _), items in groups.items():

        rule = RULES_BY_ID[rule_id]
        items.sort(key=lambda item: (-SEVERITY_ORDER.index(item["severity"]), -item["signal"], item["hit"].file,
                                     item["hit"].line or 0))
        top = items[0]
        files = sorted({item["hit"].file for item in items})
        apis = sorted({item["hit"].api for item in items})
        api_label = apis[0] if len(apis) == 1 else f"{apis[0]} and {len(apis) - 1} more"

        limitations = [GENERAL_LIMITATION] + list(rule.limitations)

        if rule.category in CATEGORY_LIMITATIONS:
            limitations.append(CATEGORY_LIMITATIONS[rule.category])

        if any(item["hit"].source == "regex" for item in items):
            limitations.append("regex fallback: part of this evidence comes from pattern matching on a file that did not parse; confidence is reduced.")

        status_text = {
            "introduced": f"It is not present in the baseline version {payload.get('baseline_version')}.",
            "pre_existing": f"The same behavior exists in the baseline version {payload.get('baseline_version')}.",
            "pre_existing_moved": f"The same behavior exists in the baseline version {payload.get('baseline_version')} in a file that was moved or renamed.",
            "no_baseline": f"No baseline version was available to compare with ({payload.get('baseline_reason') or 'no baseline'}), so it cannot be said whether this is new.",
        }[status]

        description = (
            f"{rule.description} Observed {len(items)} time(s) in {len(files)} file(s). {status_text} "
            "This is a static indicator for review, not a verdict that the package is malicious."
        )

        finding = Finding(
            engine=Engine.BEHAVIORAL,
            package=payload["name"],
            version=payload["version"],
            category=rule.category,
            title=title_for(rule.category, status, api_label, payload)[:300],
            description=description,
            severity=top["severity"],
            signal_strength=top["signal"],
            confidence=top["confidence"],
            status=SignalStatus.OBSERVED,
            evidence=[evidence_for(item) for item in items[:MAX_EVIDENCE]],
            baseline_version=payload.get("baseline_version") if status != "no_baseline" else None,
            introduced=STATUS_INTRODUCED[status],
            recommendations=recommendations_for(items, status, payload),
            limitations=limitations,
            ecosystem=payload["ecosystem"],
        )

        findings.append((finding, status, rule_id))

    rank = {"introduced": 0, "no_baseline": 1, "pre_existing_moved": 2, "pre_existing": 3}
    findings.sort(key=lambda entry: (
        rank[entry[1]], -SEVERITY_ORDER.index(entry[0].severity.value), -entry[0].signal_strength, entry[2],
        entry[0].primary_location,
    ))

    # The finding id covers category + first evidence location, so two
    # rules firing on the same line share an id. Merge them: the
    # stronger finding keeps its title and gains the other's evidence.
    unique, by_id = [], {}

    for finding, _, _ in findings:

        kept = by_id.get(finding.id)

        if kept is None:
            by_id[finding.id] = finding
            unique.append(finding)
            continue

        kept.evidence.extend(finding.evidence[: max(MAX_MERGED_EVIDENCE - len(kept.evidence), 0)])
        kept.description += f" Related on the same line: {finding.title}."

        for recommendation in finding.recommendations:
            if recommendation not in kept.recommendations:
                kept.recommendations.append(recommendation)

    return unique[:MAX_FINDINGS], len(unique) > MAX_FINDINGS


def package_signal(findings: list) -> float:
    """
    Noisy-OR over signal x confidence of introduced or no-baseline
    findings, using the strongest finding per category (plus every
    combination pattern), so many weak hits of one kind do not add up
    to certainty.
    """

    strongest = {}
    combos = []

    for finding in findings:

        if finding.introduced is False:
            continue

        value = finding.signal_strength * finding.confidence

        if finding.category == "combination":
            combos.append(value)
        else:
            strongest[finding.category] = max(strongest.get(finding.category, 0.0), value)

    remaining = 1.0

    for value in list(strongest.values()) + combos:
        remaining *= 1.0 - value

    return round(1.0 - remaining, 4)


def engine_confidence(stats: dict, has_baseline: bool, truncated: bool) -> float:

    confidence = 0.9
    confidence *= 1.0 - 0.5 * min(stats.get("parse_error_ratio", 0.0), 1.0)

    if stats.get("files_fallback"):
        confidence *= 0.85

    if not has_baseline:
        confidence *= 0.7

    if stats.get("files_skipped"):
        confidence *= 0.9

    if truncated:
        confidence *= 0.95

    return round(max(confidence, 0.1), 4)


def analyze_payload(payload: dict) -> dict:
    """
    Analyze one package. Top-level and picklable: runs in the process
    pool. Returns BehavioralResult.to_dict().
    """

    started = time.perf_counter()
    ecosystem = payload["ecosystem"]

    installed_views = [SnapshotView.from_snapshot(item) for item in payload["installed"]]
    baseline_views = [SnapshotView.from_snapshot(item) for item in payload["baseline"]]

    if ecosystem == "pypi":
        installed_view, baseline_view = python_view(installed_views), python_view(baseline_views)
    else:
        installed_view = installed_views[0]
        baseline_view = baseline_views[0] if baseline_views else None

    installed_profile = capability_extractor.extract(installed_view, ecosystem)
    baseline_profile = capability_extractor.extract(baseline_view, ecosystem) if baseline_view is not None else None

    diff = package_diff.diff(
        installed_profile,
        baseline_profile,
        installed_view,
        baseline_view,
        baseline_version=payload.get("baseline_version"),
        reason=payload.get("baseline_reason"),
    )

    active_default = {"status": "introduced" if baseline_profile is not None else "no_baseline", "moved_from": None}
    hits = installed_profile.hits + diff.manifest_hits
    statuses = diff.statuses + [dict(active_default) for _ in diff.manifest_hits]

    if ecosystem == "pypi":
        release_hits = package_diff.release_checks(
            installed_views, baseline_views, setup_py_changed(installed_views, baseline_views)
        )
        baseline_release = {hit.rule_id for hit in package_diff.release_checks(baseline_views, [], False)}

        for hit in release_hits:
            hits.append(hit)
            statuses.append(
                {"status": "pre_existing", "moved_from": None}
                if hit.rule_id in baseline_release and baseline_profile is not None
                else dict(active_default)
            )

    description, keywords = package_words(installed_view, ecosystem)
    metadata = payload.get("metadata") or {}

    context = context_filter.Context(
        ecosystem,
        payload["name"],
        metadata.get("description", description),
        metadata.get("keywords", keywords),
        entry_points=installed_profile.entry_points,
        install_targets=installed_profile.install_targets,
        baseline_native_binaries=sum(
            1 for hit in (baseline_profile.hits if baseline_profile else []) if hit.rule_id == "native.binary_file"
        ),
    )

    scored = context_filter.score(hits, statuses, context, installed_profile.file_metrics)
    findings, truncated = build_findings(scored, payload)

    summary = {}

    for item in scored:
        bucket = summary.setdefault(item["hit"].category, {"introduced": 0, "pre_existing": 0, "no_baseline": 0, "total": 0})
        key = "pre_existing" if item["status"].startswith("pre_existing") else item["status"]
        bucket[key] += 1
        bucket["total"] += 1

    limitations = list(installed_profile.limitations)

    if baseline_profile is None:
        limitations.append(
            f"No baseline version ({payload.get('baseline_reason') or 'unavailable'}): every capability is reported "
            "without saying whether it is new."
        )

    if truncated:
        limitations.append(f"findings_truncated: only the {MAX_FINDINGS} most significant findings are listed")

    stats = dict(installed_profile.stats)
    stats["hits"] = len(hits)
    stats["baseline_files_parsed"] = baseline_profile.stats.get("files_parsed") if baseline_profile else None

    has_baseline = baseline_profile is not None

    return BehavioralResult(
        key=payload["key"],
        ecosystem=ecosystem,
        name=payload["name"],
        version=payload["version"],
        status="analyzed" if has_baseline else "baseline_unavailable",
        baseline_version=payload.get("baseline_version") if has_baseline else None,
        baseline_reason=payload.get("baseline_reason"),
        findings=findings,
        diff_summary=diff.summary(),
        capability_summary=dict(sorted(summary.items())),
        package_signal=package_signal(findings),
        confidence=engine_confidence(stats, has_baseline, truncated),
        limitations=limitations,
        stats=stats,
        duration_seconds=round(time.perf_counter() - started, 3),
    ).to_dict()


# ============================================================
# ENGINE
# ============================================================

class BehavioralEngine:

    def __init__(
        self,
        cache=None,
        timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
        max_workers: int | None = None,
        isolation: str = "process",
        worker=analyze_payload,
    ):
        """
        cache: an AcquisitionCache (analysis table) or None.
        isolation: "process" (ProcessPoolExecutor with per-package
        timeouts) or "inline" (same process, no timeout; tests/CLI).
        worker: the top-level function run per package.
        """

        if isolation not in ("process", "inline"):
            raise ValueError("isolation must be 'process' or 'inline'.")

        self.cache = cache
        self.timeout_seconds = timeout_seconds
        self.max_workers = max_workers or min(MAX_WORKERS, os.cpu_count() or 2)
        self.isolation = isolation
        self.worker = worker
        self.stats = {"cache_hits": 0, "cache_misses": 0, "timed_out": 0, "errors": 0, "worker_restarts": 0}

    def close(self):
        """
        Close the analysis cache (if any).
        """

        if self.cache is not None:
            self.cache.close()

    # --------------------------------------------------------
    # PAYLOADS AND CACHE
    # --------------------------------------------------------

    def prepare(self, pair, metadata=None):
        """
        (payload, cache_key) or a finished BehavioralResult when there
        is nothing to analyze.
        """

        selection = pair.selection
        baseline_version = selection.baseline_version if selection else None
        baseline_reason = selection.reason if selection else None

        installed, installed_integrity = side_payload(pair.installed)

        if not installed:
            return unavailable_result(
                pair.key, pair.ecosystem, pair.name, pair.version, "source_unavailable",
                f"source_unavailable: installed sources could not be read ({pair.installed.status})",
                baseline_version, baseline_reason,
            )

        baseline, baseline_integrity = side_payload(pair.baseline) if baseline_version else ([], [])

        if baseline_version and not baseline:
            baseline_reason = f"{baseline_reason}; baseline sources unavailable ({pair.baseline.status})"

        payload = {
            "key": pair.key,
            "ecosystem": pair.ecosystem,
            "name": pair.name,
            "version": pair.version,
            "baseline_version": baseline_version if baseline else None,
            "baseline_reason": baseline_reason,
            "installed": installed,
            "baseline": baseline,
            "metadata": metadata or {},
        }

        cache_key = None

        if all(installed_integrity) and all(baseline_integrity):
            material = "+".join(sorted(installed_integrity)) + "|" + "+".join(sorted(baseline_integrity) or ["none"])
            cache_key = self.cache_key(material)

        return payload, cache_key

    @staticmethod
    def cache_key(material: str) -> str:
        return f"{ANALYZER}@{ANALYZER_VERSION}:{material}"

    def cached(self, cache_key):

        if self.cache is None or cache_key is None:
            return None

        try:
            body = self.cache.get_analysis(cache_key)
        except Exception as exc:
            logger.warning("Behavioral cache read failed: %s", type(exc).__name__)
            return None

        if body is None or body.get("analyzer_version") != ANALYZER_VERSION:
            self.stats["cache_misses"] += 1
            return None

        self.stats["cache_hits"] += 1

        return BehavioralResult.from_dict(body)

    def store(self, cache_key, result: BehavioralResult):

        if self.cache is None or cache_key is None or result.status not in ("analyzed", "baseline_unavailable"):
            return

        try:
            self.cache.put_analysis(cache_key, ANALYZER, ANALYZER_VERSION, result.to_dict())
        except Exception as exc:
            logger.warning("Behavioral cache write failed: %s", type(exc).__name__)

    # --------------------------------------------------------
    # ANALYSIS
    # --------------------------------------------------------

    def analyze(self, source_pair, metadata=None) -> BehavioralResult:
        return self.analyze_many([source_pair], {source_pair.key: metadata} if metadata else None)[source_pair.key]

    def analyze_snapshots(
        self,
        ecosystem: str,
        name: str,
        version: str,
        installed_snapshots: list,
        baseline_snapshots: list = (),
        baseline_version: str | None = None,
        baseline_reason: str | None = None,
        metadata: dict | None = None,
    ) -> BehavioralResult:
        """
        Analyze explicit snapshots: [(ArchiveSnapshot, filename)] per
        side (Phase 9 historical evaluation, offline tarballs).
        """

        key = f"{ecosystem}::{name}@{version}"
        payload = {
            "key": key,
            "ecosystem": ecosystem,
            "name": name,
            "version": version,
            "baseline_version": baseline_version if baseline_snapshots else None,
            "baseline_reason": baseline_reason or ("user_specified" if baseline_snapshots else "no_baseline"),
            "installed": [SnapshotView.from_snapshot(snapshot, filename).to_payload() for snapshot, filename in installed_snapshots],
            "baseline": [SnapshotView.from_snapshot(snapshot, filename).to_payload() for snapshot, filename in baseline_snapshots],
            "metadata": metadata or {},
        }

        return self.run([(key, payload, None)])[key]

    def analyze_many(self, pairs, metadata=None, budget_seconds=None, cancel_event=None) -> dict:
        """
        {pair.key: BehavioralResult}. Never raises for one package.
        """

        metadata = metadata or {}
        results = {}
        work = []

        for pair in pairs:

            prepared = self.prepare(pair, metadata.get(pair.key))

            if isinstance(prepared, BehavioralResult):
                results[pair.key] = prepared
                continue

            payload, cache_key = prepared
            hit = self.cached(cache_key)

            if hit is not None:
                results[pair.key] = hit
                continue

            work.append((pair.key, payload, cache_key))

        results.update(self.run(work, budget_seconds=budget_seconds, cancel_event=cancel_event))

        return results

    def failed(self, payload, status, limitation) -> BehavioralResult:

        return unavailable_result(
            payload["key"], payload["ecosystem"], payload["name"], payload["version"], status, limitation,
            payload.get("baseline_version"), payload.get("baseline_reason"),
        )

    def run(self, work, budget_seconds=None, cancel_event=None) -> dict:

        if not work:
            return {}

        if self.isolation == "inline":
            return self.run_inline(work)

        return self.run_pool(work, budget_seconds, cancel_event)

    def finish(self, results, key, payload, cache_key, body):

        result = BehavioralResult.from_dict(body)
        self.store(cache_key, result)
        results[key] = result

    def run_inline(self, work) -> dict:

        results = {}

        for key, payload, cache_key in work:
            try:
                self.finish(results, key, payload, cache_key, self.worker(payload))
            except Exception as exc:
                logger.error("Behavioral analysis failed: %s", type(exc).__name__)
                self.stats["errors"] += 1
                results[key] = self.failed(payload, "error", f"error: analysis failed ({type(exc).__name__})")

        return results

    def new_pool(self):
        return ProcessPoolExecutor(max_workers=self.max_workers, mp_context=multiprocessing.get_context("spawn"))

    @staticmethod
    def terminate(executor):
        """
        Stop a pool whose worker is stuck. ProcessPoolExecutor cannot
        cancel a running task, so its processes are killed (private
        _processes attribute; stable since Python 3.2).
        """

        for process in list(getattr(executor, "_processes", {}).values()):
            try:
                process.kill()
            except Exception:
                pass

        executor.shutdown(wait=False, cancel_futures=True)

    def run_pool(self, work, budget_seconds, cancel_event) -> dict:

        results = {}
        pending = deque((key, payload, cache_key, 0) for key, payload, cache_key in work)
        running = {}
        executor = None
        deadline = time.monotonic() + budget_seconds if budget_seconds else None

        try:
            while pending or running:

                if cancel_event is not None and cancel_event.is_set():
                    break

                if deadline is not None and time.monotonic() > deadline:
                    break

                if executor is None:
                    executor = self.new_pool()

                # At most max_workers tasks in flight, so each one starts
                # running when submitted and its timeout is accurate.
                while pending and len(running) < self.max_workers:
                    key, payload, cache_key, attempts = pending.popleft()
                    future = executor.submit(self.worker, payload)
                    running[future] = (key, payload, cache_key, attempts, time.monotonic())

                done, _ = wait(list(running), timeout=0.2, return_when=FIRST_COMPLETED)
                broken = False

                for future in done:

                    key, payload, cache_key, attempts, _ = running.pop(future)

                    try:
                        self.finish(results, key, payload, cache_key, future.result())
                    except BrokenProcessPool:
                        broken = True

                        if attempts == 0:
                            pending.append((key, payload, cache_key, 1))
                        else:
                            self.stats["errors"] += 1
                            results[key] = self.failed(payload, "error", "error: the analysis worker crashed")
                    except Exception as exc:
                        logger.error("Behavioral analysis failed: %s", type(exc).__name__)
                        self.stats["errors"] += 1
                        results[key] = self.failed(payload, "error", f"error: analysis failed ({type(exc).__name__})")

                now = time.monotonic()
                expired = [future for future, entry in running.items() if now - entry[4] > self.timeout_seconds]

                if expired or broken:

                    for future in expired:
                        key, payload, _, _, _ = running.pop(future)
                        self.stats["timed_out"] += 1
                        results[key] = self.failed(
                            payload, "timeout",
                            f"timeout: analysis exceeded {self.timeout_seconds:g} s and was stopped",
                        )
                        logger.warning("Behavioral analysis timed out after %.0fs", self.timeout_seconds)

                    # Packages that were running alongside go back in the
                    # queue (they were not at fault).
                    for future, (key, payload, cache_key, attempts, _) in running.items():
                        pending.appendleft((key, payload, cache_key, attempts))

                    running.clear()
                    self.terminate(executor)
                    self.stats["worker_restarts"] += 1
                    executor = None

        finally:
            if executor is not None:
                if running:
                    self.terminate(executor)
                else:
                    executor.shutdown(wait=True)

        reason = "cancelled" if cancel_event is not None and cancel_event.is_set() else "budget_exceeded"

        for _, (key, payload, _, _, _) in list(running.items()):
            results.setdefault(key, self.failed(payload, "timeout", f"timeout: {reason}"))

        for key, payload, _, _ in pending:
            results.setdefault(key, self.failed(payload, "timeout", f"timeout: {reason}"))

        return results


def engine_available() -> bool:
    """
    True if the JavaScript parser loads (health check).
    """

    from ml_engines.behavioral.js_parser import parser_available

    return parser_available()
