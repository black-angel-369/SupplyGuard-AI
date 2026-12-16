"""
Maintainer and publishing signals S1-S13.

Every signal is a pure function of a HistoryView (plus the thresholds
and the results computed before it) and returns a SignalResult:

    status      observed | not_observed | unavailable | uncertain
    strength    0-1 (0 unless observed)
    evidence    Evidence items a reviewer can check against the
                registry (field names, versions, dates, usernames)
    explanation plain-language reason, including why a signal could not
                be computed

"unavailable" and "uncertain" are never treated as safe: the scorer
counts them as missing coverage (lower confidence), not as zero risk.

Per-ecosystem applicability (APPLICABILITY) is explicit. PyPI does not
expose the uploader of a release or maintainer history, so S1 becomes
"trusted_publisher_identity_changed" (PEP 740 attestations) and S2/S3
use self-declared author/maintainer names (weak, capped at 0.3).

S12 is a post-disclosure signal (removal, deprecation, yank). It is
reported but never scored, and is unavailable in as_of mode.
"""

import math
import re
import statistics
from collections import Counter
from dataclasses import dataclass, field

from packaging.version import InvalidVersion, Version

from ml_engines.common.finding import Evidence
from ml_engines.maintainer.history_view import HistoryView, clean, utc
from ml_engines.package_acquisition.models import iso
from ml_engines.package_acquisition.version_selector import parse_semver


OBSERVED = "observed"
NOT_OBSERVED = "not_observed"
UNAVAILABLE = "unavailable"
UNCERTAIN = "uncertain"

NOT_EXPOSED_BY_PYPI = "not exposed by PyPI public APIs"

SIGNAL_NAMES = {
    "npm": {
        "S1": "new_publisher_on_installed",
        "S2": "maintainer_set_changed",
        "S3": "sole_maintainer_new",
        "S4": "dormancy_then_release",
        "S5": "release_burst",
        "S6": "version_jump_anomaly",
        "S7": "repository_changed",
        "S8": "install_script_added",
        "S9": "provenance_lost",
        "S10": "young_package",
        "S11": "low_adoption_context",
        "S12": "deprecated_or_unpublished",
        "S13": "dependency_added_on_patch",
    },
    "pypi": {
        "S1": "trusted_publisher_identity_changed",
        "S2": "self_declared_maintainers_changed",
        "S3": "sole_declared_maintainer_new",
        "S4": "dormancy_then_release",
        "S5": "release_burst",
        "S6": "version_jump_anomaly",
        "S7": "repository_changed",
        "S8": "install_hook_added",
        "S9": "provenance_lost",
        "S10": "young_package",
        "S11": "low_adoption_context",
        "S12": "yanked_or_missing",
        "S13": "dependency_added_on_patch",
    },
}

SIGNAL_IDS = tuple(SIGNAL_NAMES["npm"])

# How each signal is computed per ecosystem (the applicability matrix).
APPLICABILITY = {
    "npm": {
        "S1": "versions[v]._npmUser.name of the installed vs all earlier versions",
        "S2": "versions[v].maintainers of the previous vs installed version (per-version snapshots)",
        "S3": "derived from S1/S2: one maintainer, not in the previous set",
        "S4": "time[v] gap between the previous and installed release",
        "S5": "time[v] of releases around the installed one vs the package's own cadence",
        "S6": "SemVer precedence of the previous vs installed version",
        "S7": "versions[v].repository (normalized) of the previous vs installed version",
        "S8": "versions[v].scripts preinstall/install/postinstall",
        "S9": "versions[v].dist.attestations of the last 3 earlier vs installed version",
        "S10": "time.created vs the installed publish time",
        "S11": "api.npmjs.org weekly downloads (present day)",
        "S12": "versions[v].deprecated, time vs versions (unpublished), tombstone (post-disclosure)",
        "S13": "versions[v].dependencies of the previous vs installed version",
    },
    "pypi": {
        "S1": "PEP 740 attestation publisher (kind, repository, workflow) of the previous vs installed version; "
              f"without attestations: {NOT_EXPOSED_BY_PYPI} (the uploader of a release is not published)",
        "S2": "self-declared author/maintainer names per version (weak; the account owners are "
              f"{NOT_EXPOSED_BY_PYPI})",
        "S3": "derived from S2 (weak, capped at 0.3)",
        "S4": "upload-time gap between the previous and installed release",
        "S5": "upload times around the installed release vs the project's own cadence",
        "S6": "PEP 440 comparison (epochs, pre/post/dev releases)",
        "S7": "project_urls / home_page of the previous vs installed version",
        "S8": "installed release is sdist-only while the previous one shipped wheels (build code runs at install)",
        "S9": "PEP 740 provenance of the last 3 earlier vs installed release",
        "S10": "earliest upload of the project vs the installed upload time",
        "S11": "pypistats last_week downloads (present day)",
        "S12": "all files yanked (maintainer-yanked) or release missing (post-disclosure)",
        "S13": "requires_dist of the previous vs installed version",
    },
}

DEFAULT_THRESHOLDS = {
    "dormancy_days": 365,
    "burst_count": 4,
    "burst_window_hours": 24,
    "burst_robust_z": 3.5,
    "burst_min_history_intervals": 4,
    "young_days": 30,
    "low_downloads": 1000,
    "provenance_lookback": 3,
    "weak_signal_cap": 0.3,
}

MAX_LISTED = 20


@dataclass
class SignalResult:

    id: str
    name: str
    status: str
    strength: float = 0.0
    evidence: list = field(default_factory=list)
    explanation: str = ""
    post_disclosure: bool = False
    weak: bool = False
    label: str | None = None

    def to_dict(self) -> dict:

        return {
            "id": self.id,
            "name": self.name,
            "status": self.status,
            "strength": round(self.strength, 4),
            "evidence": [item.to_dict() for item in self.evidence],
            "explanation": self.explanation,
            "post_disclosure": self.post_disclosure,
            "weak": self.weak,
            "label": self.label,
        }


# ============================================================
# HELPERS
# ============================================================

class Builder:
    """
    Creates SignalResults with the right id/name for the ecosystem.
    """

    def __init__(self, view: HistoryView, signal_id: str):

        self.view = view
        self.id = signal_id
        self.name = SIGNAL_NAMES[view.ecosystem][signal_id]

    def result(self, status, explanation, strength=0.0, evidence=(), **extra):

        return SignalResult(
            id=self.id,
            name=self.name,
            status=status,
            strength=min(max(strength, 0.0), 1.0) if status == OBSERVED else 0.0,
            evidence=list(evidence),
            explanation=explanation,
            **extra,
        )

    def unavailable(self, explanation, **extra):
        return self.result(UNAVAILABLE, explanation, **extra)

    def uncertain(self, explanation, **extra):
        return self.result(UNCERTAIN, explanation, **extra)


def evidence(description: str, **data) -> Evidence:
    return Evidence(kind="registry_metadata", description=clean(description, 300), data=data)


def when(value) -> str | None:
    return iso(utc(value)) if value is not None else None


def first_release(view, builder):
    """
    The shared "nothing to compare with" result, or None.
    """

    if view.installed is None:
        return builder.unavailable("The installed version is not in the registry history.")

    if view.previous is None:
        return builder.unavailable(
            f"No earlier version to compare with ({view.baseline_reason or 'first release'})."
        )

    return None


def names(values) -> list:
    return sorted({clean(value, 100) for value in values or () if isinstance(value, str) and value})


def declared_names(record) -> set:
    """
    Lower-case self-declared names of a PyPI version (weak identity).
    """

    found = set()

    for value in (record.self_declared or {}).values():
        for item in value if isinstance(value, list) else [value]:
            if isinstance(item, str) and item.strip():
                found.add(re.sub(r"\s+", " ", item.strip().lower()))

    return found


# ============================================================
# S1 PUBLISHER
# ============================================================

def s1_new_publisher(view: HistoryView, thresholds, results) -> SignalResult:

    builder = Builder(view, "S1")

    if view.ecosystem == "pypi":
        return s1_trusted_publisher(view, builder)

    installed = view.installed

    if installed is None:
        return builder.unavailable("The installed version is not in the registry history.")

    if not installed.publisher:
        return builder.unavailable("The installed version has no publisher (_npmUser) in the packument.")

    if installed.published_at is None:
        return builder.uncertain("The installed version has no publish time, so earlier publishers cannot be determined.")

    if not view.earlier:
        return builder.unavailable("No earlier version (first release): there is no publisher history to compare.")

    publishers = Counter(record.publisher for record in view.earlier if record.publisher)

    if not publishers:
        return builder.unavailable("No earlier version records a publisher (_npmUser), so a new publisher cannot be detected.")

    publisher = clean(installed.publisher, 100)
    previous_publishers = {clean(name, 100): count for name, count in sorted(publishers.items())}

    if installed.publisher in publishers:
        return builder.result(
            NOT_OBSERVED,
            f"{publisher} published {publishers[installed.publisher]} earlier version(s) of this package.",
        )

    already_maintainer = view.previous is not None and installed.publisher in (view.previous.maintainers or [])
    strength = 0.7 if already_maintainer else 1.0

    return builder.result(
        OBSERVED,
        f"{publisher} published this version and never published an earlier version of the package"
        + (" (they were already listed as a maintainer of the previous version)." if already_maintainer else "."),
        strength,
        [evidence(
            f"versions['{clean(installed.version, 60)}']._npmUser.name is {publisher}; "
            f"earlier versions were published by {', '.join(previous_publishers)}.",
            publisher=publisher,
            first_seen=when(installed.published_at),
            first_seen_version=clean(installed.version, 60),
            previous_publishers=dict(list(previous_publishers.items())[:MAX_LISTED]),
            earlier_versions=len(view.earlier),
            already_listed_maintainer=already_maintainer,
        )],
    )


def publisher_identities(record) -> set:

    identities = set()

    for publisher in record.provenance_publishers or []:
        if not isinstance(publisher, dict):
            continue

        identities.add((
            clean(publisher.get("kind"), 60) or "",
            (clean(publisher.get("repository"), 200) or "").lower(),
            clean(publisher.get("workflow") or publisher.get("workflow_filepath"), 200) or "",
        ))

    return identities


def s1_trusted_publisher(view: HistoryView, builder: Builder) -> SignalResult:

    missing = first_release(view, builder)

    if missing is not None:
        return missing

    installed, previous = publisher_identities(view.installed), publisher_identities(view.previous)

    if not installed or not previous:
        return builder.unavailable(
            "The uploader of a PyPI release is "
            f"{NOT_EXPOSED_BY_PYPI}; a publisher change can only be seen from PEP 740 attestations, "
            "which are not available for both the previous and the installed version."
        )

    if installed & previous:
        return builder.result(NOT_OBSERVED, "The Trusted Publisher identity is the same as for the previous version.")

    def describe(identity):
        return {"kind": identity[0], "repository": identity[1], "workflow": identity[2]}

    return builder.result(
        OBSERVED,
        "The Trusted Publisher identity (kind, repository, workflow) in the PEP 740 attestations changed "
        "between the previous and the installed version.",
        1.0,
        [evidence(
            f"Attestation publisher of {clean(view.previous.version, 60)} vs {clean(view.installed.version, 60)}.",
            previous_version=clean(view.previous.version, 60),
            previous_identities=[describe(item) for item in sorted(previous)],
            installed_identities=[describe(item) for item in sorted(installed)],
        )],
    )


# ============================================================
# S2 / S3 MAINTAINERS
# ============================================================

SNAPSHOT_NOTE = (
    "npm per-version maintainer lists are snapshots taken at publish time; they may not reflect the exact "
    "time of an ownership transfer."
)


def s2_maintainer_set_changed(view: HistoryView, thresholds, results) -> SignalResult:

    builder = Builder(view, "S2")
    missing = first_release(view, builder)

    if missing is not None:
        return missing

    if view.ecosystem == "pypi":
        before, after = declared_names(view.previous), declared_names(view.installed)

        if not before and not after:
            return builder.unavailable(
                "Self-declared author/maintainer metadata is not available for both versions; PyPI account "
                f"ownership history is {NOT_EXPOSED_BY_PYPI}.",
                weak=True,
            )

        if not before or not after:
            return builder.uncertain("Self-declared author/maintainer metadata is missing for one of the versions.", weak=True)

        if before == after:
            return builder.result(NOT_OBSERVED, "The self-declared author/maintainer names did not change.", weak=True)

        return builder.result(
            OBSERVED,
            "The self-declared author/maintainer names changed (self-declared metadata, weak: anyone can type any name).",
            thresholds["weak_signal_cap"],
            [evidence(
                f"Self-declared names of {clean(view.previous.version, 60)} vs {clean(view.installed.version, 60)}.",
                added=names(after - before), removed=names(before - after),
                previous_version=clean(view.previous.version, 60),
            )],
            weak=True,
        )

    before, after = view.previous.maintainers or [], view.installed.maintainers or []

    if not before or not after:
        return builder.uncertain(
            "The maintainers array is missing for the previous or the installed version. " + SNAPSHOT_NOTE
        )

    added, removed = sorted(set(after) - set(before)), sorted(set(before) - set(after))

    if not added and not removed:
        return builder.result(NOT_OBSERVED, "The maintainer list is the same as in the previous version. " + SNAPSHOT_NOTE)

    if not set(before) & set(after):
        strength = 1.0
    elif removed:
        strength = 0.7
    else:
        strength = 0.5

    return builder.result(
        OBSERVED,
        f"The maintainer list changed since {clean(view.previous.version, 60)}: "
        f"{len(added)} added, {len(removed)} removed. " + SNAPSHOT_NOTE,
        strength,
        [evidence(
            f"versions['{clean(view.previous.version, 60)}'].maintainers vs "
            f"versions['{clean(view.installed.version, 60)}'].maintainers.",
            added=names(added), removed=names(removed),
            previous=names(before), installed=names(after),
            previous_version=clean(view.previous.version, 60),
        )],
    )


def s3_sole_maintainer_new(view: HistoryView, thresholds, results) -> SignalResult:

    builder = Builder(view, "S3")
    s2 = results["S2"]

    if s2.status in (UNAVAILABLE, UNCERTAIN):
        return builder.result(s2.status, f"Derived from S2, which is {s2.status}: {s2.explanation}", weak=s2.weak)

    if view.ecosystem == "pypi":
        before, after = declared_names(view.previous), declared_names(view.installed)

        if len(after) == 1 and not after & before:
            return builder.result(
                OBSERVED,
                "The installed version declares a single author/maintainer who was not declared before "
                "(self-declared metadata, weak).",
                thresholds["weak_signal_cap"],
                [evidence("Single self-declared name, new in this version.", declared=names(after))],
                weak=True,
            )

        return builder.result(NOT_OBSERVED, "No new sole self-declared maintainer.", weak=True)

    after = view.installed.maintainers or []
    before = view.previous.maintainers or []

    if len(after) == 1 and after[0] not in before:
        return builder.result(
            OBSERVED,
            f"The installed version has a single maintainer, {clean(after[0], 100)}, who was not a maintainer of "
            f"{clean(view.previous.version, 60)}. Composite of S1/S2; scored once with them.",
            1.0,
            [evidence(
                f"versions['{clean(view.installed.version, 60)}'].maintainers = [{clean(after[0], 100)}].",
                sole_maintainer=clean(after[0], 100), previous=names(before),
            )],
        )

    return builder.result(NOT_OBSERVED, "The installed version does not have a new sole maintainer.")


# ============================================================
# S4 / S5 CADENCE
# ============================================================

def s4_dormancy(view: HistoryView, thresholds, results) -> SignalResult:

    builder = Builder(view, "S4")
    missing = first_release(view, builder)

    if missing is not None:
        return missing

    before, after = utc(view.previous.published_at), utc(view.installed.published_at)

    if before is None or after is None:
        return builder.uncertain("A publish time is missing for the previous or the installed version.")

    gap = (after - before).total_seconds() / 86400
    limit = thresholds["dormancy_days"]

    if gap < limit:
        return builder.result(NOT_OBSERVED, f"{gap:.0f} days since the previous release (threshold {limit}).")

    strength = min(1.0, 0.5 + 0.5 * math.log(gap / limit) / math.log(4))

    return builder.result(
        OBSERVED,
        f"Released after {gap:.0f} days without a release (threshold {limit} days).",
        strength,
        [evidence(
            f"time['{clean(view.previous.version, 60)}'] = {when(before)}, "
            f"time['{clean(view.installed.version, 60)}'] = {when(after)}.",
            previous_version=clean(view.previous.version, 60),
            previous_published_at=when(before),
            installed_published_at=when(after),
            gap_days=round(gap, 1),
        )],
    )


def intervals_hours(times) -> list:
    return [(later - earlier).total_seconds() / 3600 for earlier, later in zip(times, times[1:])]


def s5_release_burst(view: HistoryView, thresholds, results) -> SignalResult:

    builder = Builder(view, "S5")

    if view.installed is None:
        return builder.unavailable("The installed version is not in the registry history.")

    moment = view.installed_published_at

    if moment is None:
        return builder.uncertain("The installed version has no publish time.")

    window = thresholds["burst_window_hours"]
    minimum = thresholds["burst_count"]
    times = [utc(record.published_at) for record in view.ordered]

    best = []

    for start in times:

        hours = (moment - start).total_seconds() / 3600

        if hours < 0 or hours > window:
            continue

        inside = [value for value in times if 0 <= (value - start).total_seconds() / 3600 <= window]

        if len(inside) > len(best):
            best = inside

    if len(best) < minimum:
        return builder.result(
            NOT_OBSERVED,
            f"{len(best)} release(s) within {window} hours around the installed version (threshold {minimum}).",
        )

    history = [value for value in times if value < best[0]]
    baseline = intervals_hours(history)
    span = max((best[-1] - best[0]).total_seconds() / 3600, 1 / 60)
    burst_interval = span / (len(best) - 1)
    data = {
        "releases_in_window": len(best),
        "window_hours": window,
        "window_start": when(best[0]),
        "window_end": when(best[-1]),
        "burst_interval_hours": round(burst_interval, 3),
    }

    if len(baseline) < thresholds["burst_min_history_intervals"]:
        return builder.result(
            OBSERVED,
            f"{len(best)} releases within {span:.1f} hours. The package has too little history to compare "
            "with its normal cadence, so the strength is reduced.",
            0.4,
            [evidence("Release times in the burst window.", **data, historical_intervals=len(baseline))],
        )

    median = statistics.median(baseline)
    mad = statistics.median(abs(value - median) for value in baseline)
    robust_z = (median - burst_interval) / (1.4826 * mad) if mad > 0 else (math.inf if burst_interval < median else 0.0)
    data.update(
        historical_median_interval_hours=round(median, 2),
        historical_mad_hours=round(mad, 2),
        robust_z=None if math.isinf(robust_z) else round(robust_z, 2),
    )

    if robust_z < thresholds["burst_robust_z"]:
        return builder.result(
            NOT_OBSERVED,
            f"{len(best)} releases within {span:.1f} hours, which is consistent with this package's own cadence "
            f"(median interval {median:.1f} hours).",
        )

    strength = 1.0 if math.isinf(robust_z) else min(1.0, 0.5 + 0.1 * (robust_z - thresholds["burst_robust_z"]))

    return builder.result(
        OBSERVED,
        f"{len(best)} releases within {span:.1f} hours, against a median interval of {median / 24:.1f} days for this "
        "package (robust z-score using the median and MAD of its own release intervals).",
        strength,
        [evidence("Release times in the burst window compared with the package's history.", **data)],
    )


# ============================================================
# S6 VERSION JUMP
# ============================================================

def jump_type(ecosystem: str, previous: str, installed: str) -> tuple:
    """
    (jump type, details) or (None, reason) if a version cannot be parsed.
    """

    if ecosystem == "pypi":
        try:
            old, new = Version(previous), Version(installed)
        except InvalidVersion:
            return None, "a version is not valid PEP 440"

        details = {"epoch_changed": old.epoch != new.epoch, "major_delta": new.major - old.major}

        if old.epoch != new.epoch:
            kind = "epoch"
        elif new < old:
            kind = "lower_than_previous"
        elif new.major != old.major:
            kind = "major"
        elif new.minor != old.minor:
            kind = "minor"
        elif new.micro != old.micro:
            kind = "patch"
        elif new.is_postrelease and not old.is_postrelease or (new.post or 0) != (old.post or 0):
            kind = "post"
        elif new.is_devrelease or new.is_prerelease:
            kind = "prerelease"
        else:
            kind = "other"

        return kind, details

    old, new = parse_semver(previous), parse_semver(installed)

    if old is None or new is None:
        return None, "a version is not valid SemVer"

    details = {"major_delta": new[0] - old[0]}

    if new[:3] < old[:3]:
        kind = "lower_than_previous"
    elif new[0] != old[0]:
        kind = "major"
    elif new[1] != old[1]:
        kind = "minor"
    elif new[2] != old[2]:
        kind = "patch"
    else:
        kind = "prerelease"

    return kind, details


def s6_version_jump(view: HistoryView, thresholds, results) -> SignalResult:

    builder = Builder(view, "S6")
    missing = first_release(view, builder)

    if missing is not None:
        return missing

    kind, details = jump_type(view.ecosystem, view.previous.version, view.installed.version)

    if kind is None:
        return builder.uncertain(f"The jump cannot be classified: {details}.")

    reasons = []

    if details.get("major_delta", 0) >= 2:
        reasons.append("skipped_major_versions")

    if kind == "major" and results["S4"].status == OBSERVED:
        reasons.append("major_bump_after_dormancy")

    if kind in ("patch", "post") and results["S8"].status == OBSERVED:
        reasons.append("patch_adds_install_hook")

    if kind == "epoch":
        reasons.append("epoch_changed")

    data = {
        "jump_type": kind,
        "previous_version": clean(view.previous.version, 60),
        "installed_version": clean(view.installed.version, 60),
        **details,
    }

    if not reasons:
        return builder.result(NOT_OBSERVED, f"Jump type: {kind} (no anomaly).")

    return builder.result(
        OBSERVED,
        f"Jump type: {kind}; unusual because: {', '.join(reasons)}. Only the jump type is reported, not intent.",
        0.6 if "patch_adds_install_hook" in reasons or "major_bump_after_dormancy" in reasons else 0.4,
        [evidence(f"{clean(view.previous.version, 60)} -> {clean(view.installed.version, 60)}.", **data, reasons=reasons)],
    )


# ============================================================
# S7 REPOSITORY
# ============================================================

def repository_parts(url: str) -> tuple:

    lowered = url.lower().rstrip("/")
    lowered = re.sub(r"\.git$", "", lowered)
    lowered = re.sub(r"^[a-z+]+://", "", lowered)
    host, _, path = lowered.partition("/")
    parts = [part for part in path.split("/") if part]

    return host, parts[0] if parts else "", parts[1] if len(parts) > 1 else ""


def s7_repository_changed(view: HistoryView, thresholds, results) -> SignalResult:

    builder = Builder(view, "S7")
    missing = first_release(view, builder)

    if missing is not None:
        return missing

    before, after = view.previous.repository_url, view.installed.repository_url

    if view.ecosystem == "pypi" and (view.previous.dependencies is None or view.installed.dependencies is None) and (
        before is None or after is None
    ):
        return builder.uncertain("Per-version project URLs were not fetched for both versions.")

    if not before and not after:
        return builder.unavailable("Neither version declares a repository URL.")

    if before and not after:
        return builder.result(
            OBSERVED, "The repository URL was removed in the installed version.", 0.6,
            [evidence("Repository URL present before, absent now.", previous=clean(before), installed=None,
                      previous_version=clean(view.previous.version, 60))],
        )

    if not before:
        return builder.result(NOT_OBSERVED, "A repository URL was added in the installed version.")

    old, new = repository_parts(before), repository_parts(after)

    if old == new:
        return builder.result(NOT_OBSERVED, "The repository is unchanged.")

    strength = 0.6 if old[:2] == new[:2] else 1.0

    return builder.result(
        OBSERVED,
        "The repository " + ("name" if strength < 1 else "host or owner") + " changed since the previous version.",
        strength,
        [evidence(
            "Normalized repository URL of the previous vs installed version.",
            previous=clean(before), installed=clean(after), previous_version=clean(view.previous.version, 60),
        )],
    )


# ============================================================
# S8 INSTALL SCRIPTS / HOOKS
# ============================================================

INSTALL_SCRIPTS = ("preinstall", "install", "postinstall")


def is_sdist_only(record) -> bool | None:

    kinds = {artifact.kind for artifact in record.artifacts or [] if artifact.kind != "unsupported"}

    if not kinds:
        return None

    return kinds == {"sdist"}


def s8_install_script_added(view: HistoryView, thresholds, results) -> SignalResult:

    builder = Builder(view, "S8")
    missing = first_release(view, builder)

    if missing is not None:
        return missing

    if view.ecosystem == "pypi":
        before, after = is_sdist_only(view.previous), is_sdist_only(view.installed)

        if before is None or after is None:
            return builder.uncertain("The release files of the previous or installed version are not known.")

        if after and not before:
            return builder.result(
                OBSERVED,
                "The installed release is sdist-only although the previous release shipped wheels, so installing "
                "it runs build code (setup.py or a build backend). Metadata-only signal; Phase 3 inspects the code.",
                1.0,
                [evidence(
                    "Release file kinds of the previous vs installed version.",
                    previous_files=sorted(clean(a.filename, 120) for a in view.previous.artifacts)[:MAX_LISTED],
                    installed_files=sorted(clean(a.filename, 120) for a in view.installed.artifacts)[:MAX_LISTED],
                )],
            )

        return builder.result(NOT_OBSERVED, "No new install-time hook visible in the release files.")

    before, after = view.previous.has_install_scripts, view.installed.has_install_scripts

    if before is None or after is None:
        return builder.uncertain("Lifecycle scripts are unknown for the previous or installed version.")

    if after and not before:
        scripts = {
            clean(key, 40): clean(value, 120)
            for key, value in sorted((view.installed.scripts or {}).items())
            if key in INSTALL_SCRIPTS
        }

        return builder.result(
            OBSERVED,
            f"Install-time lifecycle script(s) {', '.join(scripts)} added since {clean(view.previous.version, 60)}.",
            1.0,
            [evidence(
                f"versions['{clean(view.installed.version, 60)}'].scripts",
                scripts=scripts, previous_version=clean(view.previous.version, 60),
            )],
        )

    return builder.result(
        NOT_OBSERVED,
        "Install scripts were already present." if before else "No install-time lifecycle script.",
    )


# ============================================================
# S9 PROVENANCE
# ============================================================

def s9_provenance_lost(view: HistoryView, thresholds, results) -> SignalResult:

    builder = Builder(view, "S9")

    if view.installed is None:
        return builder.unavailable("The installed version is not in the registry history.")

    if view.installed.has_provenance is None:
        return builder.unavailable("The registry does not report provenance for the installed version.")

    ever = [record for record in view.ordered if record.has_provenance]

    if not ever and not view.installed.has_provenance:
        return builder.unavailable(
            "No version of this package ever had provenance attestations (common; not penalized)."
        )

    if view.installed.has_provenance:
        return builder.result(NOT_OBSERVED, "The installed version has provenance attestations.")

    lookback = view.earlier[-thresholds["provenance_lookback"]:]
    attested = [record.version for record in lookback if record.has_provenance]

    if not attested:
        return builder.result(
            NOT_OBSERVED,
            f"None of the last {thresholds['provenance_lookback']} earlier versions had provenance either.",
        )

    field_name = "dist.attestations" if view.ecosystem == "npm" else "PEP 740 provenance"

    return builder.result(
        OBSERVED,
        f"Earlier versions ({', '.join(clean(v, 60) for v in attested)}) were published with provenance "
        "attestations; the installed version has none.",
        1.0,
        [evidence(
            f"{field_name} present on {', '.join(clean(v, 60) for v in attested)}, absent on "
            f"{clean(view.installed.version, 60)}.",
            attested_versions=[clean(v, 60) for v in attested],
            installed_version=clean(view.installed.version, 60),
        )],
    )


# ============================================================
# S10 - S13
# ============================================================

def s10_young_package(view: HistoryView, thresholds, results) -> SignalResult:

    builder = Builder(view, "S10")

    if view.installed is None:
        return builder.unavailable("The installed version is not in the registry history.")

    moment = view.installed_published_at

    if view.created is None or moment is None:
        return builder.unavailable("The package creation time or the installed publish time is unknown.")

    age = (moment - view.created).total_seconds() / 86400
    limit = thresholds["young_days"]

    if age >= limit:
        return builder.result(NOT_OBSERVED, f"The package was {age:.0f} days old when this version was published.")

    return builder.result(
        OBSERVED,
        f"The package was only {age:.1f} days old when this version was published (threshold {limit} days).",
        max(0.2, 1 - age / limit),
        [evidence(
            "time.created vs the installed publish time.",
            created=when(view.created), installed_published_at=when(moment), age_days=round(age, 2),
        )],
    )


def s11_low_adoption(view: HistoryView, thresholds, results) -> SignalResult:

    builder = Builder(view, "S11")

    if view.downloads_status == "unavailable_as_of":
        return builder.unavailable("Download counts describe the present day and are not used in as_of mode.")

    if view.downloads is None:
        return builder.unavailable("Weekly downloads were not available.")

    limit = thresholds["low_downloads"]

    if view.downloads >= limit:
        return builder.result(NOT_OBSERVED, f"{view.downloads:,} downloads last week.")

    return builder.result(
        OBSERVED,
        f"Only {view.downloads:,} downloads last week (threshold {limit:,}). Context only: low adoption means few "
        "people would notice a problem; it is not a risk by itself.",
        0.3,
        [evidence("Weekly downloads (present day).", weekly_downloads=view.downloads, threshold=limit)],
    )


def s12_deprecated_or_unpublished(view: HistoryView, thresholds, results) -> SignalResult:

    builder = Builder(view, "S12")
    extra = {"post_disclosure": True}

    if view.as_of is not None:
        return builder.unavailable(
            "Post-disclosure signal (removal, deprecation or yank, which may have happened after as_of); "
            "excluded in as_of mode.",
            **extra,
        )

    version = clean(view.installed_version, 60)

    if view.installed is None:

        if view.ecosystem == "npm" and (view.installed_version in view.unpublished_versions or view.history_status == "unpublished"):
            label = "tombstoned" if view.history_status == "unpublished" else "unpublished"

            return builder.result(
                OBSERVED,
                f"Version {version} was {label} from the registry. Removal (often by npm security) is a strong "
                "post-disclosure signal; it was not knowable before disclosure and is not scored.",
                1.0,
                [evidence(f"{version} appears in the packument time map / tombstone but not in versions.",
                          version=version, state=label)],
                label=label, **extra,
            )

        return builder.result(
            OBSERVED,
            f"Version {version} is not in the registry (installed_not_in_registry). Post-disclosure signal; not scored.",
            1.0,
            [evidence(f"{version} is missing from the registry history.", version=version,
                      state="installed_not_in_registry")],
            label="installed_not_in_registry", **extra,
        )

    if view.installed.deprecated:

        label = "maintainer-yanked" if view.ecosystem == "pypi" else "deprecated"
        message = clean(view.installed.deprecation_message, 200)

        return builder.result(
            OBSERVED,
            f"Version {version} is {label}" + (f": {message}" if message else ".")
            + " Reported separately; not scored.",
            0.5,
            [evidence(f"{version} {label}.", version=version, state=label, message=message)],
            label=label, **extra,
        )

    return builder.result(NOT_OBSERVED, "The installed version is not deprecated, yanked or removed.", **extra)


def s13_dependency_added(view: HistoryView, thresholds, results) -> SignalResult:

    builder = Builder(view, "S13")
    missing = first_release(view, builder)

    if missing is not None:
        return missing

    before, after = view.previous.dependencies, view.installed.dependencies

    if before is None or after is None:
        return builder.uncertain("Dependencies were not fetched for the previous or the installed version.")

    added = sorted(set(after) - set(before))

    if not added:
        return builder.result(NOT_OBSERVED, "No runtime dependency was added.")

    kind, _ = jump_type(view.ecosystem, view.previous.version, view.installed.version)
    strength = 1.0 if kind in ("patch", "post") else 0.6

    return builder.result(
        OBSERVED,
        f"{len(added)} new runtime dependenc{'y' if len(added) == 1 else 'ies'} since "
        f"{clean(view.previous.version, 60)} ({kind or 'unknown'} release). A new dependency added by a new publisher "
        "is the event-stream pattern.",
        strength,
        [evidence(
            "Dependencies of the previous vs installed version.",
            added={clean(name, 100): clean(after[name], 100) for name in added[:MAX_LISTED]},
            added_count=len(added),
            previous_version=clean(view.previous.version, 60),
            jump_type=kind,
        )],
    )


# ============================================================
# ALL SIGNALS
# ============================================================

ORDER = (
    ("S1", s1_new_publisher),
    ("S2", s2_maintainer_set_changed),
    ("S3", s3_sole_maintainer_new),
    ("S4", s4_dormancy),
    ("S5", s5_release_burst),
    ("S7", s7_repository_changed),
    ("S8", s8_install_script_added),
    ("S6", s6_version_jump),
    ("S9", s9_provenance_lost),
    ("S10", s10_young_package),
    ("S11", s11_low_adoption),
    ("S12", s12_deprecated_or_unpublished),
    ("S13", s13_dependency_added),
)


def compute_signals(view: HistoryView, thresholds: dict | None = None) -> dict:
    """
    {signal id: SignalResult} for all 13 signals, in S1..S13 order. A
    bug in one signal makes it "uncertain"; it never aborts the scan.
    """

    thresholds = {**DEFAULT_THRESHOLDS, **(thresholds or {})}
    results = {}

    for signal_id, function in ORDER:

        try:
            results[signal_id] = function(view, thresholds, results)
        except (TypeError, ValueError, KeyError, AttributeError, ZeroDivisionError, OverflowError) as exc:
            builder = Builder(view, signal_id)
            results[signal_id] = builder.uncertain(f"The signal could not be computed ({type(exc).__name__}).")

    return {signal_id: results[signal_id] for signal_id in SIGNAL_IDS}
