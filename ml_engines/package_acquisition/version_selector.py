"""
Baseline (earlier) version selection.

policy="previous_published": the baseline is the latest version
published strictly before the installed version. Versions are ordered
by publish time; version strings are never sorted lexically. If any
relevant version has no publish time, versions are ordered by version
precedence instead (SemVer 2.0 for npm, PEP 440 for PyPI) and the
result is marked low confidence.

Prereleases are excluded unless the installed version is itself a
prerelease.

policy="explicit": the caller names the baseline (investigation mode).

Reasons: previous_published | first_release | installed_not_in_registry
| history_unavailable | user_specified.
"""

import re
from dataclasses import dataclass
from functools import cmp_to_key

from packaging.version import InvalidVersion, Version

from ml_engines.package_acquisition.models import PackageHistory


CONFIDENCE_HIGH = "high"

CONFIDENCE_LOW = "low"

LOW_CONFIDENCE_NOTE = "low confidence ordering: publish times are missing, version precedence was used"

SEMVER = re.compile(
    r"^v?(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)"
    r"(?:-((?:0|[1-9]\d*|\d*[A-Za-z-][0-9A-Za-z-]*)(?:\.(?:0|[1-9]\d*|\d*[A-Za-z-][0-9A-Za-z-]*))*))?"
    r"(?:\+([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?$"
)


@dataclass(frozen=True)
class BaselineSelection:

    baseline_version: str | None
    reason: str
    confidence: str
    note: str | None = None

    def to_dict(self) -> dict:

        return {
            "baseline_version": self.baseline_version,
            "reason": self.reason,
            "confidence": self.confidence,
            "note": self.note,
        }


# ============================================================
# SEMVER 2.0 PRECEDENCE
# ============================================================

def parse_semver(value: str):
    """
    (major, minor, patch, prerelease identifiers) or None. Build
    metadata is ignored, as SemVer precedence requires.
    """

    match = SEMVER.match(value or "")

    if not match:
        return None

    prerelease = tuple(match.group(4).split(".")) if match.group(4) else ()

    return int(match.group(1)), int(match.group(2)), int(match.group(3)), prerelease


def compare_identifiers(left: str, right: str) -> int:
    """
    SemVer 11.4: numeric identifiers compare numerically and rank
    below alphanumeric ones, which compare in ASCII order.
    """

    left_numeric, right_numeric = left.isdigit(), right.isdigit()

    if left_numeric and right_numeric:
        return (int(left) > int(right)) - (int(left) < int(right))

    if left_numeric != right_numeric:
        return -1 if left_numeric else 1

    return (left > right) - (left < right)


def compare_semver(left: str, right: str) -> int:
    """
    -1 / 0 / 1 by SemVer 2.0 precedence. ValueError if either is not
    a valid semantic version.
    """

    a, b = parse_semver(left), parse_semver(right)

    if a is None or b is None:
        raise ValueError("not a semantic version")

    if a[:3] != b[:3]:
        return (a[:3] > b[:3]) - (a[:3] < b[:3])

    # A version without prerelease ranks above one with prerelease.
    if not a[3] or not b[3]:
        return (not a[3]) - (not b[3])

    for x, y in zip(a[3], b[3]):
        result = compare_identifiers(x, y)
        if result:
            return result

    return (len(a[3]) > len(b[3])) - (len(a[3]) < len(b[3]))


# ============================================================
# ECOSYSTEM RULES
# ============================================================

def is_prerelease(ecosystem: str, version: str) -> bool:
    """
    npm: has a "-" prerelease part. PyPI: PEP 440 pre or dev release
    (post releases are final releases).
    """

    if ecosystem == "pypi":
        try:
            return Version(version).is_prerelease
        except InvalidVersion:
            return False

    parsed = parse_semver(version)

    return bool(parsed and parsed[3])


def precedence_key(ecosystem: str):
    """
    Sort key by version precedence, or None for an unparseable version.
    """

    if ecosystem == "pypi":

        def key(version):
            try:
                return Version(version)
            except InvalidVersion:
                return None

        return key

    comparator = cmp_to_key(compare_semver)

    def semver_key(version):
        return comparator(version) if parse_semver(version) else None

    return semver_key


# ============================================================
# SELECTION
# ============================================================

def select_baseline(
    history: PackageHistory | None,
    installed_version: str,
    policy: str = "previous_published",
    explicit_baseline: str | None = None,
) -> BaselineSelection:
    """
    Choose the version to compare the installed version against.
    """

    if policy == "explicit":

        if not explicit_baseline:
            raise ValueError("policy='explicit' needs explicit_baseline.")

        known = history is not None and explicit_baseline in history.versions

        return BaselineSelection(
            explicit_baseline,
            "user_specified",
            CONFIDENCE_HIGH if known else CONFIDENCE_LOW,
            None if known else "the requested baseline is not in the registry history",
        )

    if policy != "previous_published":
        raise ValueError(f"Unknown baseline policy {policy!r}.")

    if history is None or not isinstance(history, PackageHistory):
        return BaselineSelection(None, "history_unavailable", CONFIDENCE_LOW)

    if installed_version not in history.versions:
        return BaselineSelection(None, "installed_not_in_registry", CONFIDENCE_HIGH)

    ecosystem = history.ecosystem
    allow_prerelease = is_prerelease(ecosystem, installed_version)

    candidates = [
        record
        for version, record in history.versions.items()
        if version != installed_version
        and (allow_prerelease or not is_prerelease(ecosystem, version))
        # A version with no time and nothing to download (a PyPI
        # release whose files were all deleted) cannot be a baseline.
        and (record.published_at is not None or record.artifacts or record.tarball_url)
    ]

    installed = history.versions[installed_version]

    if installed.published_at is not None and all(
        record.published_at is not None for record in candidates
    ):
        earlier = [
            record for record in candidates
            if record.published_at < installed.published_at
        ]

        if not earlier:
            return BaselineSelection(None, "first_release", CONFIDENCE_HIGH)

        latest = max(record.published_at for record in earlier)
        tied = [record for record in earlier if record.published_at == latest]

        # Ties on the timestamp are broken by version precedence.
        key = precedence_key(ecosystem)
        ordered = [record for record in tied if key(record.version) is not None]
        best = max(ordered, key=lambda record: key(record.version)) if ordered else tied[0]

        return BaselineSelection(best.version, "previous_published", CONFIDENCE_HIGH)

    # Fallback: version precedence.
    key = precedence_key(ecosystem)
    installed_key = key(installed_version)

    if installed_key is None:
        return BaselineSelection(
            None,
            "history_unavailable",
            CONFIDENCE_LOW,
            "publish times are missing and the installed version cannot be ordered",
        )

    earlier = [
        record for record in candidates
        if key(record.version) is not None and key(record.version) < installed_key
    ]

    if not earlier:
        return BaselineSelection(None, "first_release", CONFIDENCE_LOW, LOW_CONFIDENCE_NOTE)

    best = max(earlier, key=lambda record: key(record.version))

    return BaselineSelection(best.version, "previous_published", CONFIDENCE_LOW, LOW_CONFIDENCE_NOTE)
