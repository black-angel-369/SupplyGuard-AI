"""
A read-only view of one package's registry history around the
installed version, optionally as it looked at an earlier date.

build_view(history, installed_version, as_of=None, downloads=None)

With as_of set (retrospective evaluation, Phase 9):
- every version published after as_of is dropped, as are versions
  without a publish time (they cannot be placed before or after);
- "modified" and current_maintainers are dropped: they describe today,
  not as_of;
- weekly downloads are dropped (present-day only).

Versions without timestamps are kept in the version map but excluded
from ordering and cadence statistics, and counted in data_quality.
All datetimes are UTC-aware. Registry strings are untrusted: clean()
strips control and bidirectional characters, removes anything that
looks like an e-mail address and truncates.
"""

import re
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone

from ml_engines.package_acquisition.documents import EMAIL
from ml_engines.package_acquisition.models import PackageHistory
from ml_engines.package_acquisition.version_selector import select_baseline


CONTROL = re.compile("[\x00-\x1f\x7f-\x9f‪-‮⁦-⁩‎‏]")

MAX_TEXT = 200

QUALITY_ISSUES = ("versions_without_timestamp", "installed_without_timestamp", "created_missing")


def clean(value, limit: int = MAX_TEXT) -> str | None:
    """
    An untrusted registry string made safe to store and show (never
    interpreted as HTML by SupplyGuard; the frontend escapes it too).
    """

    if value is None:
        return None

    text = CONTROL.sub("", str(value))
    text = EMAIL.sub("[email removed]", text).strip()

    if len(text) > limit:
        text = text[: limit - 1] + "…"

    return text


def utc(value: datetime | None) -> datetime | None:

    if value is None:
        return None

    return value if value.tzinfo is not None else value.replace(tzinfo=timezone.utc)


def get_package_age_days(history: PackageHistory, at: datetime) -> float | None:
    """
    Days between the package's creation and `at` (None if unknown).
    For PyPI, creation is the earliest upload. Used by Phase 5.
    """

    if not isinstance(history, PackageHistory) or at is None:
        return None

    created = utc(history.created)

    if created is None:
        times = [utc(record.published_at) for record in history.versions.values() if record.published_at]
        created = min(times) if times else None

    if created is None:
        return None

    return (utc(at) - created).total_seconds() / 86400


@dataclass
class HistoryView:

    ecosystem: str
    name: str
    installed_version: str
    as_of: datetime | None
    history_status: str
    installed: object = None
    previous: object = None
    baseline_reason: str | None = None
    ordered: list = field(default_factory=list)
    earlier: list = field(default_factory=list)
    versions: dict = field(default_factory=dict)
    created: datetime | None = None
    modified: datetime | None = None
    current_maintainers: list | None = None
    unpublished_versions: list = field(default_factory=list)
    downloads: int | None = None
    downloads_status: str = "unavailable"
    data_quality: dict = field(default_factory=dict)
    registry_ownership: dict | None = None

    @property
    def publisher_sequence(self) -> list:
        """
        [(version, publisher or None, published_at)] in publish order.
        """

        return [(record.version, record.publisher, record.published_at) for record in self.ordered]

    @property
    def maintainer_sets(self) -> dict:
        return {record.version: tuple(sorted(record.maintainers or ())) for record in self.ordered}

    @property
    def release_timestamps(self) -> list:
        return [record.published_at for record in self.ordered]

    @property
    def installed_published_at(self):
        return utc(self.installed.published_at) if self.installed is not None else None

    def data_quality_issues(self) -> int:
        """
        Number of data problems (versions dropped by as_of are not one).
        """

        return sum(1 for key in QUALITY_ISSUES if self.data_quality.get(key))


def build_view(
    history: PackageHistory,
    installed_version: str,
    as_of: datetime | None = None,
    downloads: int | None = None,
) -> HistoryView:

    as_of = utc(as_of)
    versions = dict(history.versions)
    untimed = sorted(version for version, record in versions.items() if record.published_at is None)
    after = []

    if as_of is not None:
        after = sorted(
            version for version, record in versions.items()
            if record.published_at is not None and utc(record.published_at) > as_of
        )
        versions = {
            version: record for version, record in versions.items()
            if record.published_at is not None and utc(record.published_at) <= as_of
        }

    ordered = sorted(
        (record for record in versions.values() if record.published_at is not None),
        key=lambda record: (utc(record.published_at), record.version),
    )

    installed = versions.get(installed_version)
    filtered = replace(history, versions=versions)
    selection = select_baseline(filtered, installed_version) if installed is not None else None
    previous = versions.get(selection.baseline_version) if selection and selection.baseline_version else None

    earlier = []

    if installed is not None and installed.published_at is not None:
        earlier = [record for record in ordered if utc(record.published_at) < utc(installed.published_at)]

    created = utc(history.created)

    if as_of is not None and created is not None and created > as_of:
        created = None

    downloads_status = "available" if downloads is not None else "unavailable"

    if as_of is not None:
        downloads, downloads_status = None, "unavailable_as_of"

    return HistoryView(
        ecosystem=history.ecosystem,
        name=history.name,
        installed_version=installed_version,
        as_of=as_of,
        history_status=history.status,
        installed=installed,
        previous=previous,
        baseline_reason=selection.reason if selection else "installed_not_in_registry",
        ordered=ordered,
        earlier=earlier,
        versions=versions,
        created=created,
        modified=None if as_of is not None else utc(history.modified),
        current_maintainers=None if as_of is not None else list(history.current_maintainers or []),
        unpublished_versions=list(history.unpublished_versions or []),
        downloads=downloads,
        downloads_status=downloads_status,
        data_quality={
            "versions_total": len(history.versions),
            "versions_without_timestamp": len(untimed),
            "versions_after_as_of": len(after),
            "installed_without_timestamp": installed is not None and installed.published_at is None,
            "created_missing": created is None,
        },
        registry_ownership=None if as_of is not None else history.registry_ownership,
    )
