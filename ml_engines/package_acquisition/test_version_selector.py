from datetime import datetime, timedelta, timezone

import pytest

from ml_engines.package_acquisition.models import ArtifactInfo, PackageHistory, VersionRecord
from ml_engines.package_acquisition.version_selector import (
    compare_semver,
    is_prerelease,
    select_baseline,
)


START = datetime(2020, 1, 1, tzinfo=timezone.utc)


def history(versions, ecosystem="npm", timed=True):
    """
    versions: list of version strings in publish order (or
    (version, day) pairs).
    """

    records = {}

    for index, item in enumerate(versions):

        version, day = item if isinstance(item, tuple) else (item, index)
        published = START + timedelta(days=day) if timed and day is not None else None

        records[version] = VersionRecord(
            version=version,
            published_at=published,
            tarball_url=f"https://registry.npmjs.org/x/-/x-{version}.tgz" if ecosystem == "npm" else None,
            artifacts=[] if ecosystem == "npm" else [ArtifactInfo(f"x-{version}.tar.gz", "https://files.pythonhosted.org/x", "sdist")],
        )

    return PackageHistory(ecosystem=ecosystem, name="x", versions=records)


# ------------------------------------------------------------
# PUBLISH-TIME ORDERING
# ------------------------------------------------------------

def test_previous_published_version():

    selection = select_baseline(history(["1.0.0", "1.1.0", "1.2.0"]), "1.2.0")

    assert selection.baseline_version == "1.1.0"
    assert selection.reason == "previous_published"
    assert selection.confidence == "high"


def test_order_is_by_publish_time_not_version_string():

    # 1.10.0 sorts before 1.9.0 lexically; 1.9.0 was published first.
    selection = select_baseline(history(["1.9.0", "1.10.0", "1.11.0"]), "1.11.0")

    assert selection.baseline_version == "1.10.0"


def test_maintenance_release_published_later_is_not_a_baseline():

    # 2.0.0 (day 1), 1.9.9 backport (day 5), installed 2.1.0 (day 3).
    data = history([("1.0.0", 0), ("2.0.0", 1), ("2.1.0", 3), ("1.9.9", 5)])

    assert select_baseline(data, "2.1.0").baseline_version == "2.0.0"
    assert select_baseline(data, "1.9.9").baseline_version == "2.1.0"


def test_first_release_has_no_baseline():

    selection = select_baseline(history(["1.0.0", "1.1.0"]), "1.0.0")

    assert selection.baseline_version is None
    assert selection.reason == "first_release"


def test_installed_version_missing_from_registry():

    selection = select_baseline(history(["1.0.0", "1.1.0"]), "1.0.5")

    assert selection.baseline_version is None
    assert selection.reason == "installed_not_in_registry"


def test_history_unavailable():

    assert select_baseline(None, "1.0.0").reason == "history_unavailable"


# ------------------------------------------------------------
# PRERELEASES
# ------------------------------------------------------------

def test_prereleases_are_excluded_for_a_stable_install():

    data = history(["1.0.0", "2.0.0-beta.1", "2.0.0-rc.1", "2.0.0"])

    assert select_baseline(data, "2.0.0").baseline_version == "1.0.0"


def test_prereleases_are_allowed_for_a_prerelease_install():

    data = history(["1.0.0", "2.0.0-beta.1", "2.0.0-rc.1"])

    assert select_baseline(data, "2.0.0-rc.1").baseline_version == "2.0.0-beta.1"


# ------------------------------------------------------------
# SEMVER FALLBACK
# ------------------------------------------------------------

def test_missing_timestamps_fall_back_to_semver_with_low_confidence():

    data = history(["1.9.0", "1.10.0", "1.11.0"])
    data.versions["1.10.0"].published_at = None

    selection = select_baseline(data, "1.11.0")

    assert selection.baseline_version == "1.10.0"
    assert selection.confidence == "low"
    assert "low confidence ordering" in selection.note


def test_semver_fallback_first_release():

    data = history(["1.0.0", "1.1.0"], timed=False)
    selection = select_baseline(data, "1.0.0")

    assert selection.reason == "first_release"
    assert selection.confidence == "low"


def test_semver_fallback_with_unparseable_installed_version():

    data = history(["latest-thing", "1.0.0"], timed=False)

    assert select_baseline(data, "latest-thing").reason == "history_unavailable"


@pytest.mark.parametrize("left, right, expected", [
    ("1.0.0", "2.0.0", -1),
    ("2.0.0", "2.1.0", -1),
    ("2.1.0", "2.1.1", -1),
    ("1.0.0-alpha", "1.0.0", -1),
    ("1.0.0-alpha", "1.0.0-alpha.1", -1),
    ("1.0.0-alpha.1", "1.0.0-alpha.beta", -1),
    ("1.0.0-alpha.beta", "1.0.0-beta", -1),
    ("1.0.0-beta", "1.0.0-beta.2", -1),
    ("1.0.0-beta.2", "1.0.0-beta.11", -1),
    ("1.0.0-beta.11", "1.0.0-rc.1", -1),
    ("1.0.0-rc.1", "1.0.0", -1),
    ("1.0.0+build.1", "1.0.0+build.2", 0),
    ("1.10.0", "1.9.0", 1),
])
def test_semver_precedence(left, right, expected):

    assert compare_semver(left, right) == expected
    assert compare_semver(right, left) == -expected


def test_invalid_semver_raises():

    with pytest.raises(ValueError):
        compare_semver("1.0", "1.0.0")


# ------------------------------------------------------------
# PEP 440
# ------------------------------------------------------------

@pytest.mark.parametrize("version, expected", [
    ("1.0", False),
    ("1.0.post1", False),
    ("1.0rc1", True),
    ("1.0a2", True),
    ("1.0.dev3", True),
])
def test_pep440_prereleases(version, expected):

    assert is_prerelease("pypi", version) is expected


def test_pep440_fallback_ordering_with_pre_post_dev():

    data = history(["1.0.dev1", "1.0a1", "1.0rc1", "1.0", "1.0.post1", "1.1"], ecosystem="pypi", timed=False)

    assert select_baseline(data, "1.1").baseline_version == "1.0.post1"
    assert select_baseline(data, "1.0.post1").baseline_version == "1.0"
    assert select_baseline(data, "1.0rc1").baseline_version == "1.0a1"
    assert select_baseline(data, "1.0").confidence == "low"


def test_pypi_release_without_files_or_time_is_ignored():

    data = history(["0.0.1", "1.0", "1.1"], ecosystem="pypi")
    data.versions["0.0.1"].published_at = None
    data.versions["0.0.1"].artifacts = []

    selection = select_baseline(data, "1.1")

    assert selection.baseline_version == "1.0"
    assert selection.confidence == "high"


# ------------------------------------------------------------
# EXPLICIT BASELINE
# ------------------------------------------------------------

def test_explicit_baseline():

    data = history(["1.0.0", "1.1.0", "1.2.0"])
    selection = select_baseline(data, "1.2.0", policy="explicit", explicit_baseline="1.0.0")

    assert selection.baseline_version == "1.0.0"
    assert selection.reason == "user_specified"
    assert selection.confidence == "high"


def test_explicit_baseline_not_in_registry_is_low_confidence():

    selection = select_baseline(history(["1.0.0"]), "1.0.0", policy="explicit", explicit_baseline="0.9.0")

    assert selection.reason == "user_specified"
    assert selection.confidence == "low"


def test_explicit_policy_needs_a_version():

    with pytest.raises(ValueError):
        select_baseline(history(["1.0.0"]), "1.0.0", policy="explicit")


def test_unknown_policy():

    with pytest.raises(ValueError):
        select_baseline(history(["1.0.0"]), "1.0.0", policy="random")
