"""
HistoryView: ordering, baseline, as_of filtering, data quality.
"""

from datetime import datetime, timezone

from ml_engines.maintainer.history_view import build_view, clean, get_package_age_days
from ml_engines.maintainer.testing_histories import load_history


def test_ordering_baseline_and_sequences():

    view = build_view(load_history("npm_stable"), "1.0.11", downloads=1234)

    assert [record.version for record in view.ordered][:3] == ["1.0.0", "1.0.1", "1.0.2"]
    assert view.installed.version == "1.0.11"
    assert view.previous.version == "1.0.10"
    assert len(view.earlier) == 11
    assert view.publisher_sequence[0][:2] == ("1.0.0", "alice")
    assert view.maintainer_sets["1.0.5"] == ("alice",)
    assert all(moment.tzinfo is not None for moment in view.release_timestamps)
    assert view.downloads == 1234
    assert view.current_maintainers == [{"name": "alice"}]


def test_as_of_drops_later_versions_and_present_day_fields():
    # Scenario (h).

    as_of = datetime(2020, 6, 1, tzinfo=timezone.utc)
    view = build_view(load_history("npm_stable"), "1.0.4", as_of=as_of, downloads=1234)

    assert max(view.versions, key=lambda v: int(v.split(".")[-1])) == "1.0.5"
    assert all(record.published_at <= as_of for record in view.ordered)
    assert view.data_quality["versions_after_as_of"] == 6
    assert view.modified is None
    assert view.current_maintainers is None
    assert view.downloads is None and view.downloads_status == "unavailable_as_of"


def test_installed_after_as_of_is_not_visible():

    view = build_view(load_history("npm_stable"), "1.0.11", as_of=datetime(2020, 3, 1, tzinfo=timezone.utc))

    assert view.installed is None


def test_malformed_timestamps_are_counted_not_raised():
    # Scenario (j).

    view = build_view(load_history("npm_malformed_time"), "1.1.0")

    assert view.data_quality["versions_without_timestamp"] == 2
    assert view.data_quality["created_missing"] is True
    assert [record.version for record in view.ordered] == ["1.0.0", "1.0.3", "1.1.0"]
    assert view.data_quality_issues() == 2


def test_package_age_helper():

    history = load_history("npm_stable")

    assert get_package_age_days(history, datetime(2020, 1, 31, tzinfo=timezone.utc)) == 30
    # PyPI: creation = earliest upload.
    pypi = load_history("pypi_stable")
    assert round(get_package_age_days(pypi, datetime(2022, 1, 11, tzinfo=timezone.utc))) == 10
    assert get_package_age_days(None, datetime.now(timezone.utc)) is None


def test_clean_strips_controls_bidi_and_emails():

    value = "eve‮\x1b[31m <eve@evil.example> " + "x" * 300

    cleaned = clean(value)

    assert "‮" not in cleaned and "\x1b" not in cleaned
    assert "@" not in cleaned
    assert len(cleaned) <= 200
