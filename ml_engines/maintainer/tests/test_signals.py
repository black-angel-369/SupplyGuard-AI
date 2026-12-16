"""
Signals S1-S13: statuses, strengths and evidence.
"""

from datetime import datetime, timezone

from ml_engines.maintainer.history_view import build_view
from ml_engines.maintainer.signals import SIGNAL_IDS, compute_signals
from ml_engines.maintainer.testing_histories import history_from_spec, load_history


def signals_for(name, version, **options):
    return compute_signals(build_view(load_history(name), version, **options))


def statuses(results):
    return {signal_id: result.status for signal_id, result in results.items()}


def test_all_thirteen_signals_have_an_explicit_status():

    for name, version in (("npm_stable", "1.0.11"), ("pypi_stable", "2.7.0"), ("npm_unpublished", "1.0.12")):
        results = signals_for(name, version)

        assert list(results) == list(SIGNAL_IDS)
        assert all(result.status in ("observed", "not_observed", "unavailable", "uncertain") for result in results.values())
        assert all(result.explanation for result in results.values())


def test_stable_package_observes_nothing():
    # Scenario (a).

    results = signals_for("npm_stable", "1.0.11", downloads=50000)

    assert [r.id for r in results.values() if r.status == "observed"] == []
    # Never had provenance: unavailable, not "not observed".
    assert results["S9"].status == "unavailable"
    assert "not penalized" in results["S9"].explanation


def test_new_publisher_after_dormancy_adding_dependency():
    # Scenario (b).

    results = signals_for("npm_new_publisher_dormancy", "1.2.8")

    assert {"S1", "S4", "S13"} <= {r.id for r in results.values() if r.status == "observed"}

    s1 = results["S1"].evidence[0].data
    assert s1["publisher"] == "mallory"
    assert s1["previous_publishers"] == {"alice": 8}
    assert s1["first_seen"] == "2021-05-15T00:00:00Z"

    assert results["S4"].evidence[0].data["gap_days"] > 900
    assert results["S13"].evidence[0].data["added"] == {"flatmap-lite": "^0.1.1"}
    assert results["S13"].strength == 1.0  # patch release


def test_maintainer_change_only():
    # Scenario (c).

    results = signals_for("npm_maintainer_change", "2.0.10")
    s2 = results["S2"]

    assert s2.status == "observed"
    assert s2.evidence[0].data["added"] == ["carol"] and s2.evidence[0].data["removed"] == ["bob"]
    assert "snapshots" in s2.explanation
    assert results["S1"].status == "not_observed"
    assert results["S3"].status == "not_observed"


def test_release_burst_against_own_cadence():
    # Scenario (d).

    s5 = signals_for("npm_burst", "3.0.12")["S5"]

    assert s5.status == "observed"
    assert s5.evidence[0].data["releases_in_window"] == 6
    assert s5.evidence[0].data["historical_median_interval_hours"] == 960.0


def test_regular_fast_cadence_is_not_a_burst():

    spec = {
        "ecosystem": "npm", "name": "nightly", "created": "2024-01-01T00:00:00.000Z",
        "series": [{"count": 40, "start": "2024-01-01T00:00:00.000Z", "interval_hours": 2, "version": "0.0.{i}",
                    "publisher": "bot", "maintainers": ["bot"]}],
    }
    s5 = compute_signals(build_view(history_from_spec(spec), "0.0.30"))["S5"]

    assert s5.status == "not_observed"
    assert "consistent" in s5.explanation


def test_provenance_lost_and_never_present():
    # Scenarios (e) and (f).

    lost = signals_for("npm_provenance_lost", "4.0.8")["S9"]
    never = signals_for("npm_stable", "1.0.11")["S9"]

    assert lost.status == "observed"
    assert lost.evidence[0].data["attested_versions"] == ["4.0.5", "4.0.6", "4.0.7"]
    assert never.status == "unavailable" and never.strength == 0.0


def test_unpublished_installed_is_post_disclosure():
    # Scenario (g).

    s12 = signals_for("npm_unpublished", "1.0.12")["S12"]

    assert s12.status == "observed"
    assert s12.post_disclosure is True
    assert s12.label == "unpublished"
    assert "post-disclosure" in s12.explanation


def test_as_of_makes_present_day_and_post_disclosure_unavailable():
    # Scenario (h).

    results = signals_for(
        "npm_unpublished", "1.0.5", as_of=datetime(2020, 7, 1, tzinfo=timezone.utc), downloads=10,
    )

    assert results["S11"].status == "unavailable"
    assert results["S12"].status == "unavailable"
    assert "as_of" in results["S12"].explanation


def test_missing_publishers_make_s1_unavailable():
    # Scenario (i).

    results = signals_for("npm_no_publisher", "0.1.5")

    assert results["S1"].status == "unavailable"
    assert "_npmUser" in results["S1"].explanation


def test_malformed_timestamps_degrade_gracefully():
    # Scenario (j).

    results = signals_for("npm_malformed_time", "1.1.0")

    assert results["S10"].status == "unavailable"
    assert results["S4"].status == "not_observed"
    assert results["S1"].status == "not_observed"


def test_install_script_repository_and_jump():

    results = signals_for("npm_install_script", "1.4.10")

    assert results["S8"].status == "observed"
    assert results["S8"].evidence[0].data["scripts"] == {"postinstall": "node scripts/setup.js"}
    assert results["S7"].status == "observed" and results["S7"].strength == 1.0
    assert results["S6"].status == "observed"
    assert "patch_adds_install_hook" in results["S6"].evidence[0].data["reasons"]


def test_young_package():

    spec = {
        "ecosystem": "npm", "name": "brand-new", "created": "2024-03-01T00:00:00.000Z",
        "versions": [
            {"version": "1.0.0", "time": "2024-03-01T00:00:00.000Z", "publisher": "x", "maintainers": ["x"]},
            {"version": "1.0.1", "time": "2024-03-06T00:00:00.000Z", "publisher": "x", "maintainers": ["x"]},
        ],
    }
    s10 = compute_signals(build_view(history_from_spec(spec), "1.0.1"))["S10"]

    assert s10.status == "observed"
    assert s10.evidence[0].data["age_days"] == 5.0


def test_low_adoption_is_context_only():

    s11 = signals_for("npm_stable", "1.0.11", downloads=12)["S11"]

    assert s11.status == "observed" and s11.strength == 0.3
    assert "Context only" in s11.explanation


# ------------------------------------------------------------
# PYPI
# ------------------------------------------------------------

def test_pypi_publisher_signals_without_attestations_are_unavailable():

    results = signals_for("pypi_dormancy", "0.6.0")

    assert results["S1"].status == "unavailable"
    assert "not exposed by PyPI public APIs" in results["S1"].explanation
    assert results["S1"].name == "trusted_publisher_identity_changed"


def test_pypi_trusted_publisher_identity_change():

    results = signals_for("pypi_publisher_change", "2.8.0")
    s1 = results["S1"]

    assert s1.status == "observed"
    assert s1.evidence[0].data["installed_identities"][0]["repository"] == "st3ady/steadypy-builds"
    assert results["S13"].status == "observed"


def test_pypi_self_declared_change_is_weak_and_capped():

    results = signals_for("pypi_dormancy", "0.6.0")

    assert results["S2"].status == "observed"
    assert results["S2"].weak is True and results["S2"].strength <= 0.3
    assert results["S4"].status == "observed"


def test_pypi_attestations_lost_sdist_only_and_yank():

    assert signals_for("pypi_attestations_lost", "2.8.0")["S9"].status == "observed"
    assert signals_for("pypi_sdist_only", "1.6.0")["S8"].status == "observed"

    yanked = signals_for("pypi_yanked", "1.3.0")["S12"]
    assert yanked.status == "observed" and yanked.label == "maintainer-yanked"
    assert "Broken build" in yanked.evidence[0].data["message"]

    deleted = signals_for("pypi_stable", "9.9.9")["S12"]
    assert deleted.label == "installed_not_in_registry"


def test_pypi_pep440_jump_types():

    from ml_engines.maintainer.signals import jump_type

    assert jump_type("pypi", "1.0", "1!1.0")[0] == "epoch"
    assert jump_type("pypi", "1.0.0", "1.0.0.post1")[0] == "post"
    assert jump_type("pypi", "1.0.0", "3.0.0")[1]["major_delta"] == 2
    assert jump_type("npm", "1.2.3", "1.2.4")[0] == "patch"
    assert jump_type("npm", "2.0.0", "1.9.9")[0] == "lower_than_previous"
    assert jump_type("npm", "x", "1.0.0")[0] is None
