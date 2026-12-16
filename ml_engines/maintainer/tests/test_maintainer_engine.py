"""
MaintainerEngine end to end: scenarios (a)-(k), PyPI applicability,
real exported registry fixtures, caching and the no-email guarantee.
"""

import json
import re
from dataclasses import replace
from datetime import datetime, timezone

import pytest

from backend.config import load_settings
from ml_engines.maintainer import maintainer_engine
from ml_engines.maintainer.maintainer_engine import MaintainerEngine, MaintainerRequest, MaintainerResult
from ml_engines.maintainer.testing_histories import history_from_spec, load_history
from ml_engines.package_acquisition.acquisition_service import AcquisitionService
from ml_engines.package_acquisition.cache import AcquisitionCache
from ml_engines.package_acquisition.fake_registry import FakeRegistry, load_fixture, serve_fixture, session_for
from ml_engines.package_acquisition.models import Unavailable
from ml_engines.package_acquisition.packuments import normalize_packument


# An address needs an alphabetic top-level domain; "name@1.0.11" keys
# are not addresses.
EMAIL_LIKE = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9\-]+(?:\.[A-Za-z0-9\-]+)*\.[A-Za-z]{2,}\b")

LEVELS = ["low", "medium", "high", "critical"]


def analyze(name, version, **options):

    history = load_history(name)
    options.setdefault("downloads", 50000)

    return MaintainerEngine().analyze(history.name, version, history, **options)


def observed(result):
    return {signal["id"] for signal in result.signals if signal["status"] == "observed"}


def assert_no_email(result):

    text = json.dumps(result.to_dict())

    assert not EMAIL_LIKE.search(text), EMAIL_LIKE.search(text).group(0)
    assert "author_email" not in text and "maintainer_email" not in text


def assert_contract(result):

    assert len(result.signals) == 13
    assert set(result.applicability) == {f"S{index}" for index in range(1, 14)}

    for signal in result.signals:
        if signal["status"] == "observed":
            assert signal["evidence"], signal["id"]

    for finding in result.findings:
        assert finding.engine.value == "maintainer"
        assert finding.evidence and finding.recommendations and finding.limitations
        assert finding.signal_strength >= 0.2

    assert_no_email(result)


# ------------------------------------------------------------
# SCENARIOS
# ------------------------------------------------------------

def test_a_stable_package_low_risk_high_confidence():

    result = analyze("npm_stable", "1.0.11")

    assert result.status == "analyzed"
    assert result.level == "low" and result.maintainer_risk == 0.0 and result.trust_score == 100.0
    assert result.confidence >= 0.85
    assert result.findings == []
    assert result.publishers_summary["publishers"]["alice"]["versions"] == 12
    assert len(result.release_timeline) == 12
    assert result.release_timeline[0]["version"] == "1.0.11"
    assert_contract(result)


def test_b_new_publisher_after_dormancy_adding_dependency():

    result = analyze("npm_new_publisher_dormancy", "1.2.8")

    assert {"S1", "S4", "S13"} <= observed(result)
    assert {item["id"] for item in result.combinations} >= {"new_publisher_after_dormancy", "new_publisher_adds_dependency"}
    assert LEVELS.index(result.level) >= LEVELS.index("high")
    assert any(finding.category.startswith("combination:") for finding in result.findings)
    assert result.baseline_version == "1.2.7"
    assert_contract(result)


def test_c_maintainer_change_only_is_capped_at_medium():

    result = analyze("npm_maintainer_change", "2.0.10")

    assert observed(result) == {"S2"}
    assert LEVELS.index(result.level) <= LEVELS.index("medium")
    assert result.combinations == []


def test_d_release_burst():

    result = analyze("npm_burst", "3.0.12")

    assert "S5" in observed(result)
    assert result.level == "medium"


def test_e_and_f_provenance():

    lost = analyze("npm_provenance_lost", "4.0.8")
    never = analyze("npm_stable", "1.0.11")

    assert "S9" in observed(lost)
    assert next(item for item in never.signals if item["id"] == "S9")["status"] == "unavailable"
    assert never.maintainer_risk == 0.0


def test_g_unpublished_is_post_disclosure_and_never_scored():

    result = analyze("npm_unpublished", "1.0.12")

    assert result.status == "installed_not_in_registry"
    assert result.maintainer_risk == 0.0 and result.trust_score is None
    assert result.post_disclosure[0]["label"] == "unpublished"
    assert result.findings[0].title.startswith("Post-disclosure")

    as_of = analyze("npm_unpublished", "1.0.12", as_of=datetime(2021, 1, 15, tzinfo=timezone.utc))
    assert as_of.post_disclosure == []
    assert as_of.findings == []


def test_h_as_of_mode():

    as_of = datetime(2018, 9, 10, tzinfo=timezone.utc)
    history = load_history("npm_event-stream_4.0.1")
    result = MaintainerEngine().analyze("event-stream", "3.3.5", history, downloads=6_000_000, as_of=as_of)

    assert result.as_of == "2018-09-10T00:00:00Z"
    assert all(entry["published_at"] <= "2018-09-10" for entry in result.release_timeline)
    assert "current_maintainers" not in result.context
    assert result.context["weekly_downloads"] is None
    assert next(item for item in result.signals if item["id"] == "S11")["status"] == "unavailable"
    assert next(item for item in result.signals if item["id"] == "S12")["status"] == "unavailable"
    assert any("as_of mode" in text for text in result.limitations)

    later = MaintainerEngine().analyze("event-stream", "4.0.1", history, as_of=as_of)
    assert later.status == "installed_after_as_of"


def test_i_missing_npm_user_lowers_confidence():

    result = analyze("npm_no_publisher", "0.1.5")

    assert next(item for item in result.signals if item["id"] == "S1")["status"] == "unavailable"
    assert result.confidence < analyze("npm_stable", "1.0.11").confidence
    assert result.publishers_summary["versions_without_publisher"] == 6


def test_j_malformed_timestamps():

    result = analyze("npm_malformed_time", "1.1.0")

    assert result.status == "analyzed"
    assert result.data_quality["versions_without_timestamp"] == 2
    assert any("no valid publish time" in text for text in result.limitations)
    assert result.confidence < 0.7


def test_k_cache_key_changes_with_the_packument(tmp_path, monkeypatch):

    cache = AcquisitionCache(tmp_path / "cache")

    try:
        engine = MaintainerEngine(cache=cache)
        history = load_history("npm_stable")

        first = engine.analyze("steady-lib", "1.0.11", history, downloads=10)
        second = engine.analyze("steady-lib", "1.0.11", history, downloads=10)

        assert engine.stats["cache_hits"] == 1
        assert second.to_dict() == first.to_dict()

        changed = replace(history, modified=datetime(2026, 1, 1, tzinfo=timezone.utc))
        third = engine.analyze("steady-lib", "1.0.11", changed, downloads=10)

        assert third.history_revision != first.history_revision
        assert engine.stats["cache_hits"] == 1

        key = MaintainerEngine.cache_key("npm", "a", "1", "rev1", None, 10)
        assert key != MaintainerEngine.cache_key("npm", "a", "1", "rev2", None, 10)
        assert key != MaintainerEngine.cache_key("npm", "a", "1", "rev1", datetime(2020, 1, 1, tzinfo=timezone.utc), 10)

        monkeypatch.setattr(maintainer_engine, "ANALYZER_VERSION", "9.9.9")
        assert MaintainerEngine.cache_key("npm", "a", "1", "rev1", None, 10) != key
    finally:
        cache.close()


# ------------------------------------------------------------
# ENGINE BEHAVIOR
# ------------------------------------------------------------

def test_metadata_unavailable_has_zero_confidence():

    result = MaintainerEngine().analyze("ghost", "1.0.0", Unavailable("offline"), ecosystem="npm")

    assert result.status == "metadata_unavailable"
    assert result.confidence == 0.0
    assert "offline" in result.limitations[0]


def test_analyze_many_and_round_trip():

    requests = [
        MaintainerRequest("npm", "steady-lib", "1.0.11", load_history("npm_stable"), 100),
        MaintainerRequest("npm", "stream-helper", "1.2.8", load_history("npm_new_publisher_dormancy"), 100),
        MaintainerRequest("npm", "ghost", "1.0.0", Unavailable("not_found")),
    ]
    results = MaintainerEngine(max_workers=2).analyze_many(requests)

    assert [results[request.key].status for request in requests] == ["analyzed", "analyzed", "metadata_unavailable"]

    for result in results.values():
        assert MaintainerResult.from_dict(result.to_dict()).to_dict() == result.to_dict()


def test_deterministic_output():

    first = analyze("npm_install_script", "1.4.10").to_dict()
    second = analyze("npm_install_script", "1.4.10").to_dict()

    assert first == second


def test_findings_only_for_observed_signals_with_strength():

    result = analyze("pypi_dormancy", "0.6.0")
    categories = {finding.category for finding in result.findings}

    # S2/S3 are weak (0.3) and still reach the 0.2 threshold; S1 is unavailable.
    assert "trusted_publisher_identity_changed" not in categories
    assert "dormancy_then_release" in categories


def test_email_addresses_never_reach_the_result():

    packument = {
        "name": "leaky",
        "time": {"created": "2020-01-01T00:00:00.000Z", "1.0.0": "2020-01-01T00:00:00.000Z",
                 "1.0.1": "2020-02-01T00:00:00.000Z"},
        "maintainers": [{"name": "leo", "email": "leo@example.com"}],
        "versions": {
            version: {
                "name": "leaky", "version": version,
                "_npmUser": {"name": "leo", "email": "leo@example.com"},
                "maintainers": [{"name": "leo", "email": "leo@example.com"}],
                "author": {"name": "Leo", "email": "leo@example.com"},
                "description": "contact leo@example.com",
                "dist": {"tarball": "https://registry.npmjs.org/leaky/-/leaky.tgz"},
            }
            for version in ("1.0.0", "1.0.1")
        },
    }
    history = normalize_packument("leaky", packument)
    result = MaintainerEngine().analyze("leaky", "1.0.1", history, downloads=5)

    assert_no_email(result)


# ------------------------------------------------------------
# PYPI
# ------------------------------------------------------------

def test_pypi_applicability_matrix_and_lower_confidence():

    stable_npm = analyze("npm_stable", "1.0.11")
    unattested = analyze("pypi_dormancy", "0.6.0")

    assert "not exposed by PyPI public APIs" in unattested.applicability["S1"]
    assert "not exposed by PyPI public APIs" in unattested.applicability["S2"]
    assert next(item for item in unattested.signals if item["id"] == "S1")["status"] == "unavailable"
    assert unattested.confidence < stable_npm.confidence
    assert unattested.publishers_summary["note"] == "PyPI does not publish the uploader of a release."
    assert_contract(unattested)


def test_pypi_trusted_publisher_change_is_detected():

    result = analyze("pypi_publisher_change", "2.8.0")

    assert {"S1", "S13"} <= observed(result)
    assert LEVELS.index(result.level) >= LEVELS.index("high")
    assert_contract(result)


def test_pypi_stable_attestations_and_roles_context():

    result = analyze("pypi_stable", "2.7.0")

    assert result.level == "low" and result.maintainer_risk == 0.0
    assert result.context["current_roles_today"]["roles"] == [{"role": "Owner", "user": "annlee"}]
    assert "not used for change detection" in result.context["current_roles_today"]["note"]


def test_pypi_attestations_lost_dormancy_sdist_only_yank_and_deleted():

    assert "S9" in observed(analyze("pypi_attestations_lost", "2.8.0"))
    assert "S4" in observed(analyze("pypi_dormancy", "0.6.0"))
    assert "S8" in observed(analyze("pypi_sdist_only", "1.6.0"))

    yanked = analyze("pypi_yanked", "1.3.0")
    assert yanked.post_disclosure[0]["label"] == "maintainer-yanked"
    assert yanked.maintainer_risk == 0.0

    deleted = analyze("pypi_stable", "9.9.9")
    assert deleted.status == "installed_not_in_registry"
    assert deleted.post_disclosure[0]["label"] == "installed_not_in_registry"

    as_of = analyze("pypi_yanked", "1.3.0", as_of=datetime(2023, 6, 1, tzinfo=timezone.utc))
    assert next(item for item in as_of.signals if item["id"] == "S12")["status"] == "unavailable"


# ------------------------------------------------------------
# REAL EXPORTED REGISTRY DATA
# ------------------------------------------------------------

def test_real_event_stream_3_3_5():
    # Trimmed real packument (seed_cache.py export-fixture, 2026-10-28).

    result = analyze("npm_event-stream_4.0.1", "3.3.5", downloads=None)

    assert {"S1", "S2", "S4"} <= observed(result)
    assert result.signal("S1")["evidence"][0]["data"]["publisher"] == "right9ctrl"
    # The fixture keeps the 10 most recent versions: 7 by dominictarr
    # before 3.3.5.
    assert result.signal("S1")["evidence"][0]["data"]["previous_publishers"] == {"dominictarr": 7}
    assert {item["id"] for item in result.combinations} == {"new_publisher_after_dormancy"}
    assert LEVELS.index(result.level) >= LEVELS.index("high")
    assert_contract(result)


def test_real_express_fixture_is_low_risk():

    fixture = load_fixture("npm_express_4.18.2.json")
    history = history_from_spec(fixture)
    result = MaintainerEngine().analyze("express", "4.18.2", history, downloads=30_000_000)

    assert result.status == "analyzed"
    assert result.level == "low"
    assert_contract(result)


def test_real_pypi_fixture_through_the_acquisition_layer(tmp_path):

    registry = FakeRegistry()
    fixture = load_fixture("pypi_requests_2.34.2.json")
    serve_fixture(registry, fixture)
    settings = replace(load_settings(), offline=False, cache_dir=tmp_path / "cache")
    service = AcquisitionService(settings, session=session_for(registry), sleep=lambda s: None)

    try:
        history = service.get_history("pypi", "requests", ("2.34.2",))
    finally:
        service.close()

    result = MaintainerEngine().analyze("requests", "2.34.2", history, downloads=None)

    assert result.status == "analyzed"
    assert result.confidence < 1.0
    assert_contract(result)


def test_unknown_installed_after_as_of_has_no_score():

    spec = {"ecosystem": "npm", "name": "late", "versions": [
        {"version": "1.0.0", "time": "2024-01-01T00:00:00.000Z", "publisher": "a", "maintainers": ["a"]}]}
    result = MaintainerEngine().analyze(
        "late", "1.0.0", history_from_spec(spec), as_of=datetime(2023, 1, 1, tzinfo=timezone.utc),
    )

    assert result.status == "installed_after_as_of"
    assert result.confidence == 0.0


@pytest.mark.parametrize("name", ["npm_stable", "npm_install_script", "pypi_publisher_change", "pypi_dormancy"])
def test_all_fixture_outputs_are_email_free(name):

    history = load_history(name)
    version = sorted(history.versions, key=lambda v: history.versions[v].published_at)[-1]

    assert_no_email(MaintainerEngine().analyze(history.name, version, history, downloads=1))
