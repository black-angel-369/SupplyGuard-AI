"""
Context-aware false-positive reduction and combination patterns.
"""

from ml_engines.behavioral import context_filter
from ml_engines.behavioral.models import CapabilityHit


INTRODUCED = {"status": "introduced", "moved_from": None}
PRE_EXISTING = {"status": "pre_existing", "moved_from": None}


def hit(rule_id, category, file="lib/index.js", line=1, **data):
    return CapabilityHit(rule_id=rule_id, category=category, api=rule_id, file=file, line=line, data=data)


def context(name="demo", description=None, keywords=None, ecosystem="npm", entry_points=(), install_targets=()):
    return context_filter.Context(ecosystem, name, description, keywords, entry_points, install_targets)


def modifier_ids(scored):
    return [modifier["id"] for modifier in scored["modifiers"]]


def test_profiles_are_reviewable_json():

    config = context_filter.load_profiles()

    assert config["profiles"] and all({"id", "ecosystems", "names", "keywords", "categories", "factor"} <= set(profile)
                                      for profile in config["profiles"])
    assert any("pypi" in profile["ecosystems"] for profile in config["profiles"])


def test_test_path_reduces_signal():
    # Scenario (g) at the filter level.

    scored = context_filter.score_hit(hit("js.proc.exec", "process_execution", file="test/helper.js"), INTRODUCED, context())
    plain = context_filter.score_hit(hit("js.proc.exec", "process_execution"), INTRODUCED, context())

    assert modifier_ids(scored) == ["test_path"]
    assert scored["signal"] < plain["signal"] * 0.5
    assert scored["severity"] == "info"


def test_test_path_not_applied_to_introduced_entry_point():

    scored = context_filter.score_hit(
        hit("js.proc.exec", "process_execution", file="test/run.js"), INTRODUCED,
        context(entry_points=["test/run.js"]),
    )

    assert "test_path" not in modifier_ids(scored)
    assert "entry_point" in modifier_ids(scored)


def test_declared_purpose_by_name_and_keywords():

    by_name = context_filter.score_hit(hit("js.net.request", "network_access"), INTRODUCED, context(name="axios"))
    by_words = context_filter.score_hit(hit("js.proc.exec", "process_execution"), INTRODUCED,
                                        context(description="A command line build tool"))
    unrelated = context_filter.score_hit(hit("js.proc.exec", "process_execution"), INTRODUCED,
                                         context(description="Left pad strings"))

    assert "declared_purpose" in modifier_ids(by_name)
    assert "declared_purpose" in modifier_ids(by_words)
    assert modifier_ids(unrelated) == []


def test_declared_purpose_never_reduces_high_severity_rules():

    scored = context_filter.score_hit(hit("env.bulk_enumeration", "env_access"), INTRODUCED,
                                      context(description="Terminal colors and config loader"))

    assert "declared_purpose" not in modifier_ids(scored)
    assert scored["severity"] == "high"


def test_pre_existing_is_reduced_heavily():

    scored = context_filter.score_hit(hit("js.proc.exec", "process_execution"), PRE_EXISTING, context())

    assert modifier_ids(scored) == ["pre_existing"]
    assert scored["signal"] == round(0.5 * 0.25, 4)
    assert scored["severity"] == "info"


def test_install_time_boost_and_no_baseline_confidence():

    scored = context_filter.score_hit(
        hit("js.net.request", "network_access", file="setup.js"), {"status": "no_baseline", "moved_from": None},
        context(install_targets=["setup.js"]),
    )

    assert "install_time" in modifier_ids(scored)
    assert scored["severity"] == "high"
    assert scored["confidence"] < 0.9


def test_combination_network_with_secrets():

    hits = [hit("js.net.request", "network_access", line=3), hit("env.read_sensitive", "env_access", line=4)]
    combos = context_filter.combination_hits(hits, [INTRODUCED, INTRODUCED], context(), {})

    assert [combo.rule_id for combo, _ in combos] == ["combo.network_with_secrets"]
    assert combos[0][0].data["label"] == "combination pattern"


def test_combination_needs_the_same_file_and_active_status():

    hits = [hit("js.net.request", "network_access", file="a.js"), hit("env.read_sensitive", "env_access", file="b.js")]

    assert context_filter.combination_hits(hits, [INTRODUCED, INTRODUCED], context(), {}) == []

    same = [hit("js.net.request", "network_access"), hit("env.read_sensitive", "env_access")]

    assert context_filter.combination_hits(same, [PRE_EXISTING, PRE_EXISTING], context(), {}) == []


def test_combinations_never_drop_below_medium():

    combo = hit("combo.decode_execute", "combination", file="test/x.js")
    scored = context_filter.score_hit(combo, PRE_EXISTING, context(name="axios"))

    assert scored["severity"] == "medium"
    assert scored["signal"] >= 0.4
    assert modifier_ids(scored) == ["pre_existing"]


def test_new_entry_point_without_capabilities_is_info():
    # es-errors / gopd added plain exports files: new API, not new behavior.

    quiet = hit("manifest.entry_point_new_file", "entry_point_change", file="package.json", target_capabilities=[])
    active = hit("manifest.entry_point_new_file", "entry_point_change", file="package.json",
                 target_capabilities=["network_access"])

    assert context_filter.score_hit(quiet, INTRODUCED, context())["severity"] == "info"
    assert context_filter.score_hit(active, INTRODUCED, context())["severity"] == "medium"


def test_modifiers_are_recorded_with_reasons():

    scored = context_filter.score_hit(hit("js.net.request", "network_access", file="examples/demo.js"), PRE_EXISTING,
                                      context(name="axios"))

    assert {modifier["id"] for modifier in scored["modifiers"]} == {"pre_existing", "test_path", "declared_purpose"}
    assert all(modifier["reason"] and modifier["factor"] > 0 for modifier in scored["modifiers"])
