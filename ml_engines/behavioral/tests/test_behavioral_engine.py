"""
Engine 1 end to end: the 14 synthetic npm scenarios (a-n), the
no-execution sentinel, process-pool timeouts and the analysis cache.
"""

import builtins
import os
import subprocess
from dataclasses import replace

import pytest

from ml_engines.behavioral import behavioral_engine
from ml_engines.behavioral.behavioral_engine import BehavioralEngine, BehavioralResult, analyze_payload
from ml_engines.behavioral.testing_packages import scenario_pair, slow_worker
from ml_engines.common.finding import Engine
from ml_engines.package_acquisition.cache import AcquisitionCache


SEVERITY = ["info", "low", "medium", "high", "critical"]


def analyze(name, **options):
    return BehavioralEngine(isolation="inline", **options).analyze(scenario_pair(name))


def introduced(result):
    return [finding for finding in result.findings if finding.introduced is True]


def categories(findings):
    return {finding.category for finding in findings}


def at_least(severity, minimum):
    return SEVERITY.index(severity) >= SEVERITY.index(minimum)


def assert_finding_contract(result):

    for finding in result.findings:

        assert finding.engine == Engine.BEHAVIORAL
        assert finding.evidence, finding.title
        assert finding.recommendations, finding.title
        assert finding.limitations, finding.title

        for evidence in finding.evidence:
            assert evidence.file
            assert evidence.data["rule_id"]
            assert "introduced_status" in evidence.data
            assert evidence.snippet is None or len(evidence.snippet) <= 240

        source_hits = [evidence for evidence in finding.evidence if evidence.data["source"] in ("ast", "regex")]
        assert all(evidence.line for evidence in source_hits), finding.title


# ------------------------------------------------------------
# SCENARIOS
# ------------------------------------------------------------

def test_a_benign_patch_has_zero_introduced_findings():

    result = analyze("npm_a_benign_patch")

    assert result.status == "analyzed"
    assert introduced(result) == []
    assert result.package_signal == 0.0


def test_b_network_and_env_exfiltration_combination():

    result = analyze("npm_b_exfil")
    new = introduced(result)
    combo = next(finding for finding in new if finding.category == "combination")

    assert {"network_access", "env_access"} <= categories(new)
    assert at_least(combo.severity.value, "high")
    assert combo.evidence[0].data["label"] == "combination pattern"
    assert combo.title.startswith("New combination pattern introduced in 1.2.4")
    assert result.package_signal > 0.8
    assert_finding_contract(result)


def test_c_postinstall_running_new_obfuscated_decode_eval_file():

    result = analyze("npm_c_postinstall_obfuscated")
    new = introduced(result)

    assert {"install_script", "obfuscation", "dynamic_code_execution", "combination"} <= categories(new)
    critical = [finding for finding in new if finding.severity.value == "critical"]
    assert critical and critical[0].evidence[0].data["rule_id"] == "combo.install_runs_obfuscated_new_file"
    assert any("--ignore-scripts" in text for text in critical[0].recommendations)
    assert_finding_contract(result)


def test_d_pre_existing_child_process_in_cli_is_low_signal():

    result = analyze("npm_d_cli_preexisting")
    process = [finding for finding in result.findings if finding.category == "process_execution"]

    assert process and all(finding.introduced is False for finding in process)
    assert all(finding.signal_strength < 0.1 and finding.severity.value in ("info", "low") for finding in process)
    assert result.package_signal == 0.0
    assert "already present in 3.0.9" in process[0].title


def test_e_moved_file_is_pre_existing_moved():

    result = analyze("npm_e_moved")
    network = [finding for finding in result.findings if finding.category == "network_access"]

    assert network and all(finding.introduced is False for finding in network)
    assert all(finding.evidence[0].data["introduced_status"] == "pre_existing_moved" for finding in network)
    assert introduced(result) == []


def test_f_minified_bundle_is_info_only():

    result = analyze("npm_f_minified")

    assert [finding.category for finding in result.findings] == ["minified_code"]
    assert result.findings[0].severity.value == "info"
    assert "obfuscation" not in categories(result.findings)


def test_g_capability_only_under_test_is_reduced():

    result = analyze("npm_g_test_only")
    process = [finding for finding in result.findings if finding.category == "process_execution"]

    assert process and all(finding.severity.value == "info" for finding in process)
    assert all("test_path" in [item["id"] for item in finding.evidence[0].data["modifiers"]] for finding in process)


def test_h_rm_sync_on_home_directory_is_high():

    result = analyze("npm_h_rm_home")
    destructive = next(finding for finding in result.findings if finding.category == "filesystem_destructive")

    assert destructive.introduced is True
    assert at_least(destructive.severity.value, "high")
    assert destructive.evidence[0].line == 5
    assert "fs.rmSync" in destructive.evidence[0].snippet


def test_i_destructured_alias_is_detected():

    result = analyze("npm_i_alias")
    finding = next(finding for finding in result.findings if finding.evidence[0].data["rule_id"] == "js.proc.exec")

    assert finding.introduced is True
    assert finding.evidence[0].data["api"] == "child_process.exec"
    assert finding.evidence[0].line == 2


def test_j_dynamic_require():

    result = analyze("npm_j_dynamic_require")
    dynamic = next(finding for finding in result.findings if finding.category == "dynamic_code_execution")

    assert dynamic.evidence[0].data["rule_id"] == "js.dyn.require"
    assert dynamic.introduced is True
    assert any("dynamically constructed module names" in text for text in dynamic.limitations)


def test_k_unparseable_file_uses_fallback_with_reduced_confidence():

    result = analyze("npm_k_unparseable")
    process = [finding for finding in result.findings if finding.category == "process_execution"]

    assert process and all(finding.confidence <= 0.6 for finding in process)
    assert any("regex fallback" in text for text in result.limitations)
    assert result.stats["files_fallback"] == 1
    assert result.confidence < 0.6


def test_l_no_baseline_never_says_new():

    result = analyze("npm_l_no_baseline")

    assert result.status == "baseline_unavailable"
    assert result.baseline_reason == "first_release"
    assert result.findings and all(finding.introduced is None for finding in result.findings)
    assert all(finding.baseline_version is None for finding in result.findings)

    for finding in result.findings:
        assert "new" not in finding.title.lower().split()
        assert "introduced" not in finding.title.lower()
        assert "no baseline" in finding.title

    assert result.confidence < 0.9 * 0.75
    assert result.package_signal > 0
    assert_finding_contract(result)


def test_m_bidi_characters_are_flagged():

    result = analyze("npm_m_bidi")
    trojan = next(finding for finding in result.findings if finding.evidence[0].data["rule_id"] == "obf.trojan_source")

    assert trojan.introduced is True
    assert at_least(trojan.severity.value, "high")
    assert "‮" not in (trojan.evidence[0].snippet or "")


def test_n_cache_hit_is_identical_and_version_bump_invalidates(tmp_path, monkeypatch):

    cache = AcquisitionCache(tmp_path / "cache")
    pair = scenario_pair("npm_b_exfil")

    try:
        engine = BehavioralEngine(cache=cache, isolation="inline")
        first = engine.analyze(pair)
        second = engine.analyze(pair)

        assert engine.stats["cache_hits"] == 1
        assert second.to_dict() == first.to_dict()

        monkeypatch.setattr(behavioral_engine, "ANALYZER_VERSION", "999.0.0")
        bumped = BehavioralEngine(cache=cache, isolation="inline")
        bumped.analyze(pair)

        assert bumped.stats["cache_hits"] == 0
    finally:
        cache.close()


# ------------------------------------------------------------
# CONTRACTS AND SAFETY
# ------------------------------------------------------------

def test_every_scenario_honours_the_finding_contract():

    for name in ("npm_c_postinstall_obfuscated", "npm_h_rm_home", "npm_i_alias", "npm_m_bidi", "npm_e_moved"):
        assert_finding_contract(analyze(name))


def test_result_round_trips_through_dict():

    result = analyze("npm_c_postinstall_obfuscated")

    assert BehavioralResult.from_dict(result.to_dict()).to_dict() == result.to_dict()
    assert result.to_dict(include_findings=False)["finding_ids"] == [finding.id for finding in result.findings]


def test_analysis_never_executes_package_code(monkeypatch):

    def forbidden(name):
        def sentinel(*args, **kwargs):
            raise AssertionError(f"{name} was called during analysis")
        return sentinel

    monkeypatch.setattr(subprocess, "Popen", forbidden("subprocess.Popen"))
    monkeypatch.setattr(subprocess, "run", forbidden("subprocess.run"))
    monkeypatch.setattr(os, "system", forbidden("os.system"))
    monkeypatch.setattr(builtins, "eval", forbidden("eval"))
    monkeypatch.setattr(builtins, "exec", forbidden("exec"))
    monkeypatch.setattr(builtins, "__import__", builtins.__import__)

    for name in ("npm_c_postinstall_obfuscated", "npm_b_exfil", "npm_k_unparseable"):
        assert analyze(name).status == "analyzed"


def test_missing_installed_sources_are_source_unavailable():

    pair = scenario_pair("npm_a_benign_patch")
    pair = replace(pair, installed=replace(pair.installed, artifacts=[], status="integrity_mismatch"))
    result = BehavioralEngine(isolation="inline").analyze(pair)

    assert result.status == "source_unavailable"
    assert result.findings == []
    assert "integrity_mismatch" in result.limitations[0]


def test_unreadable_baseline_is_baseline_unavailable():

    pair = scenario_pair("npm_b_exfil")
    pair = replace(pair, baseline=replace(pair.baseline, artifacts=[], status="not_found"))
    result = BehavioralEngine(isolation="inline").analyze(pair)

    assert result.status == "baseline_unavailable"
    assert "baseline sources unavailable (not_found)" in result.baseline_reason
    assert all(finding.introduced is None for finding in result.findings)


def test_worker_exception_is_an_error_result():

    def broken(payload):
        raise ValueError("boom")

    result = BehavioralEngine(isolation="inline", worker=broken).analyze(scenario_pair("npm_a_benign_patch"))

    assert result.status == "error"
    assert "ValueError" in result.limitations[0]


def test_analyze_payload_is_deterministic():

    engine = BehavioralEngine(isolation="inline")
    payload, _ = engine.prepare(scenario_pair("npm_c_postinstall_obfuscated"))
    first, second = analyze_payload(payload), analyze_payload(payload)

    first.pop("duration_seconds"), second.pop("duration_seconds")

    assert first == second


# ------------------------------------------------------------
# PROCESS POOL
# ------------------------------------------------------------

@pytest.mark.slow
def test_process_pool_matches_inline_results():

    pairs = [scenario_pair(name) for name in ("npm_b_exfil", "npm_h_rm_home")]
    pooled = BehavioralEngine(max_workers=2).analyze_many(pairs)
    inline = BehavioralEngine(isolation="inline").analyze_many(pairs)

    for key in inline:
        left, right = pooled[key].to_dict(), inline[key].to_dict()
        left.pop("duration_seconds"), right.pop("duration_seconds")
        assert left == right


@pytest.mark.slow
def test_per_package_timeout_and_scan_continues():

    slow, fast = scenario_pair("npm_b_exfil"), scenario_pair("npm_a_benign_patch")
    engine = BehavioralEngine(timeout_seconds=3, max_workers=1, worker=slow_worker)

    results = engine.analyze_many(
        [slow, fast],
        metadata={slow.key: {"test_sleep_seconds": 60}},
    )

    assert results[slow.key].status == "timeout"
    assert "exceeded 3 s" in results[slow.key].limitations[0]
    assert results[fast.key].status == "analyzed"
    assert engine.stats["timed_out"] == 1
    assert engine.stats["worker_restarts"] == 1
