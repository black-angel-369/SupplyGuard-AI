"""
Version diff semantics: file diff, fingerprints, moved files, manifest
changes and the no-baseline case.
"""

from ml_engines.behavioral import capability_extractor, package_diff
from ml_engines.behavioral.behavioral_engine import side_payload
from ml_engines.behavioral.models import SnapshotView
from ml_engines.behavioral.testing_packages import scenario_pair


def views(name):

    pair = scenario_pair(name)
    installed = SnapshotView.from_snapshot(side_payload(pair.installed)[0][0])
    baseline_payloads = side_payload(pair.baseline)[0]
    baseline = SnapshotView.from_snapshot(baseline_payloads[0]) if baseline_payloads else None

    return pair, installed, baseline


def run_diff(name):

    pair, installed, baseline = views(name)
    installed_profile = capability_extractor.extract(installed, pair.ecosystem)
    baseline_profile = capability_extractor.extract(baseline, pair.ecosystem) if baseline else None
    diff = package_diff.diff(installed_profile, baseline_profile, installed, baseline,
                             baseline_version=pair.selection.baseline_version, reason=pair.selection.reason)

    return installed_profile, diff


def statuses_by_rule(profile, diff):

    return {(hit.rule_id, hit.file): status["status"] for hit, status in zip(profile.hits, diff.statuses)}


def test_benign_patch_has_no_introduced_capabilities():
    # Scenario (a).

    profile, diff = run_diff("npm_a_benign_patch")

    assert diff.status == "compared"
    assert diff.files["counts"] == {"added": 0, "removed": 0, "modified": 2, "renamed": 0}
    assert "introduced" not in {status["status"] for status in diff.statuses}
    assert diff.manifest_hits == []


def test_introduced_capabilities_are_fingerprinted_per_file():
    # Scenario (b).

    profile, diff = run_diff("npm_b_exfil")
    statuses = statuses_by_rule(profile, diff)

    assert statuses[("js.net.request", "lib/index.js")] == "introduced"
    assert statuses[("env.bulk_enumeration", "lib/index.js")] == "introduced"
    assert statuses[("net.ip_literal", "lib/index.js")] == "introduced"


def test_pre_existing_capability():
    # Scenario (d).

    profile, diff = run_diff("npm_d_cli_preexisting")

    assert set(diff.statuses[index]["status"] for index, hit in enumerate(profile.hits)
               if hit.category == "process_execution") == {"pre_existing"}


def test_moved_file_is_pre_existing_moved():
    # Scenario (e).

    profile, diff = run_diff("npm_e_moved")
    moved = [status for hit, status in zip(profile.hits, diff.statuses) if hit.category == "network_access"]

    assert moved and all(status["status"] == "pre_existing_moved" for status in moved)
    assert moved[0]["moved_from"]["path"] == "lib/ping.js"
    assert moved[0]["moved_from"]["similarity"] >= 0.8
    # The new main points to the moved file, which is not "new code".
    assert diff.manifest_hits == []
    assert diff.manifest["moved_targets"] == [{"to": "src/ping.js", "from": "lib/ping.js"}]
    assert {"category": "network_access", "rule_id": "js.net.module", "api": "http", "file": "lib/ping.js"} not in diff.removed_capabilities


def test_renamed_file_is_detected_by_hash():

    _, installed, baseline = views("npm_a_benign_patch")
    baseline.files = {"old/index.js" if path == "index.js" else path: entry for path, entry in baseline.files.items()}
    baseline.files["old/index.js"] = dict(installed.files["index.js"])
    files = package_diff.file_diff(installed, baseline, capability_extractor.extract(installed, "npm"))

    assert files["renamed"] == [{"from": "old/index.js", "to": "index.js"}]
    assert files["counts"]["added"] == 0


def test_postinstall_added_and_new_install_target():
    # Scenario (c), manifest level.

    profile, diff = run_diff("npm_c_postinstall_obfuscated")
    rules = {hit.rule_id: hit for hit in diff.manifest_hits}

    assert diff.manifest["scripts_added"] == ["postinstall"]
    assert rules["manifest.lifecycle_script_added"].data["change"] == "added"
    assert rules["install.runs_new_file"].data["target"] == "setup.js"
    assert "setup.js" in diff.files["added"]
    assert "setup.js" in diff.files["new_high_entropy_files"]


def test_new_dependencies_are_listed():

    _, installed, baseline = views("npm_a_benign_patch")
    installed.package_json = {**installed.package_json, "dependencies": {"left-pad": "^1.3.0"}}
    profile = capability_extractor.extract(installed, "npm")
    diff = package_diff.diff(profile, capability_extractor.extract(baseline, "npm"), installed, baseline, "1.0.0")

    assert diff.manifest["dependencies_added"] == {"left-pad": "^1.3.0"}
    assert [hit.rule_id for hit in diff.manifest_hits] == ["manifest.new_dependency"]


def test_no_baseline_marks_every_hit_unknown():
    # Scenario (l).

    profile, diff = run_diff("npm_l_no_baseline")

    assert diff.status == "no_baseline"
    assert diff.reason == "first_release"
    assert profile.hits and all(status["status"] == "no_baseline" for status in diff.statuses)


def test_similarity_measures():

    text = "\n".join(f"line {index}" for index in range(100))

    assert package_diff.similarity(text, text) == 1.0
    assert package_diff.similarity(text, text.replace("line 5\n", "line five\n")) > 0.9
    assert package_diff.similarity(text, "completely different") < 0.2

    big = " ".join(f"token{index}" for index in range(60000))
    assert package_diff.similarity(big, big + " extra") > 0.99


def test_normalize_path_keeps_dotfiles():

    assert package_diff.normalize_path("./lib/./a.js") == "lib/a.js"
    assert package_diff.normalize_path(".eslintrc.js") == ".eslintrc.js"
