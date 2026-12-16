"""
Context-aware false-positive reduction and combination patterns.

score(hits, statuses, context) turns classified hits into scored hits:
base severity and signal strength from the rule, then transparent
multiplicative modifiers, each recorded (id, factor, reason) so a
finding shows exactly why its signal is what it is. The factors live in
context_profiles.json, next to the declared-purpose profiles.

    pre_existing / pre_existing_moved   behavior already in the baseline
    test_path            test/, tests/, __tests__/, examples/, docs/,
                         benchmark/, fixtures/ ... (not applied to
                         introduced behavior that is also in an entry
                         point or install target)
    declared_purpose     the package says it does this (an HTTP client
                         using network APIs, a CLI using child_process,
                         rimraf deleting files); matched on name,
                         description and keywords
    entry_point          introduced behavior in main/bin/exports or a
                         console_scripts module (boost)
    install_time         behavior in a file run at install time
                         (lifecycle script target, setup.py, .pth) (boost)
    prepare_only         npm "prepare" runs only for git/local installs
    platform_wheel_binary  binaries in a platform wheel are expected
                         unless new
    compiled_package     a new binary in a platform artifact of a package
                         whose baseline already ships native binaries
                         (a new extension module, not a new kind of code)
    documentation_text / message_text
                         a URL, IP or credential path inside a docstring
                         or doc-named value / a warning, log or exception
                         message (Python): a reference in text, not code
                         that uses it
    own_namespace        an environment variable named after the package
                         (PANDAS_FUTURE in pandas): its own configuration

Severity moves with the combined factor: at most 0.3 -> two levels
down, at most 0.6 -> one level down, at least 1.25 -> one level up.

Combination patterns (corroboration) are added as their own hits and
can only be reduced by "pre_existing", never below severity medium and
signal 0.4:

    combo.network_with_secrets           network + sensitive/bulk env or
                                         credential path, same file
    combo.decode_execute                 decode-then-execute
    combo.install_runs_obfuscated_new_file  install script runs a new file
                                         with obfuscation/dynamic code
    combo.install_time_network           network/process access in
                                         install-time code
    combo.import_time_exfiltration       __init__.py module-level
                                         network + env access
"""

import json
import posixpath
import re
from functools import lru_cache
from pathlib import Path

from ml_engines.behavioral.capability_rules import RULES_BY_ID, SEVERITY_ORDER
from ml_engines.behavioral.models import CapabilityHit


PROFILES_PATH = Path(__file__).resolve().parent / "context_profiles.json"

NETWORK_RULES = {
    "js.net.request", "js.net.global", "js.net.module", "js.net.library", "net.ip_literal",
    "py.net.module", "py.net.request",
}

SECRET_RULES = {"env.read_sensitive", "env.bulk_enumeration", "cred.path_literal"}

PROCESS_RULES = {"js.proc.exec", "js.proc.shell_download", "py.proc.exec", "py.proc.shell_download"}

DYNAMIC_CATEGORIES = {"dynamic_code_execution"}

ACTIVE = ("introduced", "no_baseline")

STRING_RULES = {"net.url_literal", "net.ip_literal", "cred.path_literal"}

OWN_ENV_RULES = {"env.read", "env.read_benign"}


@lru_cache(maxsize=1)
def load_profiles() -> dict:

    with PROFILES_PATH.open(encoding="utf-8") as handle:
        return json.load(handle)


def words(*values) -> set:

    found = set()

    for value in values:

        if isinstance(value, str):
            found.update(part for part in re.split(r"[^a-z0-9+]+", value.lower()) if part)

        elif isinstance(value, (list, tuple)):
            for item in value:
                if isinstance(item, str):
                    found.update(part for part in re.split(r"[^a-z0-9+]+", item.lower()) if part)

    return found


def purpose_profiles(ecosystem: str, name: str, description, keywords) -> list:
    """
    Profiles the package matches: (profile id, categories, factor,
    reason).
    """

    config = load_profiles()
    vocabulary = words(description, keywords, name)
    lowered = (name or "").lower()
    matched = []

    for profile in config["profiles"]:

        if ecosystem not in profile["ecosystems"]:
            continue

        if lowered in profile["names"]:
            reason = f"package {name} is listed in profile {profile['id']}"
        else:
            hits = sorted(vocabulary & set(profile["keywords"]))

            if not hits:
                continue

            reason = f"package metadata mentions {', '.join(hits[:3])}"

        matched.append((profile["id"], set(profile["categories"]), profile["factor"], reason))

    return matched


def is_test_path(path: str) -> bool:

    segments = set(load_profiles()["test_path_segments"])
    parts = path.lower().split("/")

    return any(part in segments for part in parts[:-1]) or bool(
        re.search(r"(?:^|[._-])(?:test|spec)s?\.[a-z]+$", parts[-1])
    )


def shift(severity: str, steps: int, ceiling: str = "high") -> str:

    index = SEVERITY_ORDER.index(severity) + steps
    top = max(SEVERITY_ORDER.index(ceiling), SEVERITY_ORDER.index(severity))

    return SEVERITY_ORDER[max(0, min(index, top))]


class Context:
    """
    What the filter knows about the package.
    """

    def __init__(self, ecosystem, name, description=None, keywords=None, entry_points=(), install_targets=(),
                 baseline_native_binaries=0):

        self.ecosystem = ecosystem
        self.name = name
        self.baseline_native_binaries = baseline_native_binaries
        # PANDAS_ for pandas, SCIKIT_LEARN_ for scikit-learn.
        self.env_prefix = re.sub(r"[^A-Z0-9]+", "_", (name or "").split("/")[-1].upper()).strip("_") + "_"
        self.entry_points = set(entry_points)
        self.install_targets = set(install_targets)

        if ecosystem == "pypi":
            self.install_targets.add("setup.py")

        self.profiles = purpose_profiles(ecosystem, name, description, keywords)


def score_hit(hit, status, context: Context) -> dict:

    rule = RULES_BY_ID[hit.rule_id]
    config = load_profiles()
    modifiers = []
    severity = hit.data.get("severity") if hit.rule_id == "archive.anomaly" else rule.base_severity
    severity = severity or rule.base_severity
    signal = rule.base_signal
    confidence = hit.confidence
    combination = rule.category == "combination"

    def modify(identifier, factor, reason):
        modifiers.append({"id": identifier, "factor": factor, "reason": reason})

    if status["status"] == "pre_existing":
        if combination:
            modify("pre_existing", config["combination_pre_existing_factor"], "the same pattern exists in the baseline")
        else:
            modify("pre_existing", config["pre_existing_factor"], "already present in the baseline version")

    elif status["status"] == "pre_existing_moved":
        moved = status.get("moved_from") or {}
        modify("pre_existing_moved", config["pre_existing_moved_factor"],
               f"present in the baseline in {moved.get('path')} (similarity {moved.get('similarity')})")

    elif status["status"] == "no_baseline":
        confidence *= config["no_baseline_confidence_factor"]

    if not combination:

        in_entry = hit.file in context.entry_points or hit.file in context.install_targets

        if is_test_path(hit.file) and not (status["status"] in ACTIVE and in_entry):
            modify("test_path", config["test_path_factor"], "file is under a test, example, docs or benchmark path")

        # A stated purpose explains ordinary use of a capability, never
        # the high-severity forms (bulk or credential env reads,
        # shell downloads, deleting the home directory).
        if rule.base_severity not in ("high", "critical"):
            for profile_id, categories, factor, reason in context.profiles:
                if rule.category in categories:
                    modify("declared_purpose", factor, f"{reason} (profile {profile_id})")
                    break

        if status["status"] in ACTIVE and hit.file in context.entry_points:
            modify("entry_point", config["entry_point_factor"], "file is a package entry point")

        if hit.file in context.install_targets and rule.category not in ("install_script", "import_time_execution"):
            modify("install_time", config["install_time_factor"], "file runs at install time")

        if hit.rule_id == "manifest.entry_point_new_file" and hit.data.get("target_capabilities") == []:
            modify("no_target_capabilities", config["no_target_capabilities_factor"],
                   "the new entry point file has no flagged capabilities (new API surface only)")

        if hit.data.get("prepare_only"):
            modify("prepare_only", config["prepare_only_factor"], "prepare runs only for git or local installs")

        if (
            hit.rule_id == "native.binary_file"
            and context.ecosystem == "pypi"
            and hit.data.get("pure_artifact") is False
            and status["status"] != "introduced"
        ):
            modify("platform_wheel_binary", config["platform_wheel_binary_factor"],
                   "platform-specific wheels are expected to contain binaries")

        if hit.rule_id == "native.binary_file" and context.ecosystem == "pypi" and hit.data.get("pure_artifact"):
            modify("unexpected_binary", config["unexpected_binary_factor"],
                   "binary inside an sdist or pure (none-any) wheel, where none is expected")

        if (
            hit.rule_id == "native.binary_file"
            and status["status"] == "introduced"
            and hit.data.get("pure_artifact") is not True
            and context.baseline_native_binaries > 0
        ):
            modify("compiled_package", config["compiled_package_factor"],
                   f"the baseline already ships {context.baseline_native_binaries} native binaries; "
                   "a new extension module is expected in a compiled package")

        text_context = hit.data.get("text_context")

        if hit.rule_id in STRING_RULES and text_context == "documentation":
            modify("documentation_text", config["documentation_text_factor"],
                   "the value is in documentation (docstring), not in code that uses it")

        elif hit.rule_id in STRING_RULES and text_context == "message":
            modify("message_text", config["message_text_factor"],
                   "the value is in a warning, log or exception message, not in code that uses it")

        variable = hit.data.get("variable") or ""

        if hit.rule_id in OWN_ENV_RULES and len(context.env_prefix) > 3 and variable.upper().startswith(context.env_prefix):
            modify("own_namespace", config["own_namespace_factor"],
                   f"{variable} is named after the package (its own configuration setting)")

    factor = 1.0

    for modifier in modifiers:
        factor *= modifier["factor"]

    signal = min(signal * factor, 1.0)

    if factor <= 0.3:
        severity = shift(severity, -2)
    elif factor <= 0.6:
        severity = shift(severity, -1)
    elif factor >= 1.25:
        severity = shift(severity, 1)

    if combination:
        if SEVERITY_ORDER.index(severity) < SEVERITY_ORDER.index("medium"):
            severity = "medium"
        signal = max(signal, 0.4)

    if hit.source == "regex":
        confidence = min(confidence, 0.5)

    return {
        "hit": hit,
        "status": status["status"],
        "moved_from": status.get("moved_from"),
        "severity": severity,
        "signal": round(signal, 4),
        "confidence": round(min(max(confidence, 0.0), 1.0), 4),
        "modifiers": modifiers,
    }


def combined_status(*statuses) -> dict:

    values = {status["status"] for status in statuses}

    if values <= {"introduced"}:
        return {"status": "introduced", "moved_from": None}

    if "no_baseline" in values:
        return {"status": "no_baseline", "moved_from": None}

    if "introduced" in values:
        return {"status": "introduced", "moved_from": None}

    return {"status": "pre_existing", "moved_from": None}


def combination_hits(hits, statuses, context: Context, file_metrics: dict) -> list:
    """
    [(CapabilityHit, status)] for the corroborating combinations.
    """

    results = []
    by_file = {}

    for hit, status in zip(hits, statuses):
        by_file.setdefault(hit.file, []).append((hit, status))

    def combo(rule_id, anchor, parts, status, extra=None):

        rule = RULES_BY_ID[rule_id]
        results.append((CapabilityHit(
            rule_id=rule_id,
            category="combination",
            api=" + ".join(sorted({part.rule_id for part in parts}))[:120],
            file=anchor.file,
            line=anchor.line,
            column=anchor.column,
            snippet=anchor.snippet,
            source="combination",
            confidence=min(part.confidence for part in parts),
            data={
                "pattern": rule_id.split(".", 1)[1],
                "label": "combination pattern",
                "parts": [
                    {"rule_id": part.rule_id, "api": part.api, "line": part.line} for part in parts[:6]
                ],
                **(extra or {}),
            },
        ), status))

        return rule

    for path, items in sorted(by_file.items()):

        active = [(hit, status) for hit, status in items if status["status"] in ACTIVE]

        # Strongest network evidence first (calls and IPs before imports).
        network = sorted(
            [(hit, status) for hit, status in active if hit.rule_id in NETWORK_RULES],
            key=lambda item: (item[0].rule_id in ("js.net.module", "js.net.library", "py.net.module"), item[0].line or 0),
        )
        secrets = [(hit, status) for hit, status in active if hit.rule_id in SECRET_RULES]

        if network and secrets:
            anchor = secrets[0][0]
            combo("combo.network_with_secrets", anchor, [network[0][0], secrets[0][0]],
                  combined_status(network[0][1], secrets[0][1]))

        for hit, status in items:
            if hit.rule_id == "obf.decode_then_execute":
                combo("combo.decode_execute", hit, [hit], dict(status))
                break

        if path in context.install_targets:
            risky = [
                (hit, status) for hit, status in active
                if hit.rule_id in NETWORK_RULES | PROCESS_RULES and hit.rule_id not in ("js.net.module", "py.net.module")
            ]

            if risky:
                combo("combo.install_time_network", risky[0][0], [hit for hit, _ in risky[:4]], risky[0][1],
                      {"install_target": path})

        if context.ecosystem == "pypi" and posixpath.basename(path) == "__init__.py":
            module_level = [(hit, status) for hit, status in active if hit.data.get("module_level")]
            net = [item for item in module_level if item[0].rule_id in NETWORK_RULES and item[0].rule_id != "py.net.module"]
            env = [item for item in module_level if item[0].rule_id in SECRET_RULES]

            if net and env:
                combo("combo.import_time_exfiltration", env[0][0], [net[0][0], env[0][0]],
                      combined_status(net[0][1], env[0][1]))

    # Install script running a newly added file with obfuscation or
    # dynamic code execution.
    for hit, status in zip(hits, statuses):

        if hit.rule_id != "install.runs_new_file" or status["status"] != "introduced":
            continue

        target = hit.data.get("target")
        metrics = file_metrics.get(target)
        target_hits = [item for item, _ in by_file.get(target, [])]
        dynamic = [item for item in target_hits if item.category in DYNAMIC_CATEGORIES or item.rule_id == "obf.decode_then_execute"]

        if (metrics is not None and metrics.obfuscated) or dynamic:
            combo("combo.install_runs_obfuscated_new_file", hit, [hit] + dynamic[:3], {"status": "introduced", "moved_from": None},
                  {"target": target, "target_obfuscated": bool(metrics and metrics.obfuscated)})

    # setup.py command override + network/process in setup.py is
    # covered by combo.install_time_network (setup.py is an install
    # target).
    return results


def score(hits, statuses, context: Context, file_metrics: dict) -> list:
    """
    Scored hits, combinations included.
    """

    scored = [score_hit(hit, status, context) for hit, status in zip(hits, statuses)]

    for hit, status in combination_hits(hits, statuses, context, file_metrics):
        scored.append(score_hit(hit, status, context))

    return scored
