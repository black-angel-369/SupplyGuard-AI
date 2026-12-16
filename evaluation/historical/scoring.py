"""
Scoring of pre-registered indicators (Phase 9).

Per indicator and mode:

    TP           (polarity "present") a finding / signal of the right
                 engine and category for the right package version (and
                 rule ids / file glob / introduced status when given)
    FN           the inputs were available and nothing matched
    unavailable  an input was missing (artifact, baseline, metadata,
                 repository snapshot, engine status); the reason says which
    absent_ok    (polarity "absent") nothing matched, as pre-registered
    observed     (polarity "absent") it matched although it was expected
                 absent

Findings on case packages that no indicator matched are listed as
"unexpected" for manual adjudication (adjudication.csv, written by a
person; the tool never labels them). Controls count FP candidates.
"""

import csv
from pathlib import Path

from evaluation.historical.manifest import matches_glob


ACTIVE_SEVERITIES = ("medium", "high", "critical")

FP_LEVELS = ("medium", "high", "critical")


def normalized(ecosystem, name):
    return name.replace("_", "-").replace(".", "-").lower() if ecosystem == "pypi" else name


def categories_of(indicator):
    category = indicator["category"]
    return category if isinstance(category, list) else [category]


def finding_rule_ids(finding):

    if "rule_id" in finding:
        return {finding["rule_id"]} if finding.get("rule_id") else set()

    return {item.get("data", {}).get("rule_id") for item in finding.get("evidence") or []} - {None}


def finding_files(finding):

    if "file" in finding:
        return [finding["file"]] if finding.get("file") else []

    return [item.get("file") for item in finding.get("evidence") or [] if item.get("file")]


def evidence_of(finding):
    """
    Short evidence summary for the report (snippets are already <= 240
    characters and control-character free).
    """

    if "evidence" in finding:
        first = (finding.get("evidence") or [{}])[0]
        location = first.get("file")
        location = f"{location}:{first.get('line')}" if location and first.get("line") is not None else location
        return {"title": finding.get("title"), "location": location, "snippet": first.get("snippet")}

    location = finding.get("file")
    location = f"{location}:{finding.get('line')}" if location and finding.get("line") is not None else location

    return {"title": finding.get("title"), "location": location, "snippet": finding.get("snippet")}


def finding_key(finding):
    return finding.get("id") or f"{finding['engine']}:{finding['category']}:{finding.get('file')}:{finding.get('line')}:{finding.get('rule_id')}"


# ============================================================
# CONTEXT OF ONE RUN
# ============================================================

class RunView:
    """
    What scoring needs from one run of one case in one mode.

    result: the orchestrator's UnifiedScanResult (or None when the case
    has no npm / PyPI package). adapters: {package name: adapter output}.
    available: {package name: {"artifact", "baseline", "repository",
    "release_history"}: bool}.
    """

    def __init__(self, case, result, adapters=None, available=None):

        self.case = case
        self.result = result or {}
        self.adapters = adapters or {}
        self.available = available or {}
        self.findings = list(self.result.get("findings") or [])

        for output in self.adapters.values():
            self.findings.extend(output.get("findings") or [])

        engines = self.result.get("engines") or {}
        self.behavioral = {
            (item["ecosystem"], normalized(item["ecosystem"], item["name"]), item["version"]): item
            for item in ((engines.get("behavioral") or {}).get("coverage") or {}).get("packages", [])
        }
        self.maintainer = {
            (item["ecosystem"], normalized(item["ecosystem"], item["name"]), item["version"]): item
            for item in ((engines.get("maintainer") or {}).get("coverage") or {}).get("packages", [])
        }
        self.typosquat_status = (engines.get("typosquat") or {}).get("ecosystems", {})

    def package(self, name):
        return next(item for item in self.case["packages"] if item["name"] == name)

    def ecosystem(self, package):
        return package.get("ecosystem") or self.case["ecosystem"]


# ============================================================
# AVAILABILITY
# ============================================================

def availability(view, indicator):
    """
    None if every input of the indicator is available, else the reason.
    """

    package = view.package(indicator["package"])
    ecosystem = view.ecosystem(package)
    version = package["malicious_version"]
    have = view.available.get(package["name"], {})
    key = (ecosystem, normalized(ecosystem, package["name"]), version)
    engine = indicator["engine"]

    for requirement in indicator.get("requires") or []:
        if not have.get(requirement):
            return f"{requirement.replace('_', ' ')} not supplied"

    if engine in ("behavioral", "integrity"):
        if not have.get("artifact"):
            return "malicious artifact not supplied"

        needs_baseline = indicator.get("introduced") is True or indicator.get("requires_baseline")

        if needs_baseline and not have.get("baseline"):
            return "baseline artifact not supplied"

        if engine == "behavioral":
            item = view.behavioral.get(key)

            if item is None:
                return "behavioral engine produced no result for the package"

            if item["status"] not in ("analyzed", "baseline_unavailable"):
                return f"behavioral status {item['status']}"

            if needs_baseline and item["status"] == "baseline_unavailable":
                return "baseline could not be analyzed"

    if engine == "maintainer":
        item = view.maintainer.get(key)

        if item is None:
            return "no maintainer result (metadata not requested)"

        if item["status"] != "analyzed":
            return f"metadata unavailable ({item['status']})"

    if engine == "typosquat" and view.typosquat_status.get(ecosystem) != "completed":
        return f"typosquat engine {view.typosquat_status.get(ecosystem, 'did not run')}"

    if engine == "release_adapter":
        output = view.adapters.get(package["name"])

        if output is None or output.get("status") != "analyzed":
            if categories_of(indicator) == ["new_releaser"] and output is not None:
                signal = output["signals"]["new_releaser"]
                return None if signal["status"] != "unavailable" else signal["detail"]

            return "release artifact not supplied"

        if set(categories_of(indicator)) & {"release_only_file", "release_differs_from_repo"} and not have.get("repository"):
            return "repository snapshot not supplied"

        if "new_high_entropy_test_file" in categories_of(indicator) and not have.get("baseline"):
            return "baseline release not supplied"

        if categories_of(indicator) == ["new_releaser"] and output["signals"]["new_releaser"]["status"] == "unavailable":
            return output["signals"]["new_releaser"]["detail"]

    return None


# ============================================================
# MATCHING
# ============================================================

def matches(view, indicator, finding):

    package = view.package(indicator["package"])
    ecosystem = view.ecosystem(package)
    categories = categories_of(indicator)

    if finding.get("engine") != indicator["engine"]:
        return False

    if "*" not in categories and finding.get("category") not in categories:
        return False

    if normalized(ecosystem, finding.get("package", "")) != normalized(ecosystem, package["name"]):
        return False

    if indicator["engine"] != "typosquat" and finding.get("version") not in (package["malicious_version"], "unknown"):
        return False

    if indicator.get("introduced") is True and finding.get("introduced") is not True:
        return False

    if indicator.get("rule_ids") and not (set(indicator["rule_ids"]) & finding_rule_ids(finding)):
        return False

    if indicator.get("file_glob") and not any(matches_glob(path, indicator["file_glob"]) for path in finding_files(finding)):
        return False

    return True


def maintainer_signal_hit(view, indicator):
    """
    Maintainer signals are checked on the engine's signal list (a weak
    signal can be observed without a finding).
    """

    package = view.package(indicator["package"])
    ecosystem = view.ecosystem(package)
    item = view.maintainer.get((ecosystem, normalized(ecosystem, package["name"]), package["malicious_version"]))

    if item is None:
        return []

    categories = categories_of(indicator)

    return [
        signal for signal in item.get("signals", [])
        if signal["status"] == "observed" and ("*" in categories or signal["name"] in categories or signal["id"] in categories)
    ]


def score_indicator(view, indicator, mode):

    polarity = indicator.get("polarity", "present")
    reason = availability(view, indicator)
    row = {
        "indicator_id": indicator["indicator_id"],
        "mode": mode,
        "engine": indicator["engine"],
        "category": indicator["category"],
        "package": indicator["package"],
        "polarity": polarity,
        "description": indicator["description"],
        "expected_note": indicator.get("expected_note"),
        "outcome": None,
        "reason": None,
        "matched": [],
        "evidence": None,
    }

    if reason is not None:
        row["outcome"], row["reason"] = "unavailable", reason
        return row

    matched = [finding for finding in view.findings if matches(view, indicator, finding)]
    signals = maintainer_signal_hit(view, indicator) if indicator["engine"] == "maintainer" else []

    if indicator["engine"] == "release_adapter" and categories_of(indicator) == ["new_releaser"]:
        output = view.adapters.get(indicator["package"]) or {}
        hit = output.get("signals", {}).get("new_releaser", {}).get("status") == "observed"
        signals = [{"id": "new_releaser", "name": "new_releaser", "explanation": output["signals"]["new_releaser"]["detail"]}] if hit else []

    hit = bool(matched or signals)
    row["matched"] = sorted({finding_key(finding) for finding in matched}) + [f"signal:{signal['id']}" for signal in signals]

    if matched:
        row["evidence"] = evidence_of(matched[0])
    elif signals:
        row["evidence"] = {"title": f"{signals[0]['id']} {signals[0]['name']}", "location": None,
                           "snippet": signals[0].get("explanation")}

    if polarity == "present":
        row["outcome"] = "TP" if hit else "FN"
    else:
        row["outcome"] = "observed" if hit else "absent_ok"

    return row


def score_case(view, mode):
    """
    (indicator rows, unexpected findings) for one case in one mode.
    """

    rows = [
        score_indicator(view, indicator, mode)
        for indicator in view.case["expected_indicators"]
        if indicator.get("mode", "both") in ("both", mode)
    ]

    used = {key for row in rows for key in row["matched"]}
    case_packages = {
        (view.ecosystem(package), normalized(view.ecosystem(package), package["name"]), package["malicious_version"])
        for package in view.case["packages"]
    }
    unexpected = []

    for finding in view.findings:
        ecosystem = finding.get("ecosystem") or view.case["ecosystem"]

        if finding.get("engine") == "release_adapter":
            package = next((item for item in view.case["packages"] if item["name"] == finding["package"]), None)
            ecosystem = view.ecosystem(package) if package else ecosystem

        key = (ecosystem, normalized(ecosystem, finding.get("package", "")), finding.get("version"))

        if key not in case_packages or finding_key(finding) in used:
            continue

        if finding.get("engine") == "behavioral" and finding.get("introduced") is False:
            # Behavior already in the baseline is context, not a finding about the release.
            continue

        unexpected.append({
            "finding_id": finding_key(finding),
            "case_id": view.case["case_id"],
            "mode": mode,
            "engine": finding.get("engine"),
            "category": finding.get("category"),
            "package": finding.get("package"),
            "version": finding.get("version"),
            "severity": finding.get("severity"),
            "introduced": finding.get("introduced"),
            **evidence_of(finding),
        })

    return rows, unexpected


def engine_totals(rows):
    """
    {engine: {TP, FN, unavailable, absent_ok, observed}}.
    """

    totals = {}

    for row in rows:
        counts = totals.setdefault(row["engine"], {"TP": 0, "FN": 0, "unavailable": 0, "absent_ok": 0, "observed": 0})
        counts[row["outcome"]] += 1

    return dict(sorted(totals.items()))


# ============================================================
# CONTROLS
# ============================================================

def control_fp(result, pairs, ecosystem):
    """
    Per control pair: unified level and the active findings with
    severity >= medium (FP candidates). Returns {"pairs": [...],
    "package_fp": n, "finding_fp": n, "packages": n}.
    """

    packages = {
        (item["ecosystem"], normalized(item["ecosystem"], item["package"]), item["version"]): item
        for item in (result or {}).get("packages", [])
    }
    findings = (result or {}).get("findings", [])
    rows = []

    for pair in pairs:
        key = (ecosystem, normalized(ecosystem, pair["name"]), pair["version"])
        assessment = packages.get(key)
        candidates = [
            finding for finding in findings
            if (finding["ecosystem"], normalized(finding["ecosystem"], finding["package"]), finding["version"]) == key
            and finding["severity"] in ACTIVE_SEVERITIES
            and not (finding["engine"] == "behavioral" and finding.get("introduced") is False)
        ]
        level = assessment["level"] if assessment else "missing"

        rows.append({
            "control_id": pair["control_id"],
            "package": f"{pair['name']} {pair['baseline_version']} -> {pair['version']}",
            "level": level,
            "priority": assessment["priority"] if assessment else None,
            "confidence": assessment["confidence"] if assessment else None,
            "package_fp_candidate": level in FP_LEVELS,
            "finding_fp_candidates": [
                {"finding_id": finding["id"], "engine": finding["engine"], "category": finding["category"],
                 "severity": finding["severity"], **evidence_of(finding)}
                for finding in candidates
            ],
            "coverage_gaps": assessment["coverage_gaps"] if assessment else ["no assessment"],
        })

    return {
        "ecosystem": ecosystem,
        "packages": len(rows),
        "package_fp": sum(row["package_fp_candidate"] for row in rows),
        "finding_fp": sum(len(row["finding_fp_candidates"]) for row in rows),
        "assessed": sum(row["level"] not in ("missing", "not_analyzed") for row in rows),
        "pairs": rows,
    }


# ============================================================
# ADJUDICATION (written by a person)
# ============================================================

ADJUDICATION_COLUMNS = ["finding_id", "case_id", "mode", "engine", "category", "package", "version", "title", "label", "notes"]


def read_adjudication(path):
    """
    {finding_id: {"label", "notes"}} from a person-written CSV; {} if absent.
    """

    if not Path(path).exists():
        return {}

    with open(path, newline="", encoding="utf-8") as handle:
        return {
            row["finding_id"]: {"label": row.get("label", ""), "notes": row.get("notes", "")}
            for row in csv.DictReader(handle) if row.get("finding_id")
        }


def write_adjudication_template(path, unexpected, existing):
    """
    A CSV of every unexpected finding with an empty label column (labels
    already written by a person are carried over, never invented).
    """

    with open(path, "w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=ADJUDICATION_COLUMNS)
        writer.writeheader()

        for row in unexpected:
            previous = existing.get(row["finding_id"], {})
            writer.writerow({
                **{key: row.get(key, "") for key in ADJUDICATION_COLUMNS if key not in ("label", "notes")},
                "label": previous.get("label", ""),
                "notes": previous.get("notes", ""),
            })
