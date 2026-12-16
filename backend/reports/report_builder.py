"""
Structured scan report ("supplyguard-report/1.0", Phase 7).

build_report(result) turns a stored /api/v2 result (UnifiedScanResult,
schema 3.0) into a report dict whose top-level key order is part of the
format:

    report_format, report_metadata, executive_summary, scan_summary,
    suspicious_behaviors, package_code_changes, maintainer_warnings,
    typosquatting_findings, dependency_impact, risk_scores,
    evidence_appendix, mitigation_plan, limitations

Package-level sections are grouped by ecosystem ({"npm": [...],
"pypi": [...]}). The report only reorganizes what the engines produced;
it never adds findings or confidence. It never contains lockfile
contents, and e-mail addresses anywhere in it are replaced with
"[email removed]" (package-controlled strings such as code snippets can
contain them). All strings stay raw here; the PDF renderer escapes them.
"""

import re
from datetime import datetime, timezone

from ml_engines.maintainer.signals import APPLICABILITY, SIGNAL_NAMES
from ml_engines.risk_aggregation.unified_risk import DISCLAIMER, INTERPRETATION


REPORT_VERSION = "supplyguard-report/1.0"

SECTION_ORDER = (
    "report_format",
    "report_metadata",
    "executive_summary",
    "scan_summary",
    "suspicious_behaviors",
    "package_code_changes",
    "maintainer_warnings",
    "typosquatting_findings",
    "dependency_impact",
    "risk_scores",
    "evidence_appendix",
    "mitigation_plan",
    "limitations",
)

SEVERITY_ORDER = ("critical", "high", "medium", "low", "info")

LEVEL_ORDER = ("critical", "high", "medium", "low", "not_analyzed")

EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}")

MAX_IMPACT_REPORTS = 50

MAX_ROOT_PATHS = 3

FILENAME_UNSAFE = re.compile(r"[^A-Za-z0-9._-]+")


def scrub(value):
    """
    Deep copy of value with e-mail addresses removed from every string.
    """

    if isinstance(value, str):
        return EMAIL.sub("[email removed]", value)

    if isinstance(value, dict):
        return {scrub(key): scrub(item) for key, item in value.items()}

    if isinstance(value, (list, tuple)):
        return [scrub(item) for item in value]

    return value


def report_filename(report, extension) -> str:
    """
    supplyguard-report_<project>_<scan id prefix>.<ext>, reduced to
    [A-Za-z0-9._-].
    """

    metadata = report["report_metadata"]
    project = FILENAME_UNSAFE.sub("-", metadata.get("project_name") or "scan").strip("-.")[:60] or "scan"
    name = f"supplyguard-report_{project}_{(metadata.get('scan_id') or '')[:8]}.{extension}"

    return FILENAME_UNSAFE.sub("-", name)


def by_ecosystem(items, key=lambda item: item["ecosystem"]) -> dict:

    grouped = {}

    for item in items:
        grouped.setdefault(key(item), []).append(item)

    return {ecosystem: grouped[ecosystem] for ecosystem in ("npm", "pypi") if ecosystem in grouped}


def package_ref(package) -> str:

    return f"{package['package']}@{package['version']}"


# ============================================================
# SECTIONS
# ============================================================

def report_metadata(result) -> dict:

    scan = result.get("scan") or {}
    project = result.get("project") or {}

    return {
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z"),
        "report_version": REPORT_VERSION,
        "schema_version": result.get("schema_version"),
        "scan_id": result.get("scan_id"),
        "scan_created_at": scan.get("created_at"),
        "mode": scan.get("mode", "scan"),
        "project_name": project.get("name"),
        "input_kind": scan.get("input_kind"),
        "input_name": scan.get("input_name"),
        "input_sha256": scan.get("input_sha256"),
        "as_of": scan.get("as_of"),
        "manifests": {
            ecosystem: entry.get("manifests", []) for ecosystem, entry in (project.get("ecosystems") or {}).items()
        },
        "tool_version": scan.get("tool_version"),
        "engine_versions": scan.get("engine_versions") or {},
        "model_revision": scan.get("model_revision"),
    }


def executive_summary(result) -> dict:

    unified = result.get("unified") or {}
    scan = result.get("scan") or {}
    packages = result.get("packages") or []
    coverage = unified.get("coverage") or {}

    return {
        "project_score": unified.get("project_score"),
        "level": unified.get("level", "not_analyzed"),
        "confidence": unified.get("confidence"),
        "key_statement": unified.get("statement") or "No unified assessment is available for this scan.",
        "coverage": {
            "packages_total": coverage.get("packages_total", 0),
            "analyzed": coverage.get("analyzed", 0),
            "not_analyzed": coverage.get("not_analyzed", 0),
            "behavioral_percent": ((coverage.get("engines") or {}).get("behavioral") or {}).get("percent"),
        },
        "statements": list(unified.get("statements") or []),
        "distribution": unified.get("distribution") or {},
        "ecosystems": {
            ecosystem: {
                "project_score": entry.get("project_score"),
                "level": entry.get("level"),
                "confidence": entry.get("confidence"),
                "distribution": entry.get("distribution"),
                "statements": entry.get("statements", []),
            }
            for ecosystem, entry in (unified.get("ecosystems") or {}).items()
        },
        "top_packages": [
            {
                "ecosystem": item["ecosystem"],
                "package": item["package"],
                "version": item["version"],
                "level": item["level"],
                "priority": item["priority"],
                "suspicion": item["suspicion"],
                "confidence": item["confidence"],
                "summary": item.get("summary"),
            }
            for item in packages
            if item["status"] == "analyzed" and (item["priority"] or 0) > 0
        ][:10],
        "partial": bool((scan.get("budget") or {}).get("partial")),
        "partial_reasons": list((scan.get("budget") or {}).get("reasons") or []),
        "disclaimer": DISCLAIMER,
    }


def scan_summary(result) -> dict:

    scan = result.get("scan") or {}
    project = result.get("project") or {}
    ecosystems = result.get("ecosystems") or {}

    return {
        "project": project.get("name"),
        "mode": scan.get("mode", "scan"),
        "ecosystems": {
            ecosystem: {
                "packages": entry.get("packages"),
                "manifests": entry.get("manifests", []),
                "graph_available": entry.get("graph_available"),
                "direct_dependencies": (
                    ((ecosystems.get(ecosystem) or {}).get("dependency_statistics") or {}).get("direct")
                ),
                "limitations": list((ecosystems.get(ecosystem) or {}).get("limitations") or []),
            }
            for ecosystem, entry in (project.get("ecosystems") or {}).items()
        },
        "engines": {
            engine: {"status": entry.get("status"), "detail": entry.get("detail")}
            for engine, entry in sorted((result.get("engines") or {}).items())
        },
        "budget": scan.get("budget"),
        "stage_durations": scan.get("stage_durations") or {},
        "findings_total": len(result.get("findings") or []),
    }


def finding_summary(finding) -> dict:

    return {
        "id": finding["id"],
        "ecosystem": finding["ecosystem"],
        "engine": finding["engine"],
        "package": finding["package"],
        "version": finding["version"],
        "category": finding["category"],
        "title": finding["title"],
        "severity": finding["severity"],
        "signal_strength": round(finding["signal_strength"], 2),
        "confidence": round(finding["confidence"], 2),
        "introduced": finding.get("introduced"),
        "baseline_version": finding.get("baseline_version"),
        "files": sorted({item["file"] for item in finding.get("evidence") or [] if item.get("file")})[:10],
    }


def finding_sort_key(finding):

    return (
        finding.get("introduced") is False,
        SEVERITY_ORDER.index(finding["severity"]),
        -finding["signal_strength"],
        finding["package"],
        finding["id"],
    )


def suspicious_behaviors(result) -> dict:

    findings = [finding for finding in result.get("findings") or [] if finding["engine"] == "behavioral"]

    return {
        ecosystem: [finding_summary(finding) for finding in sorted(items, key=finding_sort_key)]
        for ecosystem, items in by_ecosystem(findings).items()
    }


def package_code_changes(result) -> dict:

    coverage = ((result.get("engines") or {}).get("behavioral") or {}).get("coverage") or {}
    packages = [
        {
            "ecosystem": item["ecosystem"],
            "package": item["name"],
            "version": item["version"],
            "status": item["status"],
            "baseline_version": item.get("baseline_version"),
            "baseline_reason": item.get("baseline_reason"),
            "diff_summary": item.get("diff_summary") or {},
            "capability_summary": item.get("capability_summary") or {},
            "package_signal": round(item.get("package_signal") or 0.0, 2),
            "confidence": round(item.get("confidence") or 0.0, 2),
            "limitations": list(item.get("limitations") or []),
            "finding_ids": list(item.get("finding_ids") or []),
        }
        for item in coverage.get("packages") or []
    ]

    packages.sort(key=lambda item: (-item["package_signal"], item["package"], item["version"]))

    return by_ecosystem(packages)


def maintainer_warnings(result) -> dict:

    coverage = ((result.get("engines") or {}).get("maintainer") or {}).get("coverage") or {}
    findings = {finding["id"]: finding for finding in result.get("findings") or [] if finding["engine"] == "maintainer"}
    warnings = []

    for item in coverage.get("packages") or []:

        if item["status"] != "analyzed" or not item.get("finding_ids"):
            continue

        warnings.append({
            "ecosystem": item["ecosystem"],
            "package": item["name"],
            "version": item["version"],
            "level": item["level"],
            "maintainer_risk": round(item["maintainer_risk"], 2),
            "confidence": round(item["confidence"], 2),
            "as_of": item.get("as_of"),
            "level_capped": item.get("level_capped"),
            "warnings": [
                finding_summary(findings[finding_id])
                for finding_id in item["finding_ids"] if finding_id in findings
            ],
            "limitations": list(item.get("limitations") or []),
        })

    warnings.sort(key=lambda item: (-item["maintainer_risk"], item["package"], item["version"]))

    return by_ecosystem(warnings)


def typosquatting_findings(result) -> dict:

    coverage = ((result.get("engines") or {}).get("typosquat") or {}).get("coverage") or {}
    findings = [finding for finding in result.get("findings") or [] if finding["engine"] == "typosquat"]
    ids = {}

    for finding in findings:
        ids.setdefault((finding["ecosystem"], finding["package"]), []).append(finding["id"])

    signals = [
        {
            "ecosystem": signal.get("ecosystem") or "npm",
            "package": signal["package"],
            "status": signal["status"],
            "likely_target": signal.get("top_target"),
            "signal": round(signal["signal"], 2),
            "confidence": round(signal["confidence"], 2),
            "attack_types": list(signal.get("attack_types") or []),
            "context_status": signal.get("context_status"),
            "finding_ids": ids.get((signal.get("ecosystem") or "npm", signal["package"]), []),
        }
        for signal in coverage.get("package_signals") or []
    ]

    signals.sort(key=lambda item: (item["status"] != "observed", -item["signal"], item["package"]))

    return by_ecosystem(signals)


def dependency_impact(result) -> dict:

    exposure = ((result.get("engines") or {}).get("exposure") or {})
    coverage = exposure.get("coverage") or {}
    packages = result.get("packages") or []
    priority = {
        node_id: package["priority"] or 0.0
        for package in packages
        for node_id in package["node_ids"]
        if package["findings_ids"]
    }
    sections = {}

    for ecosystem, entry in (coverage.get("ecosystems") or {}).items():

        reports = [
            report for report in coverage.get("reports") or []
            if report["ecosystem"] == ecosystem and report["id"] in priority
        ]
        reports.sort(key=lambda report: (-priority[report["id"]], -report["exposure_signal"], report["id"]))

        sections[ecosystem] = {
            "status": entry["status"],
            "detail": entry.get("detail"),
            "recommendation": entry.get("recommendation"),
            "packages": [
                {
                    "node": report["id"],
                    "package": report["package_name"],
                    "version": report.get("version"),
                    "exposure_signal": round(report["exposure_signal"], 2),
                    "exposure_scope": report["exposure_scope"],
                    "entry_points": report["affected_direct_dependencies"],
                    "reverse_dependents_count": report["reverse_dependents_count"],
                    "root_paths": [
                        {"packages": path["packages"], "edge_types": path["edge_types"],
                         "conditional": path["conditional"]}
                        for path in report["root_paths"][:MAX_ROOT_PATHS]
                    ],
                    "root_paths_truncated": report["root_paths_truncated"] or len(report["root_paths"]) > MAX_ROOT_PATHS,
                }
                for report in reports[:MAX_IMPACT_REPORTS]
            ],
            "truncated": len(reports) > MAX_IMPACT_REPORTS,
        }

    if exposure.get("status") == "not_applicable":
        return {
            ecosystem: {"status": "not_applicable", "detail": exposure.get("detail"), "recommendation": None,
                        "packages": [], "truncated": False}
            for ecosystem in (exposure.get("ecosystems") or {})
        }

    return {ecosystem: sections[ecosystem] for ecosystem in ("npm", "pypi") if ecosystem in sections}


def risk_scores(result) -> dict:

    rows = [
        {
            "ecosystem": item["ecosystem"],
            "package": item["package"],
            "version": item["version"],
            "status": item["status"],
            "level": item["level"],
            "suspicion": item["suspicion"],
            "priority": item["priority"],
            "confidence": item["confidence"],
            "interpretation": item.get("interpretation"),
            "engine_signals": {
                engine: {"status": entry["status"], "signal": entry["signal"], "confidence": entry["confidence"]}
                for engine, entry in item["engine_signals"].items()
            },
            "exposure_factor": item["exposure"]["factor"],
            "corroborations": [entry["id"] for entry in item.get("corroborations") or []],
            "escalation_guard_applied": bool((item.get("escalation") or {}).get("applied")),
            "coverage_gaps": list(item["coverage_gaps"]),
            "finding_ids": list(item["findings_ids"]),
        }
        for item in result.get("packages") or []
    ]

    return by_ecosystem(rows)


def evidence_appendix(result) -> dict:
    """
    Every finding with its evidence, ordered by the package's priority
    (the PDF shows the first PDF_EVIDENCE_LIMIT of them).
    """

    priority = {
        (item["ecosystem"], item["package"], item["version"]): item["priority"] or 0.0
        for item in result.get("packages") or []
    }
    findings = sorted(
        result.get("findings") or [],
        key=lambda finding: (
            -priority.get((finding["ecosystem"], finding["package"], finding["version"]), 0.0),
            *finding_sort_key(finding),
        ),
    )

    return {
        "total": len(findings),
        "findings": [
            {
                **finding_summary(finding),
                "description": finding["description"],
                "evidence": [
                    {
                        "kind": item["kind"],
                        "description": item["description"],
                        "file": item.get("file"),
                        "line": item.get("line"),
                        "snippet": item.get("snippet"),
                    }
                    for item in finding.get("evidence") or []
                ],
                "limitations": list(finding.get("limitations") or []),
            }
            for finding in findings
        ],
    }


def mitigation_plan(result) -> list:
    """
    Recommended actions of every package, deduplicated by action text,
    ordered by the highest priority of the packages they address.
    """

    plan = {}

    for item in result.get("packages") or []:

        for action in item.get("recommended_actions") or []:

            entry = plan.setdefault(action["action"], {
                "action": action["action"],
                "rationale": action["rationale"],
                "effort": action["effort"],
                "action_id": action["id"],
                "priority": action["priority"] or 0.0,
                "level": item["level"],
                "packages": [],
                "finding_ids": [],
            })

            if (action["priority"] or 0.0) > entry["priority"]:
                entry["priority"], entry["level"] = action["priority"], item["level"]

            entry["packages"].append(f"{item['ecosystem']}:{package_ref(item)}")
            entry["finding_ids"] = sorted(set(entry["finding_ids"]) | set(action["finding_ids"]))

    ordered = sorted(plan.values(), key=lambda entry: (-entry["priority"], entry["action_id"], entry["action"]))

    for step, entry in enumerate(ordered, 1):
        entry["step"] = step
        entry["packages"] = sorted(set(entry["packages"]))

    return [
        {key: entry[key] for key in ("step", "action", "rationale", "effort", "priority", "level", "packages",
                                     "finding_ids", "action_id")}
        for entry in ordered
    ]


def limitations(result) -> dict:

    unified = result.get("unified") or {}
    ecosystems = result.get("ecosystems") or {}
    present = sorted((result.get("project") or {}).get("ecosystems", {}) or ecosystems)
    flat = [
        f"{ecosystem}: {entry['input']['name']} has no dependency graph; exposure, entry points and blast radius "
        "are unavailable and confidence is lower."
        for ecosystem, entry in ecosystems.items() if not entry.get("graph_available", True)
    ]

    return {
        "disclaimer": DISCLAIMER,
        "interpretation": dict(INTERPRETATION),
        "statements": list(unified.get("statements") or []),
        "methodology": unified.get("methodology"),
        "weights": "Engine weights and corroboration boosts are expert-set, not learned; there is no labelled ground "
                   "truth to calibrate them against.",
        "coverage": "Packages that an engine did not analyze are listed with coverage gaps and lower confidence; "
                    "they are never treated as clean.",
        "flat_input_limitations": flat,
        "pypi_applicability": [
            {
                "signal": signal_id,
                "npm": SIGNAL_NAMES["npm"][signal_id],
                "pypi": SIGNAL_NAMES["pypi"][signal_id],
                "pypi_source": APPLICABILITY["pypi"][signal_id],
            }
            for signal_id in SIGNAL_NAMES["pypi"]
        ] if "pypi" in present else [],
    }


def build_report(result) -> dict:
    """
    The "supplyguard-report/1.0" dict for a stored /api/v2 result.
    """

    sections = {
        "report_format": REPORT_VERSION,
        "report_metadata": report_metadata(result),
        "executive_summary": executive_summary(result),
        "scan_summary": scan_summary(result),
        "suspicious_behaviors": suspicious_behaviors(result),
        "package_code_changes": package_code_changes(result),
        "maintainer_warnings": maintainer_warnings(result),
        "typosquatting_findings": typosquatting_findings(result),
        "dependency_impact": dependency_impact(result),
        "risk_scores": risk_scores(result),
        "evidence_appendix": evidence_appendix(result),
        "mitigation_plan": mitigation_plan(result),
        "limitations": limitations(result),
    }

    return scrub({key: sections[key] for key in SECTION_ORDER})
