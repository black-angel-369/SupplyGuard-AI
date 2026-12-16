"""
Historical attack validation runner (Phase 9).

    python -m evaluation.historical.run_historical_validation [--cases A_event_stream ...] [--no-controls]

Offline only. For every case manifest:

  1. verify the manifests against PREREGISTRATION.json and every
     artifact against artifacts.lock.json (a hash mismatch stops the run);
  2. run SupplyGuard's actual engines through the orchestrator's
     investigation path, in-process (ScanOrchestrator +
     investigation_registry: typosquat, metadata, maintainer, sources,
     behavioral, unified), with LocalArtifactAcquisition serving the
     hash-verified local artifacts and the cached registry metadata;
     twice:
        retrospective    maintainer history as it is today (as_of none)
        simulated        maintainer history as of the day before
                         disclosure (metadata_snapshot.as_of)
     Behavioral results come from the same artifacts in both modes;
  3. run the experimental adapters (autotools / release-vs-repository)
     where the manifest names them;
  4. score the pre-registered indicators (TP / FN / unavailable),
     list unexpected findings for manual adjudication, and measure the
     control false-positive candidates.

Results: evaluation/historical/results/historical_<timestamp>.json and
.md, an adjudication template CSV, and
docs/final_fyp/evidence/historical_validation_<timestamp>.md.

The network is blocked for the whole run (socket guard), artifacts are
read as bytes only (never executed, installed, built or imported), and
no artifact content beyond <= 240-character sanitized snippets reaches
the results.
"""

import argparse
import json
import os
import sys
import tempfile
import time
from dataclasses import replace
from datetime import datetime, timezone
from pathlib import Path

from evaluation.historical.intake import (
    ARTIFACTS_DIR,
    CACHE_DIR,
    HashMismatch,
    artifact_files,
    load_lock,
    read_verified,
    verify_all,
)
from evaluation.historical.manifest import (
    HERE,
    case_ecosystem,
    check_preregistration,
    load_cases,
    load_controls,
)
from evaluation.historical.scoring import (
    RunView,
    control_fp,
    engine_totals,
    read_adjudication,
    score_case,
    write_adjudication_template,
)
from evaluation.historical.socket_guard import block_network


ROOT = HERE.parents[1]

RESULTS_DIR = HERE / "results"

EVIDENCE_DIR = ROOT / "docs" / "final_fyp" / "evidence"

ADJUDICATION_PATH = HERE / "adjudication.csv"

MODES = ("retrospective", "simulated")

MAX_INVESTIGATION_PACKAGES = 25


# ============================================================
# ENGINES (the production stack, offline)
# ============================================================

def offline_settings(work_dir):

    from backend.config import load_settings

    CACHE_DIR.mkdir(parents=True, exist_ok=True)

    return replace(
        load_settings(),
        offline=True,
        cache_dir=CACHE_DIR,
        data_dir=Path(work_dir),
        scan_budget_seconds=3600.0,
    )


def load_detectors():
    """
    The pinned typosquat model from the local Hugging Face cache (as in
    backend/main.py); None if it is not available.
    """

    try:
        from ml_engines.typosquat.detector import TyposquatDetector

        npm = TyposquatDetector(ecosystem="npm")
        return npm, npm.sibling("pypi")
    except Exception as exc:  # the run continues; typosquat is "unavailable"
        print(f"typosquat detector unavailable: {type(exc).__name__}", file=sys.stderr)
        return None, None


def build_services(detectors, artifacts, lock, packuments, root=None):

    from backend.services.behavioral_stage import PER_PACKAGE_TIMEOUT_SECONDS
    from backend.services.orchestrator import EngineServices
    from ml_engines.behavioral.behavioral_engine import BehavioralEngine
    from ml_engines.maintainer.maintainer_engine import MaintainerEngine
    from ml_engines.package_acquisition.cache import AcquisitionCache

    from evaluation.historical.local_acquisition import LocalArtifactAcquisition

    npm, pypi = detectors

    return EngineServices(
        typosquat_detector=lambda: npm,
        typosquat_detector_pypi=lambda: pypi,
        risk_aggregator=lambda: None,
        acquisition_factory=lambda settings: LocalArtifactAcquisition(settings, artifacts, lock, packuments, root=root),
        behavioral_factory=lambda settings: BehavioralEngine(
            cache=AcquisitionCache(settings.cache_dir), timeout_seconds=PER_PACKAGE_TIMEOUT_SECONDS
        ),
        maintainer_factory=lambda settings: MaintainerEngine(cache=AcquisitionCache(settings.cache_dir)),
    )


def run_investigation(settings, services, packages, as_of=None):
    """
    One in-process investigation scan (the /api/v2 investigation path:
    request validation, ScanOrchestrator, investigation_registry).
    Returns (status, result, stage durations).
    """

    from backend.services.investigation import parse_investigation_request
    from backend.services.job_store import JobStore
    from backend.services.orchestrator import ScanOrchestrator

    body = {"mode": "investigate", "packages": packages}

    if as_of:
        body["as_of"] = as_of

    scan_input = parse_investigation_request(json.dumps(body).encode("utf-8"))
    work = Path(tempfile.mkdtemp(dir=settings.data_dir))
    store = JobStore(work / "supplyguard.db", data_dir=work)

    try:
        orchestrator = ScanOrchestrator(store=store, settings_provider=lambda: settings, services=services)
        record = store.create(
            input_kind=scan_input.kind,
            input_name=scan_input.name,
            input_sha256=scan_input.sha256,
            input_size=scan_input.size,
            stage_names=orchestrator.stage_names(scan_input),
            inputs=[],
        )
        status = orchestrator.run(record["scan_id"], scan_input)
        result = store.get_result(record["scan_id"])
        stages = {stage["name"]: (stage["status"], stage.get("duration_seconds")) for stage in store.get(record["scan_id"])["stages"]}
    finally:
        store.close()

    return status, result, stages


# ============================================================
# ARTIFACTS
# ============================================================

def files_of(declared, lock):
    """
    Hash-verified files of a manifest artifact path ([] if not supplied).
    Raises HashMismatch.
    """

    if not declared or not declared.get("path"):
        return []

    paths = artifact_files(declared["path"])

    for path in paths:
        read_verified(path, lock)

    return paths


def case_inputs(case, lock):
    """
    ({(ecosystem, name, version): [paths]}, {(ecosystem, name):
    packument path}, {package: availability}, {package: adapter inputs}).
    """

    from ml_engines.common.ecosystem import normalize_name

    artifacts, packuments, available, adapter_inputs = {}, {}, {}, {}

    for package in case["packages"]:
        ecosystem = case_ecosystem(case, package)
        malicious = files_of(package.get("artifact"), lock)
        baseline = files_of(package.get("baseline_artifact"), lock)
        repository = files_of(package.get("repository_snapshot"), lock)
        history = files_of(package.get("release_history"), lock)
        metadata = files_of({"path": (package.get("metadata_snapshot") or {}).get("path")}, lock)

        available[package["name"]] = {
            "artifact": bool(malicious),
            "baseline": bool(baseline),
            "repository": bool(repository),
            "release_history": bool(history),
            "metadata_file": bool(metadata),
        }

        if ecosystem in ("npm", "pypi"):
            name = normalize_name(ecosystem, package["name"])
            artifacts[(ecosystem, name, package["malicious_version"])] = malicious

            if package.get("baseline_version"):
                artifacts[(ecosystem, name, package["baseline_version"])] = baseline

            if metadata and ecosystem == "npm":
                packuments[(ecosystem, name)] = metadata[0]

        if package.get("adapter") or repository:
            adapter_inputs[package["name"]] = {
                "release": malicious,
                "baseline": baseline,
                "repository": repository,
                "release_history": history,
            }

    return artifacts, packuments, available, adapter_inputs


def first_file(paths, lock):
    return (paths[0].name, read_verified(paths[0], lock)) if paths else None


def run_adapters(case, lock, adapter_inputs, result):
    """
    {package name: adapter output} for the packages the manifest routes
    to an experimental adapter.
    """

    from evaluation.historical.adapters import autotools_release_adapter
    from evaluation.historical.adapters.release_vs_repo import compare_python_release, read_archive

    outputs = {}

    for package in case["packages"]:
        inputs = adapter_inputs.get(package["name"])

        if inputs is None:
            continue

        version = package["malicious_version"]

        if package.get("adapter") == "autotools":
            outputs[package["name"]] = autotools_release_adapter.analyze(
                package["name"],
                version,
                first_file(inputs["release"], lock),
                baseline=first_file(inputs["baseline"], lock),
                repository=first_file(inputs["repository"], lock),
                release_history=read_verified(inputs["release_history"][0], lock) if inputs["release_history"] else None,
            )
        elif inputs["repository"]:
            if not inputs["release"]:
                outputs[package["name"]] = {"label": "experimental adapter, retrospective", "status": "artifact_unavailable",
                                            "findings": [], "signals": {}}
                continue

            repository = read_archive(read_verified(inputs["repository"][0], lock), inputs["repository"][0].name)
            releases = [(path.name, read_archive(read_verified(path, lock), path.name)) for path in inputs["release"]]
            output = compare_python_release(package["name"], version, releases, repository)
            output["status"] = "analyzed"
            output["signals"] = {}
            outputs[package["name"]] = output

    return outputs


def simulated_as_of(case):
    """
    The metadata cut-off of the simulated pre-disclosure run: the
    manifest's as_of (one per case; the earliest when packages differ).
    """

    values = sorted((package.get("metadata_snapshot") or {}).get("as_of") for package in case["packages"])

    return values[0] if values else None


def investigation_packages(case):

    rows = []

    for package in case["packages"]:
        ecosystem = case_ecosystem(case, package)

        if ecosystem not in ("npm", "pypi"):
            continue

        row = {"ecosystem": ecosystem, "name": package["name"], "version": package["malicious_version"]}

        if package.get("baseline_version"):
            row["baseline_version"] = package["baseline_version"]

        rows.append(row)

    return rows


def summarize_packages(result):
    """
    Unified level, priority, confidence and engine statuses per package.
    """

    return [
        {
            "package": f"{item['package']}@{item['version']}",
            "ecosystem": item["ecosystem"],
            "level": item["level"],
            "priority": item["priority"],
            "suspicion": item["suspicion"],
            "confidence": item["confidence"],
            "engines": {engine: entry["status"] for engine, entry in item["engine_signals"].items()},
            "coverage_gaps": item["coverage_gaps"],
        }
        for item in (result or {}).get("packages", [])
    ]


# ============================================================
# RUN
# ============================================================

def run(case_ids=None, include_controls=True):

    started = time.monotonic()
    os.environ["SUPPLYGUARD_OFFLINE"] = "1"
    os.environ.setdefault("HF_HUB_OFFLINE", "1")
    os.environ.setdefault("TRANSFORMERS_OFFLINE", "1")

    preregistration = check_preregistration()
    lock = load_lock()
    verification = verify_all(lock)
    mismatches = [key for key, status in verification if status == "mismatch"]

    if mismatches:
        raise HashMismatch("artifacts differ from artifacts.lock.json: " + ", ".join(mismatches))

    cases = [case for case in load_cases() if not case_ids or case["case_id"] in case_ids]
    controls = load_controls() if include_controls else []
    work_dir = Path(tempfile.mkdtemp(prefix="supplyguard-historical-"))
    settings = offline_settings(work_dir)
    report = {
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z"),
        "preregistration": {key: value for key, value in preregistration.items() if key != "digests"},
        "manifest_digests": preregistration["digests"],
        "artifacts_verified": dict(sorted((key, status) for key, status in verification)),
        "network": "blocked (socket guard) and offline mode",
        "cases": [],
        "controls": [],
    }

    with block_network():
        detectors = load_detectors()
        report["typosquat_model"] = "loaded" if detectors[0] is not None else "unavailable"

        for case in cases:
            case_started = time.monotonic()
            artifacts, packuments, available, adapter_inputs = case_inputs(case, lock)
            services = build_services(detectors, artifacts, lock, packuments)
            packages = investigation_packages(case)
            entry = {
                "case_id": case["case_id"],
                "title": case["title"],
                "ecosystem": case["ecosystem"],
                "experimental": case.get("experimental", False),
                "labels": case.get("labels", []),
                "disclosure_date": case["disclosure_date"],
                "availability": available,
                "modes": {},
                "adapters": {},
                "known_limitations": case.get("known_limitations", []),
            }

            for mode in MODES:
                as_of = simulated_as_of(case) if mode == "simulated" else None
                result, status, stages = None, "not_run (no npm / PyPI package)", {}

                if packages:
                    status, result, stages = run_investigation(settings, services, packages, as_of)

                adapters = run_adapters(case, lock, adapter_inputs, result)
                rows, unexpected = score_case(RunView(case, result, adapters, available), mode)

                entry["modes"][mode] = {
                    "as_of": as_of,
                    "scan_status": status,
                    "stage_status": stages,
                    "indicators": rows,
                    "engine_totals": engine_totals(rows),
                    "packages": summarize_packages(result),
                    "unexpected_findings": unexpected,
                    "unified_project": {
                        key: (result or {}).get("unified", {}).get(key) for key in ("project_score", "level", "confidence")
                    } if result and result.get("unified") else None,
                }
                entry["adapters"] = {
                    name: {key: value for key, value in output.items() if key != "findings"} | {"findings": output.get("findings", [])[:50]}
                    for name, output in adapters.items()
                }

            entry["runtime_seconds"] = round(time.monotonic() - case_started, 2)
            report["cases"].append(entry)

        for group in controls:
            group_started = time.monotonic()
            ecosystem = group["ecosystem"]
            artifacts = {}

            from ml_engines.common.ecosystem import normalize_name

            for pair in group["pairs"]:
                name = normalize_name(ecosystem, pair["name"])

                for version in (pair["version"], pair["baseline_version"]):
                    paths = artifact_files(f"controls/{ecosystem}/{pair['name']}/{version}")

                    for path in paths:
                        read_verified(path, lock)

                    artifacts[(ecosystem, name, version)] = paths

            services = build_services(detectors, artifacts, lock, {})
            results = []

            for start in range(0, len(group["pairs"]), MAX_INVESTIGATION_PACKAGES):
                chunk = group["pairs"][start:start + MAX_INVESTIGATION_PACKAGES]
                rows = [
                    {"ecosystem": ecosystem, "name": pair["name"], "version": pair["version"],
                     "baseline_version": pair["baseline_version"]}
                    for pair in chunk
                ]
                status, result, _ = run_investigation(settings, services, rows)
                results.append((chunk, status, result))

            summary = {"ecosystem": ecosystem, "pairs": [], "packages": 0, "package_fp": 0, "finding_fp": 0, "assessed": 0}

            for chunk, status, result in results:
                part = control_fp(result, chunk, ecosystem)

                for key in ("packages", "package_fp", "finding_fp", "assessed"):
                    summary[key] += part[key]

                summary["pairs"].extend(dict(row, scan_status=status) for row in part["pairs"])

            summary["missing_artifacts"] = sorted(
                f"{name}@{version}" for (eco, name, version), paths in artifacts.items() if not paths
            )
            summary["runtime_seconds"] = round(time.monotonic() - group_started, 2)
            report["controls"].append(summary)

    report["runtime_seconds"] = round(time.monotonic() - started, 2)

    return report


# ============================================================
# OUTPUT
# ============================================================

def outcome_table(rows):

    lines = [
        "| Indicator | Engine | Category | Package | Polarity | Outcome | Reason / evidence |",
        "|---|---|---|---|---|---|---|",
    ]

    for row in rows:
        category = row["category"] if isinstance(row["category"], str) else ", ".join(row["category"])
        evidence = row["reason"] or ""

        if row["evidence"]:
            evidence = " · ".join(part for part in (row["evidence"].get("location"), row["evidence"].get("title")) if part)

        lines.append(
            f"| {row['indicator_id']} | {row['engine']} | {category} | {row['package']} | {row['polarity']} | "
            f"**{row['outcome']}** | {evidence.replace('|', '/')[:220]} |"
        )

    return lines


def markdown(report, adjudication):

    lines = [
        f"# SupplyGuard historical attack validation ({report['generated_at']})",
        "",
        "Retrospective validation against documented supply-chain incidents and benign controls. The cases were",
        "chosen after their public disclosure (hindsight bias); results show what SupplyGuard's engines report on the",
        "supplied artifacts, not that it would have detected these attacks before disclosure.",
        "",
        f"- Pre-registration: **{report['preregistration']['status']}** (recorded {report['preregistration'].get('recorded_at')};"
        f" {report['preregistration'].get('git') or 'no git'}).",
        f"- Artifacts verified against artifacts.lock.json: {sum(1 for v in report['artifacts_verified'].values() if v == 'ok')} ok, "
        f"{sum(1 for v in report['artifacts_verified'].values() if v == 'missing')} missing.",
        f"- Network: {report['network']}. Typosquat model: {report['typosquat_model']}. Runtime: {report['runtime_seconds']} s.",
        "",
    ]

    for title, mode in (("Retrospective (artifact available)", "retrospective"),
                        ("Simulated pre-disclosure (as_of metadata)", "simulated")):
        lines += [f"## {title}", ""]

        if mode == "simulated":
            lines += [
                "Maintainer history is cut at the manifest's as_of date (the day before disclosure). Registry metadata",
                "captured after disclosure may already lack removed versions; this is a simulation, not a genuine",
                "pre-disclosure detection.",
                "",
            ]

        for ecosystem in ("npm", "pypi", "non-npm"):
            group = [case for case in report["cases"] if case["ecosystem"] == ecosystem]

            if not group:
                continue

            lines += [f"### {ecosystem}", ""]

            for case in group:
                data = case["modes"][mode]
                label = " — experimental adapter, non-npm, retrospective" if case["experimental"] else ""
                lines += [f"#### {case['case_id']}: {case['title']}{label}", ""]
                lines += ["Inputs: " + "; ".join(
                    f"{name}: supplied [{', '.join(key for key, value in flags.items() if value) or 'none'}], "
                    f"missing [{', '.join(key for key, value in flags.items() if not value) or 'none'}]"
                    for name, flags in case["availability"].items()
                ), ""]
                lines += outcome_table(data["indicators"]) + [""]

                if data["packages"]:
                    lines += ["| Package | Level | Priority | Confidence | Engines |", "|---|---|---|---|---|"]
                    lines += [
                        f"| {item['package']} | {item['level']} | {item['priority']} | {item['confidence']} | "
                        + ", ".join(f"{engine}: {status}" for engine, status in item["engines"].items()) + " |"
                        for item in data["packages"]
                    ]
                    lines.append("")

                if data["unexpected_findings"]:
                    lines += [f"Unexpected findings for adjudication: {len(data['unexpected_findings'])} (see adjudication CSV)."]

                    for finding in data["unexpected_findings"][:15]:
                        label = adjudication.get(finding["finding_id"], {}).get("label") or "not adjudicated"
                        lines.append(f"- {finding['engine']}/{finding['category']} {finding.get('location') or ''}: "
                                     f"{(finding.get('title') or '')[:150]} — **{label}**")

                    lines.append("")

    totals = {}

    for case in report["cases"]:
        for mode in MODES:
            for engine, counts in case["modes"][mode]["engine_totals"].items():
                bucket = totals.setdefault((mode, engine), {"TP": 0, "FN": 0, "unavailable": 0, "absent_ok": 0, "observed": 0})

                for key, value in counts.items():
                    bucket[key] += value

    lines += ["## Per-engine totals", "", "| Mode | Engine | TP | FN | unavailable | absent as expected | observed though expected absent |",
              "|---|---|---|---|---|---|---|"]
    lines += [f"| {mode} | {engine} | {c['TP']} | {c['FN']} | {c['unavailable']} | {c['absent_ok']} | {c['observed']} |"
              for (mode, engine), c in sorted(totals.items())]
    lines.append("")

    lines += ["## Benign controls (false-positive candidates)", ""]

    for group in report["controls"]:
        lines += [
            f"### {group['ecosystem']}: {group['package_fp']} of {group['packages']} packages at level >= medium; "
            f"{group['finding_fp']} findings with severity >= medium ({group['assessed']} assessed)",
            "",
            "| Control | Upgrade | Level | Priority | FP findings | Coverage gaps |",
            "|---|---|---|---|---|---|",
        ]
        lines += [
            f"| {row['control_id']} | {row['package']} | {row['level']} | {row['priority']} | "
            + ("; ".join(f"{item['engine']}/{item['category']} {item.get('location') or ''}" for item in row["finding_fp_candidates"])[:200] or "—")
            + f" | {len(row['coverage_gaps'])} |"
            for row in group["pairs"]
        ]

        if group["missing_artifacts"]:
            lines.append(f"\nMissing control artifacts: {', '.join(group['missing_artifacts'])}")

        lines.append("")

    lines += [
        "## Limitations",
        "",
        "- Hindsight bias: the incidents were selected after public disclosure, and the indicators were pre-registered",
        "  from the published analyses. Detection here does not show the attacks would have been caught before disclosure.",
        "- Cases without user-supplied artifacts are reported as unavailable, never as detected or missed.",
        "- Removed registry versions: the live registry no longer lists most malicious versions, so maintainer signals for",
        "  them are unavailable unless an archived metadata snapshot is supplied.",
        "- Encrypted / targeted payloads (event-stream) can only surface as generic decode-and-execute patterns.",
        "- Insider attacks (node-ipc) and compromised CI pipelines (ultralytics) keep the usual publisher, so maintainer",
        "  signals are expected to miss them.",
        "- The XZ adapter is experimental, non-npm and retrospective; its patterns were chosen knowing the published analysis.",
        "- The unified score is a heuristic suspicion / prioritization score, not CVSS and not proof of maliciousness.",
        "",
    ]

    for case in report["cases"]:
        for limitation in case["known_limitations"]:
            lines.append(f"- {case['case_id']}: {limitation}")

    return "\n".join(lines) + "\n"


def write_outputs(report):

    stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    adjudication = read_adjudication(ADJUDICATION_PATH)
    unexpected = [
        finding
        for case in report["cases"]
        for mode in MODES
        for finding in case["modes"][mode]["unexpected_findings"]
    ]

    json_path = RESULTS_DIR / f"historical_{stamp}.json"
    md_path = RESULTS_DIR / f"historical_{stamp}.md"
    template_path = RESULTS_DIR / f"adjudication_template_{stamp}.csv"

    report["adjudication"] = {"source": ADJUDICATION_PATH.name if adjudication else None, "labels": adjudication}
    json_path.write_text(json.dumps(report, indent=2, default=str) + "\n", encoding="utf-8")
    text = markdown(report, adjudication)
    md_path.write_text(text, encoding="utf-8")
    write_adjudication_template(template_path, unexpected, adjudication)

    EVIDENCE_DIR.mkdir(parents=True, exist_ok=True)
    evidence_path = EVIDENCE_DIR / f"historical_validation_{stamp}.md"
    evidence_path.write_text(
        f"<!-- Generated by `python -m evaluation.historical.run_historical_validation` "
        f"(results: evaluation/historical/results/{json_path.name}). -->\n\n" + text,
        encoding="utf-8",
    )

    return json_path, md_path, template_path, evidence_path


def main(argv=None):

    parser = argparse.ArgumentParser(description="SupplyGuard historical attack validation (offline).")
    parser.add_argument("--cases", nargs="*", help="case ids to run (default: all)")
    parser.add_argument("--no-controls", action="store_true", help="skip the benign controls")
    args = parser.parse_args(argv)

    report = run(args.cases, include_controls=not args.no_controls)

    for path in write_outputs(report):
        print(f"wrote {path.relative_to(ROOT)}")

    return 0


# The behavioral engine's process pool re-imports __main__ on Windows.
if __name__ == "__main__":
    sys.exit(main())
