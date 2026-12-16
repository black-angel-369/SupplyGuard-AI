"""
Behavioral diff CLI for investigators.

    python -m ml_engines.behavioral.cli diff <name> <installed> [--baseline X]
                                             [--ecosystem npm|pypi] [--offline] [--json]
    python -m ml_engines.behavioral.cli files <installed-archive> [--baseline-archive PATH]
                                              --name NAME --version V [--ecosystem npm|pypi] [--json]

"diff" fetches the installed version and its baseline through the
Phase 2 acquisition layer (registry, verified integrity, cache; with
--offline only the cache is used) and prints a readable report. The
baseline is the previously published version unless --baseline names
one. "files" analyzes local archives (.tgz, .tar.gz, .whl) without
any network access.

Nothing is installed or executed: archives are read in memory and the
source is only parsed.
"""

import argparse
import json
import sys
from dataclasses import replace
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[2]

if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from backend.config import load_settings  # noqa: E402
from ml_engines.behavioral.behavioral_engine import BehavioralEngine, snapshot_from_tarball_bytes  # noqa: E402
from ml_engines.package_acquisition.acquisition_service import AcquisitionService, SourceRequest  # noqa: E402
from ml_engines.package_acquisition.cache import AcquisitionCache  # noqa: E402


SEVERITY_MARK = {"critical": "!!!", "high": "!! ", "medium": "!  ", "low": ".  ", "info": "   "}


def print_report(result, show_info: bool = False):

    print(f"{result.name}@{result.version} ({result.ecosystem})")
    print(f"  status:   {result.status}")
    print(f"  baseline: {result.baseline_version or '-'} ({result.baseline_reason or 'n/a'})")
    print(f"  signal:   {result.package_signal:.2f}   confidence: {result.confidence:.2f}"
          f"   analyzer {result.analyzer_version}, {result.duration_seconds:.2f}s")

    files = (result.diff_summary or {}).get("files") or {}

    if files.get("counts"):
        counts = files["counts"]
        print(f"  files:    +{counts['added']} -{counts['removed']} ~{counts['modified']} renamed {counts['renamed']}"
              f", size delta {files.get('size_delta', 0):+,} bytes")

    if result.capability_summary:
        print("  capabilities (introduced / pre-existing / no baseline):")
        for category, counts in result.capability_summary.items():
            print(f"    {category:24} {counts['introduced']:4} / {counts['pre_existing']:4} / {counts['no_baseline']:4}")

    shown = [finding for finding in result.findings if show_info or finding.severity.value != "info"]
    hidden = len(result.findings) - len(shown)

    print(f"\n  findings: {len(result.findings)}" + (f" ({hidden} info hidden; --all shows them)" if hidden else ""))

    for finding in shown:

        print(f"\n  {SEVERITY_MARK[finding.severity.value]} [{finding.severity.value}] {finding.title}")
        print(f"      signal {finding.signal_strength:.2f}, confidence {finding.confidence:.2f}, "
              f"introduced={finding.introduced}")

        for evidence in finding.evidence[:3]:
            location = f"{evidence.file}:{evidence.line}" if evidence.line else evidence.file
            print(f"      - {location}  [{evidence.data.get('rule_id')}]")

            if evidence.snippet:
                print(f"          {evidence.snippet}")

            modifiers = evidence.data.get("modifiers") or []

            if modifiers:
                print("          modifiers: " + ", ".join(f"{item['id']} x{item['factor']}" for item in modifiers))

        for recommendation in finding.recommendations[:2]:
            print(f"      > {recommendation}")

    if result.limitations:
        print("\n  limitations:")
        for limitation in result.limitations:
            print(f"    - {limitation}")


def run_diff(args) -> int:

    settings = load_settings()
    settings = replace(settings, offline=True) if args.offline else settings
    service = AcquisitionService(settings)

    try:
        request = SourceRequest(
            args.ecosystem,
            args.name,
            args.installed,
            baseline_policy="explicit" if args.baseline else "previous_published",
            explicit_baseline=args.baseline,
        )
        pair = service.acquire_sources([request])[request.key]
    finally:
        service.close()

    engine = BehavioralEngine(cache=AcquisitionCache(settings.cache_dir), isolation=args.isolation)

    try:
        result = engine.analyze(pair)
    finally:
        engine.close()

    return emit(result, args)


def run_files(args) -> int:

    installed_path = Path(args.archive)
    installed = [(snapshot_from_tarball_bytes(installed_path.read_bytes(), installed_path.name), installed_path.name)]
    baseline = []

    if args.baseline_archive:
        baseline_path = Path(args.baseline_archive)
        baseline = [(snapshot_from_tarball_bytes(baseline_path.read_bytes(), baseline_path.name), baseline_path.name)]

    engine = BehavioralEngine(isolation=args.isolation)
    result = engine.analyze_snapshots(
        args.ecosystem, args.name, args.version, installed, baseline,
        baseline_version=args.baseline_version or ("local" if baseline else None),
        baseline_reason="user_specified" if baseline else "no_baseline",
    )

    return emit(result, args)


def emit(result, args) -> int:

    if args.json:
        print(json.dumps(result.to_dict(), indent=2))
    else:
        print_report(result, show_info=args.all)

    return 0 if result.status in ("analyzed", "baseline_unavailable") else 1


def main(argv=None) -> int:

    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)

    diff = commands.add_parser("diff", help="fetch and diff a published version against its baseline")
    diff.add_argument("name")
    diff.add_argument("installed", help="installed version")
    diff.add_argument("--baseline", help="baseline version (default: previously published)")
    diff.add_argument("--ecosystem", choices=("npm", "pypi"), default="npm")
    diff.add_argument("--offline", action="store_true", help="use the local cache only")

    files = commands.add_parser("files", help="diff local package archives")
    files.add_argument("archive", help="installed archive (.tgz, .tar.gz, .whl)")
    files.add_argument("--baseline-archive")
    files.add_argument("--baseline-version")
    files.add_argument("--name", required=True)
    files.add_argument("--version", required=True)
    files.add_argument("--ecosystem", choices=("npm", "pypi"), default="npm")

    for command in (diff, files):
        command.add_argument("--json", action="store_true", help="print the BehavioralResult as JSON")
        command.add_argument("--all", action="store_true", help="also show info findings")
        command.add_argument("--isolation", choices=("process", "inline"), default="process")

    args = parser.parse_args(argv)

    return run_diff(args) if args.command == "diff" else run_files(args)


if __name__ == "__main__":
    sys.exit(main())
