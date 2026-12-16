"""
Maintainer trust CLI for investigators.

    python -m ml_engines.maintainer.cli <name> [--version V] [--ecosystem npm|pypi]
                                        [--as-of YYYY-MM-DD] [--offline] [--json]

Fetches the registry history through the Phase 2 acquisition layer
(cache, allowlisted hosts, email-free; --offline uses the cache only),
then prints the S1-S13 availability matrix, the risk score and the
evidence. Without --version the latest dist-tag (npm) / latest release
(PyPI) is analyzed. With --as-of, versions published after that date,
present-day context and post-disclosure signals are excluded.
"""

import argparse
import json
import sys
from dataclasses import replace
from datetime import datetime, timezone
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[2]

if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from backend.config import load_settings  # noqa: E402
from ml_engines.maintainer.maintainer_engine import MaintainerEngine  # noqa: E402
from ml_engines.package_acquisition.acquisition_service import AcquisitionService  # noqa: E402
from ml_engines.package_acquisition.models import PackageHistory  # noqa: E402
from ml_engines.package_acquisition.version_selector import select_baseline  # noqa: E402


STATUS_MARK = {"observed": "[X]", "not_observed": "[ ]", "unavailable": "[-]", "uncertain": "[?]"}


def print_report(result):

    print(f"{result.name}@{result.version} ({result.ecosystem})" + (f"  as of {result.as_of}" if result.as_of else ""))
    print(f"  status:      {result.status}")
    print(f"  baseline:    {result.baseline_version or '-'} ({result.baseline_reason or 'n/a'})")

    if result.trust_score is not None:
        print(f"  risk:        {result.maintainer_risk:.1f}/100   trust {result.trust_score:.1f}   level {result.level}"
              + ("  (capped: single signal)" if result.level_capped else ""))

    print(f"  confidence:  {result.confidence:.2f}")
    print("\n  signals ([X] observed, [ ] not observed, [-] unavailable, [?] uncertain):")

    for signal in result.signals:
        print(f"    {STATUS_MARK[signal['status']]} {signal['id']:>3} {signal['name']:36} "
              f"{signal['strength']:.2f}  {signal['explanation'][:90]}")

    for combination in result.combinations:
        print(f"\n  combination: {combination['id']} (+{combination['boost']}) {combination['label']}")

    publishers = result.publishers_summary.get("publishers") or {}

    if publishers:
        print("\n  publishers:")
        for name, entry in publishers.items():
            print(f"    {name:24} {entry['versions']:4} versions  {entry['first_published']} .. {entry['last_published']}")

    for signal in result.signals:
        if signal["status"] == "observed":
            for item in signal["evidence"]:
                print(f"\n  evidence {signal['id']}: {item['description']}")
                print(f"    {json.dumps(item['data'], sort_keys=True)[:400]}")

    print("\n  limitations:")
    for limitation in result.limitations:
        print(f"    - {limitation}")


def latest_version(history: PackageHistory) -> str | None:

    latest = history.dist_tags.get("latest") if isinstance(history.dist_tags, dict) else None

    if latest in history.versions:
        return latest

    timed = [record for record in history.versions.values() if record.published_at]

    return max(timed, key=lambda record: record.published_at).version if timed else None


def main(argv=None) -> int:

    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("name")
    parser.add_argument("--version")
    parser.add_argument("--ecosystem", choices=("npm", "pypi"), default="npm")
    parser.add_argument("--as-of", help="YYYY-MM-DD (UTC end of day)")
    parser.add_argument("--offline", action="store_true", help="use the local cache only")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    as_of = None

    if args.as_of:
        day = datetime.strptime(args.as_of, "%Y-%m-%d")
        as_of = day.replace(hour=23, minute=59, second=59, tzinfo=timezone.utc)

    settings = load_settings()
    settings = replace(settings, offline=True) if args.offline else settings
    service = AcquisitionService(settings)

    try:
        history = service.get_history(args.ecosystem, args.name)
        version = args.version or (latest_version(history) if isinstance(history, PackageHistory) else None)

        if isinstance(history, PackageHistory) and version in history.versions and args.ecosystem == "pypi":
            baseline = select_baseline(history, version).baseline_version
            service.adapters["pypi"].enrich(history, [v for v in (version, baseline) if v])

        downloads = None if as_of else service.acquire_downloads([args.name], args.ecosystem).get(args.name)
    finally:
        service.close()

    if version is None:
        print(f"No version to analyze ({getattr(history, 'reason', 'no releases')}).")
        return 1

    result = MaintainerEngine().analyze(args.name, version, history, downloads, as_of=as_of, ecosystem=args.ecosystem)

    if args.json:
        print(json.dumps(result.to_dict(), indent=2))
    else:
        print_report(result)

    return 0 if result.status == "analyzed" else 1


if __name__ == "__main__":
    sys.exit(main())
