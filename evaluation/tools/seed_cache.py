"""
SupplyGuard acquisition cache seeding and fixture export.

Prefetch everything a scan needs into SUPPLYGUARD_CACHE_DIR, so later
scans (and demos) can run with SUPPLYGUARD_OFFLINE=1:

    python evaluation/tools/seed_cache.py seed --lockfile dependency_test/package-lock.json --with-baselines
    python evaluation/tools/seed_cache.py seed --lockfile uv.lock --ecosystem pypi

Export a trimmed, email-free registry document as a test fixture:

    python evaluation/tools/seed_cache.py export-fixture express@4.18.2
    python evaluation/tools/seed_cache.py export-fixture requests@2.32.3 --ecosystem pypi

Needs network access (it refuses to run with SUPPLYGUARD_OFFLINE=1).
Package code is only downloaded and read in memory, never executed.
"""

import argparse
import json
import sys
import time
from dataclasses import replace
from datetime import datetime, timezone
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[2]

if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from backend.config import load_settings  # noqa: E402
from ml_engines.blast_radius.package_lock_parser import parse_package_lock_bytes  # noqa: E402
from ml_engines.package_acquisition.acquisition_service import (  # noqa: E402
    AcquisitionService,
    SourceRequest,
)
from ml_engines.package_acquisition.adapters.base import LockEvidence  # noqa: E402
from ml_engines.package_acquisition.fake_registry import FIXTURES_DIR  # noqa: E402
from ml_engines.package_acquisition.models import PackageHistory  # noqa: E402
from ml_engines.package_acquisition.names import validate_pypi_name  # noqa: E402
from ml_engines.python_deps.dispatch import parse_python_lockfile  # noqa: E402


PYTHON_FORMATS = {
    "uv.lock": "uv.lock",
    "poetry.lock": "poetry.lock",
    "pipfile.lock": "Pipfile.lock",
}


def make_service():

    settings = load_settings()

    if settings.offline:
        sys.exit("SUPPLYGUARD_OFFLINE=1 is set; seeding needs network access.")

    return AcquisitionService(replace(settings, offline=False))


def parse_lockfile(path: Path, ecosystem: str):
    """
    [(name, version, LockEvidence)] from a lockfile.
    """

    content = path.read_bytes()

    if ecosystem == "npm":
        parsed = parse_package_lock_bytes(content)
        packages = []
        for metadata in parsed["package_metadata"].values():
            packages.append((
                metadata["name"],
                metadata["version"],
                LockEvidence(resolved_url=metadata.get("resolved"), integrity=metadata.get("integrity")),
            ))
        return packages

    file_format = PYTHON_FORMATS.get(path.name.lower(), "requirements.txt")
    parsed = parse_python_lockfile(file_format, content)

    return [
        (metadata["name"], metadata["version"], LockEvidence(hashes=tuple(metadata["hashes"])))
        for metadata in parsed["package_metadata"].values()
    ]


def print_stats(label, started, service):

    stats = service.stats()

    print(f"[{label}] {time.monotonic() - started:.1f}s, {stats['requests']} requests, "
          f"{stats['bytes_downloaded']:,} bytes, failures {stats['failures_by_type']}")


def command_seed(arguments):

    path = Path(arguments.lockfile)
    packages = parse_lockfile(path, arguments.ecosystem)
    fetchable = [item for item in packages if item[1] not in ("unknown", "unresolved")]

    service = make_service()
    started = time.monotonic()

    try:
        names = sorted({name for name, _, _ in fetchable})
        histories = service.acquire_metadata(
            names, arguments.ecosystem, budget_seconds=arguments.budget
        )
        print(f"[metadata] {sum(isinstance(h, PackageHistory) for h in histories.values())}/{len(names)} packages")

        downloads = service.acquire_downloads(names, arguments.ecosystem, budget_seconds=arguments.budget)
        print(f"[downloads] {sum(value is not None for value in downloads.values())}/{len(names)} counts")

        requests = [
            SourceRequest(
                arguments.ecosystem,
                name,
                version,
                lock,
                baseline_policy="previous_published",
            )
            for name, version, lock in fetchable[: arguments.limit]
        ]

        pairs = service.acquire_sources(requests, budget_seconds=arguments.budget)

        installed_ok = sum(pair.installed.status == "ok" for pair in pairs.values())
        baseline_ok = sum(pair.baseline.status == "ok" for pair in pairs.values())
        print(f"[sources] installed {installed_ok}/{len(requests)}"
              + (f", baselines {baseline_ok}/{len(requests)}" if arguments.with_baselines else ""))

        statuses = {}
        for pair in pairs.values():
            statuses[pair.installed.status] = statuses.get(pair.installed.status, 0) + 1
        print(f"[sources] installed status counts {statuses}")

        print_stats("seed", started, service)
        print(f"[cache] {service.cache.size_report()}")
    finally:
        service.close()


def kept_versions(history: PackageHistory, version: str, keep: int) -> list:
    """
    version plus the keep-1 versions published just before it.
    """

    if version not in history.versions:
        sys.exit(f"{version} is not in the registry history.")

    target = history.versions[version].published_at
    earlier = sorted(
        (record for record in history.versions.values()
         if record.version != version and record.published_at and target and record.published_at < target),
        key=lambda record: record.published_at,
    )

    return [record.version for record in earlier[-(keep - 1):]] + [version] if keep > 1 else [version]


def command_export(arguments):

    name, _, version = arguments.package.rpartition("@")

    if not name or not version:
        sys.exit("Use <name>@<version>, e.g. express@4.18.2 or @babel/core@7.24.0.")

    service = make_service()

    try:
        ecosystem = arguments.ecosystem
        key_name = validate_pypi_name(name) if ecosystem == "pypi" else name
        history = service.get_history(ecosystem, key_name, (version,))

        if not isinstance(history, PackageHistory):
            sys.exit(f"Registry history unavailable: {history.reason}")

        keep = kept_versions(history, version, arguments.keep) if history.status == "ok" else []

        if ecosystem == "pypi":
            service.adapters["pypi"].enrich(history, keep)

        def cached(kind):
            entry = service.cache.get_document(ecosystem, key_name, kind)
            return json.loads(entry.body) if entry and entry.body else None

        documents = {}

        if ecosystem == "npm":
            packument = cached("packument")
            if history.status == "ok":
                packument["versions"] = {v: packument["versions"][v] for v in keep}
                packument["time"] = {
                    key: value for key, value in packument["time"].items()
                    if key in keep or key in ("created", "modified")
                }
            documents["packument"] = packument
        else:
            project = cached("project")
            if project.get("releases") is not None:
                project["releases"] = {v: project["releases"].get(v, []) for v in keep}
            documents["project"] = project

            simple = cached("simple")
            if simple is not None:
                filenames = {
                    artifact.filename
                    for v in keep
                    for artifact in history.versions[v].artifacts
                }
                simple["files"] = [entry for entry in simple["files"] if entry.get("filename") in filenames]
                simple["versions"] = [v for v in simple.get("versions") or [] if v in keep]
                documents["simple"] = simple

            for v in keep:
                document = cached(f"version:{v}")
                if document is not None:
                    documents[f"version:{v}"] = document

                for artifact in history.versions[v].artifacts:
                    document = cached(f"provenance:{artifact.filename}")
                    if document is not None:
                        documents[f"provenance:{artifact.filename}"] = document

        fixture = {
            "ecosystem": ecosystem,
            "name": key_name,
            "version": version,
            "exported_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "note": "Trimmed, email-free registry documents exported by evaluation/tools/seed_cache.py.",
            "documents": documents,
        }

        out_dir = Path(arguments.out)
        out_dir.mkdir(parents=True, exist_ok=True)
        safe = key_name.replace("@", "").replace("/", "__")
        path = out_dir / f"{ecosystem}_{safe}_{version}.json"
        path.write_text(json.dumps(fixture, indent=1, sort_keys=True) + "\n", encoding="utf-8")

        print(f"[export] wrote {path} ({len(keep)} versions)")
    finally:
        service.close()


def main(argv=None):

    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)

    seed = commands.add_parser("seed", help="prefetch a lockfile's packages into the cache")
    seed.add_argument("--lockfile", required=True)
    seed.add_argument("--ecosystem", choices=("npm", "pypi"), default="npm")
    seed.add_argument("--with-baselines", action="store_true",
                      help="also fetch each package's baseline version (always done by acquire_sources)")
    seed.add_argument("--limit", type=int, default=500, help="maximum packages to fetch sources for")
    seed.add_argument("--budget", type=float, default=600.0, help="wall-clock budget in seconds")
    seed.set_defaults(handler=command_seed)

    export = commands.add_parser("export-fixture", help="write a trimmed registry document as a test fixture")
    export.add_argument("package", help="<name>@<version>")
    export.add_argument("--ecosystem", choices=("npm", "pypi"), default="npm")
    export.add_argument("--keep", type=int, default=4, help="versions to keep (the given one and earlier ones)")
    export.add_argument("--out", default=str(FIXTURES_DIR))
    export.set_defaults(handler=command_export)

    arguments = parser.parse_args(argv)
    arguments.handler(arguments)


if __name__ == "__main__":
    main()
