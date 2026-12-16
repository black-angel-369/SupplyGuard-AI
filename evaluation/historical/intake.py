"""
Historical validation: artifact intake and the hash lock (Phase 9).

Artifacts live in evaluation/historical/artifacts/ (git-ignored; may be
quarantined by antivirus). artifacts.lock.json (committed) records only
their SHA-256, size, role and source, never content. Every run verifies
the hashes and refuses a mismatch.

    python -m evaluation.historical.intake intake <case_id> <package> <file> [--role malicious|baseline|repository|release_history|metadata]
    python -m evaluation.historical.intake verify
    python -m evaluation.historical.intake fetch-registry [--controls] [--case-baselines]
    python -m evaluation.historical.intake snapshot-metadata
    python -m evaluation.historical.intake preregister

fetch-registry downloads BENIGN versions only (control pairs, and case
baselines whose manifest sets registry_fetch_allowed), through the
Phase 2 acquisition adapters (registry integrity verified). It never
fetches a malicious_version: those are user-supplied. snapshot-metadata
caches the live registry metadata of every case / control package in
artifacts/cache/ for offline runs. Nothing here executes, installs,
builds or imports an artifact: files are read and hashed as bytes.
"""

import argparse
import hashlib
import json
import shutil
import sys
import tempfile
from dataclasses import replace
from datetime import datetime, timezone
from pathlib import Path

from evaluation.historical.manifest import (
    ARTIFACTS_DIR,
    CASES_DIR,
    CONTROLS_DIR,
    HERE,
    PREREGISTRATION_PATH,
    case_ecosystem,
    load_cases,
    load_controls,
    manifest_digests,
)


LOCK_PATH = HERE / "artifacts.lock.json"

CACHE_DIR = ARTIFACTS_DIR / "cache"

ROLES = {
    "malicious": "artifact",
    "baseline": "baseline_artifact",
    "repository": "repository_snapshot",
    "release_history": "release_history",
    "metadata": "metadata_snapshot",
}


class HashMismatch(Exception):
    """
    An artifact's bytes differ from the hash recorded in the lock.
    """


def utc_now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def sha256_bytes(data):
    return hashlib.sha256(data).hexdigest()


# ============================================================
# LOCK
# ============================================================

def load_lock(path=LOCK_PATH):

    if not Path(path).exists():
        return {"schema_version": "1.0", "artifacts": {}, "metadata_snapshots": {}}

    lock = json.loads(Path(path).read_text(encoding="utf-8"))
    lock.setdefault("artifacts", {})
    lock.setdefault("metadata_snapshots", {})

    return lock


def save_lock(lock, path=LOCK_PATH):

    lock["artifacts"] = dict(sorted(lock["artifacts"].items()))
    lock["metadata_snapshots"] = dict(sorted(lock["metadata_snapshots"].items()))
    Path(path).write_text(json.dumps(lock, indent=2) + "\n", encoding="utf-8")


def artifact_files(relative, root=ARTIFACTS_DIR):
    """
    The files an artifact path names: the file itself, or every file of
    a directory (sorted). [] when nothing is there.
    """

    target = Path(root) / relative

    if target.is_file():
        return [target]

    if target.is_dir():
        return sorted(path for path in target.rglob("*") if path.is_file())

    return []


def relative_key(path, root=ARTIFACTS_DIR):
    return Path(path).resolve().relative_to(Path(root).resolve()).as_posix()


def record(lock, path, data, root=ARTIFACTS_DIR, **info):
    """
    Add one file to the lock; refuse to replace a different hash.
    """

    key = relative_key(path, root)
    digest = sha256_bytes(data)
    existing = lock["artifacts"].get(key)

    if existing and existing["sha256"] != digest:
        raise HashMismatch(f"{key}: the lock already records a different SHA-256; refusing to replace it.")

    lock["artifacts"][key] = {
        "sha256": digest,
        "size": len(data),
        "imported_at": (existing or {}).get("imported_at") or utc_now(),
        **info,
    }

    return digest


def read_verified(path, lock, root=ARTIFACTS_DIR):
    """
    The bytes of a locked artifact. Raises HashMismatch if the file is
    not in the lock or its hash differs (no run may use it then).
    """

    key = relative_key(path, root)
    entry = lock["artifacts"].get(key)
    data = Path(path).read_bytes()

    if entry is None:
        raise HashMismatch(f"{key}: not recorded in artifacts.lock.json (use the intake command).")

    if sha256_bytes(data) != entry["sha256"]:
        raise HashMismatch(f"{key}: SHA-256 differs from artifacts.lock.json; refusing to use it.")

    return data


def verify_all(lock, root=ARTIFACTS_DIR):
    """
    [(key, status)] for every lock entry: ok / missing / mismatch.
    """

    report = []

    for key, entry in lock["artifacts"].items():
        path = Path(root) / key

        if not path.is_file():
            report.append((key, "missing"))
        elif sha256_bytes(path.read_bytes()) != entry["sha256"]:
            report.append((key, "mismatch"))
        else:
            report.append((key, "ok"))

    return report


# ============================================================
# INTAKE (user-supplied files)
# ============================================================

def intake(case_id, package_name, source, role="malicious", cases=None, lock_path=LOCK_PATH, root=ARTIFACTS_DIR):
    """
    Copy a user-supplied file to the path the case manifest declares for
    (package, role) and record its hash. Returns the destination.
    """

    cases = cases if cases is not None else load_cases()
    case = next((item for item in cases if item["case_id"] == case_id), None)

    if case is None:
        raise ValueError(f"unknown case {case_id!r}")

    package = next((item for item in case["packages"] if item["name"] == package_name), None)

    if package is None:
        raise ValueError(f"{case_id}: unknown package {package_name!r}")

    field = ROLES[role]
    declared = package.get(field) or {}

    if not declared.get("path"):
        raise ValueError(f"{case_id}/{package_name}: the manifest declares no path for role {role!r}")

    source = Path(source)
    data = source.read_bytes()
    # Manifest artifact paths name a directory (one version's files,
    # e.g. a PyPI sdist + wheel); the file keeps its own name inside it.
    target = Path(root) / declared["path"] / source.name

    lock = load_lock(lock_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    digest = sha256_bytes(data)
    key = relative_key(target, root)

    if key in lock["artifacts"] and lock["artifacts"][key]["sha256"] != digest:
        raise HashMismatch(f"{key}: the lock already records a different SHA-256; refusing to replace it.")

    shutil.copyfile(source, target)
    record(lock, target, data, root, case_id=case_id, package=package_name, role=role,
           source=f"user-supplied: {declared.get('source_description', '')}"[:300])
    save_lock(lock, lock_path)

    return target


# ============================================================
# REGISTRY (benign versions only)
# ============================================================

def registry_service(online=True):

    from backend.config import load_settings
    from ml_engines.package_acquisition.acquisition_service import AcquisitionService

    CACHE_DIR.mkdir(parents=True, exist_ok=True)
    settings = replace(load_settings(), offline=not online, cache_dir=CACHE_DIR, data_dir=Path(tempfile.mkdtemp()))

    return AcquisitionService(settings)


def fetch_version(service, ecosystem, name, version, destination, lock, **info):
    """
    Download every artifact the production adapter lists for a version
    (integrity verified by the adapter) into destination/. Returns
    [(filename, status)].
    """

    from ml_engines.package_acquisition.models import Unavailable

    history = service.get_history(ecosystem, name, focus_versions=(version,))

    if isinstance(history, Unavailable):
        return [("-", f"metadata unavailable: {history.reason}")]

    adapter = service.adapters[ecosystem]
    listed = adapter.list_artifacts(name, version, history, None)

    if isinstance(listed, Unavailable):
        return [("-", f"not listed: {listed.reason}")]

    outcome = []
    destination.mkdir(parents=True, exist_ok=True)

    for artifact in listed:
        fetched = adapter.fetch_artifact(name, version, artifact, history, None)

        if not fetched.ok or fetched.data is None:
            outcome.append((fetched.filename or "-", fetched.status))
            continue

        target = destination / Path(fetched.filename).name
        target.write_bytes(fetched.data)
        record(lock, target, fetched.data, source=f"{ecosystem} registry (integrity {fetched.status}: {fetched.integrity})",
               **info)
        outcome.append((target.name, "ok"))

    return outcome


def fetch_registry(include_controls=True, include_baselines=True):

    lock = load_lock()
    service = registry_service(online=True)
    report = []

    try:
        if include_controls:
            for controls in load_controls():
                ecosystem = controls["ecosystem"]

                for pair in controls["pairs"]:
                    for version, role in ((pair["baseline_version"], "control_baseline"), (pair["version"], "control_upgrade")):
                        destination = ARTIFACTS_DIR / "controls" / ecosystem / pair["name"] / version
                        result = fetch_version(service, ecosystem, pair["name"], version, destination, lock,
                                               case_id="controls", package=pair["name"], role=role)
                        report.append((f"{ecosystem}:{pair['name']}@{version}", result))

        if include_baselines:
            for case in load_cases():
                for package in case["packages"]:
                    ecosystem = case_ecosystem(case, package)

                    if not package.get("registry_fetch_allowed") or ecosystem not in ("npm", "pypi"):
                        continue

                    baseline = package.get("baseline_version")
                    declared = (package.get("baseline_artifact") or {}).get("path")

                    if not baseline or not declared or baseline == package["malicious_version"]:
                        continue

                    destination = ARTIFACTS_DIR / declared
                    result = fetch_version(service, ecosystem, package["name"], baseline, destination, lock,
                                           case_id=case["case_id"], package=package["name"], role="baseline")
                    report.append((f"{case['case_id']}:{package['name']}@{baseline}", result))
    finally:
        service.close()
        save_lock(lock)

    return report


def snapshot_metadata():
    """
    Cache live registry metadata (and downloads, PyPI per-version data)
    of every case and control package for offline runs; record what the
    registry still lists.
    """

    from ml_engines.package_acquisition.models import PackageHistory

    lock = load_lock()
    service = registry_service(online=True)
    wanted = {}

    for case in load_cases():
        for package in case["packages"]:
            ecosystem = case_ecosystem(case, package)

            if ecosystem in ("npm", "pypi"):
                versions = [package["malicious_version"], package.get("baseline_version")]
                wanted.setdefault((ecosystem, package["name"]), set()).update(item for item in versions if item)

    for controls in load_controls():
        for pair in controls["pairs"]:
            wanted.setdefault((controls["ecosystem"], pair["name"]), set()).update((pair["version"], pair["baseline_version"]))

    try:
        for (ecosystem, name), versions in sorted(wanted.items()):
            history = service.get_history(ecosystem, name, focus_versions=tuple(sorted(versions)))

            if isinstance(history, PackageHistory) and ecosystem == "pypi":
                service.enrich_versions(ecosystem, {name: sorted(versions)})

            service.acquire_downloads([name], ecosystem)

            entry = {"captured_at": utc_now()}

            if isinstance(history, PackageHistory):
                entry["status"] = "available"
                entry["versions_listed"] = {version: version in history.versions for version in sorted(versions)}
            else:
                entry["status"] = f"unavailable: {history.reason}"

            lock["metadata_snapshots"][f"{ecosystem}:{name}"] = entry
    finally:
        service.close()
        save_lock(lock)

    return lock["metadata_snapshots"]


def preregister(force=False):
    """
    Freeze the manifests' SHA-256 before any run (PREREGISTRATION.json).
    """

    if PREREGISTRATION_PATH.exists() and not force:
        raise SystemExit("PREREGISTRATION.json exists; use --force only for a documented post-hoc change.")

    record_data = {
        "recorded_at": utc_now(),
        "git": "not a git repository: manifest SHA-256 digests are frozen here instead of a commit hash",
        "manifests": manifest_digests((CASES_DIR, CONTROLS_DIR)),
        "note": "Expected indicators were written from public documentation before any historical run.",
    }
    PREREGISTRATION_PATH.write_text(json.dumps(record_data, indent=2) + "\n", encoding="utf-8")

    return record_data


# ============================================================
# CLI
# ============================================================

def print_report(lines):

    for line in lines:
        print(line)


def main(argv=None):

    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    commands = parser.add_subparsers(dest="command", required=True)

    take = commands.add_parser("intake", help="copy a user-supplied artifact and record its hash")
    take.add_argument("case_id")
    take.add_argument("package")
    take.add_argument("file")
    take.add_argument("--role", choices=sorted(ROLES), default="malicious")

    commands.add_parser("verify", help="re-hash every locked artifact")

    fetch = commands.add_parser("fetch-registry", help="download benign versions (controls, case baselines)")
    fetch.add_argument("--controls", action="store_true")
    fetch.add_argument("--case-baselines", action="store_true")

    commands.add_parser("snapshot-metadata", help="cache live registry metadata for offline runs")

    pre = commands.add_parser("preregister", help="freeze the manifests' SHA-256")
    pre.add_argument("--force", action="store_true")

    args = parser.parse_args(argv)

    if args.command == "intake":
        target = intake(args.case_id, args.package, args.file, args.role)
        print_report([f"recorded {relative_key(target)}"])
    elif args.command == "verify":
        report = verify_all(load_lock())
        print_report([f"{status:8} {key}" for key, status in report] or ["no artifacts recorded"])
        return 1 if any(status == "mismatch" for _, status in report) else 0
    elif args.command == "fetch-registry":
        both = not args.controls and not args.case_baselines
        report = fetch_registry(include_controls=args.controls or both, include_baselines=args.case_baselines or both)
        print_report([f"{label}: {result}" for label, result in report])
    elif args.command == "snapshot-metadata":
        snapshots = snapshot_metadata()
        print_report([f"{key}: {value}" for key, value in snapshots.items()])
    elif args.command == "preregister":
        print_report([json.dumps(preregister(args.force), indent=2)])

    return 0


if __name__ == "__main__":
    sys.exit(main())
