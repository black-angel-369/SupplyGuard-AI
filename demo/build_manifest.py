"""
Write or verify demo/offline_cache/MANIFEST.json, the inventory of the
committed offline demo cache.

    python demo/build_manifest.py write     # after seeding (needs network for PyPI licenses)
    python demo/build_manifest.py verify    # offline: every file present with its sha256

The cache itself is created with evaluation/tools/seed_cache.py (see
demo/README.md). Package archives in the cache are only ever read in
memory by SupplyGuard; nothing here opens them.
"""

import argparse
import hashlib
import json
import sys
import tomllib
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]

CACHE_DIR = PROJECT_ROOT / "demo" / "offline_cache"

MANIFEST = CACHE_DIR / "MANIFEST.json"

NPM_LOCKFILE = PROJECT_ROOT / "dependency_test" / "package-lock.json"

UV_LOCKFILE = PROJECT_ROOT / "dependency_test_python" / "uv.lock"

SEED_COMMANDS = [
    "set SUPPLYGUARD_CACHE_DIR=demo\\offline_cache",
    "python evaluation\\tools\\seed_cache.py seed --lockfile dependency_test\\package-lock.json --with-baselines",
    "python evaluation\\tools\\seed_cache.py seed --lockfile dependency_test_python\\uv.lock --ecosystem pypi --with-baselines",
    "python demo\\build_manifest.py write",
]


def sha256_file(path):

    digest = hashlib.sha256()

    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)

    return digest.hexdigest()


def cache_files():

    return sorted(
        path for path in CACHE_DIR.rglob("*")
        if path.is_file() and path != MANIFEST and not path.name.endswith(("-wal", "-shm", "-journal"))
    )


def npm_packages():

    lock = json.loads(NPM_LOCKFILE.read_text(encoding="utf-8"))

    return [
        {"ecosystem": "npm", "name": path.rsplit("node_modules/", 1)[-1], "version": entry.get("version"),
         "license": entry.get("license"), "license_source": "package-lock.json"}
        for path, entry in sorted(lock["packages"].items()) if path
    ]


def pypi_license(name, version):

    url = f"https://pypi.org/pypi/{name}/{version}/json"

    with urllib.request.urlopen(url, timeout=20) as response:  # noqa: S310 (fixed https host)
        info = json.load(response)["info"]

    if info.get("license_expression"):
        return info["license_expression"]

    classifiers = [item.split(" :: ")[-1] for item in info.get("classifiers") or [] if item.startswith("License ::")]

    if classifiers:
        return "; ".join(classifiers)

    license_text = (info.get("license") or "").strip()

    return license_text.splitlines()[0][:80] if license_text else None


def pypi_packages():

    lock = tomllib.loads(UV_LOCKFILE.read_text(encoding="utf-8"))
    packages = []

    for entry in lock.get("package", []):

        if "registry" not in (entry.get("source") or {}):
            continue

        packages.append({
            "ecosystem": "pypi", "name": entry["name"], "version": entry["version"],
            "license": pypi_license(entry["name"], entry["version"]), "license_source": "pypi.org JSON API",
        })

    return packages


def command_write():

    files = [
        {"path": path.relative_to(CACHE_DIR).as_posix(), "size": path.stat().st_size, "sha256": sha256_file(path)}
        for path in cache_files()
    ]
    manifest = {
        "purpose": "Committed offline demo cache for SupplyGuard (start_demo_offline.bat).",
        "created_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "inputs": ["dependency_test/package-lock.json", "dependency_test_python/uv.lock"],
        "seed_commands": SEED_COMMANDS,
        "contents": "Registry metadata (trimmed, e-mail free), download counts and the package archives of the "
                    "installed and baseline versions, as stored by the SupplyGuard acquisition cache.",
        "redistribution": "Every package is published under a permissive or weak-copyleft open-source licence "
                          "listed below; archives are the unmodified registry files, so each carries its own "
                          "licence text.",
        "total_bytes": sum(item["size"] for item in files),
        "packages": npm_packages() + pypi_packages(),
        "files": files,
    }

    MANIFEST.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print(f"wrote {MANIFEST.relative_to(PROJECT_ROOT)}: {len(files)} files, {manifest['total_bytes']:,} bytes, "
          f"{len(manifest['packages'])} packages")
    return 0


def command_verify():

    manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
    problems = []

    for item in manifest["files"]:

        path = CACHE_DIR / item["path"]

        if not path.is_file():
            problems.append(f"missing {item['path']}")
        elif sha256_file(path) != item["sha256"]:
            problems.append(f"modified {item['path']}")

    for problem in problems:
        print(problem)

    print(f"{len(manifest['files']) - len(problems)}/{len(manifest['files'])} files verified")
    return 1 if problems else 0


def main(argv=None):

    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("command", choices=("write", "verify"))
    arguments = parser.parse_args(argv)

    return command_write() if arguments.command == "write" else command_verify()


if __name__ == "__main__":
    sys.exit(main())
