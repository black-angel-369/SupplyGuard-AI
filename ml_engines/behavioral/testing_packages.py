"""
Synthetic package pairs for the behavioral engine tests.

Each scenario is one .txt file under ml_engines/behavioral/tests/fixtures/,
so linters, editors and antivirus never see runnable JavaScript or
Python. Sections:

    === meta
    {"ecosystem": "npm", "name": "demo", "version": "1.0.1", "baseline_version": "1.0.0"}
    === installed demo-1.0.1.tgz lib/index.js
    ...file content...
    === baseline demo-1.0.0.tgz lib/index.js
    ...

The archive name decides the format: .tgz (npm, root "package/"),
.tar.gz (sdist, root "<name>-<version>/"), .whl (zip, no root).
Header flags after the path:

    !binary      content replaced by an ELF header + zero bytes
    !escapes     \\uXXXX escapes in the content are decoded (bidi tests)
    !repeat=N    the content (one line) is repeated N times on one line

Archives are built in memory and read back with the Phase 2 safe
readers, so tests exercise the same snapshots as real scans.
"""

import base64
import hashlib
import json
import re
import time
from pathlib import Path

from ml_engines.behavioral.behavioral_engine import analyze_payload, snapshot_from_tarball_bytes
from ml_engines.package_acquisition.acquisition_service import AnalyzedArtifact, SourcePair, SourceSide
from ml_engines.package_acquisition.tarballs import ArtifactResult
from ml_engines.package_acquisition.testing_archives import tar_bytes, zip_bytes
from ml_engines.package_acquisition.version_selector import BaselineSelection


FIXTURES = Path(__file__).resolve().parent / "tests" / "fixtures"

HEADER = re.compile(r"^=== (\S+)(?: (\S+) (\S+)((?: ![\w=]+)*))?\s*$")


def sri(data: bytes) -> str:
    return "sha512-" + base64.b64encode(hashlib.sha512(data).digest()).decode()


def parse_scenario(name: str) -> tuple:
    """
    (meta, {side: {artifact: {path: bytes}}}).
    """

    text = (FIXTURES / f"{name}.txt").read_text(encoding="utf-8")
    meta = {}
    sides = {"installed": {}, "baseline": {}}
    current = None
    buffer = []

    def flush():

        if current is None:
            return

        content = "\n".join(buffer).strip("\n") + "\n"

        if current[0] == "meta":
            meta.update(json.loads(content))
            return

        side, artifact, path, flags = current

        if "!escapes" in flags:
            content = content.encode("ascii", "backslashreplace").decode("unicode_escape")

        repeat = next((int(flag.split("=")[1]) for flag in flags if flag.startswith("!repeat=")), None)

        if repeat:
            content = content.strip() * repeat + "\n"

        data = b"\x7fELF\x02\x01\x01" + bytes(256) if "!binary" in flags else content.encode("utf-8")
        sides[side].setdefault(artifact, {})[path] = data

    for line in text.splitlines():

        match = HEADER.match(line)

        if match:
            flush()
            buffer = []

            if match.group(1) == "meta":
                current = ("meta",)
            else:
                current = (match.group(1), match.group(2), match.group(3), (match.group(4) or "").split())
            continue

        buffer.append(line)

    flush()

    return meta, sides


def build_archive(artifact: str, files: dict, meta: dict, version: str) -> bytes:

    if artifact.endswith(".whl"):
        return zip_bytes(sorted(files.items()))

    if artifact.endswith(".tar.gz"):
        root = f"{meta['name']}-{version}"
        return tar_bytes([(f"{root}/{path}", content) for path, content in sorted(files.items())])

    members = [(f"package/{path}", content) for path, content in sorted(files.items())]

    if "package.json" not in files:
        manifest = {"name": meta["name"], "version": version}
        members.insert(0, ("package/package.json", json.dumps(manifest).encode()))

    return tar_bytes(members)


def artifact_side(version: str | None, artifacts: dict, meta: dict) -> SourceSide:

    if not artifacts:
        return SourceSide(version=version, status="no_baseline")

    analyzed = []

    for artifact, files in sorted(artifacts.items()):
        data = build_archive(artifact, files, meta, version)
        snapshot = snapshot_from_tarball_bytes(data, artifact)
        fetch = ArtifactResult(status="ok", filename=artifact, integrity=sri(data), kind="tarball")
        analyzed.append(AnalyzedArtifact(fetch, snapshot))

    return SourceSide(version=version, status="ok", artifacts=analyzed)


def scenario_pair(name: str) -> SourcePair:
    """
    The SourcePair of a fixture scenario.
    """

    meta, sides = parse_scenario(name)
    ecosystem = meta.get("ecosystem", "npm")
    version = meta["version"]
    baseline_version = meta.get("baseline_version") if sides["baseline"] else None

    selection = BaselineSelection(
        baseline_version=baseline_version,
        reason="previous_published" if baseline_version else meta.get("baseline_reason", "first_release"),
        confidence="high",
    )

    return SourcePair(
        key=f"{ecosystem}::{meta['name']}@{version}",
        ecosystem=ecosystem,
        name=meta["name"],
        version=version,
        installed=artifact_side(version, sides["installed"], meta),
        baseline=artifact_side(baseline_version, sides["baseline"], meta),
        selection=selection,
    )


def slow_worker(payload: dict) -> dict:
    """
    Top-level (picklable) worker for timeout tests: sleeps for
    metadata["test_sleep_seconds"], then analyzes normally.
    """

    time.sleep(float(payload.get("metadata", {}).get("test_sleep_seconds", 0)))

    return analyze_payload(payload)
