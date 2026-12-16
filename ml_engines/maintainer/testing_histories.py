"""
Registry-history fixtures for the maintainer engine tests.

Fixtures live in ml_engines/maintainer/tests/fixtures/*.json in one of
two formats:

    "format": "compact"   hand-built histories. npm specs are expanded
                          into a raw packument and normalized by the
                          real Phase 2 normalize_packument (so malformed
                          timestamps, missing _npmUser etc. go through
                          the production code); PyPI specs are built
                          directly as PackageHistory objects.
    "format": "export"    trimmed real registry documents written by
                          evaluation/tools/seed_cache.py export-fixture
                          (npm packuments are normalized directly).

Compact npm spec:

    {"name", "created", "modified", "maintainers": [...], "repository",
     "series": [{"count", "start", "interval_days" | "interval_hours",
                 "version": "1.0.{i}", "publisher", "maintainers",
                 "dependencies", "scripts", "attestations"}],
     "versions": [{"version", "time", "publisher", "maintainers",
                   "dependencies", "scripts", "attestations",
                   "repository", "deprecated"}],
     "unpublished": [{"version", "time"}], "tombstone": false}

Compact PyPI spec:

    {"name", "versions": [{"version", "time", "files": ["wheel", "sdist"],
     "provenance": true|false|null, "publishers": [{kind, repository, workflow}],
     "requires": {name: spec} | null, "repository", "declared": {...},
     "yanked": false}], "ownership": {...}}
"""

import json
from datetime import datetime, timedelta
from pathlib import Path

from ml_engines.package_acquisition.models import ArtifactInfo, PackageHistory, VersionRecord
from ml_engines.package_acquisition.packuments import normalize_packument, parse_time


FIXTURES = Path(__file__).resolve().parent / "tests" / "fixtures"


def load_fixture(name: str) -> dict:
    return json.loads((FIXTURES / f"{name}.json").read_text(encoding="utf-8"))


def iso_z(value: datetime) -> str:
    return value.strftime("%Y-%m-%dT%H:%M:%S.000Z")


def expand_series(spec: dict) -> list:

    versions = []

    for series in spec.get("series", []):

        start = parse_time(series["start"])
        step = timedelta(days=series.get("interval_days", 0), hours=series.get("interval_hours", 0))

        for index in range(series["count"]):
            entry = {key: value for key, value in series.items()
                     if key not in ("count", "start", "interval_days", "interval_hours", "offset")}
            entry["version"] = series["version"].format(i=index + series.get("offset", 0))
            entry["time"] = iso_z(start + step * index)
            versions.append(entry)

    return versions + list(spec.get("versions", []))


def npm_packument(spec: dict) -> dict:

    versions = expand_series(spec)
    time_map = {"created": spec.get("created"), "modified": spec.get("modified")}
    documents = {}

    for entry in versions:

        version = entry["version"]
        time_map[version] = entry.get("time")
        data = {
            "name": spec["name"],
            "version": version,
            "maintainers": [{"name": name} for name in entry.get("maintainers", [])],
            "dependencies": dict(entry.get("dependencies", {})),
            "scripts": dict(entry.get("scripts", {})),
            "dist": {
                "tarball": f"https://registry.npmjs.org/{spec['name']}/-/{spec['name']}-{version}.tgz",
                "integrity": "sha512-AAAA",
            },
        }

        if entry.get("publisher"):
            data["_npmUser"] = {"name": entry["publisher"]}

        if entry.get("attestations"):
            data["dist"]["attestations"] = {"url": "https://registry.npmjs.org/-/npm/v1/attestations/x",
                                            "provenance": {"predicateType": "https://slsa.dev/provenance/v1"}}

        if "repository" in entry:
            data["repository"] = entry["repository"]

        if entry.get("deprecated"):
            data["deprecated"] = entry["deprecated"]

        documents[version] = data

    for entry in spec.get("unpublished", []):
        time_map[entry["version"]] = entry["time"]

    packument = {
        "name": spec["name"],
        "dist-tags": {"latest": versions[-1]["version"]} if versions else {},
        "time": {key: value for key, value in time_map.items() if value is not None},
        "maintainers": [{"name": name} for name in spec.get("maintainers", [])],
        "repository": spec.get("repository"),
        "versions": documents,
    }

    if spec.get("tombstone"):
        packument["versions"] = {}
        packument["time"]["unpublished"] = {
            "time": spec.get("modified"), "versions": [entry["version"] for entry in versions],
        }

    return packument


def pypi_history(spec: dict) -> PackageHistory:

    versions = {}

    for entry in expand_series(spec):

        version = entry["version"]
        moment = parse_time(entry.get("time"))
        artifacts = []

        for kind in entry.get("files", ["wheel", "sdist"]):
            filename = (
                f"{spec['name']}-{version}-py3-none-any.whl" if kind == "wheel" else f"{spec['name']}-{version}.tar.gz"
            )
            artifacts.append(ArtifactInfo(
                filename=filename,
                url=f"https://files.pythonhosted.org/packages/xx/{filename}",
                kind=kind,
                sha256="0" * 64,
                uploaded_at=moment,
                yanked=bool(entry.get("yanked")),
                provenance_url=(
                    f"https://pypi.org/integrity/{spec['name']}/{version}/{filename}/provenance"
                    if entry.get("provenance") else None
                ),
            ))

        provenance = entry.get("provenance", None)
        only_sdist = bool(artifacts) and all(item.kind == "sdist" for item in artifacts)

        versions[version] = VersionRecord(
            version=version,
            published_at=moment,
            publisher=None,
            maintainers=[],
            deprecated=bool(entry.get("yanked")),
            deprecation_message=entry.get("yanked_reason"),
            has_install_scripts=True if only_sdist else None,
            has_provenance=None if provenance is None else bool(provenance),
            provenance_publishers=list(entry.get("publishers", [])),
            dependencies=entry.get("requires", {}),
            repository_url=entry.get("repository"),
            artifacts=artifacts,
            self_declared=dict(entry.get("declared", {})),
        )

    published = [record.published_at for record in versions.values() if record.published_at]

    return PackageHistory(
        ecosystem="pypi",
        name=spec["name"],
        status="ok",
        dist_tags={"latest": list(versions)[-1]} if versions else {},
        created=min(published) if published else None,
        modified=max(published) if published else None,
        current_maintainers=[],
        versions=versions,
        unavailable_signals=["publisher", "maintainers", "maintainer_history"],
        registry_ownership=spec.get("ownership"),
    )


def history_from_spec(spec: dict) -> PackageHistory:

    if spec.get("format") == "export" or "documents" in spec:
        if spec["ecosystem"] != "npm":
            raise ValueError("Exported PyPI fixtures are served through the fake registry instead.")
        return normalize_packument(spec["name"], spec["documents"]["packument"], source="cache")

    if spec["ecosystem"] == "npm":
        return normalize_packument(spec["name"], npm_packument(spec), source="cache")

    return pypi_history(spec)


def load_history(name: str) -> PackageHistory:
    return history_from_spec(load_fixture(name))
