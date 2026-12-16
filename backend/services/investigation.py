"""
Investigation mode for /api/v2/scans (Phase 7).

POST /api/v2/scans with a JSON body

    {"mode": "investigate",
     "packages": [{"name", "version", "baseline_version"?, "ecosystem"?}],
     "as_of": "YYYY-MM-DD"?}

analyzes up to MAX_PACKAGES named package versions without a lockfile:
typosquat, registry metadata, maintainer (as of `as_of` when given),
installed + baseline sources (baseline_version when given, else the
previous published version), behavioral analysis and the unified
assessment. There is no dependency graph, so blast radius, exposure and
the legacy V1/V2 aggregation are "not_applicable". It is meant for
historical cases and ad-hoc package checks.

ecosystem defaults to "npm"; names and versions are validated with the
Phase 2 validators (PEP 508 / PEP 503 names for PyPI). The request body
is capped at MAX_BODY_BYTES. Validation messages never repeat the
submitted values.
"""

import hashlib
import json
from dataclasses import dataclass, field
from datetime import date, datetime, timezone

from backend.services.scan_pipeline import PipelineError

from ml_engines.package_acquisition.names import (
    InvalidPackageName,
    InvalidPackageVersion,
    validate_npm_name,
    validate_pypi_name,
    validate_version,
)


MAX_PACKAGES = 25

MAX_BODY_BYTES = 64 * 1024

REQUEST_KEYS = {"mode", "packages", "as_of"}

PACKAGE_KEYS = {"name", "version", "baseline_version", "ecosystem"}


@dataclass(frozen=True)
class InvestigationPackage:

    ecosystem: str
    name: str
    version: str
    baseline_version: str | None = None

    @property
    def key(self):
        return f"{self.ecosystem}::{self.name}@{self.version}"

    def to_dict(self):
        return {
            "ecosystem": self.ecosystem, "name": self.name, "version": self.version,
            "baseline_version": self.baseline_version,
        }


@dataclass(frozen=True)
class InvestigationInput:
    """
    Duck-types the parts of ScanInput the orchestrator and stages use.
    """

    packages: tuple
    size: int
    as_of: datetime | None = None
    files: tuple = field(default=())
    mode: str = "investigate"

    @property
    def as_of_text(self):
        return self.as_of.date().isoformat() if self.as_of else None

    @property
    def ecosystems(self):
        present = {package.ecosystem for package in self.packages}
        return [ecosystem for ecosystem in ("npm", "pypi") if ecosystem in present]

    @property
    def kind(self):
        return "investigation"

    @property
    def name(self):
        return f"investigation: {len(self.packages)} package(s) ({', '.join(self.ecosystems)})"

    @property
    def sha256(self):
        """
        Digest of the canonical request (sorted packages, as_of).
        """

        canonical = json.dumps(
            {
                "packages": sorted(json.dumps(package.to_dict(), sort_keys=True) for package in self.packages),
                "as_of": self.as_of_text,
            },
            sort_keys=True,
        )

        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    def lockfile(self, ecosystem):
        return None

    def manifests(self, ecosystem):
        return {}

    def records(self):
        return []


def bad_request(detail):

    return PipelineError(400, detail)


def parse_as_of(value):

    if value is None:
        return None

    if not isinstance(value, str) or len(value) != 10:
        raise bad_request("as_of must be a date in the form YYYY-MM-DD.")

    try:
        day = date.fromisoformat(value)
    except ValueError:
        raise bad_request("as_of must be a date in the form YYYY-MM-DD.") from None

    # End of that day (UTC): everything published on the day counts.
    return datetime(day.year, day.month, day.day, 23, 59, 59, tzinfo=timezone.utc)


def validate_package(index, item):

    where = f"packages[{index}]"

    if not isinstance(item, dict):
        raise bad_request(f"{where} must be an object.")

    unknown = sorted(set(item) - PACKAGE_KEYS)

    if unknown:
        raise bad_request(f"{where} has unknown field(s): {', '.join(unknown)}.")

    ecosystem = item.get("ecosystem", "npm")

    if ecosystem not in ("npm", "pypi"):
        raise bad_request(f"{where}.ecosystem must be \"npm\" or \"pypi\".")

    try:
        name = (
            validate_npm_name(item.get("name"), legacy=True) if ecosystem == "npm"
            else validate_pypi_name(item.get("name"))
        )
    except InvalidPackageName:
        raise bad_request(f"{where}.name is not a valid {ecosystem} package name.") from None

    versions = {}

    for key in ("version", "baseline_version"):

        value = item.get(key)

        if value is None and key == "baseline_version":
            versions[key] = None
            continue

        try:
            versions[key] = validate_version(ecosystem, value)
        except InvalidPackageVersion as exc:
            raise bad_request(f"{where}.{key}: {exc}") from None

    if versions["baseline_version"] == versions["version"]:
        raise bad_request(f"{where}.baseline_version must differ from version.")

    return InvestigationPackage(ecosystem, name, versions["version"], versions["baseline_version"])


def parse_investigation_request(body: bytes) -> InvestigationInput:
    """
    Validate a JSON investigation request. Raises PipelineError (400 /
    413) with a message that never repeats submitted values.
    """

    if len(body) > MAX_BODY_BYTES:
        raise PipelineError(413, f"Investigation request is too large (maximum {MAX_BODY_BYTES // 1024} KB).")

    try:
        data = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        raise bad_request("Investigation request must be a JSON object.") from None

    if not isinstance(data, dict):
        raise bad_request("Investigation request must be a JSON object.")

    unknown = sorted(set(data) - REQUEST_KEYS)

    if unknown:
        raise bad_request(f"Unknown field(s): {', '.join(unknown)}.")

    if data.get("mode") != "investigate":
        raise bad_request("mode must be \"investigate\".")

    packages = data.get("packages")

    if not isinstance(packages, list) or not packages:
        raise bad_request("packages must be a non-empty list.")

    if len(packages) > MAX_PACKAGES:
        raise bad_request(f"At most {MAX_PACKAGES} packages can be investigated at once.")

    validated = [validate_package(index, item) for index, item in enumerate(packages)]
    unique = list({package.key: package for package in validated}.values())

    return InvestigationInput(packages=tuple(unique), size=len(body), as_of=parse_as_of(data.get("as_of")))


# ============================================================
# STAGES
# ============================================================

def run_investigation_validate(ctx):

    scan_input = ctx.scan_input
    ctx.report(
        f"{len(scan_input.packages)} package(s)" + (f", as of {scan_input.as_of_text}" if scan_input.as_of else "")
    )

    return {"ecosystems": scan_input.ecosystems, "npm_upload": None}


def run_investigation_parse(ctx):
    """
    The parse-stage shape the metadata, maintainer, typosquat and
    acquisition stages read, keyed by "<name>@<version>" (there are no
    lockfile paths).
    """

    parsed = {}

    for ecosystem in ctx.outputs["validate"]["ecosystems"]:

        packages = [package for package in ctx.scan_input.packages if package.ecosystem == ecosystem]
        metadata = {
            f"{package.name}@{package.version}": {
                "name": package.name,
                "version": package.version,
                "direct": True,
                "dev": False,
                "optional": False,
                "dependency_type": "investigation",
            }
            for package in packages
        }

        parsed[ecosystem] = {
            "ecosystem": ecosystem,
            "format": "investigation",
            "project_name": "investigation",
            "lockfile_version": None,
            "dependencies": {key: [] for key in metadata},
            "package_metadata": metadata,
            "graph_available": False,
            "direct_dependencies_known": True,
            "limitations": ["Investigation mode: no dependency graph, so exposure is not applicable."],
            "unsupported_sources": [],
            "investigation": {
                f"{package.name}@{package.version}": package.baseline_version for package in packages
            },
        }

    ctx.report("; ".join(f"{ecosystem}: {len(result['package_metadata'])} packages" for ecosystem, result in parsed.items()))

    return parsed
