"""
Historical validation manifests (Phase 9): schema, validation, loading.

A case manifest (cases/*.json) describes one documented supply-chain
incident; a control manifest (controls/*.json) lists benign upgrade
pairs. Both are validated with a small JSON-schema-like validator
(stdlib only). Expected indicators are PRE-REGISTERED from public
documentation before any run; PREREGISTRATION.json freezes the
manifests' SHA-256 so every result can show they were not edited
afterwards (this folder is not a git repository, so there is no commit
hash to record).
"""

import fnmatch
import hashlib
import json
import re
from pathlib import Path


HERE = Path(__file__).resolve().parent

CASES_DIR = HERE / "cases"

CONTROLS_DIR = HERE / "controls"

ARTIFACTS_DIR = HERE / "artifacts"

PREREGISTRATION_PATH = HERE / "PREREGISTRATION.json"

SCHEMA_VERSION = "1.0"

ECOSYSTEMS = ("npm", "pypi", "non-npm")

ENGINES = ("behavioral", "maintainer", "typosquat", "integrity", "release_adapter")

POLARITIES = ("present", "absent")

MODES = ("both", "retrospective", "simulated")

DATE = re.compile(r"^\d{4}-\d{2}-\d{2}$")

SAFE_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,80}$")

# Artifact paths are relative to evaluation/historical/artifacts/ and
# may not leave it.
SAFE_PATH = re.compile(r"^[A-Za-z0-9_.+-]+(/[A-Za-z0-9_.+-]+)*$")


class ManifestError(ValueError):
    """
    A manifest does not match the schema. The message names the field.
    """


# ============================================================
# SCHEMA
# ============================================================

ARTIFACT = {
    "type": "object",
    "required": {"path": "artifact_path", "source_description": "string"},
    "optional": {"sha256": "sha256_or_null", "kind": "string", "notes": "string"},
}

METADATA_SNAPSHOT = {
    "type": "object",
    "required": {"as_of": "date"},
    "optional": {"path": "artifact_path_or_null", "source_description": "string", "notes": "string"},
}

PACKAGE = {
    "type": "object",
    "required": {
        "name": "string",
        "malicious_version": "string",
        "artifact": ARTIFACT,
        "metadata_snapshot": METADATA_SNAPSHOT,
    },
    "optional": {
        "ecosystem": "ecosystem",
        "baseline_version": "string_or_null",
        "baseline_artifact": ARTIFACT,
        "repository_snapshot": ARTIFACT,
        "release_history": ARTIFACT,
        "registry_fetch_allowed": "bool",
        "adapter": "string",
        "version_verification": "string",
        "notes": "string",
    },
}

INDICATOR = {
    "type": "object",
    "required": {
        "indicator_id": "id",
        "engine": "engine",
        "category": "string_or_list",
        "package": "string",
        "description": "string",
        "source_reference": "string",
    },
    "optional": {
        "polarity": "polarity",
        "mode": "mode",
        "introduced": "bool_or_null",
        "rule_ids": "string_list",
        "file_glob": "string",
        "requires_baseline": "bool",
        "requires": "string_list",
        "expected_note": "string",
    },
}

REFERENCE = {
    "type": "object",
    "required": {"url": "url", "description": "string"},
    "optional": {"verified": "string"},
}

CASE = {
    "type": "object",
    "required": {
        "schema_version": "schema_version",
        "case_id": "id",
        "title": "string",
        "ecosystem": "ecosystem",
        "disclosure_date": "date",
        "references": {"type": "list", "items": REFERENCE, "min": 1},
        "packages": {"type": "list", "items": PACKAGE, "min": 1},
        "expected_indicators": {"type": "list", "items": INDICATOR, "min": 1},
    },
    "optional": {
        "experimental": "bool",
        "labels": "string_list",
        "notes": "string",
        "known_limitations": "string_list",
    },
}

CONTROL_PAIR = {
    "type": "object",
    "required": {
        "control_id": "id",
        "name": "string",
        "version": "string",
        "baseline_version": "string",
        "rationale": "string",
    },
    "optional": {"capabilities": "string_list", "notes": "string"},
}

CONTROLS = {
    "type": "object",
    "required": {
        "schema_version": "schema_version",
        "ecosystem": "control_ecosystem",
        "selected_on": "date",
        "selection_rationale": "string",
        "pairs": {"type": "list", "items": CONTROL_PAIR, "min": 1},
    },
    "optional": {"notes": "string"},
}


def _check_scalar(kind, value, where):

    def fail(expected):
        raise ManifestError(f"{where}: expected {expected}.")

    if kind == "string":
        if not isinstance(value, str) or not value.strip():
            fail("a non-empty string")
    elif kind == "string_or_null":
        if value is not None and (not isinstance(value, str) or not value.strip()):
            fail("a non-empty string or null")
    elif kind == "string_list":
        if not isinstance(value, list) or not all(isinstance(item, str) and item for item in value):
            fail("a list of non-empty strings")
    elif kind == "string_or_list":
        if isinstance(value, str):
            _check_scalar("string", value, where)
        else:
            _check_scalar("string_list", value, where)
            if not value:
                fail("at least one category")
    elif kind == "bool":
        if not isinstance(value, bool):
            fail("true or false")
    elif kind == "bool_or_null":
        if value is not None and not isinstance(value, bool):
            fail("true, false or null")
    elif kind == "date":
        if not isinstance(value, str) or not DATE.match(value):
            fail("a YYYY-MM-DD date")
    elif kind == "id":
        if not isinstance(value, str) or not SAFE_ID.match(value):
            fail("an id of letters, digits, '_', '.', '-'")
    elif kind == "url":
        if not isinstance(value, str) or not value.startswith("https://"):
            fail("an https:// URL")
    elif kind in ("artifact_path", "artifact_path_or_null"):
        if value is None and kind == "artifact_path_or_null":
            return
        if not isinstance(value, str) or not SAFE_PATH.match(value) or ".." in value.split("/"):
            fail("a relative path inside artifacts/ (no '..')")
    elif kind == "sha256_or_null":
        if value is not None and (not isinstance(value, str) or not re.fullmatch(r"[0-9a-f]{64}", value)):
            fail("a lowercase SHA-256 hex digest or null")
    elif kind == "ecosystem":
        if value not in ECOSYSTEMS:
            fail(f"one of {', '.join(ECOSYSTEMS)}")
    elif kind == "control_ecosystem":
        if value not in ("npm", "pypi"):
            fail("npm or pypi")
    elif kind == "engine":
        if value not in ENGINES:
            fail(f"one of {', '.join(ENGINES)}")
    elif kind == "polarity":
        if value not in POLARITIES:
            fail(f"one of {', '.join(POLARITIES)}")
    elif kind == "mode":
        if value not in MODES:
            fail(f"one of {', '.join(MODES)}")
    elif kind == "schema_version":
        if value != SCHEMA_VERSION:
            fail(f'schema_version "{SCHEMA_VERSION}"')
    else:
        raise AssertionError(f"unknown kind {kind}")


def validate(value, schema, where="$"):
    """
    Raise ManifestError for the first deviation from schema (unknown
    keys are errors).
    """

    if isinstance(schema, str):
        _check_scalar(schema, value, where)
        return

    if schema["type"] == "list":
        if not isinstance(value, list) or len(value) < schema.get("min", 0):
            raise ManifestError(f"{where}: expected a list with at least {schema.get('min', 0)} item(s).")

        for index, item in enumerate(value):
            validate(item, schema["items"], f"{where}[{index}]")

        return

    if not isinstance(value, dict):
        raise ManifestError(f"{where}: expected an object.")

    required, optional = schema["required"], schema.get("optional", {})
    unknown = sorted(set(value) - set(required) - set(optional))

    if unknown:
        raise ManifestError(f"{where}: unknown field(s) {', '.join(unknown)}.")

    missing = sorted(set(required) - set(value))

    if missing:
        raise ManifestError(f"{where}: missing field(s) {', '.join(missing)}.")

    for key, sub in {**required, **optional}.items():
        if key in value:
            validate(value[key], sub, f"{where}.{key}")


def validate_case(case):
    """
    Schema plus cross-field rules: unique indicator ids, indicators
    name a declared package, introduced indicators need a baseline.
    """

    validate(case, CASE)

    names = {package["name"] for package in case["packages"]}
    seen = set()

    for index, indicator in enumerate(case["expected_indicators"]):
        where = f"$.expected_indicators[{index}]"

        if indicator["indicator_id"] in seen:
            raise ManifestError(f"{where}.indicator_id: duplicate {indicator['indicator_id']!r}.")

        seen.add(indicator["indicator_id"])

        if indicator["package"] not in names:
            raise ManifestError(f"{where}.package: {indicator['package']!r} is not one of the case packages.")

        if indicator.get("introduced") is True:
            package = next(item for item in case["packages"] if item["name"] == indicator["package"])

            if not package.get("baseline_version"):
                raise ManifestError(f"{where}: an 'introduced' indicator needs a baseline_version.")

    return case


def validate_controls(controls):

    validate(controls, CONTROLS)

    ids = [pair["control_id"] for pair in controls["pairs"]]

    if len(ids) != len(set(ids)):
        raise ManifestError("$.pairs: duplicate control_id.")

    return controls


# ============================================================
# LOADING
# ============================================================

def load_json(path):

    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ManifestError(f"{Path(path).name}: invalid JSON (line {exc.lineno}).") from None


def load_cases(directory=CASES_DIR):
    return [validate_case(load_json(path)) for path in sorted(Path(directory).glob("*.json"))]


def load_controls(directory=CONTROLS_DIR):
    return [validate_controls(load_json(path)) for path in sorted(Path(directory).glob("*.json"))]


def case_ecosystem(case, package):
    """
    The ecosystem engines see for one package ("npm" / "pypi"), or
    "non-npm" for adapter-only packages.
    """

    return package.get("ecosystem") or case["ecosystem"]


def matches_glob(path, pattern):
    return bool(path) and fnmatch.fnmatchcase(path, pattern)


# ============================================================
# PRE-REGISTRATION
# ============================================================

def manifest_digests(directories=(CASES_DIR, CONTROLS_DIR)):
    """
    {relative path: sha256} of every manifest.
    """

    digests = {}

    for directory in directories:
        for path in sorted(Path(directory).glob("*.json")):
            digests[f"{Path(directory).name}/{path.name}"] = hashlib.sha256(path.read_bytes()).hexdigest()

    return digests


def check_preregistration(path=PREREGISTRATION_PATH, directories=(CASES_DIR, CONTROLS_DIR)):
    """
    {"status": "verified" | "missing" | "modified", "recorded_at",
    "changed": [paths], "digests": {...}}. "modified" means a manifest
    changed after pre-registration: its results are post-hoc.
    """

    current = manifest_digests(directories)

    if not Path(path).exists():
        return {"status": "missing", "recorded_at": None, "changed": sorted(current), "digests": current}

    recorded = load_json(path)
    frozen = recorded.get("manifests", {})
    changed = sorted(name for name in set(current) | set(frozen) if current.get(name) != frozen.get(name))

    return {
        "status": "verified" if not changed else "modified",
        "recorded_at": recorded.get("recorded_at"),
        "git": recorded.get("git"),
        "changed": changed,
        "digests": current,
    }
