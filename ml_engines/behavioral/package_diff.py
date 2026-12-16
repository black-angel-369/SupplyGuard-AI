"""
Version diff: installed profile vs baseline profile (npm and PyPI).

File level (by sha256): added, removed, modified, renamed (same sha256
under a new path), total size delta, new binary files, new files with
high-entropy literals or obfuscation indicators.

Capability level: every installed hit has a fingerprint

    (category, rule_id, api[|host or variable], normalized relative path)

    introduced          fingerprint absent from the baseline
    pre_existing        fingerprint present in the baseline
    pre_existing_moved  the same (category, rule_id, api) exists in the
                        baseline under another path whose content is at
                        least 80% similar (difflib.SequenceMatcher over
                        lines for files up to 200 KB, token-set Jaccard
                        above that; identical sha256 = renamed)
    removed             baseline fingerprints with no installed match

Without a baseline (first_release, installed_not_in_registry,
history_unavailable, ...) every hit is "no_baseline": introduced is
None, and nothing is called new.

Manifest level: lifecycle scripts added or changed, dependencies added
(name and range), entry points (main/bin/exports, console_scripts)
that now point to a newly added file, and install scripts that run a
newly added file. These become introduced hits.

PyPI release checks (release_checks): modules present in only one of
the release's wheel and sdist ("release artifact divergence"), and an
sdist-only release when the baseline shipped wheels.
"""

import difflib
import posixpath
import re
from dataclasses import dataclass, field

from ml_engines.behavioral.models import CapabilityHit, sanitize_snippet


SIMILARITY_THRESHOLD = 0.8

SEQUENCE_MATCHER_MAX = 200 * 1024

MAX_LISTED = 50

TOKEN = re.compile(r"[A-Za-z_$][\w$]*|\d+|\S")

# A new entry point whose file has only these is new API, not new
# behavior.
BENIGN_TARGET_CATEGORIES = {"minified_code", "dependency_change", "entry_point_change"}

NON_CODE_SEGMENTS ={"test", "tests", "testing", "docs", "doc", "examples", "example", "benchmarks", "benchmark"}


@dataclass
class BehaviorDiff:

    status: str
    reason: str | None = None
    baseline_version: str | None = None
    files: dict = field(default_factory=dict)
    statuses: list = field(default_factory=list)
    removed_capabilities: list = field(default_factory=list)
    removed_count: int = 0
    manifest: dict = field(default_factory=dict)
    manifest_hits: list = field(default_factory=list)

    def summary(self) -> dict:

        counts = {}

        for status in self.statuses:
            counts[status["status"]] = counts.get(status["status"], 0) + 1

        return {
            "status": self.status,
            "reason": self.reason,
            "baseline_version": self.baseline_version,
            "files": self.files,
            "capabilities": dict(sorted(counts.items())),
            "removed_capabilities": self.removed_capabilities,
            "removed_count": self.removed_count,
            "manifest": self.manifest,
        }


def normalize_path(path: str) -> str:

    if not path:
        return path

    normalized = posixpath.normpath(path.replace("\\", "/"))

    while normalized.startswith("./"):
        normalized = normalized[2:]

    return normalized.lstrip("/")


def api_key(hit) -> str:
    """
    API part of a fingerprint; literal hits include their host so a
    new host in the same file counts as introduced.
    """

    extra = hit.data.get("host") or hit.data.get("reference") or hit.data.get("command") or hit.data.get("anomaly")

    return f"{hit.api}|{extra}" if extra else hit.api


def fingerprint(hit) -> tuple:
    return hit.category, hit.rule_id, api_key(hit), normalize_path(hit.file)


def similarity(a: str, b: str) -> float:
    """
    Content similarity in [0, 1].
    """

    if a == b:
        return 1.0

    if len(a) <= SEQUENCE_MATCHER_MAX and len(b) <= SEQUENCE_MATCHER_MAX:
        matcher = difflib.SequenceMatcher(None, a.splitlines(), b.splitlines())

        if matcher.real_quick_ratio() < SIMILARITY_THRESHOLD or matcher.quick_ratio() < SIMILARITY_THRESHOLD:
            return matcher.quick_ratio()

        return matcher.ratio()

    tokens_a, tokens_b = set(TOKEN.findall(a)), set(TOKEN.findall(b))

    if not tokens_a and not tokens_b:
        return 1.0

    return len(tokens_a & tokens_b) / len(tokens_a | tokens_b)


def file_diff(installed, baseline, installed_profile) -> dict:

    new_files = {path: entry["sha256"] for path, entry in installed.files.items()}
    old_files = {path: entry["sha256"] for path, entry in baseline.files.items()}

    added = sorted(set(new_files) - set(old_files))
    removed = sorted(set(old_files) - set(new_files))
    modified = sorted(path for path in set(new_files) & set(old_files) if new_files[path] != old_files[path])

    removed_by_hash = {}

    for path in removed:
        removed_by_hash.setdefault(old_files[path], []).append(path)

    renamed = []

    for path in list(added):
        candidates = removed_by_hash.get(new_files[path])

        if candidates:
            source = candidates.pop(0)
            renamed.append({"from": source, "to": path})
            added.remove(path)
            removed.remove(source)

    new_binaries = [
        path for path in added
        if installed.files[path].get("kind") == "binary" or path.lower().endswith(".node")
    ]

    new_high_entropy = [
        path for path in added
        if path in installed_profile.file_metrics and (
            installed_profile.file_metrics[path].high_entropy_literals or installed_profile.file_metrics[path].obfuscated
        )
    ]

    return {
        "added": added[:MAX_LISTED],
        "removed": removed[:MAX_LISTED],
        "modified": modified[:MAX_LISTED],
        "renamed": renamed[:MAX_LISTED],
        "counts": {"added": len(added), "removed": len(removed), "modified": len(modified), "renamed": len(renamed)},
        "size_delta": installed.total_size - baseline.total_size if installed.total_size and baseline.total_size else
        sum(entry.get("size", 0) for entry in installed.files.values()) - sum(entry.get("size", 0) for entry in baseline.files.values()),
        "new_binaries": new_binaries[:MAX_LISTED],
        "new_high_entropy_files": new_high_entropy[:MAX_LISTED],
        "_added_all": added,
        "_renamed_map": {item["to"]: item["from"] for item in renamed},
        "_modified_all": modified,
    }


# ============================================================
# MANIFESTS
# ============================================================

def npm_manifest(snapshot) -> dict:

    manifest = snapshot.package_json or {}
    scripts = manifest.get("scripts") if isinstance(manifest.get("scripts"), dict) else {}
    dependencies = {}

    for key in ("dependencies", "optionalDependencies", "peerDependencies"):
        values = manifest.get(key)

        if isinstance(values, dict):
            for name, spec in values.items():
                dependencies.setdefault(str(name), str(spec)[:100])

    return {
        "scripts": {
            name: value for name, value in scripts.items()
            if name in ("preinstall", "install", "postinstall", "prepare") and isinstance(value, str)
        },
        "dependencies": dependencies,
    }


REQUIRES_DIST = re.compile(r"^Requires-Dist:\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(.*)$", re.M)


def pypi_manifest(snapshot) -> dict:

    dependencies = {}

    for path in sorted(snapshot.files):

        if not (path.endswith(".dist-info/METADATA") or path.endswith("PKG-INFO")):
            continue

        for match in REQUIRES_DIST.finditer(snapshot.text.get(path, "")):
            name = re.sub(r"[-_.]+", "-", match.group(1)).lower()
            dependencies.setdefault(name, match.group(2).strip()[:100])

    return {"scripts": {}, "dependencies": dependencies}


def manifest_line(snapshot, key: str) -> int | None:

    text = snapshot.text.get("package.json")

    if not text:
        return None

    for number, line in enumerate(text.splitlines(), 1):
        if f'"{key}"' in line:
            return number

    return None


def text_line(snapshot, path: str, needle: str) -> int | None:
    """
    First line of a text file containing needle (or its basename).
    """

    text = snapshot.text.get(path)

    if not text:
        return None

    for candidate in (needle, posixpath.basename(needle)):
        for number, line in enumerate(text.splitlines(), 1):
            if candidate in line:
                return number

    return None


def manifest_changes(ecosystem, installed, baseline, installed_profile, baseline_profile, added_files, moved_from) -> tuple:
    """
    (summary, hits). moved_from(path, candidates) returns the baseline
    path a new file was moved from (similar content), or None.
    """


    view = npm_manifest if ecosystem == "npm" else pypi_manifest
    new, old = view(installed), view(baseline)
    hits = []

    scripts_added = sorted(set(new["scripts"]) - set(old["scripts"]))
    scripts_changed = sorted(
        name for name in set(new["scripts"]) & set(old["scripts"]) if new["scripts"][name] != old["scripts"][name]
    )

    for name in scripts_added + scripts_changed:
        line = manifest_line(installed, name)
        hits.append(CapabilityHit(
            rule_id="manifest.lifecycle_script_added", category="install_script", api=name, file="package.json",
            line=line, snippet=sanitize_snippet(f'"{name}": "{new["scripts"][name][:200]}"'), source="manifest",
            confidence=0.95,
            data={"script": name, "change": "added" if name in scripts_added else "changed",
                  "prepare_only": name == "prepare"},
        ))

    dependencies_added = {
        name: spec for name, spec in sorted(new["dependencies"].items()) if name not in old["dependencies"]
    }

    for name, spec in list(dependencies_added.items())[:20]:
        file = "package.json" if ecosystem == "npm" else next(
            (path for path in installed.files if path.endswith(("METADATA", "PKG-INFO"))), "METADATA"
        )
        hits.append(CapabilityHit(
            rule_id="manifest.new_dependency", category="dependency_change", api=name, file=file,
            line=manifest_line(installed, name) if ecosystem == "npm" else None,
            snippet=sanitize_snippet(f"{name} {spec}"), source="manifest", confidence=0.95,
            data={"dependency": name, "range": spec},
        ))

    added = set(added_files)
    old_entries = set(baseline_profile.entry_points)
    moved = {}

    for path in installed_profile.entry_points:

        if path not in added or path in old_entries:
            continue

        # A renamed or moved entry point with the same code is not new.
        source = moved_from(path, old_entries)

        if source:
            moved[path] = source
            continue

        capabilities = sorted({
            hit.category for hit in installed_profile.hits
            if hit.file == path and hit.category not in BENIGN_TARGET_CATEGORIES
        })

        hits.append(CapabilityHit(
            rule_id="manifest.entry_point_new_file", category="entry_point_change", api=path,
            file="package.json" if ecosystem == "npm" else path,
            line=text_line(installed, "package.json", path) if ecosystem == "npm" else None,
            source="manifest", confidence=0.9, data={"target": path, "target_capabilities": capabilities},
        ))

    for path in installed_profile.install_targets:

        if path not in added or ecosystem != "npm" or path == "binding.gyp":
            continue

        source = moved_from(path, set(baseline_profile.install_targets))

        if source:
            moved[path] = source
            continue

        hits.append(CapabilityHit(
            rule_id="install.runs_new_file", category="install_script", api=path, file="package.json",
            line=text_line(installed, "package.json", path), source="manifest", confidence=0.9,
            data={"target": path},
        ))

    summary = {
        "scripts_added": scripts_added,
        "scripts_changed": scripts_changed,
        "dependencies_added": dependencies_added,
        "dependencies_removed": sorted(set(old["dependencies"]) - set(new["dependencies"]))[:MAX_LISTED],
        "entry_points_new_files": [hit.data["target"] for hit in hits if hit.rule_id == "manifest.entry_point_new_file"],
        "moved_targets": [{"to": path, "from": source} for path, source in sorted(moved.items())],
    }

    return summary, hits


# ============================================================
# DIFF
# ============================================================

def no_baseline_diff(installed_profile, reason, ecosystem=None) -> BehaviorDiff:

    return BehaviorDiff(
        status="no_baseline",
        reason=reason,
        statuses=[{"status": "no_baseline", "moved_from": None} for _ in installed_profile.hits],
    )


def diff(
    installed_profile,
    baseline_profile,
    installed_snapshot,
    baseline_snapshot,
    baseline_version: str | None = None,
    reason: str | None = None,
) -> BehaviorDiff:
    """
    BehaviorDiff of installed vs baseline. With no baseline profile or
    snapshot, every hit is "no_baseline" (introduced=None).
    """

    if baseline_profile is None or baseline_snapshot is None:
        return no_baseline_diff(installed_profile, reason or "no_baseline")

    files = file_diff(installed_snapshot, baseline_snapshot, installed_profile)
    renamed_from = files.pop("_renamed_map")
    added_all = files.pop("_added_all")
    files.pop("_modified_all")

    baseline_fingerprints = {fingerprint(hit) for hit in baseline_profile.hits}
    baseline_by_api = {}

    for hit in baseline_profile.hits:
        baseline_by_api.setdefault(fingerprint(hit)[:3], set()).add(normalize_path(hit.file))

    similarity_cache = {}

    def similar(new_path, old_path) -> float:

        key = (new_path, old_path)

        if key not in similarity_cache:

            if renamed_from.get(new_path) == old_path:
                similarity_cache[key] = 1.0
            else:
                new_text = installed_snapshot.text.get(new_path)
                old_text = baseline_snapshot.text.get(old_path)
                similarity_cache[key] = similarity(new_text, old_text) if new_text is not None and old_text is not None else 0.0

        return similarity_cache[key]

    statuses = []
    matched_baseline = set()

    for hit in installed_profile.hits:

        key = fingerprint(hit)

        if key in baseline_fingerprints:
            statuses.append({"status": "pre_existing", "moved_from": None})
            matched_baseline.add(key)
            continue

        moved_from = None

        for old_path in sorted(baseline_by_api.get(key[:3], ())):

            if old_path == key[3]:
                continue

            score = similar(hit.file, old_path)

            if score >= SIMILARITY_THRESHOLD:
                moved_from = {"path": old_path, "similarity": round(score, 3)}
                matched_baseline.add(key[:3] + (old_path,))
                break

        statuses.append(
            {"status": "pre_existing_moved", "moved_from": moved_from}
            if moved_from else {"status": "introduced", "moved_from": None}
        )

    removed = sorted(baseline_fingerprints - matched_baseline - {fingerprint(hit) for hit in installed_profile.hits})

    def moved_from(path, candidates):

        for old_path in sorted(candidates):
            if old_path not in installed_snapshot.files and similar(path, old_path) >= SIMILARITY_THRESHOLD:
                return old_path

        return renamed_from.get(path)

    manifest, manifest_hits = manifest_changes(
        installed_profile.ecosystem, installed_snapshot, baseline_snapshot,
        installed_profile, baseline_profile, added_all, moved_from,
    )

    return BehaviorDiff(
        status="compared",
        reason=reason,
        baseline_version=baseline_version,
        files=files,
        statuses=statuses,
        removed_capabilities=[
            {"category": item[0], "rule_id": item[1], "api": item[2], "file": item[3]} for item in removed[:MAX_LISTED]
        ],
        removed_count=len(removed),
        manifest=manifest,
        manifest_hits=manifest_hits,
    )


# ============================================================
# PYPI RELEASE CHECKS
# ============================================================

def module_paths(view, sdist: bool) -> set:
    """
    Importable module paths of an artifact (sdist "src/" stripped;
    tests, docs, examples, setup.py and metadata excluded).
    """

    modules = set()

    for path in view.files:

        if not path.endswith(".py"):
            continue

        normalized = path[4:] if sdist and path.startswith("src/") else path
        parts = normalized.split("/")

        if (
            normalized in ("setup.py", "conftest.py", "noxfile.py", "tasks.py", "fabfile.py")
            or any(part in NON_CODE_SEGMENTS for part in parts[:-1])
            or ".dist-info" in normalized or ".egg-info" in normalized or ".data/" in normalized
            or parts[-1].startswith("test_") or parts[-1] == "conftest.py"
            or (sdist and len(parts) == 1)
        ):
            continue

        modules.add(normalized)

    return modules


def is_wheel(view) -> bool:
    return (view.artifact or "").lower().endswith(".whl") or view.archive_format == "whl"


def release_checks(installed_views: list, baseline_views: list, setup_changed: bool) -> list:
    """
    Hits for PyPI release artifact checks (installed release only).
    """

    hits = []
    wheels = [view for view in installed_views if is_wheel(view)]
    sdists = [view for view in installed_views if not is_wheel(view)]

    if wheels and sdists:

        wheel_modules = module_paths(wheels[0], sdist=False)
        sdist_modules = module_paths(sdists[0], sdist=True)
        wheel_only = sorted(wheel_modules - sdist_modules)
        sdist_only = sorted(sdist_modules - wheel_modules)

        # Packages with generated or compiled-only modules differ a
        # little; only report when there is code on one side only.
        if wheel_only or sdist_only:
            hits.append(CapabilityHit(
                rule_id="release.artifact_divergence", category="release_artifact",
                api="wheel-only" if wheel_only else "sdist-only", file=wheel_only[0] if wheel_only else sdist_only[0],
                source="archive", confidence=0.8,
                data={
                    "wheel": wheels[0].artifact, "sdist": sdists[0].artifact,
                    "wheel_only": wheel_only[:20], "sdist_only": sdist_only[:20],
                    "wheel_only_count": len(wheel_only), "sdist_only_count": len(sdist_only),
                },
            ))

    baseline_had_wheels = any(is_wheel(view) for view in baseline_views)

    if sdists and not wheels and baseline_had_wheels:
        hits.append(CapabilityHit(
            rule_id="release.sdist_only", category="release_artifact", api="sdist-only release",
            file=sdists[0].artifact or "(sdist)", source="archive", confidence=0.85,
            data={"setup_py_changed": setup_changed},
        ))

        if setup_changed:
            hits.append(CapabilityHit(
                rule_id="combo.sdist_only_setup_change", category="combination", api="sdist-only + setup.py change",
                file="setup.py", source="archive", confidence=0.8, data={"pattern": "sdist_only_setup_change"},
            ))

    return hits
