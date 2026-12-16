"""
EXPERIMENTAL autotools release adapter (Phase 9, evaluation only).

Label on every result: "experimental adapter, non-npm, retrospective".
It is not part of the production scan pipeline.

For a C project released as autotools tarballs (XZ Utils, CVE-2024-3094)
it compares, statically and in memory:

    release vs repository   files in (or differing in) the release
                            tarball but not in the git tag snapshot;
                            m4/*.m4 and build scripts highlighted
    build-script constructs eval of computed strings, tr character
                            substitution chains, head/tail -c byte
                            slicing piped into decompressors, data
                            extracted from test fixtures, sed/awk-
                            assembled script fragments (in shell / m4 /
                            configure / Makefile files of the release)
    new high-entropy files  binary test files new since the baseline
                            release with entropy >= 7.0 bits/byte
    new releaser            only from a user-supplied release history
                            ([{version, date, released_by}]); otherwise
                            "unavailable"

Nothing is extracted to disk, configured, built or executed.
"""

import json
import posixpath
import re
from datetime import date

from ml_engines.common.finding import sanitize_snippet

from evaluation.historical.adapters.release_vs_repo import (
    compare,
    divergence_findings,
    file_entropies,
    read_archive,
)


LABEL = "experimental adapter, non-npm, retrospective"

ENTROPY_THRESHOLD = 7.0

MIN_ENTROPY_BYTES = 256

BUILD_SCRIPT_NAMES = ("configure", "configure.ac", "configure.in", "makefile.am", "makefile.in", "ltmain.sh")

# rule id -> (pattern, description). Matched per line of build scripts.
SCRIPT_RULES = {
    "eval_computed": (
        re.compile(r"\beval\s+[\"'`]?\s*(\$|`|\()"),
        "eval of a computed string",
    ),
    "tr_substitution_chain": (
        re.compile(r"\btr\s+(\"[^\"]*\"|'[^']*')\s+(\"[^\"]*\"|'[^']*')"),
        "tr character-substitution (used to decode hidden data)",
    ),
    "byte_slice_to_decompressor": (
        re.compile(r"\b(head|tail)\s+-c\s*\+?\$?\{?\w+.*\b(xz|unxz|lzma|unlzma|gunzip|gzip\s+-d|bunzip2)\b"),
        "head/tail -c byte slicing piped into a decompressor",
    ),
    "test_fixture_extraction": (
        re.compile(r"(\btests?/files/|\btests?/[\w./-]*\.(xz|lzma|bz2|gz|bin|dat)\b)"),
        "build script reads data from test fixture files",
    ),
    "assembled_script_fragment": (
        re.compile(r"\b(sed|awk)\b[^|#]*\|\s*(/bin/)?(ba)?sh\b|\beval\s+[\"']?\$\((sed|awk)\b"),
        "sed/awk-assembled script fragment executed by a shell",
    ),
}


def is_build_script(path: str, kind: str = "") -> bool:

    lower = path.lower()
    base = posixpath.basename(lower)

    return (
        kind == "shell"
        or lower.endswith((".m4", ".sh", ".ac", ".am"))
        or base in BUILD_SCRIPT_NAMES
        or (lower.startswith("build-aux/") and kind != "binary")
    )


def highlight(path: str) -> bool:
    """
    The divergent paths that matter most: m4 macros and build scripts.
    """

    return path.lower().startswith("m4/") or is_build_script(path)


def scan_build_scripts(snapshot, package, version, paths=None):
    """
    Findings for suspicious constructs in the build scripts of a
    release snapshot (text read from memory; never executed).
    """

    findings = []

    for path in sorted(paths if paths is not None else snapshot.files):
        entry = snapshot.files.get(path)

        if entry is None or not is_build_script(path, entry.kind) or path not in snapshot.text_contents:
            continue

        for number, line in enumerate(snapshot.text_contents[path].splitlines(), 1):
            stripped = line.strip()

            if not stripped or stripped.startswith(("#", "dnl ")):
                continue

            for rule_id, (pattern, description) in SCRIPT_RULES.items():
                if pattern.search(stripped):
                    findings.append({
                        "engine": "release_adapter",
                        "category": "suspicious_build_script",
                        "rule_id": rule_id,
                        "package": package,
                        "version": version,
                        "file": path,
                        "line": number,
                        "title": f"{description} in {path}",
                        "snippet": sanitize_snippet(stripped),
                    })

    return findings


def new_high_entropy_files(release_data, release_name, baseline_snapshot, package, version, limits=None):
    """
    Binary test files new since the baseline release with high entropy.
    """

    def wanted(path):
        stripped = path.split("/", 1)[1] if "/" in path else path
        return stripped.startswith("tests/") and (baseline_snapshot is None or stripped not in baseline_snapshot.files)

    entropies = file_entropies(release_data, release_name, limits, only=wanted)
    release = read_archive(release_data, release_name, limits)
    findings = []

    for path, value in sorted(entropies.items()):
        entry = release.files.get(path)

        if entry is None or entry.kind != "binary" or entry.size < MIN_ENTROPY_BYTES or value < ENTROPY_THRESHOLD:
            continue

        findings.append({
            "engine": "release_adapter",
            "category": "new_high_entropy_test_file",
            "rule_id": "new_high_entropy_test_file",
            "package": package,
            "version": version,
            "file": path,
            "line": None,
            "title": f"new binary test file {path} with entropy {value:.2f} bits/byte ({entry.size} bytes)",
            "snippet": None,
        })

    return findings


def releaser_signal(history_bytes, version, lookback_years=2):
    """
    Maintainer-equivalent signal from a user-supplied release history
    [{version, date: YYYY-MM-DD, released_by}]: "observed" when the
    releaser of `version` released nothing in the history older than
    `lookback_years` before it (a new person gaining release duty).
    """

    if history_bytes is None:
        return {"status": "unavailable", "detail": "no release history supplied"}

    history = json.loads(history_bytes.decode("utf-8"))
    target = next((item for item in history if item.get("version") == version), None)

    if target is None:
        return {"status": "unavailable", "detail": f"{version} is not in the supplied release history"}

    released = date.fromisoformat(target["date"])
    cutoff = date(released.year - lookback_years, released.month, min(released.day, 28))
    long_standing = {item["released_by"] for item in history if date.fromisoformat(item["date"]) < cutoff}

    observed = target["released_by"] not in long_standing

    return {
        "status": "observed" if observed else "not_observed",
        "detail": (
            f"{version} was released by an account with no release older than {lookback_years} years in the history"
            if observed else "the releaser has a long release history"
        ),
    }


def analyze(package, version, release, baseline=None, repository=None, release_history=None, limits=None):
    """
    release / baseline / repository: (filename, bytes) or None.
    Returns {"label", "status", "inputs", "findings", "signals",
    "comparison", "limitations"}.
    """

    if release is None:
        return {
            "label": LABEL,
            "status": "artifact_unavailable",
            "inputs": {"release": False, "baseline": baseline is not None, "repository": repository is not None},
            "findings": [],
            "signals": {"new_releaser": releaser_signal(release_history, version)},
            "comparison": None,
            "limitations": ["The release tarball was not supplied; no static indicator could be evaluated."],
        }

    release_name, release_data = release
    release_snapshot = read_archive(release_data, release_name, limits)
    baseline_snapshot = read_archive(baseline[1], baseline[0], limits) if baseline else None
    findings = scan_build_scripts(release_snapshot, package, version)
    comparison = None

    if repository is not None:
        repository_snapshot = read_archive(repository[1], repository[0], limits)
        comparison = compare(release_snapshot, repository_snapshot, highlight=highlight)
        findings.extend(divergence_findings(package, version, comparison))
        comparison = {key: value[:200] for key, value in comparison.items()}
        comparison["counts"] = {key: len(value) for key, value in comparison.items() if isinstance(value, list)}

    if baseline_snapshot is not None:
        findings.extend(new_high_entropy_files(release_data, release_name, baseline_snapshot, package, version, limits))

    limitations = [
        "Experimental, non-npm, retrospective: the patterns were chosen with knowledge of the published analysis.",
        "Static text patterns over build scripts; obfuscated shell can evade them and benign autotools output can match them.",
    ]

    if repository is None:
        limitations.append("No repository snapshot was supplied: the release-vs-repository divergence was not evaluated.")

    if baseline_snapshot is None:
        limitations.append("No baseline release was supplied: new test files could not be identified.")

    return {
        "label": LABEL,
        "status": "analyzed",
        "inputs": {"release": True, "baseline": baseline_snapshot is not None, "repository": repository is not None,
                   "release_history": release_history is not None},
        "findings": findings,
        "signals": {"new_releaser": releaser_signal(release_history, version)},
        "comparison": comparison,
        "limitations": limitations,
    }
