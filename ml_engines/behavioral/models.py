"""
Shared data model of the behavioral engine (stdlib only).

CapabilityHit      one observed capability (rule match) in one file
FileMetrics        per-file parse and obfuscation statistics
PackageCapabilityProfile
                   everything extracted from one package snapshot

Everything here is plain data with to_dict/from_dict, so profiles can
cross the process-pool boundary as dicts and be cached as JSON.

Snippets are sanitized before they are stored: ANSI escape sequences,
control characters and bidirectional override characters are removed,
URLs are reduced to scheme://host, and the result is capped at 240
characters. Full file contents are never stored.
"""

import re
from dataclasses import dataclass, field


MAX_SNIPPET_LENGTH = 240

ANSI_ESCAPE = re.compile(r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)?|[@-Z\\-_])")

# U+202A-U+202E (embeddings/overrides) and U+2066-U+2069 (isolates):
# the "Trojan Source" characters (CVE-2021-42574).
BIDI_CHARACTERS = re.compile("[‪-‮⁦-⁩]")

URL_IN_TEXT = re.compile(r"\b([a-zA-Z][a-zA-Z0-9+.-]{1,15})://([^/\s'\"`?#)]+)[^\s'\"`)]*")


def strip_control(text: str) -> str:
    """
    Remove ANSI escapes, bidi controls and C0/C1 control characters
    (tab kept as a space).
    """

    text = ANSI_ESCAPE.sub("", text)
    text = BIDI_CHARACTERS.sub("", text)

    return "".join(
        " " if character == "\t"
        else character
        for character in text
        if character == "\t" or not (ord(character) < 32 or 0x7F <= ord(character) <= 0x9F)
    )


def redact_urls(text: str) -> str:
    """
    Keep only scheme://host of every URL (paths and query strings can
    carry tokens).
    """

    def keep_host(match):
        host = match.group(2).rsplit("@", 1)[-1]
        return f"{match.group(1)}://{host}/…"

    return URL_IN_TEXT.sub(keep_host, text)


def sanitize_snippet(line: str) -> str:
    """
    One source line made safe to show: controls stripped, URLs
    reduced to their host, whitespace trimmed, at most 240 characters.
    """

    cleaned = redact_urls(strip_control(line)).strip()

    if len(cleaned) > MAX_SNIPPET_LENGTH:
        cleaned = cleaned[: MAX_SNIPPET_LENGTH - 1] + "…"

    return cleaned


def snippet_at(lines: list, line: int | None) -> str | None:
    """
    Sanitized snippet of a 1-based line number, or None.
    """

    if line is None or line < 1 or line > len(lines):
        return None

    # Very long (minified) lines: keep only the start.
    return sanitize_snippet(lines[line - 1][:2000])


@dataclass
class CapabilityHit:
    """
    One rule match. line/column are 1-based (column None when the
    match is file-level). source is "ast", "regex" (fallback), "metric"
    (file statistics), "manifest" or "archive".
    """

    rule_id: str
    category: str
    api: str
    file: str
    line: int | None = None
    column: int | None = None
    snippet: str | None = None
    source: str = "ast"
    confidence: float = 0.9
    data: dict = field(default_factory=dict)

    def to_dict(self) -> dict:

        return {
            "rule_id": self.rule_id,
            "category": self.category,
            "api": self.api,
            "file": self.file,
            "line": self.line,
            "column": self.column,
            "snippet": self.snippet,
            "source": self.source,
            "confidence": self.confidence,
            "data": dict(self.data),
        }

    @classmethod
    def from_dict(cls, data: dict) -> "CapabilityHit":
        return cls(**data)


@dataclass
class FileMetrics:

    path: str
    language: str
    size: int
    lines: int = 0
    max_line_length: int = 0
    string_literals: int = 0
    high_entropy_literals: int = 0
    max_literal_entropy: float = 0.0
    parse_error_ratio: float = 0.0
    parser: str = "none"
    minified: bool = False
    obfuscated: bool = False
    indicators: list = field(default_factory=list)

    def to_dict(self) -> dict:

        return {
            "path": self.path,
            "language": self.language,
            "size": self.size,
            "lines": self.lines,
            "max_line_length": self.max_line_length,
            "string_literals": self.string_literals,
            "high_entropy_literals": self.high_entropy_literals,
            "max_literal_entropy": round(self.max_literal_entropy, 3),
            "parse_error_ratio": round(self.parse_error_ratio, 3),
            "parser": self.parser,
            "minified": self.minified,
            "obfuscated": self.obfuscated,
            "indicators": list(self.indicators),
        }

    @classmethod
    def from_dict(cls, data: dict) -> "FileMetrics":
        return cls(**data)


@dataclass
class PackageCapabilityProfile:
    """
    stats: files_parsed, files_fallback, declaration_files,
    files_skipped {reason: count}, bytes_parsed, parse_error_ratio
    (byte-weighted over parsed files).
    """

    ecosystem: str
    hits: list = field(default_factory=list)
    file_metrics: dict = field(default_factory=dict)
    stats: dict = field(default_factory=dict)
    limitations: list = field(default_factory=list)
    # Files executed at install / interpreter start (lifecycle script
    # targets, setup.py, .pth) and package entry points.
    install_targets: list = field(default_factory=list)
    entry_points: list = field(default_factory=list)

    def category_counts(self) -> dict:

        counts = {}

        for hit in self.hits:
            counts[hit.category] = counts.get(hit.category, 0) + 1

        return dict(sorted(counts.items()))

    def to_dict(self) -> dict:

        return {
            "ecosystem": self.ecosystem,
            "hits": [hit.to_dict() for hit in self.hits],
            "file_metrics": {path: metrics.to_dict() for path, metrics in self.file_metrics.items()},
            "stats": dict(self.stats),
            "limitations": list(self.limitations),
            "install_targets": list(self.install_targets),
            "entry_points": list(self.entry_points),
        }

    @classmethod
    def from_dict(cls, data: dict) -> "PackageCapabilityProfile":

        return cls(
            ecosystem=data["ecosystem"],
            hits=[CapabilityHit.from_dict(item) for item in data["hits"]],
            file_metrics={path: FileMetrics.from_dict(item) for path, item in data["file_metrics"].items()},
            stats=dict(data["stats"]),
            limitations=list(data["limitations"]),
            install_targets=list(data.get("install_targets", [])),
            entry_points=list(data.get("entry_points", [])),
        )


@dataclass
class SnapshotView:
    """
    The worker-side view of one ArchiveSnapshot, rebuilt from plain
    dicts: files {path: {size, sha256, kind}}, text {path: str}.
    artifact is the archive file name ("" if unknown).
    """

    files: dict
    text: dict
    anomalies: list
    package_json: dict | None
    artifact: str = ""
    archive_format: str = ""
    total_size: int = 0

    @classmethod
    def from_snapshot(cls, snapshot, artifact: str = "") -> "SnapshotView":
        """
        From a Phase 2 ArchiveSnapshot (or a dict made by to_payload).
        """

        if isinstance(snapshot, dict):
            return cls(
                files=snapshot["files"],
                text=snapshot["text"],
                anomalies=snapshot["anomalies"],
                package_json=snapshot["package_json"],
                artifact=snapshot.get("artifact", artifact),
                archive_format=snapshot.get("archive_format", ""),
                total_size=snapshot.get("total_size", 0),
            )

        return cls(
            files={path: entry.to_dict() for path, entry in snapshot.files.items()},
            text=dict(snapshot.text_contents),
            anomalies=[anomaly.to_dict() for anomaly in snapshot.anomalies],
            package_json=snapshot.package_json,
            artifact=artifact,
            archive_format=snapshot.archive_format,
            total_size=snapshot.total_size,
        )

    def to_payload(self) -> dict:
        """
        Plain dict for the process pool (bytes and strings only).
        """

        return {
            "files": self.files,
            "text": self.text,
            "anomalies": self.anomalies,
            "package_json": self.package_json,
            "artifact": self.artifact,
            "archive_format": self.archive_format,
            "total_size": self.total_size,
        }
