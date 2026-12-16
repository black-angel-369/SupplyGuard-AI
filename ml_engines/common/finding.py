"""
Shared finding / evidence contract for SupplyGuard security engines
(stdlib only).

Every engine added from Phase 2 on reports its results as Finding
objects, so the orchestrator, storage and API can handle them the
same way. Import with package-style imports:

    from ml_engines.common.finding import Finding, Evidence
"""

import hashlib
import json
import math
from dataclasses import dataclass, field
from enum import Enum

from ml_engines.common.ecosystem import Ecosystem, to_ecosystem


class Engine(str, Enum):

    BEHAVIORAL = "behavioral"
    MAINTAINER = "maintainer"
    TYPOSQUAT = "typosquat"
    EXPOSURE = "exposure"
    INTEGRITY = "integrity"


class Severity(str, Enum):

    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class SignalStatus(str, Enum):
    """
    observed      the engine looked and found the signal
    not_observed  the engine looked and did not find it
    unavailable   the engine could not look (no data, offline, ...)
    error         the engine failed while looking
    """

    OBSERVED = "observed"
    NOT_OBSERVED = "not_observed"
    UNAVAILABLE = "unavailable"
    ERROR = "error"


MAX_SNIPPET_LENGTH = 240

# Control characters other than these are stripped from snippets.
ALLOWED_CONTROL_CHARACTERS = {"\n", "\t"}


def parse_enum(enum_type, value, field_name):

    if isinstance(value, enum_type):
        return value

    try:
        return enum_type(value)
    except ValueError:
        allowed = ", ".join(item.value for item in enum_type)
        raise ValueError(
            f"{field_name} must be one of {allowed}, got {value!r}."
        ) from None


def clamp_unit_interval(value, field_name):
    """
    Clamp a real number to [0, 1]. NaN, infinity, booleans and
    non-numbers raise ValueError.
    """

    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{field_name} must be a number.")

    if not math.isfinite(value):
        raise ValueError(f"{field_name} must be finite.")

    return min(max(float(value), 0.0), 1.0)


def sanitize_snippet(snippet):
    """
    Drop control characters (except newline and tab) and truncate
    to MAX_SNIPPET_LENGTH characters, ending with "…" if cut.
    """

    cleaned = "".join(
        character
        for character in snippet
        if character in ALLOWED_CONTROL_CHARACTERS
        or not (ord(character) < 32 or 0x7F <= ord(character) <= 0x9F)
    )

    if len(cleaned) > MAX_SNIPPET_LENGTH:
        cleaned = cleaned[: MAX_SNIPPET_LENGTH - 1] + "…"

    return cleaned


def require_string(value, field_name, allow_empty=False):

    if not isinstance(value, str) or (not allow_empty and not value):
        raise ValueError(f"{field_name} must be a non-empty string.")

    return value


def optional_string(value, field_name):

    if value is None:
        return None

    return require_string(value, field_name)


def optional_position(value, field_name):

    if value is None:
        return None

    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ValueError(f"{field_name} must be a non-negative integer.")

    return value


def string_list(values, field_name):

    if not isinstance(values, (list, tuple)):
        raise ValueError(f"{field_name} must be a list of strings.")

    return [require_string(value, field_name) for value in values]


@dataclass
class Evidence:
    """
    One piece of evidence behind a finding: what was observed and,
    where it applies, where (file/line/column) and a short snippet.
    """

    kind: str
    description: str
    file: str | None = None
    line: int | None = None
    column: int | None = None
    snippet: str | None = None
    data: dict = field(default_factory=dict)

    def __post_init__(self):

        require_string(self.kind, "Evidence.kind")
        require_string(self.description, "Evidence.description")
        self.file = optional_string(self.file, "Evidence.file")
        self.line = optional_position(self.line, "Evidence.line")
        self.column = optional_position(self.column, "Evidence.column")

        if self.snippet is not None:
            require_string(self.snippet, "Evidence.snippet", allow_empty=True)
            self.snippet = sanitize_snippet(self.snippet)

        if not isinstance(self.data, dict):
            raise ValueError("Evidence.data must be a dict.")

        # Must survive JSON storage unchanged.
        try:
            json.dumps(self.data, allow_nan=False)
        except (TypeError, ValueError):
            raise ValueError(
                "Evidence.data must be JSON-serializable."
            ) from None

    @property
    def location(self):
        """
        "file:line:column" (empty parts kept), or "" without a file.
        """

        if self.file is None:
            return ""

        line = "" if self.line is None else str(self.line)
        column = "" if self.column is None else str(self.column)

        return f"{self.file}:{line}:{column}"

    def to_dict(self):

        return {
            "kind": self.kind,
            "description": self.description,
            "file": self.file,
            "line": self.line,
            "column": self.column,
            "snippet": self.snippet,
            "data": json.loads(json.dumps(self.data)),
        }

    @classmethod
    def from_dict(cls, data):

        if not isinstance(data, dict):
            raise ValueError("Evidence must be a dict.")

        return cls(
            kind=data.get("kind"),
            description=data.get("description"),
            file=data.get("file"),
            line=data.get("line"),
            column=data.get("column"),
            snippet=data.get("snippet"),
            data=data.get("data", {}),
        )


def compute_finding_id(
    ecosystem,
    engine,
    package,
    version,
    category,
    location,
):
    """
    sha256 over ecosystem|engine|package|version|category|location.
    The same finding gets the same ID in every scan.
    """

    material = "|".join([
        ecosystem,
        engine,
        package,
        version,
        category,
        location,
    ])

    return hashlib.sha256(material.encode("utf-8")).hexdigest()


@dataclass
class Finding:
    """
    One security finding about one package version.

    id is derived from the content (see compute_finding_id) and
    cannot be set by hand. signal_strength and confidence are
    clamped to [0, 1].
    """

    engine: Engine
    package: str
    version: str
    category: str
    title: str
    description: str
    severity: Severity
    signal_strength: float
    confidence: float
    status: SignalStatus
    evidence: list = field(default_factory=list)
    baseline_version: str | None = None
    introduced: bool | None = None
    recommendations: list = field(default_factory=list)
    limitations: list = field(default_factory=list)
    ecosystem: Ecosystem = Ecosystem.NPM
    id: str = field(init=False)

    def __post_init__(self):

        self.engine = parse_enum(Engine, self.engine, "engine")
        self.severity = parse_enum(Severity, self.severity, "severity")
        self.status = parse_enum(SignalStatus, self.status, "status")
        self.ecosystem = to_ecosystem(self.ecosystem)

        require_string(self.package, "package")
        require_string(self.version, "version")
        require_string(self.category, "category")
        require_string(self.title, "title")
        require_string(self.description, "description")

        self.signal_strength = clamp_unit_interval(
            self.signal_strength, "signal_strength"
        )
        self.confidence = clamp_unit_interval(
            self.confidence, "confidence"
        )

        if not isinstance(self.evidence, (list, tuple)):
            raise ValueError("evidence must be a list of Evidence.")

        self.evidence = [
            item if isinstance(item, Evidence) else Evidence.from_dict(item)
            for item in self.evidence
        ]

        self.baseline_version = optional_string(
            self.baseline_version, "baseline_version"
        )

        if self.introduced is not None and not isinstance(self.introduced, bool):
            raise ValueError("introduced must be a bool or None.")

        self.recommendations = string_list(
            self.recommendations, "recommendations"
        )
        self.limitations = string_list(self.limitations, "limitations")

        self.id = compute_finding_id(
            self.ecosystem.value,
            self.engine.value,
            self.package,
            self.version,
            self.category,
            self.primary_location,
        )

    @property
    def primary_location(self):
        """
        Location of the first evidence item, or "" without evidence.
        """

        return self.evidence[0].location if self.evidence else ""

    def to_dict(self):

        return {
            "id": self.id,
            "ecosystem": self.ecosystem.value,
            "engine": self.engine.value,
            "package": self.package,
            "version": self.version,
            "category": self.category,
            "title": self.title,
            "description": self.description,
            "severity": self.severity.value,
            "signal_strength": self.signal_strength,
            "confidence": self.confidence,
            "status": self.status.value,
            "evidence": [item.to_dict() for item in self.evidence],
            "baseline_version": self.baseline_version,
            "introduced": self.introduced,
            "recommendations": list(self.recommendations),
            "limitations": list(self.limitations),
        }

    @classmethod
    def from_dict(cls, data):
        """
        Rebuild a Finding. A stored "id" must match the content, so
        edited or corrupted records are rejected.
        """

        if not isinstance(data, dict):
            raise ValueError("Finding must be a dict.")

        finding = cls(
            engine=data.get("engine"),
            package=data.get("package"),
            version=data.get("version"),
            category=data.get("category"),
            title=data.get("title"),
            description=data.get("description"),
            severity=data.get("severity"),
            signal_strength=data.get("signal_strength"),
            confidence=data.get("confidence"),
            status=data.get("status"),
            evidence=data.get("evidence", []),
            baseline_version=data.get("baseline_version"),
            introduced=data.get("introduced"),
            recommendations=data.get("recommendations", []),
            limitations=data.get("limitations", []),
            ecosystem=data.get("ecosystem", Ecosystem.NPM.value),
        )

        stored_id = data.get("id")

        if stored_id is not None and stored_id != finding.id:
            raise ValueError("Finding id does not match its content.")

        return finding
