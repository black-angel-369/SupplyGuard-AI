"""
Maintainer risk scoring.

    risk = 1 - prod(1 - weight_i x strength_i)    over observed, scored signals
    risk = risk + (1 - risk) x min(sum(combination boosts), max_combination_boost)

- Signals in a group (S1/S2/S3, "identity") describe one event, so only
  the strongest member of the group counts (no double counting).
- S12 (post-disclosure) is never scored.
- level: thresholds on 100 x risk from the weights file. Without a
  combination, a single scored signal can never be above "medium".
- trust_score = round(100 x (1 - risk), 1); maintainer_risk = round(100 x risk, 1).
- confidence = (weight of observed + not_observed signals + half the
  weight of uncertain ones) / total weight, times a data-quality
  factor. Unavailable signals are missing coverage, never "safe".

Weights live in maintainer_weights.npm.json / maintainer_weights.pypi.json
(the same keys); docs/upgrade/MAINTAINER_ENGINE.md explains each value.
"""

import json
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path

from ml_engines.maintainer.signals import NOT_OBSERVED, OBSERVED, UNCERTAIN


WEIGHTS_DIR = Path(__file__).resolve().parent

LEVELS = ("low", "medium", "high", "critical")


@lru_cache(maxsize=4)
def load_config(ecosystem: str) -> dict:

    path = WEIGHTS_DIR / f"maintainer_weights.{ecosystem}.json"

    with path.open(encoding="utf-8") as handle:
        return json.load(handle)


@dataclass
class ScoreResult:

    risk: float
    maintainer_risk: float
    trust_score: float
    level: str
    confidence: float
    contributions: dict = field(default_factory=dict)
    combinations: list = field(default_factory=list)
    level_capped: bool = False

    def to_dict(self) -> dict:

        return {
            "maintainer_risk": self.maintainer_risk,
            "trust_score": self.trust_score,
            "level": self.level,
            "confidence": self.confidence,
            "contributions": self.contributions,
            "combinations": self.combinations,
            "level_capped": self.level_capped,
        }


def level_for(risk_percent: float, levels: dict) -> str:

    if risk_percent >= levels["critical"]:
        return "critical"

    if risk_percent >= levels["high"]:
        return "high"

    if risk_percent >= levels["medium"]:
        return "medium"

    return "low"


def score(signals: dict, config: dict, data_quality_issues: int = 0) -> ScoreResult:
    """
    ScoreResult for {signal id: SignalResult}.
    """

    weights = config["weights"]
    contributions = {}

    for signal_id, weight in weights.items():

        result = signals.get(signal_id)

        if result is not None and result.status == OBSERVED and not result.post_disclosure:
            contributions[signal_id] = {"weight": weight, "strength": round(result.strength, 4),
                                        "value": round(weight * result.strength, 4), "counted": True}

    for group, members in config.get("groups", {}).items():

        present = [member for member in members if member in contributions]

        if len(present) > 1:
            strongest = max(present, key=lambda member: (contributions[member]["value"], member))

            for member in present:
                if member != strongest:
                    contributions[member]["counted"] = False
                    contributions[member]["note"] = f"counted once in group {group} (via {strongest})"

    remaining = 1.0

    for entry in contributions.values():
        if entry["counted"]:
            remaining *= 1.0 - entry["value"]

    base = 1.0 - remaining
    fired = []

    for combination in config.get("combinations", []):
        if all(signals.get(member) is not None and signals[member].status == OBSERVED for member in combination["signals"]):
            fired.append({
                "id": combination["id"],
                "signals": list(combination["signals"]),
                "boost": combination["boost"],
                "label": combination["label"],
            })

    boost = min(sum(item["boost"] for item in fired), config["max_combination_boost"])
    risk = base + (1.0 - base) * boost

    level = level_for(100 * risk, config["levels"])
    counted = sum(1 for entry in contributions.values() if entry["counted"] and entry["value"] > 0)
    cap = config.get("single_signal_level_cap", "medium")
    capped = False

    if not fired and counted <= 1 and LEVELS.index(level) > LEVELS.index(cap):
        level, capped = cap, True

    settings = config["confidence"]
    total = sum(weights.values())
    covered = 0.0

    for signal_id, weight in weights.items():

        status = signals[signal_id].status if signal_id in signals else None

        if status in (OBSERVED, NOT_OBSERVED):
            covered += weight
        elif status == UNCERTAIN:
            covered += weight * settings["uncertain_credit"]

    quality = max(settings["minimum_data_quality_factor"], 1.0 - settings["data_quality_penalty"] * data_quality_issues)
    confidence = round((covered / total if total else 0.0) * quality, 4)

    return ScoreResult(
        risk=risk,
        maintainer_risk=round(100 * risk, 1),
        trust_score=round(100 * (1 - risk), 1),
        level=level,
        confidence=confidence,
        contributions=contributions,
        combinations=fired,
        level_capped=capped,
    )
