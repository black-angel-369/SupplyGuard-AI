"""
Package-level typosquat signal and Findings (v2, Phase 7 input).

to_package_signal(result) for one v2 detect_batch result:

    signal       the highest confidence among the package's suspicious
                 detections after context adjustment (0 when clean or
                 contextually dismissed)
    confidence   0.5 + 0.25 x context factor + 0.25 x lexical factor
                 context factor: available 1.0, partial 0.6,
                 unavailable / not requested 0.2
                 lexical factor: the top detection is explained by 1-2
                 edit operations (or is a delimiter / look-alike /
                 scope confusion) 1.0; 3-4 operations 0.6; more
                 (typically combosquats) 0.3
    top_target, attack_types, status (observed | not_observed |
                 contextually_dismissed)

finding_for(result, version) turns an observed signal into a
Finding (Engine.typosquat) whose evidence lists the edit operations,
the AI and lexical similarity, the target and its popularity rank and
the popularity ratio.
"""

from ml_engines.common.finding import Engine, Evidence, Finding, SignalStatus


CONTEXT_FACTOR = {"available": 1.0, "partial": 0.6}

PRECISE_TYPES = {"delimiter_confusion", "ascii_lookalike", "scope_confusion"}

RECOMMENDATION = (
    "Verify the intended package name in package.json; compare the publisher and repository with "
    "{target}; remove if unintended."
)

LIMITATIONS = [
    "Name similarity only: the reference list covers the 5,000 most downloaded names of the ecosystem.",
    "Popularity data is present-day; a typosquat that later became popular would be dismissed.",
]


def lexical_factor(detection: dict) -> float:

    if PRECISE_TYPES & set(detection.get("attack_types") or ()):
        return 1.0

    operations = len(detection.get("edit_operations") or ())

    if 1 <= operations <= 2:
        return 1.0

    if operations <= 4:
        return 0.6

    return 0.3


def to_package_signal(result: dict) -> dict:

    detections = [item for item in result.get("detections") or [] if item.get("suspicious", True)]
    dismissed = result.get("dismissed_detections") or []
    context_status = result.get("context_status", "not_requested")

    if not result.get("suspicious") or not detections:
        return {
            "package": result["package"],
            "ecosystem": result.get("ecosystem"),
            "signal": 0.0,
            "confidence": round(0.5 + 0.25 * CONTEXT_FACTOR.get(context_status, 0.2) + 0.25, 4),
            "top_target": None,
            "attack_types": [],
            "status": "contextually_dismissed" if dismissed else "not_observed",
            "context_status": context_status,
            "dismissed": len(dismissed),
        }

    top = max(detections, key=lambda item: (item["confidence"], item["similarity"]))
    confidence = 0.5 + 0.25 * CONTEXT_FACTOR.get(context_status, 0.2) + 0.25 * lexical_factor(top)

    return {
        "package": result["package"],
        "ecosystem": result.get("ecosystem"),
        "signal": round(float(top["confidence"]), 4),
        "confidence": round(min(confidence, 1.0), 4),
        "top_target": top["similar_to"],
        "attack_types": list(top.get("attack_types") or []),
        "status": "observed",
        "context_status": context_status,
        "dismissed": len(dismissed),
    }


def severity_for(signal: float) -> str:

    if signal >= 0.9:
        return "high"

    if signal >= 0.8:
        return "medium"

    return "low"


def finding_for(result: dict, version: str) -> Finding | None:
    """
    A Finding for an observed package signal, else None.
    """

    signal = to_package_signal(result)

    if signal["status"] != "observed":
        return None

    detections = sorted(result["detections"], key=lambda item: (item["confidence"], item["similarity"]), reverse=True)
    top = detections[0]
    evidence = []

    for detection in detections[:3]:
        context = detection.get("context") or {}
        evidence.append(Evidence(
            kind="name_analysis",
            description=(
                f"'{result['package']}' resembles '{detection['similar_to']}' "
                f"({', '.join(detection.get('attack_types') or ['similar name'])})."
            ),
            data={
                "target": detection["similar_to"],
                "target_rank": detection.get("target_rank"),
                "pathway": detection.get("pathway"),
                "attack_types": list(detection.get("attack_types") or []),
                "edit_operations": list(detection.get("edit_operations") or [])[:10],
                "ai_similarity": detection["similarity"],
                "lexical_similarity": detection["lexical_similarity"],
                "edit_distance": detection["edit_distance"],
                "confidence": detection["confidence"],
                "popularity_ratio": context.get("popularity_ratio"),
                "context_decision": context.get("decision"),
                "context_status": context.get("status", result.get("context_status")),
                "explanations": list(detection.get("evidence") or [])[:8],
            },
        ))

    return Finding(
        engine=Engine.TYPOSQUAT,
        package=result["package"],
        version=version or "unknown",
        category="typosquat",
        title=f"Possible typosquat of {top['similar_to']} ({', '.join(signal['attack_types']) or 'similar name'})",
        description=(
            f"The name '{result['package']}' closely resembles the popular package '{top['similar_to']}' "
            f"(popularity rank {top.get('target_rank')}). {top['reason']} Name similarity is a signal for "
            "review, not proof that the package is malicious."
        ),
        severity=severity_for(signal["signal"]),
        signal_strength=signal["signal"],
        confidence=signal["confidence"],
        status=SignalStatus.OBSERVED,
        evidence=evidence,
        recommendations=[RECOMMENDATION.format(target=top["similar_to"])],
        limitations=list(LIMITATIONS),
        ecosystem=result.get("ecosystem") or "npm",
    )
