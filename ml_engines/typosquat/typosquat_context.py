"""
Popularity and age context for typosquat detections (v2 only).

adjust(detection, candidate_downloads, target_downloads, candidate_age_days)
returns a context block for one detection:

    dismissed  the candidate is itself well established: weekly
               downloads >= 10% of the target's, or >= 1,000,000. It is
               kept (labelled "contextually_dismissed"), never dropped.
    boosted    the candidate is young (< 90 days) with low downloads
               (< 1,000/week, or unknown) and the target is among the top
               1,000 names: confidence + 0.05 at most.
    unchanged  otherwise; with no candidate context at all the status is
               "unavailable" and nothing changes.

apply_context(results, provider, detector) applies it to detect_batch
results. provider(names) -> {name: {"downloads": int | None,
"age_days": float | None}} is called once per batch with every
candidate and target name; any exception makes the context
"unavailable" for the batch (never an exception for the caller).

Download counts are present-day only (Phase 2), so this context is
not used for retrospective (as_of) evaluation.
"""

import logging


logger = logging.getLogger("supplyguard.typosquat")

DISMISS_RATIO = 0.10

DISMISS_ABSOLUTE = 1_000_000

YOUNG_DAYS = 90

LOW_DOWNLOADS = 1_000

MAX_BOOST = 0.05

BOOST_TOP_N = 1000


def adjust(
    detection: dict,
    candidate_downloads: int | None,
    target_downloads: int | None,
    candidate_age_days: float | None,
) -> dict:

    confidence = float(detection["confidence"])
    ratio = (
        round(candidate_downloads / target_downloads, 6)
        if candidate_downloads is not None and target_downloads
        else None
    )

    block = {
        "status": "unavailable",
        "candidate_weekly_downloads": candidate_downloads,
        "target_weekly_downloads": target_downloads,
        "popularity_ratio": ratio,
        "candidate_age_days": None if candidate_age_days is None else round(candidate_age_days, 1),
        "decision": "unchanged",
        "original_confidence": confidence,
        "adjusted_confidence": confidence,
        "reasons": [],
    }

    if candidate_downloads is None and candidate_age_days is None:
        block["reasons"].append("No popularity or age data for the candidate; confidence unchanged.")
        return block

    complete = candidate_downloads is not None and target_downloads is not None and candidate_age_days is not None
    block["status"] = "available" if complete else "partial"

    if candidate_downloads is not None and (
        candidate_downloads >= DISMISS_ABSOLUTE or (ratio is not None and ratio >= DISMISS_RATIO)
    ):
        block["decision"] = "dismissed"
        block["reasons"].append(
            f"The candidate has {candidate_downloads:,} weekly downloads"
            + (f" ({ratio:.1%} of the target's)" if ratio is not None else "")
            + ": very likely an established legitimate package."
        )
        return block

    rank = detection.get("target_rank")
    low = candidate_downloads is None or candidate_downloads < LOW_DOWNLOADS

    if candidate_age_days is not None and candidate_age_days < YOUNG_DAYS and low and rank and rank <= BOOST_TOP_N:
        block["decision"] = "boosted"
        block["adjusted_confidence"] = round(min(1.0, confidence + MAX_BOOST), 4)
        block["reasons"].append(
            f"Young ({candidate_age_days:.0f} days) and rarely downloaded package imitating a top-{BOOST_TOP_N} "
            f"name: confidence +{MAX_BOOST}."
        )
        return block

    block["reasons"].append("Context does not change the assessment.")

    return block


def apply_context(results: list, provider, detector=None) -> None:
    """
    Adjust v2 detect_batch results in place.
    """

    names = sorted({
        name
        for result in results
        if result["detections"]
        for name in [result["package"]] + [detection["similar_to"] for detection in result["detections"]]
    })

    if not names:
        for result in results:
            result["context_status"] = "not_needed"
        return

    try:
        info = provider(names) or {}
    except Exception as exc:
        logger.warning("Typosquat context provider failed: %s", type(exc).__name__)
        info = None

    for result in results:

        if not result["detections"]:
            result["context_status"] = "not_needed"
            continue

        candidate = (info or {}).get(result["package"]) or {}
        kept, dismissed, statuses = [], [], []

        for detection in result["detections"]:

            target = (info or {}).get(detection["similar_to"]) or {}
            block = adjust(
                detection,
                candidate.get("downloads"),
                target.get("downloads"),
                candidate.get("age_days"),
            )

            if info is None:
                block["reasons"] = ["The context provider failed; confidence unchanged."]

            detection["context"] = block
            statuses.append(block["status"])

            if block["decision"] == "dismissed":
                detection["suspicious"] = False
                detection["contextually_dismissed"] = True
                detection["dismissal"] = {"kind": "context", "reason": block["reasons"][0]}
                dismissed.append(detection)
            else:
                detection["confidence"] = block["adjusted_confidence"]
                kept.append(detection)

        kept.sort(key=lambda item: (item["confidence"], item["similarity"]), reverse=True)

        result["detections"] = kept
        result["dismissed_detections"] = list(result.get("dismissed_detections") or []) + dismissed
        result["suspicious"] = bool(kept)

        if all(status == "unavailable" for status in statuses):
            result["context_status"] = "unavailable"
        elif all(status == "available" for status in statuses):
            result["context_status"] = "available"
        else:
            result["context_status"] = "partial"

        if dismissed and not kept:
            result["status"] = "contextually_dismissed"
        elif not kept:
            result["status"] = result.get("status", "clean")
        else:
            result["status"] = "suspicious"
