"""
SupplyGuard — Frozen Holdout Evaluation

Evaluates the detector on the separate 60-example dataset.

Outputs:
    typosquat_holdout_predictions.csv
    typosquat_holdout_metrics.json

The original development evaluation files are not modified.
"""

import csv
import hashlib
import json

from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from evaluation.evaluate_typosquat import calculate_metrics
from ml_engines.typosquat.detector import TyposquatDetector


# ============================================================
# CONFIGURATION
# ============================================================

EVALUATION_DIR = Path(__file__).resolve().parent

HOLDOUT_FILE = (
    EVALUATION_DIR / "typosquat_holdout.csv"
)

DEVELOPMENT_FILE = (
    EVALUATION_DIR / "typosquat_dataset.csv"
)

PREDICTIONS_FILE = (
    EVALUATION_DIR / "typosquat_holdout_predictions.csv"
)

METRICS_FILE = (
    EVALUATION_DIR / "typosquat_holdout_metrics.json"
)

EXPECTED_SHA256 = (
    "3842dd1d71bbc7ddc994e8ea02f5cc1f1ae7c2"
    "f0f115324236dcb5360209136e"
)

REQUIRED_COLUMNS = {
    "package_name",
    "ecosystem",
    "expected_label",
    "target_package",
    "category",
}


# ============================================================
# DATASET VALIDATION
# ============================================================

def load_holdout():

    if not HOLDOUT_FILE.exists():
        raise FileNotFoundError(HOLDOUT_FILE)

    if not DEVELOPMENT_FILE.exists():
        raise FileNotFoundError(DEVELOPMENT_FILE)

    # Verify that the dataset has not changed.
    actual_hash = hashlib.sha256(
        HOLDOUT_FILE.read_bytes()
    ).hexdigest()

    if actual_hash != EXPECTED_SHA256:
        raise ValueError(
            "Holdout dataset SHA-256 mismatch. "
            "The frozen dataset may have changed.\n"
            f"Expected: {EXPECTED_SHA256}\n"
            f"Actual:   {actual_hash}"
        )

    with HOLDOUT_FILE.open(
        "r",
        encoding="utf-8-sig",
        newline="",
    ) as file:

        reader = csv.DictReader(file)

        if set(reader.fieldnames or []) != REQUIRED_COLUMNS:
            raise ValueError(
                "Invalid holdout dataset columns."
            )

        rows = list(reader)

    if len(rows) != 60:
        raise ValueError(
            f"Expected 60 examples, found {len(rows)}."
        )

    # Read the development names and their targets.
    development_names = set()

    with DEVELOPMENT_FILE.open(
        "r",
        encoding="utf-8-sig",
        newline="",
    ) as file:

        reader = csv.DictReader(file)

        for row in reader:

            name = (
                row.get("package_name") or ""
            ).lower().strip()

            target = (
                row.get("target_package") or ""
            ).lower().strip()

            if name:
                development_names.add(name)

            if target:
                development_names.add(target)

    seen = set()
    counts = Counter()

    for row in rows:

        for field in REQUIRED_COLUMNS:
            row[field] = (
                row[field] or ""
            ).strip()

        name = row["package_name"].lower()
        ecosystem = row["ecosystem"].lower()
        label = row["expected_label"]
        target = row["target_package"].lower()

        if not name:
            raise ValueError(
                "Empty package name in holdout dataset."
            )

        if ecosystem != "npm":
            raise ValueError(
                f"Unexpected ecosystem: {ecosystem}"
            )

        if label not in {"0", "1"}:
            raise ValueError(
                f"Invalid label: {label}"
            )

        if name in seen:
            raise ValueError(
                f"Duplicate package name: {name}"
            )

        if name in development_names:
            raise ValueError(
                f"Development package reused: {name}"
            )

        if label == "1":

            if not target:
                raise ValueError(
                    f"Missing expected target: {name}"
                )

            if target in development_names:
                raise ValueError(
                    f"Development target reused: {target}"
                )

        elif target:
            raise ValueError(
                f"Unexpected target for legitimate name: {name}"
            )

        seen.add(name)
        counts[label] += 1

    if counts["0"] != 30 or counts["1"] != 30:
        raise ValueError(
            "Holdout must contain 30 legitimate "
            "names and 30 synthetic typos."
        )

    return rows, actual_hash


# ============================================================
# MAIN EVALUATION
# ============================================================

def evaluate(predictions_file=None, metrics_file=None, detector_options=None):
    """
    predictions_file / metrics_file default to the frozen result paths
    (which are never overwritten). Phase 5 passes timestamped paths in
    evaluation/results/ instead. detector_options are passed to
    detect_batch (Phase 5: extended_patterns).
    """

    predictions_file = Path(predictions_file) if predictions_file else PREDICTIONS_FILE
    metrics_file = Path(metrics_file) if metrics_file else METRICS_FILE
    detector_options = detector_options or {}

    print("=" * 65)
    print("SUPPLYGUARD — FROZEN HOLDOUT EVALUATION")
    print("=" * 65)

    # Prevent accidental overwriting of evaluation evidence.
    for output_file in (
        predictions_file,
        metrics_file,
    ):
        if output_file.exists():
            raise FileExistsError(
                "Existing holdout result will not be overwritten: "
                f"{output_file}"
            )

    rows, dataset_hash = load_holdout()

    print("\n[PASS] Dataset SHA-256 verified.")
    print(f"[+] Total examples: {len(rows)}")
    print("[+] Legitimate examples: 30")
    print("[+] Synthetic typo examples: 30")

    print("\n[+] Loading detector...")

    detector = TyposquatDetector()

    package_names = [
        row["package_name"]
        for row in rows
    ]

    print("\n[+] Running holdout detection...")

    results = detector.detect_batch(
        package_names,
        top_k=5,
        **detector_options,
    )

    if len(results) != len(rows):
        raise RuntimeError(
            "Detector output count does not match dataset."
        )

    result_lookup = {
        result["package"]: result
        for result in results
    }

    if set(result_lookup) != set(package_names):
        raise RuntimeError(
            "Detector returned missing or unexpected packages."
        )

    predictions = []

    # ========================================================
    # RECORD INDIVIDUAL PREDICTIONS
    # ========================================================

    for row in rows:

        package_name = row["package_name"]

        result = result_lookup[package_name]

        expected_label = int(
            row["expected_label"]
        )

        predicted_label = (
            1 if result["suspicious"] else 0
        )

        detections = result.get(
            "detections",
            [],
        )

        top_detection = (
            detections[0] if detections else {}
        )

        expected_target = row["target_package"]

        expected_ecosystem = (
            row["ecosystem"].lower()
        )

        correct_target_found = any(

            str(
                detection.get("similar_to", "")
            ).lower() == expected_target.lower()

            and

            str(
                detection.get("ecosystem", "")
            ).lower() == expected_ecosystem

            for detection in detections

        )

        prediction = {

            "package_name": package_name,

            "ecosystem": expected_ecosystem,

            "category": row["category"],

            "expected_label": expected_label,

            "predicted_label": predicted_label,

            "classification_correct": (
                expected_label == predicted_label
            ),

            "expected_target": expected_target,

            "correct_target_found": (
                str(correct_target_found)
                if expected_label == 1
                else "N/A"
            ),

            "known_reference": (
                detector._is_known_reference_package(
                    package_name
                )
            ),

            "top_match": top_detection.get(
                "similar_to", ""
            ),

            "top_match_ecosystem": top_detection.get(
                "ecosystem", ""
            ),

            "confidence": top_detection.get(
                "confidence", ""
            ),

            "ai_similarity": top_detection.get(
                "similarity", ""
            ),

            "detection_count": len(
                detections
            ),

            "reason": top_detection.get(
                "reason", ""
            ),

        }

        predictions.append(prediction)

        status = (
            "PASS"
            if expected_label == predicted_label
            else "FAIL"
        )

        print(
            f"[{status}] "
            f"{package_name:<22} "
            f"expected={expected_label} "
            f"predicted={predicted_label}"
        )

    # ========================================================
    # METRICS
    # ========================================================

    metrics = calculate_metrics(
        predictions
    )

    metrics["evaluation_metadata"] = {

        "timestamp_utc": (
            datetime.now(timezone.utc).isoformat()
        ),

        "dataset": HOLDOUT_FILE.name,

        "dataset_sha256": dataset_hash,

        "model_name": detector.model_name,

        "reference_packages": len(
            detector.packages
        ),

        "top_k": 5,

        "dataset_type": (
            "Separate deterministic synthetic holdout "
            "with known-reference legitimate examples."
        ),

        "limitations": (
            "Legitimate examples come from the reference "
            "cache and may be classified clean through "
            "the exact-reference shortcut. "
            "Results do not establish performance on "
            "unseen legitimate names or real malicious "
            "packages."
        ),

    }

    # ========================================================
    # SAVE OUTPUTS
    # ========================================================

    with predictions_file.open(
        "x",
        newline="",
        encoding="utf-8",
    ) as file:

        writer = csv.DictWriter(
            file,
            fieldnames=list(predictions[0].keys()),
        )

        writer.writeheader()

        writer.writerows(predictions)

    with metrics_file.open(
        "x",
        encoding="utf-8",
    ) as file:

        json.dump(
            metrics,
            file,
            indent=4,
        )

    # ========================================================
    # TERMINAL SUMMARY
    # ========================================================

    confusion = metrics["confusion_matrix"]

    print("\n" + "=" * 65)
    print("HOLDOUT EVALUATION RESULTS")
    print("=" * 65)

    print(
        f"Total examples      : {metrics['total_examples']}"
    )

    print(
        f"True Positives      : {confusion['true_positive']}"
    )

    print(
        f"True Negatives      : {confusion['true_negative']}"
    )

    print(
        f"False Positives     : {confusion['false_positive']}"
    )

    print(
        f"False Negatives     : {confusion['false_negative']}"
    )

    print(
        f"Accuracy            : {metrics['accuracy']:.2%}"
    )

    print(
        f"Precision           : {metrics['precision']:.2%}"
    )

    print(
        f"Recall              : {metrics['recall']:.2%}"
    )

    print(
        f"F1 Score            : {metrics['f1_score']:.2%}"
    )

    print(
        f"False Positive Rate : {metrics['false_positive_rate']:.2%}"
    )

    print(
        f"Specificity         : {metrics['specificity']:.2%}"
    )

    print(
        f"Target Recall@5     : {metrics['target_recall_at_5']:.2%}"
    )

    print("\n[PASS] Results saved separately.")
    print(predictions_file)
    print(metrics_file)

    print("\n[+] Holdout evaluation completed.")

    return metrics


def main(argv=None):

    import argparse

    parser = argparse.ArgumentParser(description="Frozen holdout evaluation.")
    parser.add_argument(
        "--output-dir",
        help="write timestamped predictions/metrics here instead of the frozen result files",
    )
    parser.add_argument("--label", default="holdout", help="file name prefix in --output-dir")
    parser.add_argument(
        "--extended", action="store_true",
        help="Phase 5 extended attack-type pathways (detect_batch(extended_patterns=True))",
    )
    args = parser.parse_args(argv)

    if args.output_dir:
        stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
        directory = Path(args.output_dir)
        directory.mkdir(parents=True, exist_ok=True)
        evaluate(
            directory / f"{args.label}_predictions_{stamp}.csv",
            directory / f"{args.label}_metrics_{stamp}.json",
            {"extended_patterns": True} if args.extended else None,
        )
    else:
        if args.extended:
            parser.error("--extended requires --output-dir (the frozen results are never overwritten)")
        evaluate()


if __name__ == "__main__":
    main()