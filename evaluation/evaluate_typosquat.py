"""
SupplyGuard — Typosquat Evaluation

Evaluates the existing TyposquatDetector against
a labeled CSV dataset.

Outputs:
    evaluation/typosquat_predictions.csv
    evaluation/typosquat_metrics.json

Phase 5 options (the default run is unchanged):
    --dataset PATH      another labeled CSV (extra columns allowed), e.g.
                        evaluation/typosquat_attack_types.csv
    --output-dir DIR    timestamped outputs in DIR (evaluation/results)
                        instead of the files above
    --extended          detect_batch(extended_patterns=True)
    --with-context      popularity/age context from the acquisition cache
                        (offline: run --seed-context once, online)
    --seed-context      fetch registry metadata and downloads of the
                        dataset names and targets into the cache, then exit
Metrics are also broken down by category (attack type) and ecosystem.

Important:
    Synthetic typo detection is not equivalent to
    detecting verified malicious registry packages.
"""

import csv
import json

from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from ml_engines.typosquat.detector import TyposquatDetector


# ============================================================
# PATH CONFIGURATION
# ============================================================

EVALUATION_DIR = Path(__file__).resolve().parent

DATASET_FILE = (
    EVALUATION_DIR / "typosquat_dataset.csv"
)

PREDICTIONS_FILE = (
    EVALUATION_DIR / "typosquat_predictions.csv"
)

METRICS_FILE = (
    EVALUATION_DIR / "typosquat_metrics.json"
)


# ============================================================
# REQUIRED DATASET COLUMNS
# ============================================================

REQUIRED_COLUMNS = {
    "package_name",
    "ecosystem",
    "expected_label",
    "target_package",
    "category",
}


# ============================================================
# SAFE DIVISION
# ============================================================

def safe_divide(numerator, denominator):

    if denominator == 0:
        return 0.0

    return numerator / denominator


# ============================================================
# LOAD AND VALIDATE DATASET
# ============================================================

def load_dataset(dataset_file=None):

    dataset_file = Path(dataset_file) if dataset_file else DATASET_FILE

    if not dataset_file.exists():

        raise FileNotFoundError(
            f"Dataset not found: {dataset_file}"
        )

    with dataset_file.open(
        "r",
        encoding="utf-8-sig",
        newline="",
    ) as file:

        reader = csv.DictReader(file)

        fieldnames = set(reader.fieldnames or [])

        # The original dataset has exactly these columns; Phase 5
        # attack-type sets add a provenance column.
        if (
            fieldnames != REQUIRED_COLUMNS
            if dataset_file == DATASET_FILE
            else not REQUIRED_COLUMNS <= fieldnames
        ):

            raise ValueError(
                "Dataset column names are incorrect."
            )

        rows = list(reader)

    if not rows:

        raise ValueError(
            "Evaluation dataset is empty."
        )

    seen_names = set()

    for row_number, row in enumerate(
        rows,
        start=2,
    ):

        for key in REQUIRED_COLUMNS:

            row[key] = (
                row[key] or ""
            ).strip()

        package = row["package_name"]

        ecosystem = row["ecosystem"].lower()

        expected = row["expected_label"]

        target = row["target_package"]

        row["ecosystem"] = ecosystem

        if not package:

            raise ValueError(
                f"Missing package name at row {row_number}"
            )

        if ecosystem not in {"npm", "pypi"}:

            raise ValueError(
                f"Invalid ecosystem at row {row_number}"
            )

        if expected not in {"0", "1"}:

            raise ValueError(
                f"Invalid label at row {row_number}"
            )

        if expected == "1" and not target:

            raise ValueError(
                f"Missing target at row {row_number}"
            )

        if expected == "0" and target:

            raise ValueError(
                f"Unexpected target at row {row_number}"
            )

        # detect_batch currently identifies inputs by name.
        # The same name in two ecosystems would make matching
        # the batch output ambiguous.

        normalized_name = package.lower()

        if normalized_name in seen_names:

            raise ValueError(
                f"Duplicate package name: {package}"
            )

        seen_names.add(normalized_name)

    return rows


# ============================================================
# CLASSIFICATION METRICS
# ============================================================

def calculate_metrics(predictions):

    tp = 0
    tn = 0
    fp = 0
    fn = 0

    for row in predictions:

        actual = int(
            row["expected_label"]
        )

        predicted = int(
            row["predicted_label"]
        )

        if actual == 1 and predicted == 1:
            tp += 1

        elif actual == 0 and predicted == 0:
            tn += 1

        elif actual == 0 and predicted == 1:
            fp += 1

        elif actual == 1 and predicted == 0:
            fn += 1

    total = len(predictions)

    accuracy = safe_divide(
        tp + tn,
        total,
    )

    precision = safe_divide(
        tp,
        tp + fp,
    )

    recall = safe_divide(
        tp,
        tp + fn,
    )

    f1_score = safe_divide(
        2 * precision * recall,
        precision + recall,
    )

    false_positive_rate = safe_divide(
        fp,
        fp + tn,
    )

    specificity = safe_divide(
        tn,
        tn + fp,
    )

    positive_count = tp + fn

    correct_target_count = sum(

        1

        for row in predictions

        if (
            int(row["expected_label"]) == 1
            and
            row["correct_target_found"] == "True"
        )

    )

    return {

        "total_examples": total,

        "confusion_matrix": {

            "true_positive": tp,
            "true_negative": tn,
            "false_positive": fp,
            "false_negative": fn,

        },

        "accuracy": round(
            accuracy,
            4,
        ),

        "precision": round(
            precision,
            4,
        ),

        "recall": round(
            recall,
            4,
        ),

        "f1_score": round(
            f1_score,
            4,
        ),

        "false_positive_rate": round(
            false_positive_rate,
            4,
        ),

        "specificity": round(
            specificity,
            4,
        ),

        "correct_target_found": correct_target_count,

        "target_recall_at_5": round(
            safe_divide(
                correct_target_count,
                positive_count,
            ),
            4,
        ),

    }


# ============================================================
# MAIN EVALUATION
# ============================================================

def evaluate(
    dataset_file=None,
    predictions_file=None,
    metrics_file=None,
    detector_options=None,
    with_context=False,
):

    dataset_file = Path(dataset_file) if dataset_file else DATASET_FILE
    predictions_file = Path(predictions_file) if predictions_file else PREDICTIONS_FILE
    metrics_file = Path(metrics_file) if metrics_file else METRICS_FILE
    detector_options = dict(detector_options or {})
    phase4 = detector_options.pop("phase4_semantics", False)

    print("=" * 65)

    print(
        "SUPPLYGUARD — AI TYPOSQUAT EVALUATION"
    )

    print("=" * 65)

    # --------------------------------------------------------
    # 1. LOAD DATASET
    # --------------------------------------------------------

    rows = load_dataset(dataset_file)

    print(
        f"\n[+] Dataset loaded: {len(rows)} examples"
    )

    label_counts = Counter(
        row["expected_label"]
        for row in rows
    )

    print(
        f"[+] Legitimate examples: {label_counts['0']}"
    )

    print(
        f"[+] Synthetic typo examples: {label_counts['1']}"
    )

    # --------------------------------------------------------
    # 2. INITIALIZE ONE DETECTOR PER ECOSYSTEM
    # --------------------------------------------------------
    #
    # Each detector only compares against reference names from
    # its own ecosystem, so npm rows go to the npm detector and
    # PyPI rows to the PyPI detector.
    # --------------------------------------------------------

    print(
        "\n[+] Initializing Typosquat Detectors..."
    )

    detectors = {}

    for ecosystem in sorted({row["ecosystem"] for row in rows}):

        first = next(iter(detectors.values()), None)
        detectors[ecosystem] = (
            first.sibling(ecosystem) if first is not None
            else TyposquatDetector(ecosystem=ecosystem)
        )

        if phase4:
            use_phase4_semantics(detectors[ecosystem])

    # --------------------------------------------------------
    # 3. PREPARE PACKAGE NAMES
    # --------------------------------------------------------

    package_names_by_ecosystem = {

        ecosystem: [
            row["package_name"]
            for row in rows
            if row["ecosystem"] == ecosystem
        ]

        for ecosystem in detectors

    }

    # --------------------------------------------------------
    # 4. RUN BATCH DETECTION
    # --------------------------------------------------------

    print(
        "\n[+] Running batch detection..."
    )

    results = []

    for ecosystem, detector in detectors.items():

        options = dict(detector_options)

        if with_context:
            options["context_provider"] = context_provider(ecosystem)

        results.extend(
            detector.detect_batch(
                package_names_by_ecosystem[ecosystem],
                top_k=5,
                **options,
            )
        )

    if len(results) != len(rows):

        raise RuntimeError(
            "Detector output count does not match dataset."
        )

    result_lookup = {

        result["package"]: result

        for result in results

    }

    if len(result_lookup) != len(rows):

        raise RuntimeError(
            "Duplicate or missing detector results."
        )

    # --------------------------------------------------------
    # 5. BUILD EVALUATION RECORDS
    # --------------------------------------------------------

    predictions = []

    for row in rows:

        package_name = row["package_name"]

        expected_label = int(
            row["expected_label"]
        )

        result = result_lookup.get(
            package_name
        )

        if result is None:

            raise RuntimeError(
                f"Missing detection result for {package_name}"
            )

        predicted_label = (
            1
            if result["suspicious"]
            else 0
        )

        detections = result.get(
            "detections",
            [],
        )

        top_detection = (
            detections[0]
            if detections
            else {}
        )

        expected_target = (
            row["target_package"]
        )

        expected_ecosystem = (
            row["ecosystem"]
        )

        # Correct target requires both:
        # 1. Matching package name.
        # 2. Matching package ecosystem.

        correct_target_found = any(

            str(
                detection.get(
                    "similar_to",
                    ""
                )
            ).lower() == expected_target.lower()

            and

            str(
                detection.get(
                    "ecosystem",
                    ""
                )
            ).lower() == expected_ecosystem

            for detection in detections

        )

        # Measure exact-reference shortcut behavior.
        known_reference = (
            detectors[expected_ecosystem]._is_known_reference_package(
                package_name
            )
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

            "known_reference": known_reference,

            "top_match": top_detection.get(
                "similar_to",
                "",
            ),

            "top_match_ecosystem": top_detection.get(
                "ecosystem",
                "",
            ),

            "confidence": top_detection.get(
                "confidence",
                "",
            ),

            "ai_similarity": top_detection.get(
                "similarity",
                "",
            ),

            "detection_count": len(
                detections
            ),

            "reason": top_detection.get(
                "reason",
                "",
            ),

            "attack_types": ";".join(top_detection.get("attack_types") or []),

            "pathway": top_detection.get("pathway", ""),

            "dismissed_detections": len(result.get("dismissed_detections") or []),

            "context_status": result.get("context_status", ""),

        }

        predictions.append(
            prediction
        )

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

    # --------------------------------------------------------
    # 6. COMPUTE METRICS
    # --------------------------------------------------------

    metrics = calculate_metrics(
        predictions
    )

    metrics["evaluation_metadata"] = {

        "timestamp_utc": (
            datetime.now(timezone.utc).isoformat()
        ),

        "dataset": dataset_file.name,

        "detector_options": sorted(detector_options) + (["context_provider"] if with_context else []),

        "dataset_type": (
            "Small controlled dataset: "
            "legitimate reference names and synthetic typos."
        ),

        "model_name": next(
            iter(detectors.values())
        ).model_name,

        "reference_packages": sum(
            len(detector.packages)
            for detector in detectors.values()
        ),

        "reference_packages_by_ecosystem": {
            ecosystem: len(detector.packages)
            for ecosystem, detector in detectors.items()
        },

        "top_k": 5,

        "note": (
            "These metrics describe performance on this "
            "controlled dataset only. They are not an "
            "estimate of real-world malicious-package "
            "detection accuracy."
        ),

    }

    metrics["by_category"] = breakdown(predictions, "category")
    metrics["by_ecosystem"] = breakdown(predictions, "ecosystem")

    # --------------------------------------------------------
    # 7. SAVE PREDICTIONS CSV
    # --------------------------------------------------------

    fieldnames = list(
        predictions[0].keys()
    )

    with predictions_file.open(
        "w",
        newline="",
        encoding="utf-8",
    ) as file:

        writer = csv.DictWriter(
            file,
            fieldnames=fieldnames,
        )

        writer.writeheader()

        writer.writerows(
            predictions
        )

    # --------------------------------------------------------
    # 8. SAVE METRICS JSON
    # --------------------------------------------------------

    with metrics_file.open(
        "w",
        encoding="utf-8",
    ) as file:

        json.dump(
            metrics,
            file,
            indent=4,
        )

    # --------------------------------------------------------
    # 9. PRINT FINAL RESULTS
    # --------------------------------------------------------

    confusion = metrics[
        "confusion_matrix"
    ]

    print(
        "\n" + "=" * 65
    )

    print(
        "EVALUATION RESULTS"
    )

    print(
        "=" * 65
    )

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

    print(
        "\n[+] Predictions saved:"
    )

    print(
        predictions_file
    )

    print(
        "\n[+] Metrics saved:"
    )

    print(
        metrics_file
    )

    print(
        "\n[+] Evaluation completed."
    )


# ============================================================
# PHASE 5: BREAKDOWNS AND CONTEXT
# ============================================================

def breakdown(predictions, column):
    """
    Precision / recall / FPR per value of a column (category =
    attack type, or ecosystem). For a category that only has positive
    rows precision is computed over that category's predictions; FPR
    needs negatives and is null without them.
    """

    groups = {}

    for row in predictions:
        groups.setdefault(row[column], []).append(row)

    output = {}

    for value, rows in sorted(groups.items()):

        metrics = calculate_metrics(rows)
        confusion = metrics["confusion_matrix"]
        negatives = confusion["true_negative"] + confusion["false_positive"]

        output[value] = {
            "examples": len(rows),
            "confusion_matrix": confusion,
            "precision": metrics["precision"] if confusion["true_positive"] + confusion["false_positive"] else None,
            "recall": metrics["recall"] if confusion["true_positive"] + confusion["false_negative"] else None,
            "false_positive_rate": metrics["false_positive_rate"] if negatives else None,
        }

    return output


def use_phase4_semantics(detector):
    """
    Reproduce the Phase 4 detector's name comparisons on an instance,
    for the "before" columns of new datasets: names compared lower-cased
    (no PEP 503 for PyPI), delimiter confusion on for every ecosystem.
    These are the only three functions Phase 5 changed in the original
    pathway; the reproduction is checked against the archived Phase 4
    predictions (evaluation/results/*before_phase5*).
    """

    detector._canonical = lambda name: name.lower().strip()
    detector._analysis_name = lambda name: name
    detector._delimiter_match = lambda package, reference: (
        detector._normalize_name(package) == detector._normalize_name(reference)
        and package.lower().strip() != reference.lower().strip()
    )


def context_settings(offline):

    from dataclasses import replace

    from backend.config import load_settings

    return replace(load_settings(), offline=offline)


def context_provider(ecosystem):
    """
    Registry context from the acquisition cache only (offline), so an
    evaluation run never depends on the network.
    """

    from backend.services.typosquat_engine_stage import RegistryContextProvider
    from ml_engines.package_acquisition.acquisition_service import AcquisitionService

    return RegistryContextProvider(
        lambda settings: AcquisitionService(settings),
        context_settings(offline=True),
        ecosystem,
        budget_seconds=60,
    )


def seed_context(dataset_file):
    """
    Fetch metadata and downloads of every dataset name and target into
    the acquisition cache (online).
    """

    from ml_engines.package_acquisition.acquisition_service import AcquisitionService

    rows = load_dataset(dataset_file)
    service = AcquisitionService(context_settings(offline=False))

    try:
        for ecosystem in sorted({row["ecosystem"] for row in rows}):
            names = sorted({
                name
                for row in rows if row["ecosystem"] == ecosystem
                for name in (row["package_name"], row["target_package"]) if name
            })
            histories = service.acquire_metadata(names, ecosystem, budget_seconds=300)
            downloads = service.acquire_downloads(names, ecosystem, budget_seconds=300)
            print(
                f"[seed] {ecosystem}: {len(names)} names, "
                f"{sum(1 for h in histories.values() if getattr(h, 'versions', None) is not None)} with metadata, "
                f"{sum(value is not None for value in downloads.values())} with downloads"
            )
    finally:
        service.close()


def main(argv=None):

    import argparse

    parser = argparse.ArgumentParser(description="Typosquat evaluation.")
    parser.add_argument("--dataset")
    parser.add_argument("--output-dir")
    parser.add_argument("--label", default="dev")
    parser.add_argument("--extended", action="store_true")
    parser.add_argument("--with-context", action="store_true")
    parser.add_argument("--seed-context", action="store_true")
    parser.add_argument("--phase4-semantics", action="store_true",
                        help="reproduce the Phase 4 name comparisons (the 'before' columns)")
    args = parser.parse_args(argv)

    if args.seed_context:
        seed_context(args.dataset)
        return

    options = {"extended_patterns": True} if args.extended else {}

    if args.phase4_semantics:
        options["phase4_semantics"] = True

    if args.output_dir:
        stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
        directory = Path(args.output_dir)
        directory.mkdir(parents=True, exist_ok=True)
        evaluate(
            args.dataset,
            directory / f"{args.label}_predictions_{stamp}.csv",
            directory / f"{args.label}_metrics_{stamp}.json",
            options,
            args.with_context,
        )
    else:
        if args.dataset or options or args.with_context:
            parser.error("--dataset/--extended/--with-context need --output-dir (the committed results are kept)")
        evaluate()


if __name__ == "__main__":

    main()