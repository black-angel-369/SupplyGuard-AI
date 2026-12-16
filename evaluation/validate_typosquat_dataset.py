import csv
from collections import Counter
from pathlib import Path


DATASET_PATH = (
    Path(__file__).resolve().parent
    / "typosquat_dataset.csv"
)

REQUIRED_COLUMNS = {
    "package_name",
    "ecosystem",
    "expected_label",
    "target_package",
    "category",
}


def validate_dataset():

    if not DATASET_PATH.exists():
        raise FileNotFoundError(
            f"Dataset not found: {DATASET_PATH}"
        )

    with DATASET_PATH.open(
        "r",
        encoding="utf-8-sig",
        newline="",
    ) as file:

        reader = csv.DictReader(file)

        columns = set(reader.fieldnames or [])

        if columns != REQUIRED_COLUMNS:
            raise ValueError(
                f"Invalid dataset columns: {columns}"
            )

        rows = list(reader)

    if not rows:
        raise ValueError("Dataset is empty.")

    seen = set()
    labels = Counter()

    for row_number, row in enumerate(rows, start=2):

        name = row["package_name"].strip()
        ecosystem = row["ecosystem"].strip().lower()
        label = row["expected_label"].strip()
        target = row["target_package"].strip()

        if not name:
            raise ValueError(
                f"Missing package name at row {row_number}"
            )

        if ecosystem not in {"npm", "pypi"}:
            raise ValueError(
                f"Invalid ecosystem at row {row_number}"
            )

        if label not in {"0", "1"}:
            raise ValueError(
                f"Invalid label at row {row_number}"
            )

        if label == "1" and not target:
            raise ValueError(
                f"Missing target at row {row_number}"
            )

        if label == "0" and target:
            raise ValueError(
                f"Legitimate row has a target at row {row_number}"
            )

        key = (ecosystem, name)

        if key in seen:
            raise ValueError(
                f"Duplicate package entry: {key}"
            )

        seen.add(key)
        labels[label] += 1

    print("=" * 55)
    print("SUPPLYGUARD - EVALUATION DATASET VALIDATION")
    print("=" * 55)

    print(f"Total examples     : {len(rows)}")
    print(f"Legitimate names   : {labels['0']}")
    print(f"Synthetic typos    : {labels['1']}")
    print(f"Unique entries     : {len(seen)}")

    print("\n[PASS] Dataset structure is valid.")

    return rows


if __name__ == "__main__":
    validate_dataset()