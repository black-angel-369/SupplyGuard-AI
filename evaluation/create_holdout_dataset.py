"""
SupplyGuard — Frozen Holdout Dataset Generator

Creates 60 examples:
    30 legitimate reference package names
    30 synthetic typo variations

Development dataset examples and targets are excluded.

The generator refuses to overwrite an existing holdout
dataset, protecting the original evaluation evidence.
"""

import csv
import hashlib
import json
import random
import re

from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]

EVALUATION_DIR = ROOT / "evaluation"

REFERENCE_NAMES_FILE = (
    ROOT
    / "ml_engines"
    / "typosquat"
    / "reference_names.json"
)

DEVELOPMENT_FILE = (
    EVALUATION_DIR / "typosquat_dataset.csv"
)

OUTPUT_FILE = (
    EVALUATION_DIR / "typosquat_holdout.csv"
)

RANDOM_SEED = 5116

TARGET_COUNT = 30


def generate_typo(name, operation):

    position = len(name) // 2

    if operation == "deletion":
        return name[:position] + name[position + 1:]

    if operation == "insertion":
        return name[:position] + name[position] + name[position:]

    if operation == "substitution":

        original = name[position]

        replacement = (
            "z" if original != "z" else "x"
        )

        return (
            name[:position]
            + replacement
            + name[position + 1:]
        )

    if operation == "transposition":

        if name[position] == name[position + 1]:
            return None

        return (
            name[:position]
            + name[position + 1]
            + name[position]
            + name[position + 2:]
        )

    raise ValueError(
        f"Unknown operation: {operation}"
    )


def main():

    print("=" * 60)
    print("SUPPLYGUARD — HOLDOUT DATASET GENERATOR")
    print("=" * 60)

    if OUTPUT_FILE.exists():

        raise FileExistsError(
            "Holdout dataset already exists. "
            "Original frozen dataset will not be overwritten: "
            f"{OUTPUT_FILE}"
        )

    if not REFERENCE_NAMES_FILE.exists():
        raise FileNotFoundError(REFERENCE_NAMES_FILE)

    if not DEVELOPMENT_FILE.exists():
        raise FileNotFoundError(DEVELOPMENT_FILE)

    with REFERENCE_NAMES_FILE.open("r", encoding="utf-8") as file:
        reference_packages = json.load(file)["packages"]

    reference_names = set()

    npm_candidates = set()

    for package in reference_packages:

        if not isinstance(package, dict):
            continue

        name = str(
            package.get("name", "")
        ).lower().strip()

        if not name:
            continue

        reference_names.add(name)

        if (
            str(package.get("ecosystem", "npm")).lower()
            == "npm"
            and re.fullmatch(r"[a-z]{7,14}", name)
        ):
            npm_candidates.add(name)

    # Exclude every name and intended target used in
    # the earlier development dataset.
    development_names = set()

    with DEVELOPMENT_FILE.open(
        "r",
        encoding="utf-8-sig",
        newline="",
    ) as file:

        reader = csv.DictReader(file)

        for row in reader:

            development_names.add(
                row["package_name"].lower().strip()
            )

            target = (
                row.get("target_package") or ""
            ).lower().strip()

            if target:
                development_names.add(target)

    candidates = sorted(
        npm_candidates - development_names
    )

    rng = random.Random(RANDOM_SEED)

    rng.shuffle(candidates)

    operations = [
        "deletion",
        "insertion",
        "substitution",
        "transposition",
    ]

    selected_rows = []

    used_names = set(development_names)

    for name in candidates:

        if len(selected_rows) >= TARGET_COUNT:
            break

        operation = operations[
            len(selected_rows) % len(operations)
        ]

        typo = generate_typo(
            name,
            operation,
        )

        if not typo or typo == name:
            continue

        # Do not mislabel an existing reference
        # package name as a synthetic typo.
        if typo in reference_names:
            continue

        if name in used_names or typo in used_names:
            continue

        used_names.add(name)
        used_names.add(typo)

        selected_rows.append(
            (
                name,
                typo,
                operation,
            )
        )

    if len(selected_rows) != TARGET_COUNT:

        raise RuntimeError(
            "Insufficient valid reference packages "
            "to generate 30 holdout pairs."
        )

    rows = []

    for legitimate, typo, operation in selected_rows:

        rows.append(
            {
                "package_name": legitimate,
                "ecosystem": "npm",
                "expected_label": "0",
                "target_package": "",
                "category": "legitimate_reference",
            }
        )

        rows.append(
            {
                "package_name": typo,
                "ecosystem": "npm",
                "expected_label": "1",
                "target_package": legitimate,
                "category": operation,
            }
        )

    rng.shuffle(rows)

    fields = [
        "package_name",
        "ecosystem",
        "expected_label",
        "target_package",
        "category",
    ]

    with OUTPUT_FILE.open(
        "x",
        encoding="utf-8",
        newline="",
    ) as file:

        writer = csv.DictWriter(
            file,
            fieldnames=fields,
        )

        writer.writeheader()

        writer.writerows(rows)

    digest = hashlib.sha256(
        OUTPUT_FILE.read_bytes()
    ).hexdigest()

    print("\n[PASS] Holdout dataset created.")
    print(f"Total examples   : {len(rows)}")
    print(f"Legitimate names : {TARGET_COUNT}")
    print(f"Synthetic typos  : {TARGET_COUNT}")
    print(f"Random seed      : {RANDOM_SEED}")

    print("\nDataset:")
    print(OUTPUT_FILE)

    print("\nSHA-256:")
    print(digest)

    print(
        "\n[IMPORTANT] Preserve this dataset unchanged "
        "after viewing evaluation results."
    )


if __name__ == "__main__":
    main()