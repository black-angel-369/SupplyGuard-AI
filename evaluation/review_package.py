"""
SupplyGuard — Safe Manual Package Review

Reviews one package at a time.

Features:
- Verifies the original review queue.
- Validates the working dataset.
- Requires explicit human confirmation.
- Rejects incomplete review evidence.
- Creates a backup before modification.
- Saves changes atomically.
- Never automatically approves packages.

Approval means:
    Reviewed genuine-project name for evaluation.

Approval does NOT mean:
    Guaranteed malware-free or vulnerability-free.
"""

import argparse
import csv
import hashlib
import os
import shutil
import tempfile

from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit


BASE_DIR = Path(__file__).resolve().parent

ORIGINAL_FILE = (
    BASE_DIR / "unfamiliar_review_queue.csv"
)

WORKING_FILE = (
    BASE_DIR / "unfamiliar_review_working.csv"
)

ORIGINAL_SHA256 = (
    "4a83dbbe74ff867169d0973a34a8c3a72d06"
    "ab55c60f96062367508cc1217570"
)

IMMUTABLE_FIELDS = (
    "package_name",
    "ecosystem",
    "recorded_version",
    "identity_matches",
    "version_matches",
    "metadata_url",
    "candidate_project_url",
    "link_source",
)


# ============================================================
# FILE UTILITIES
# ============================================================

def sha256(path):
    return hashlib.sha256(
        path.read_bytes()
    ).hexdigest()


def load_csv(path):

    with path.open(
        "r",
        encoding="utf-8-sig",
        newline="",
    ) as file:

        reader = csv.DictReader(file)

        return reader.fieldnames, list(reader)


def package_key(row):

    return (
        row["ecosystem"].lower().strip(),
        row["package_name"].lower().strip(),
    )


# ============================================================
# VERIFY DATASET INTEGRITY
# ============================================================

def verify_datasets():

    if not ORIGINAL_FILE.exists():
        raise FileNotFoundError(ORIGINAL_FILE)

    if not WORKING_FILE.exists():
        raise FileNotFoundError(WORKING_FILE)

    if sha256(ORIGINAL_FILE) != ORIGINAL_SHA256:
        raise ValueError(
            "Original review queue SHA-256 mismatch."
        )

    original_fields, original_rows = load_csv(
        ORIGINAL_FILE
    )

    fields, rows = load_csv(
        WORKING_FILE
    )

    if len(original_rows) != 60 or len(rows) != 60:
        raise ValueError(
            "Expected 60 records in both datasets."
        )

    required = set(IMMUTABLE_FIELDS) | {
        "independent_project_url",
        "project_identity_confirmed",
        "review_decision",
        "expected_label",
        "review_notes",
        "reviewed_by",
    }

    if not required.issubset(set(fields or [])):
        raise ValueError(
            "Working dataset is missing required columns."
        )

    original_lookup = {}

    for row in original_rows:

        key = package_key(row)

        if key in original_lookup:
            raise ValueError(
                f"Duplicate original record: {key}"
            )

        original_lookup[key] = row

    seen = set()

    for row in rows:

        key = package_key(row)

        if key in seen:
            raise ValueError(
                f"Duplicate working record: {key}"
            )

        seen.add(key)

        if key not in original_lookup:
            raise ValueError(
                f"Unexpected working record: {key}"
            )

        original = original_lookup[key]

        for field in IMMUTABLE_FIELDS:

            if row[field] != original[field]:

                raise ValueError(
                    f"Original metadata changed: "
                    f"{key}, field={field}"
                )

        decision = row["review_decision"]

        if decision not in {
            "pending",
            "approved",
            "excluded",
        }:

            raise ValueError(
                f"Invalid review decision: {key}"
            )

        if decision == "approved":

            if not all([
                row["reviewed_by"].strip(),
                row["review_notes"].strip(),
                row["independent_project_url"].strip(),
                row["project_identity_confirmed"] == "yes",
                row["expected_label"] == "0",
            ]):

                raise ValueError(
                    f"Incomplete approval found: {key}"
                )

        if decision == "pending":

            if row["expected_label"].strip():

                raise ValueError(
                    f"Pending record contains a label: {key}"
                )

    if seen != set(original_lookup):
        raise ValueError(
            "Working dataset is missing original records."
        )

    return fields, rows


# ============================================================
# HTTPS URL VALIDATION
# ============================================================

def validate_url(url):

    if not url:
        return False

    parsed = urlsplit(url)

    return (
        parsed.scheme == "https"
        and bool(parsed.hostname)
        and parsed.username is None
        and parsed.password is None
    )


# ============================================================
# SAFE SAVE
# ============================================================

def save_review(fields, rows):

    timestamp = datetime.now(
        timezone.utc
    ).strftime("%Y%m%d_%H%M%S_%f")

    backup = WORKING_FILE.with_name(
        WORKING_FILE.name
        + ".backup_"
        + timestamp
    )

    shutil.copy2(
        WORKING_FILE,
        backup,
    )

    temp_path = None

    try:

        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8-sig",
            newline="",
            dir=BASE_DIR,
            suffix=".csv",
            prefix="review_temp_",
            delete=False,
        ) as file:

            temp_path = file.name

            writer = csv.DictWriter(
                file,
                fieldnames=fields,
            )

            writer.writeheader()

            writer.writerows(rows)

        os.replace(
            temp_path,
            WORKING_FILE,
        )

    finally:

        if (
            temp_path
            and os.path.exists(temp_path)
        ):

            os.unlink(temp_path)

    return backup


# ============================================================
# MAIN REVIEW WORKFLOW
# ============================================================

def review(package_name, ecosystem):

    print("=" * 65)
    print("SUPPLYGUARD — MANUAL PACKAGE REVIEW")
    print("=" * 65)

    fields, rows = verify_datasets()

    print("\n[PASS] Review datasets verified.")

    matches = [
        row
        for row in rows
        if (
            row["package_name"].lower() ==
            package_name.lower()
            and row["ecosystem"].lower() ==
            ecosystem.lower()
        )
    ]

    if len(matches) != 1:
        raise ValueError(
            "Expected exactly one matching package."
        )

    record = matches[0]

    if record["review_decision"] != "pending":

        print(
            "\n[INFO] Package already reviewed: "
            + record["review_decision"]
        )

        return

    if (
        record["identity_matches"] != "True"
        or record["version_matches"] != "True"
    ):

        raise ValueError(
            "Registry identity or version verification failed."
        )

    print("\n" + "-" * 65)

    print(
        f"PACKAGE : {record['package_name']}"
    )

    print(
        f"ECOSYSTEM: {record['ecosystem']}"
    )

    print(
        f"VERSION : {record['recorded_version']}"
    )

    print(
        f"REGISTRY: {record['metadata_url']}"
    )

    print(
        f"PROJECT : {record['candidate_project_url']}"
    )

    print("-" * 65)

    print(
        "\nOpen the registry and project pages yourself."
    )

    print(
        "Verify the package name, installation "
        "instructions and credible project association."
    )

    print(
        "\nA = Approve reviewed genuine-project example"
    )

    print(
        "S = Skip without changes"
    )

    choice = input(
        "\nChoose A or S: "
    ).strip().upper()

    if choice == "S":

        print("\n[INFO] Review skipped. No changes saved.")

        return

    if choice != "A":

        print("\n[INFO] Invalid choice. No changes saved.")

        return

    # --------------------------------------------------------
    # COLLECT ACTUAL REVIEW EVIDENCE
    # --------------------------------------------------------

    project_url = input(
        "\nEnter the HTTPS project URL you personally checked: "
    ).strip()

    if not validate_url(project_url):

        print(
            "\n[ERROR] Valid HTTPS URL required. "
            "No changes saved."
        )

        return

    reviewer = input(
        "Reviewer name: "
    ).strip()

    if not reviewer:

        print(
            "\n[ERROR] Reviewer name required. "
            "No changes saved."
        )

        return

    notes = input(
        "Describe the registry/project evidence you verified: "
    ).strip()

    if len(notes) < 20:

        print(
            "\n[ERROR] Please provide meaningful evidence notes "
            "(at least 20 characters). No changes saved."
        )

        return

    # --------------------------------------------------------
    # EXPLICIT FINAL CONFIRMATION
    # --------------------------------------------------------

    confirmation_phrase = (
        "APPROVE "
        + record["package_name"]
    )

    print(
        "\nIMPORTANT: Approval only means a reviewed "
        "genuine-project evaluation example."
    )

    print(
        "It does not mean the package is malware-free."
    )

    confirmation = input(
        f"\nType '{confirmation_phrase}' to save approval: "
    ).strip()

    if confirmation != confirmation_phrase:

        print(
            "\n[INFO] Confirmation failed. "
            "No changes saved."
        )

        return

    # --------------------------------------------------------
    # UPDATE AFTER ALL VALIDATIONS
    # --------------------------------------------------------

    record["independent_project_url"] = project_url

    record["project_identity_confirmed"] = "yes"

    record["review_decision"] = "approved"

    record["expected_label"] = "0"

    record["review_notes"] = notes

    record["reviewed_by"] = reviewer

    backup = save_review(
        fields,
        rows,
    )

    print("\n" + "=" * 65)

    print("[PASS] REVIEW SUCCESSFULLY SAVED")

    print("=" * 65)

    print(
        f"Package: {record['package_name']}"
    )

    print(
        "Decision: approved"
    )

    print(
        f"Backup: {backup}"
    )

    print(
        f"Working SHA-256: {sha256(WORKING_FILE)}"
    )

    counts = Counter(
        row["review_decision"]
        for row in rows
    )

    print("\n===== REVIEW PROGRESS =====")

    print(
        f"Approved : {counts['approved']}"
    )

    print(
        f"Pending  : {counts['pending']}"
    )

    print(
        f"Excluded : {counts['excluded']}"
    )


# ============================================================
# COMMAND-LINE ENTRY POINT
# ============================================================

if __name__ == "__main__":

    parser = argparse.ArgumentParser(
        description="Review one SupplyGuard package."
    )

    parser.add_argument(
        "--package",
        required=True,
    )

    parser.add_argument(
        "--ecosystem",
        required=True,
        choices=["npm", "pypi"],
    )

    args = parser.parse_args()

    review(
        args.package,
        args.ecosystem,
    )