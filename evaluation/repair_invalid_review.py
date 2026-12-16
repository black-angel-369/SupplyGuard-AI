"""
SupplyGuard — Invalid Review Repair

Repairs the incomplete vite-plugin-inspect review.

- Preserves a backup.
- Does not modify the original review queue.
- Does not delete provenance evidence.
- Resets only the invalid review record.
"""

import csv
import hashlib
import os
import shutil
import tempfile

from datetime import datetime
from pathlib import Path


BASE_DIR = Path(__file__).resolve().parent

WORKING_FILE = (
    BASE_DIR / "unfamiliar_review_working.csv"
)

ORIGINAL_FILE = (
    BASE_DIR / "unfamiliar_review_queue.csv"
)

EXPECTED_ORIGINAL_HASH = (
    "4a83dbbe74ff867169d0973a34a8c3a72d06"
    "ab55c60f96062367508cc1217570"
)


def main():

    print("=" * 60)
    print("SUPPLYGUARD — INVALID REVIEW REPAIR")
    print("=" * 60)

    if not WORKING_FILE.exists():
        raise FileNotFoundError(WORKING_FILE)

    if not ORIGINAL_FILE.exists():
        raise FileNotFoundError(ORIGINAL_FILE)

    original_hash = hashlib.sha256(
        ORIGINAL_FILE.read_bytes()
    ).hexdigest()

    if original_hash != EXPECTED_ORIGINAL_HASH:
        raise ValueError(
            "Original review queue hash mismatch."
        )

    print("[PASS] Original review queue verified.")

    with WORKING_FILE.open(
        "r",
        encoding="utf-8-sig",
        newline="",
    ) as file:

        reader = csv.DictReader(file)

        fieldnames = reader.fieldnames
        rows = list(reader)

    if len(rows) != 60:
        raise ValueError(
            f"Expected 60 records, found {len(rows)}."
        )

    matches = [
        row
        for row in rows
        if (
            row["package_name"] == "vite-plugin-inspect"
            and row["ecosystem"] == "npm"
        )
    ]

    if len(matches) != 1:
        raise ValueError(
            "Expected exactly one target record."
        )

    record = matches[0]

    if record["review_decision"] == "pending":

        print("[INFO] Record is already pending.")
        return

    if record["review_decision"] != "approved":
        raise ValueError(
            "Unexpected review decision."
        )

    # Never reset a review containing actual evidence
    # without investigating it first.

    if (
        record["reviewed_by"].strip()
        or record["review_notes"].strip()
    ):
        raise ValueError(
            "Review contains evidence or reviewer information. "
            "Manual investigation required."
        )

    # Preserve original working file.
    timestamp = datetime.now().strftime(
        "%Y%m%d_%H%M%S_%f"
    )

    backup = WORKING_FILE.with_name(
        WORKING_FILE.name
        + ".invalid_review_backup_"
        + timestamp
    )

    shutil.copy2(
        WORKING_FILE,
        backup,
    )

    print("[PASS] Backup created.")

    # Reset ONLY this incomplete record.
    record["independent_project_url"] = ""
    record["project_identity_confirmed"] = "pending"
    record["review_decision"] = "pending"
    record["expected_label"] = ""
    record["review_notes"] = ""
    record["reviewed_by"] = ""

    # Write a temporary file in the same directory.
    temp_name = None

    try:

        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8-sig",
            newline="",
            dir=BASE_DIR,
            prefix="review_repair_",
            suffix=".csv",
            delete=False,
        ) as file:

            temp_name = file.name

            writer = csv.DictWriter(
                file,
                fieldnames=fieldnames,
            )

            writer.writeheader()
            writer.writerows(rows)

        # Replace only after writing succeeds.
        os.replace(
            temp_name,
            WORKING_FILE,
        )

    finally:

        if temp_name and os.path.exists(temp_name):
            os.unlink(temp_name)

    pending = sum(
        row["review_decision"] == "pending"
        for row in rows
    )

    approved = sum(
        row["review_decision"] == "approved"
        for row in rows
    )

    print("\n[PASS] Invalid approval repaired.")

    print(f"Pending reviews  : {pending}")
    print(f"Approved reviews : {approved}")

    print("\nBackup:")
    print(backup)

    print("\nUpdated SHA-256:")
    print(
        hashlib.sha256(
            WORKING_FILE.read_bytes()
        ).hexdigest()
    )

    print("\n[PASS] Repair completed.")


if __name__ == "__main__":
    main()