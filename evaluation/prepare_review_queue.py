"""
SupplyGuard — Consolidated Package Review Queue

Combines registry provenance and supplementary
project references.

Does NOT approve or label packages automatically.
Does NOT modify original evidence files.
"""

import csv
import hashlib

from pathlib import Path


BASE_DIR = Path(__file__).resolve().parent

PROVENANCE = (
    BASE_DIR / "unfamiliar_provenance_evidence.csv"
)

SUPPLEMENTARY = (
    BASE_DIR / "missing_project_link_evidence.csv"
)

OUTPUT = (
    BASE_DIR / "unfamiliar_review_queue.csv"
)


EXPECTED_HASHES = {
    PROVENANCE: (
        "0b537de26df48c851b7b931ac2ade486d56ce83e785d34f19b630a4398f5bc8f"
    ),
    SUPPLEMENTARY: (
        "f860efa8dbd43ae7857747904daa3b9d92af76b8dd4aeae38feb7a661c03c20f"
    ),
}


def read_csv(path):

    with path.open(
        "r",
        encoding="utf-8-sig",
        newline="",
    ) as file:

        return list(csv.DictReader(file))


def verify_hash(path):

    actual = hashlib.sha256(
        path.read_bytes()
    ).hexdigest()

    if actual != EXPECTED_HASHES[path]:
        raise ValueError(
            f"SHA-256 mismatch: {path.name}"
        )


def main():

    print("=" * 60)
    print("SUPPLYGUARD — REVIEW QUEUE BUILDER")
    print("=" * 60)

    if OUTPUT.exists():
        raise FileExistsError(
            "Review queue already exists. "
            "It will not be overwritten."
        )

    for path in EXPECTED_HASHES:
        verify_hash(path)

    print("[PASS] Evidence hashes verified.")

    provenance = read_csv(PROVENANCE)
    supplementary = read_csv(SUPPLEMENTARY)

    if len(provenance) != 60:
        raise ValueError(
            "Expected 60 provenance records."
        )

    if len(supplementary) != 4:
        raise ValueError(
            "Expected 4 supplementary records."
        )

    supplementary_lookup = {}

    for item in supplementary:

        key = (
            item["ecosystem"].lower().strip(),
            item["package_name"].lower().strip(),
        )

        if key in supplementary_lookup:
            raise ValueError(
                f"Duplicate supplementary record: {key}"
            )

        supplementary_lookup[key] = item

    rows = []

    seen = set()
    used_supplementary = set()

    for package in provenance:

        name = package["package_name"].strip()
        ecosystem = package["ecosystem"].strip().lower()

        key = (ecosystem, name.lower())

        if key in seen:
            raise ValueError(
                f"Duplicate package: {key}"
            )

        seen.add(key)

        registry_link = (
            package.get("project_link") or ""
        ).strip()

        supplementary_item = (
            supplementary_lookup.get(key)
        )

        if registry_link:

            candidate_link = registry_link
            link_source = "registry_metadata"

        elif supplementary_item:

            candidate_link = (
                supplementary_item["project_url"]
            ).strip()

            link_source = "supplementary_candidate"

            used_supplementary.add(key)

        else:

            candidate_link = ""
            link_source = "missing"

        rows.append({

            "package_name": name,

            "ecosystem": ecosystem,

            "recorded_version":
                package["recorded_version"],

            "identity_matches":
                package["identity_matches"],

            "version_matches":
                package["version_matches"],

            "metadata_url":
                package["metadata_url"],

            "candidate_project_url":
                candidate_link,

            "link_source":
                link_source,

            # Manual review fields.
            "independent_project_url": "",

            "project_identity_confirmed": "pending",

            "review_decision": "pending",

            "expected_label": "",

            "review_notes": "",

            "reviewed_by": "",

        })

    if used_supplementary != set(supplementary_lookup):
        raise ValueError(
            "Some supplementary records were not matched."
        )

    if len(rows) != 60:
        raise ValueError(
            "Review queue must contain 60 records."
        )

    with OUTPUT.open(
        "x",
        newline="",
        encoding="utf-8",
    ) as file:

        writer = csv.DictWriter(
            file,
            fieldnames=list(rows[0].keys()),
        )

        writer.writeheader()
        writer.writerows(rows)

    missing = sum(
        not row["candidate_project_url"]
        for row in rows
    )

    digest = hashlib.sha256(
        OUTPUT.read_bytes()
    ).hexdigest()

    print("\n[PASS] Review queue created.")

    print(f"Total packages     : {len(rows)}")
    print(f"Missing links      : {missing}")
    print(f"Pending reviews    : {len(rows)}")

    print("\nFile:")
    print(OUTPUT)

    print("\nSHA-256:")
    print(digest)

    print(
        "\n[IMPORTANT] Candidate links are not "
        "independently verified."
    )


if __name__ == "__main__":
    main()