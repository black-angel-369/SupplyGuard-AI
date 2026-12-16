"""
SupplyGuard — Registry Provenance Evidence Collector

Collects publisher-supplied metadata for all 60
unfamiliar package candidates.

Does not install packages.
Does not approve packages.
Does not modify the original candidate dataset.
"""

import csv
import hashlib
import json
import re

from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import quote
from urllib.request import Request, urlopen


EVALUATION_DIR = Path(__file__).resolve().parent

INPUT_FILE = (
    EVALUATION_DIR
    / "unfamiliar_registry_candidates.csv"
)

OUTPUT_FILE = (
    EVALUATION_DIR
    / "unfamiliar_provenance_evidence.csv"
)

EXPECTED_HASH = (
    "AD39D47F1A88124F9978BE35AE0AC29A"
    "2C711E2603687E18C511C65A18A75308"
)

MAX_BYTES = 6 * 1024 * 1024


def normalize_pypi(name):
    return re.sub(
        r"[-_.]+",
        "-",
        str(name).lower().strip(),
    )


def fetch_json(url):

    request = Request(
        url,
        headers={
            "User-Agent": "SupplyGuard-FYP-Evaluation/1.0",
            "Accept": "application/json",
        },
    )

    with urlopen(request, timeout=20) as response:

        raw = response.read(MAX_BYTES + 1)

        if len(raw) > MAX_BYTES:
            raise ValueError("Registry response too large.")

        return json.loads(raw.decode("utf-8"))


def collect_metadata(row):

    name = row["package_name"]
    version = row["registry_version"]
    ecosystem = row["ecosystem"]

    encoded_name = quote(name, safe="")
    encoded_version = quote(version, safe="")

    homepage = ""
    repository = ""
    project_link = ""

    if ecosystem == "npm":

        url = (
            f"https://registry.npmjs.org/"
            f"{encoded_name}/{encoded_version}"
        )

        metadata = fetch_json(url)

        actual_name = str(
            metadata.get("name", "")
        )

        actual_version = str(
            metadata.get("version", "")
        )

        homepage = metadata.get("homepage") or ""

        repo_data = metadata.get("repository") or ""

        if isinstance(repo_data, dict):
            repository = repo_data.get("url") or ""
        elif isinstance(repo_data, str):
            repository = repo_data

        project_link = repository or homepage

        identity_matches = (
            actual_name.lower() == name.lower()
        )

    elif ecosystem == "pypi":

        url = (
            f"https://pypi.org/pypi/"
            f"{encoded_name}/{encoded_version}/json"
        )

        metadata = fetch_json(url)

        info = metadata.get("info") or {}

        actual_name = str(
            info.get("name", "")
        )

        actual_version = str(
            info.get("version", "")
        )

        project_urls = info.get("project_urls") or {}

        homepage = (
            info.get("home_page")
            or project_urls.get("Homepage")
            or ""
        )

        repository = (
            project_urls.get("Source")
            or project_urls.get("Repository")
            or project_urls.get("Code")
            or ""
        )

        project_link = repository or homepage

        identity_matches = (
            normalize_pypi(actual_name)
            == normalize_pypi(name)
        )

    else:

        raise ValueError(
            f"Unsupported ecosystem: {ecosystem}"
        )

    version_matches = (
        actual_version == version
    )

    return {
        "identity_matches": identity_matches,
        "version_matches": version_matches,
        "homepage": str(homepage),
        "repository_claim": str(repository),
        "project_link": str(project_link),
        "metadata_url": url,
        "metadata_status": "retrieved",
    }


def main():

    print("=" * 65)
    print("SUPPLYGUARD — PROVENANCE EVIDENCE COLLECTION")
    print("=" * 65)

    if OUTPUT_FILE.exists():

        raise FileExistsError(
            "Evidence file already exists. "
            "It will not be overwritten."
        )

    if not INPUT_FILE.exists():
        raise FileNotFoundError(INPUT_FILE)

    # Verify the frozen candidate dataset.
    actual_hash = hashlib.sha256(
        INPUT_FILE.read_bytes()
    ).hexdigest().upper()

    if actual_hash != EXPECTED_HASH:

        raise ValueError(
            "Candidate dataset SHA-256 mismatch.\n"
            f"Expected: {EXPECTED_HASH}\n"
            f"Actual:   {actual_hash}"
        )

    print("\n[PASS] Candidate dataset hash verified.")

    with INPUT_FILE.open(
        "r",
        encoding="utf-8-sig",
        newline="",
    ) as file:

        rows = list(csv.DictReader(file))

    if len(rows) != 60:

        raise ValueError(
            f"Expected 60 candidates; found {len(rows)}."
        )

    evidence = []

    statuses = Counter()

    for index, row in enumerate(rows, start=1):

        name = row["package_name"]

        print(
            f"[{index}/60] Checking {name}..."
        )

        try:

            details = collect_metadata(row)

        except Exception as error:

            details = {
                "identity_matches": False,
                "version_matches": False,
                "homepage": "",
                "repository_claim": "",
                "project_link": "",
                "metadata_url": row["registry_url"],
                "metadata_status": (
                    "error_" + type(error).__name__
                ),
            }

        statuses[details["metadata_status"]] += 1

        evidence.append({

            "package_name": name,
            "ecosystem": row["ecosystem"],
            "recorded_version": row["registry_version"],

            **details,

            "collected_at_utc": (
                datetime.now(timezone.utc).isoformat()
            ),

            # Human review is mandatory.
            "manual_review_status": "pending",
            "review_notes": "",
            "reviewed_by": "",
        })

    fieldnames = list(evidence[0].keys())

    with OUTPUT_FILE.open(
        "x",
        encoding="utf-8",
        newline="",
    ) as file:

        writer = csv.DictWriter(
            file,
            fieldnames=fieldnames,
        )

        writer.writeheader()
        writer.writerows(evidence)

    identity_matches = sum(
        item["identity_matches"] is True
        for item in evidence
    )

    version_matches = sum(
        item["version_matches"] is True
        for item in evidence
    )

    project_links = sum(
        bool(item["project_link"])
        for item in evidence
    )

    print("\n" + "=" * 65)
    print("PROVENANCE COLLECTION RESULTS")
    print("=" * 65)

    print(f"Total candidates       : {len(evidence)}")
    print(f"Identity matched       : {identity_matches}")
    print(f"Version matched        : {version_matches}")
    print(f"Project links provided : {project_links}")

    print("\nMetadata retrieval status:")

    for status, count in sorted(statuses.items()):
        print(f"  {status}: {count}")

    print("\nEvidence saved:")
    print(OUTPUT_FILE)

    print("\nSHA-256:")
    print(
        hashlib.sha256(
            OUTPUT_FILE.read_bytes()
        ).hexdigest()
    )

    print(
        "\n[IMPORTANT] All packages remain pending "
        "human review."
    )


if __name__ == "__main__":
    main()