"""
Build the typosquat reference set: reference_names.json + embeddings.npy.

Usage (from SupplyGuard/):

    python ml_engines/typosquat/build_embeddings.py                   # build
    python ml_engines/typosquat/build_embeddings.py --download-model  # fetch model only

The model is always the pinned MODEL_REVISION. Building uses only the
local Hugging Face cache; --download-model is the one explicit step
that fetches that revision from the network.
"""

import argparse
import sys

from sentence_transformers import SentenceTransformer

from detector import (
    BASE_DIR,
    EMBEDDINGS_FILE,
    MODEL_NAME,
    MODEL_REVISION,
    REFERENCE_NAMES_FILE,
    ModelNotAvailableError,
    load_pinned_model,
    load_reference_data,
    save_reference_data,
)


NPM_FILE = BASE_DIR / "top5000_npm.txt"
PYPI_FILE = BASE_DIR / "top5000_pypi.txt"


def load_packages(file_path):
    """Load package names from a text file."""
    with open(file_path, "r", encoding="utf-8") as file:
        packages = [
            line.strip()
            for line in file
            if line.strip()
        ]

    return packages


def download_model():
    print(f"[+] Downloading {MODEL_NAME} @ {MODEL_REVISION}...")

    SentenceTransformer(MODEL_NAME, revision=MODEL_REVISION)

    # Confirm it now loads offline, exactly as the detector does.
    load_pinned_model()

    print("[+] Model is in the local Hugging Face cache.")


def build():
    print("=" * 60)
    print("SupplyGuard - AI Embedding Builder")
    print("=" * 60)

    print("[+] Loading package lists...")

    npm_packages = load_packages(NPM_FILE)
    pypi_packages = load_packages(PYPI_FILE)

    print(f"[+] npm packages:  {len(npm_packages)}")
    print(f"[+] PyPI packages: {len(pypi_packages)}")

    # Both ecosystems go in one file; the detector filters by
    # ecosystem when it loads.
    packages = []

    for package in npm_packages:
        packages.append({
            "name": package,
            "ecosystem": "npm"
        })

    for package in pypi_packages:
        packages.append({
            "name": package,
            "ecosystem": "pypi"
        })

    print(f"[+] Total packages: {len(packages)}")

    print(f"[+] Loading AI model: {MODEL_NAME} @ {MODEL_REVISION}")

    model = load_pinned_model()

    package_names = [item["name"] for item in packages]

    print("[+] Generating embeddings...")

    embeddings = model.encode(
        package_names,
        show_progress_bar=True,
        normalize_embeddings=True
    )

    print("[+] Saving reference data...")

    save_reference_data(
        packages,
        embeddings,
        MODEL_NAME,
        MODEL_REVISION,
    )

    # Read back through the detector's loader as a final check.
    load_reference_data()

    print(f"[+] Saved: {REFERENCE_NAMES_FILE}")
    print(f"[+] Saved: {EMBEDDINGS_FILE}")
    print("=" * 60)
    print("[+] Embedding generation completed successfully!")
    print("=" * 60)


def main():
    parser = argparse.ArgumentParser(
        description="Build the SupplyGuard typosquat reference set."
    )
    parser.add_argument(
        "--download-model",
        action="store_true",
        help=f"download {MODEL_NAME} @ {MODEL_REVISION} and exit",
    )
    args = parser.parse_args()

    try:
        if args.download_model:
            download_model()
        else:
            build()
    except ModelNotAvailableError as exc:
        print(f"[!] {exc}")
        return 1

    return 0


if __name__ == "__main__":
    sys.exit(main())
