"""
One-time migration: embeddings_cache.pkl -> reference_names.json +
embeddings.npy.

The old cache is SupplyGuard's own locally built file, so this is
the one place that still unpickles it. Before writing anything the
stored embeddings are checked against a fresh encoding with the
pinned model revision, so the new files only claim that revision if
the vectors really match it.

Usage (from SupplyGuard/):

    python ml_engines/typosquat/migrate_embeddings_cache.py [--force]
"""

import argparse
import pickle
import sys
from pathlib import Path

import numpy as np

from detector import (
    BASE_DIR,
    EMBEDDINGS_FILE,
    MODEL_NAME,
    MODEL_REVISION,
    REFERENCE_NAMES_FILE,
    SUPPORTED_ECOSYSTEMS,
    load_pinned_model,
    load_reference_data,
    save_reference_data,
)


# Moved out of the runtime folder; it is not shipped (pickle can run
# code when loaded) and is git-ignored.
LEGACY_CACHE_FILE = BASE_DIR / "legacy" / "embeddings_cache.pkl"

# Minimum cosine similarity between each stored embedding and a
# fresh encoding of the same name with the pinned model revision.
MIN_COSINE = 0.9999


def load_legacy_cache(path):

    with Path(path).open("rb") as file:
        cache = pickle.load(file)

    packages = cache.get("packages")
    embeddings = np.asarray(cache.get("embeddings"), dtype=np.float32)

    if not isinstance(packages, list) or len(packages) != len(embeddings):
        raise ValueError("Legacy cache has mismatched packages/embeddings.")

    for package in packages:
        if (
            not isinstance(package, dict)
            or not isinstance(package.get("name"), str)
            or package.get("ecosystem") not in SUPPORTED_ECOSYSTEMS
        ):
            raise ValueError(f"Invalid legacy cache entry: {package!r}")

    if cache.get("model_name") != MODEL_NAME:
        raise ValueError(
            f"Legacy cache was built with {cache.get('model_name')!r}, "
            f"expected {MODEL_NAME!r}."
        )

    return packages, embeddings


def verify_against_pinned_model(packages, embeddings):
    """
    Return the lowest cosine similarity between the stored embeddings
    and a fresh encoding with the pinned revision.
    """

    model = load_pinned_model(MODEL_NAME, MODEL_REVISION)

    fresh = model.encode(
        [package["name"] for package in packages],
        normalize_embeddings=True,
        batch_size=256,
        show_progress_bar=False,
    )

    stored = embeddings / np.linalg.norm(embeddings, axis=1, keepdims=True)

    return float(np.min(np.sum(stored * fresh, axis=1)))


def main():

    parser = argparse.ArgumentParser(description=__doc__.splitlines()[1])
    parser.add_argument(
        "--force",
        action="store_true",
        help="overwrite existing reference_names.json / embeddings.npy",
    )
    args = parser.parse_args()

    if not LEGACY_CACHE_FILE.exists():
        print(f"[!] Legacy cache not found: {LEGACY_CACHE_FILE}")
        return 1

    existing = [
        path for path in (REFERENCE_NAMES_FILE, EMBEDDINGS_FILE)
        if path.exists()
    ]

    if existing and not args.force:
        print("[!] Refusing to overwrite (use --force):")
        for path in existing:
            print(f"    {path}")
        return 1

    print(f"[+] Loading legacy cache: {LEGACY_CACHE_FILE}")

    packages, embeddings = load_legacy_cache(LEGACY_CACHE_FILE)

    print(f"[+] {len(packages)} packages, embeddings {embeddings.shape}")

    print(f"[+] Verifying against {MODEL_NAME} @ {MODEL_REVISION}")

    min_cosine = verify_against_pinned_model(packages, embeddings)

    print(f"[+] Lowest cosine similarity: {min_cosine:.6f}")

    if min_cosine < MIN_COSINE:
        print(
            "[!] Stored embeddings do not match the pinned model "
            f"revision (threshold {MIN_COSINE}). Nothing written. "
            "Rebuild with build_embeddings.py instead."
        )
        return 1

    save_reference_data(
        packages,
        embeddings,
        MODEL_NAME,
        MODEL_REVISION,
    )

    # Read back through the production loader as a final check.
    _, loaded_packages, loaded_embeddings = load_reference_data()

    if loaded_packages != packages or not np.array_equal(
        loaded_embeddings, embeddings
    ):
        print("[!] Round-trip check failed.")
        return 1

    print(f"[+] Wrote {REFERENCE_NAMES_FILE}")
    print(f"[+] Wrote {EMBEDDINGS_FILE}")
    print("[+] Migration complete. embeddings_cache.pkl is no longer used.")

    return 0


if __name__ == "__main__":
    sys.exit(main())
