"""
SupplyGuard — Typosquat Failure Diagnosis

Diagnoses:
    chlak -> chalk
    reatc -> react

Does not modify the detector or its model.
"""

import numpy as np

from ml_engines.typosquat.detector import TyposquatDetector


TEST_CASES = [
    ("chlak", "chalk", "npm"),
    ("reatc", "react", "npm"),
]


def diagnose():

    print("=" * 65)
    print("SUPPLYGUARD — TYPOSQUAT FAILURE DIAGNOSIS")
    print("=" * 65)

    detector = TyposquatDetector()

    names = [
        item[0]
        for item in TEST_CASES
    ]

    # Generate embeddings once.
    embeddings = detector.model.encode(
        names,
        normalize_embeddings=True,
    )

    # Run the actual detector with a larger result limit
    # to check whether targets are excluded by top_k=5.
    results = detector.detect_batch(
        names,
        top_k=len(detector.packages),
    )

    for index, (name, target, ecosystem) in enumerate(
        TEST_CASES
    ):

        print("\n" + "-" * 65)
        print(f"PACKAGE : {name}")
        print(f"TARGET  : {target}")
        print(f"REGISTRY: {ecosystem}")
        print("-" * 65)

        print(
            "Known reference input:",
            detector._is_known_reference_package(name),
        )

        # Find the exact expected target in reference cache.
        target_indices = []

        for reference_index, reference in enumerate(
            detector.packages
        ):

            if (
                reference["name"].lower() == target
                and
                reference.get("ecosystem", "npm").lower()
                == ecosystem
            ):

                target_indices.append(reference_index)

        print(
            "Target present in cache:",
            bool(target_indices),
        )

        if not target_indices:

            print(
                "[!] Expected target not present in reference cache."
            )

            continue

        # Use the same similarity calculation as detect_batch.
        similarities = np.dot(
            embeddings[index],
            detector.embeddings.T,
        )

        candidate_indices = detector._collect_candidate_indices(
            name,
            similarities,
        )

        reference_index = target_indices[0]

        ai_similarity = float(
            similarities[reference_index]
        )

        lexical_similarity = detector._similarity_ratio(
            name,
            target,
        )

        edit_distance = detector._levenshtein_distance(
            name,
            target,
        )

        transposition = detector._is_adjacent_transposition(
            name,
            target,
        )

        family_filtered = (
            detector._is_legitimate_package_family_match(
                name,
                target,
            )
        )

        variant_filtered = (
            detector._is_legitimate_name_variant(
                name,
                target,
            )
        )

        accepted = detector._is_likely_typo(
            name,
            target,
            ai_similarity,
        )

        print(
            "Target is candidate:",
            reference_index in candidate_indices,
        )

        print(
            "AI similarity:",
            round(ai_similarity, 4),
        )

        print(
            "Lexical similarity:",
            round(lexical_similarity, 4),
        )

        print(
            "Edit distance:",
            edit_distance,
        )

        print(
            "Adjacent transposition:",
            transposition,
        )

        print(
            "Family filter:",
            family_filtered,
        )

        print(
            "Variant filter:",
            variant_filtered,
        )

        print(
            "Typo rule accepted:",
            accepted,
        )

        # Inspect the complete ranked detection list.
        detections = results[index]["detections"]

        target_rank = None

        for rank, detection in enumerate(
            detections,
            start=1,
        ):

            if (
                detection["similar_to"].lower() == target
                and
                detection["ecosystem"].lower() == ecosystem
            ):

                target_rank = rank
                break

        print(
            "Total detections:",
            len(detections),
        )

        print(
            "Expected target rank:",
            target_rank,
        )

        print(
            "Target found in top 5:",
            target_rank is not None and target_rank <= 5,
        )

        print("\nTop 5 detections:")

        for detection in detections[:5]:

            print(
                f"  {detection['similar_to']:<22}"
                f"confidence={detection['confidence']:.4f} "
                f"AI={detection['similarity']:.4f}"
            )

        if not detections:
            print("  No detections.")

    print("\n" + "=" * 65)
    print("[+] Diagnosis completed.")
    print("=" * 65)


if __name__ == "__main__":
    diagnose()