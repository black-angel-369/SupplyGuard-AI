from typing import Any, Dict, List


class RiskAggregator:
    """
    SupplyGuard Risk Aggregation Engine

    Combines:
    - Blast Radius Risk
    - Typosquat Risk

    into a single overall supply-chain risk score.

    Scoring policy:
    - Blast Radius = 60%
    - Typosquat   = 40%

    Blast Radius scoring focuses on the highest-impact dependencies
    instead of averaging all packages equally. This prevents a large
    number of low-impact transitive packages from hiding a Critical
    dependency.
    """

    DEFAULT_BLAST_WEIGHT = 0.60
    DEFAULT_TYPOSQUAT_WEIGHT = 0.40

    RISK_LEVELS = {
        "CRITICAL": (90, 100),
        "HIGH": (70, 89.99),
        "MEDIUM": (40, 69.99),
        "LOW": (0, 39.99),
    }

    def __init__(
        self,
        blast_weight: float = DEFAULT_BLAST_WEIGHT,
        typosquat_weight: float = DEFAULT_TYPOSQUAT_WEIGHT,
    ):
        if blast_weight < 0 or typosquat_weight < 0:
            raise ValueError("Risk weights cannot be negative.")

        total_weight = blast_weight + typosquat_weight

        if total_weight <= 0:
            raise ValueError("Total risk weight must be greater than zero.")

        # Normalize weights automatically.
        self.blast_weight = blast_weight / total_weight
        self.typosquat_weight = typosquat_weight / total_weight

    # ---------------------------------------------------------
    # BLAST RADIUS
    # ---------------------------------------------------------

    def calculate_blast_radius_score(
        self,
        blast_results: List[Dict[str, Any]],
    ) -> float:
        """
        Calculate Blast Radius risk score.

        Instead of averaging all packages equally, we use the
        highest-impact packages.

        Weighting:
        - Top 1 package  = 50%
        - Top 3 average  = 30%
        - Top 10 average = 20%

        This ensures that a Critical dependency remains visible
        even when the project contains many low-impact packages.
        """

        if not blast_results:
            return 0.0

        valid_values = []

        for result in blast_results:
            try:
                value = float(result.get("blast_radius", 0))
            except (TypeError, ValueError):
                continue

            value = max(0.0, min(100.0, value))
            valid_values.append(value)

        if not valid_values:
            return 0.0

        valid_values.sort(reverse=True)

        top_1 = valid_values[0]

        top_3_values = valid_values[:3]
        top_3_average = sum(top_3_values) / len(top_3_values)

        top_10_values = valid_values[:10]
        top_10_average = sum(top_10_values) / len(top_10_values)

        score = (
            (top_1 * 0.50)
            + (top_3_average * 0.30)
            + (top_10_average * 0.20)
        )

        return round(min(100.0, max(0.0, score)), 2)

    # ---------------------------------------------------------
    # TYPOSQUAT
    # ---------------------------------------------------------

    def calculate_typosquat_score(
        self,
        typosquat_data: Dict[str, Any],
    ) -> float:
        """
        Calculate typosquat risk score from detection confidence.

        Supports:
        1. Nested detector results containing a detections list.
        2. Legacy findings containing confidence directly.

        Weighting:
            Strongest confidence = 70%
            Average confidence   = 30%
        """

        if not typosquat_data:
            return 0.0

        findings = typosquat_data.get("findings", [])

        if not findings:
            return 0.0

        confidence_values = []

        for finding in findings:

            if not isinstance(finding, dict):
                continue

            detections = finding.get("detections", [])

            # Current TyposquatDetector response format.
            if isinstance(detections, list) and detections:

                candidates = detections

            # Backward compatibility with direct findings.
            else:

                candidates = [finding]

            for detection in candidates:

                if not isinstance(detection, dict):
                    continue

                try:
                    confidence = float(
                        detection["confidence"]
                    )

                except (KeyError, TypeError, ValueError):
                    continue

                # Ignore NaN and infinity.
                if not (
                    float("-inf")
                    < confidence
                    < float("inf")
                ):
                    continue

                confidence = max(
                    0.0,
                    min(1.0, confidence)
                )

                confidence_values.append(confidence)

        if not confidence_values:
            return 0.0

        strongest = max(confidence_values)

        average = (
            sum(confidence_values)
            / len(confidence_values)
        )

        score = (
            strongest * 100 * 0.70
            + average * 100 * 0.30
        )

        return round(
            max(0.0, min(100.0, score)),
            2
        )

    # ---------------------------------------------------------
    # OVERALL SCORE
    # ---------------------------------------------------------

    def calculate_overall_score(
        self,
        blast_score: float,
        typosquat_score: float,
    ) -> float:
        """
        Combine Blast Radius and Typosquat scores.
        """

        blast_score = max(0.0, min(100.0, float(blast_score)))
        typosquat_score = max(0.0, min(100.0, float(typosquat_score)))

        overall_score = (
            (blast_score * self.blast_weight)
            + (typosquat_score * self.typosquat_weight)
        )

        return round(min(100.0, max(0.0, overall_score)), 2)

    # ---------------------------------------------------------
    # RISK LEVEL
    # ---------------------------------------------------------

    def get_risk_level(self, score: float) -> str:
        """
        Convert numeric score into SupplyGuard risk level.
        """

        score = max(0.0, min(100.0, float(score)))

        if score >= 90:
            return "CRITICAL"

        if score >= 70:
            return "HIGH"

        if score >= 40:
            return "MEDIUM"

        return "LOW"

    # ---------------------------------------------------------
    # RISK SUMMARY
    # ---------------------------------------------------------

    def build_risk_summary(
        self,
        blast_score: float,
        typosquat_score: float,
        overall_score: float,
    ) -> Dict[str, Any]:
        """
        Build structured risk summary for backend/frontend.
        """

        return {
            "overall_score": overall_score,
            "risk_level": self.get_risk_level(overall_score),
            "components": {
                "blast_radius": {
                    "score": blast_score,
                    "weight": self.blast_weight,
                },
                "typosquat": {
                    "score": typosquat_score,
                    "weight": self.typosquat_weight,
                },
            },
        }

    # =========================================================
    # SCORING MODEL V2 - EXPERIMENTAL
    # =========================================================

    def compare_scoring_models(
        self,
        blast_results,
        impact_results,
        typosquat_data,
    ):
        """
        Compare the existing scoring model against
        an experimental model that includes reverse impact.

        V1:
            60% Dependency Reach
            40% Typosquat

        V2:
            Structural Exposure:
                50% Dependency Reach
                50% Reverse Impact

            Overall:
                60% Structural Exposure
                40% Typosquat

        V2 remains experimental until evaluated.
        """

        if not blast_results:
            raise ValueError(
                "Dependency reach results are required."
            )

        if not impact_results:
            raise ValueError(
                "Reverse impact results are required."
            )

        # -----------------------------------------------------
        # 1. EXISTING DEPENDENCY REACH SCORE
        # -----------------------------------------------------

        reach_score = self.calculate_blast_radius_score(
            blast_results
        )

        # -----------------------------------------------------
        # 2. PREPARE REVERSE IMPACT RESULTS
        # -----------------------------------------------------

        normalized_impact_results = []

        for result in impact_results:

            if "impact_radius" not in result:
                raise ValueError(
                    "Missing impact_radius in reverse impact results."
                )

            normalized_impact_results.append({
                "blast_radius": result["impact_radius"]
            })

        # Reuse the same Top 1 / Top 3 / Top 10
        # scoring method for comparable graph metrics.

        impact_score = self.calculate_blast_radius_score(
            normalized_impact_results
        )

        # -----------------------------------------------------
        # 3. STRUCTURAL EXPOSURE
        # -----------------------------------------------------

        structural_score = round(
            (reach_score * 0.50)
            + (impact_score * 0.50),
            2
        )

        # -----------------------------------------------------
        # 4. TYPOSQUAT SCORE
        # -----------------------------------------------------

        typosquat_score = self.calculate_typosquat_score(
            typosquat_data
        )

        # -----------------------------------------------------
        # 5. EXPERIMENTAL OVERALL SCORE
        # -----------------------------------------------------

        experimental_score = self.calculate_overall_score(
            structural_score,
            typosquat_score
        )

        # -----------------------------------------------------
        # 6. ORIGINAL SCORING MODEL
        # -----------------------------------------------------

        baseline = self.analyze(
            top_dependencies=blast_results,
            typosquat_data=typosquat_data,
        )

        # -----------------------------------------------------
        # 7. RETURN COMPARISON
        # -----------------------------------------------------

        return {

            "model_version": "2.0-experimental",

            "baseline": baseline,

            "experimental": {

                "overall_score": experimental_score,

                "risk_level": self.get_risk_level(
                    experimental_score
                ),

                "structural_exposure_score": structural_score,

                "dependency_reach_score": reach_score,

                "reverse_impact_score": impact_score,

                "typosquat_score": typosquat_score,

                "weights": {

                    "structural_exposure": self.blast_weight,

                    "typosquat": self.typosquat_weight,

                    "dependency_reach_within_structural": 0.50,

                    "reverse_impact_within_structural": 0.50,

                },

            },

            "score_difference": round(
                experimental_score
                - baseline["overall_score"],
                2
            ),

            "methodology_note": (
                "Experimental structural exposure scoring. "
                "This score does not establish whether "
                "a dependency contains a vulnerability."
            ),

        }

    # ---------------------------------------------------------
    # MAIN ANALYSIS
    # ---------------------------------------------------------

    def analyze(
        self,
        top_dependencies: List[Dict[str, Any]],
        typosquat_data: Dict[str, Any],
    ) -> Dict[str, Any]:
        """
        Complete SupplyGuard risk analysis.
        """

        blast_score = self.calculate_blast_radius_score(
            top_dependencies
        )

        typosquat_score = self.calculate_typosquat_score(
            typosquat_data
        )

        overall_score = self.calculate_overall_score(
            blast_score,
            typosquat_score,
        )

        summary = self.build_risk_summary(
            blast_score,
            typosquat_score,
            overall_score,
        )

        return summary


# -------------------------------------------------------------
# MANUAL TEST
# -------------------------------------------------------------

if __name__ == "__main__":

    print("=" * 70)
    print("SupplyGuard - Risk Aggregation Engine")
    print("=" * 70)

    sample_blast_results = [
        {
            "package": "express",
            "blast_radius": 78.05,
            "risk_band": "Critical",
        },
        {
            "package": "body-parser",
            "blast_radius": 47.56,
            "risk_band": "High",
        },
        {
            "package": "axios",
            "blast_radius": 31.71,
            "risk_band": "High",
        },
        {
            "package": "form-data",
            "blast_radius": 23.17,
            "risk_band": "Medium",
        },
        {
            "package": "serve-static",
            "blast_radius": 23.17,
            "risk_band": "Medium",
        },
    ]

    sample_typosquat_data = {
        "findings": [
            {
                "package": "numppy",
                "confidence": 0.83,
            }
        ]
    }

    aggregator = RiskAggregator()

    result = aggregator.analyze(
        top_dependencies=sample_blast_results,
        typosquat_data=sample_typosquat_data,
    )

    print("\nRisk Analysis Result")
    print("-" * 70)
    print(f"Blast Radius Score : {result['components']['blast_radius']['score']}")
    print(f"Typosquat Score    : {result['components']['typosquat']['score']}")
    print(f"Overall Risk Score : {result['overall_score']}")
    print(f"Risk Level         : {result['risk_level']}")

    print("\nFull Result:")
    print(result)