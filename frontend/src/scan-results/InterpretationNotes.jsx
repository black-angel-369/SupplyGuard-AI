import {
    formatPercentage,
} from "./formatters";

/*
 * Interpretation notes: how to read the scores, and what they do
 * not prove. Rendered inside their sections, unchanged.
 */

// V1/V2 weighting and the methodology caveat.
export function ScoringMethodologyNote({ derived }) {

    const {
        baselineModel,
        scoringWeights,
    } = derived;

    return (
        <p
            style={{
                margin: "14px 0 0",

                color: "#94a3b8",

                lineHeight: "1.7",

                fontSize: "11px",
            }}
        >

            V1 weighting:{" "}

            {formatPercentage(
                (
                    baselineModel.components
                        ?.blast_radius
                        ?.weight ?? 0.6
                ) * 100
            )}

            {" "}reach

            {" / "}

            {formatPercentage(
                (
                    baselineModel.components
                        ?.typosquat
                        ?.weight ?? 0.4
                ) * 100
            )}

            {" "}typosquat.


            {" "}V2 weighting:{" "}

            {formatPercentage(
                (
                    scoringWeights.structural_exposure ??
                    0.6
                ) * 100
            )}

            {" "}structural exposure

            {" / "}

            {formatPercentage(
                (
                    scoringWeights.typosquat ??
                    0.4
                ) * 100
            )}

            {" "}typosquat;


            {" "}structural exposure consists of{" "}

            {formatPercentage(
                (
                    scoringWeights
                        .dependency_reach_within_structural ??
                    0.5
                ) * 100
            )}

            {" "}reach

            {" / "}

            {formatPercentage(
                (
                    scoringWeights
                        .reverse_impact_within_structural ??
                    0.5
                ) * 100
            )}

            {" "}reverse impact.


            {" "}Both models are project-defined heuristics.
            A lower score after changing the methodology
            does not mean vulnerabilities were fixed;
            structural exposure alone is not proof of
            compromise or vulnerability.

        </p>
    );
}


// What Reverse Impact measures (structural exposure only).
export function ReverseImpactNote() {

    return (
        <p
            style={{
                color: "#94a3b8",
                fontSize: "12px",
                margin: "0 0 16px",
            }}
        >

            Reverse Impact identifies installed packages
            that directly or transitively depend on a
            selected package.

            This indicates structural exposure,
            not a confirmed vulnerability.

        </p>
    );
}
