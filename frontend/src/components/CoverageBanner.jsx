import "./Notes.css";
import { formatPercent } from "../utils/format";

/*
 * Prominent when behavioral coverage is below 100% or the job ended as
 * completed_partial (time budget). Lists the backend's own coverage
 * statements; renders nothing when coverage is complete.
 */
export default function CoverageBanner({ model, status }) {
    if (!model) {
        return null;
    }

    const percent = model.behavioralPercent;
    const partial = model.partial || status === "completed_partial";
    const incomplete = typeof percent === "number" && percent < 100;
    const statements = model.unified?.statements || [];

    if (!partial && !incomplete && !statements.length) {
        return null;
    }

    return (
        <div className={`sg-banner${partial ? " critical" : ""}`} role="status" data-testid="coverage-banner">
            <span className="sg-banner-icon" aria-hidden="true">⚠</span>
            <div>
                {partial && (
                    <strong>
                        Partial scan: the time budget was reached, so some analysis was skipped.
                    </strong>
                )}
                {incomplete && (
                    <strong>
                        Behavioral code analysis covered {formatPercent(percent, 1)} of packages. Packages
                        without it were scored on metadata and name signals only; no findings there is not
                        evidence of safety.
                    </strong>
                )}
                {(statements.length > 0 || model.partialReasons.length > 0) && (
                    <ul>
                        {[...model.partialReasons, ...statements].map((text) => (
                            <li key={text}>{text}</li>
                        ))}
                    </ul>
                )}
            </div>
        </div>
    );
}
