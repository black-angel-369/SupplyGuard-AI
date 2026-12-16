import "./Notes.css";
import { removedVersions } from "../utils/registryState";

const SHOWN = 5;

function shortList(items) {
    const head = items.slice(0, SHOWN).join(", ");

    return items.length > SHOWN ? `${head} and ${items.length - SHOWN} more` : head;
}

/*
 * Shown above the score whenever the score cannot speak for every
 * package: versions the registry removed (often malicious releases;
 * reported, not scored) and packages no engine could analyze. The
 * project gauge only covers analyzed packages, so without this a LOW
 * project could hide them.
 */
export default function ReviewRequiredBanner({ model }) {
    if (!model) {
        return null;
    }

    const removed = removedVersions(model.findings);
    const notAnalyzed = (model.packages || []).filter((item) => item.status === "not_analyzed");

    if (!removed.length && !notAnalyzed.length) {
        return null;
    }

    return (
        <div className="sg-banner critical" role="alert" data-testid="review-required-banner">
            <span className="sg-banner-icon" aria-hidden="true">⚠</span>
            <div>
                <strong>Review required: the score does not cover every package.</strong>
                <ul>
                    {removed.length > 0 && (
                        <li data-testid="removed-versions">
                            {removed.length} package version(s) are no longer served by the registry:{" "}
                            <span className="sg-mono">{shortList(removed)}</span>. Registries often remove malicious
                            releases; check these first. This is reported, not scored.
                        </li>
                    )}
                    {notAnalyzed.length > 0 && (
                        <li data-testid="not-analyzed-packages">
                            {notAnalyzed.length} package(s) could not be analyzed:{" "}
                            <span className="sg-mono">
                                {shortList(notAnalyzed.map((item) => `${item.package}@${item.version}`))}
                            </span>
                            . They are shown as &quot;not analyzed&quot;, which is not the same as low risk.
                        </li>
                    )}
                </ul>
            </div>
        </div>
    );
}
