import { useState } from "react";
import "./FindingCard.css";
import EcosystemBadge from "./EcosystemBadge";
import EvidenceViewer from "./EvidenceViewer";
import { IntroducedBadge, SeverityBadge } from "./RiskBadge";
import { ENGINE_LABELS, formatUnit, humanize } from "../utils/format";
import { categoryLabel } from "../utils/categories";

/*
 * One Finding.to_dict(): title, engine, category, severity, signal,
 * confidence, introduced / pre-existing status (behavioral), evidence
 * and recommendations. All values are rendered as text.
 */
export default function FindingCard({ finding, defaultOpen = false, extra = null }) {
    const [open, setOpen] = useState(defaultOpen);

    if (!finding) {
        return null;
    }

    return (
        <article className="sg-finding" data-testid="finding-card" data-finding-id={finding.id}>
            <header>
                <div className="sg-finding-badges">
                    <SeverityBadge severity={finding.severity} />
                    <EcosystemBadge ecosystem={finding.ecosystem} />
                    {finding.engine === "behavioral" && <IntroducedBadge introduced={finding.introduced} />}
                    <span className="sg-chip">{ENGINE_LABELS[finding.engine] || humanize(finding.engine)}</span>
                    <span className="sg-chip">{categoryLabel(finding.category)}</span>
                </div>
                <h4>{finding.title}</h4>
                <p className="sg-muted sg-finding-meta">
                    <span className="sg-mono">{finding.package}@{finding.version}</span>
                    {" · "}signal {formatUnit(finding.signal_strength)} · confidence {formatUnit(finding.confidence)}
                    {finding.baseline_version ? ` · baseline ${finding.baseline_version}` : ""}
                </p>
            </header>
            {extra}
            <p>{finding.description}</p>
            <button
                type="button"
                className="sg-link"
                aria-expanded={open}
                onClick={() => setOpen((previous) => !previous)}
            >
                {open ? "Hide evidence" : `Show evidence (${(finding.evidence || []).length})`}
            </button>
            {open && (
                <div className="sg-finding-body">
                    <EvidenceViewer evidence={finding.evidence || []} />
                    {(finding.recommendations || []).length > 0 && (
                        <>
                            <h5>Recommendations</h5>
                            <ul>
                                {finding.recommendations.map((text) => <li key={text}>{text}</li>)}
                            </ul>
                        </>
                    )}
                    {(finding.limitations || []).length > 0 && (
                        <>
                            <h5>Limitations</h5>
                            <ul className="sg-muted">
                                {finding.limitations.map((text) => <li key={text}>{text}</li>)}
                            </ul>
                        </>
                    )}
                </div>
            )}
        </article>
    );
}
