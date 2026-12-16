import { useState } from "react";
import "./FindingCard.css";
import { humanize } from "../utils/format";
import { evidenceArtifacts } from "../utils/results";

const COLLAPSE_LINES = 8;

const COLLAPSE_CHARS = 400;

function Snippet({ text }) {
    const lines = text.split("\n");
    const long = lines.length > COLLAPSE_LINES || text.length > COLLAPSE_CHARS;
    const [expanded, setExpanded] = useState(!long);
    const shown = expanded ? text : `${lines.slice(0, COLLAPSE_LINES).join("\n").slice(0, COLLAPSE_CHARS)}…`;

    return (
        <div className="sg-evidence-snippet">
            {/* Rendered as text: React escapes it, nothing is interpreted. */}
            <pre className="sg-pre"><code>{shown}</code></pre>
            {long && (
                <button
                    type="button"
                    className="sg-link"
                    aria-expanded={expanded}
                    onClick={() => setExpanded((previous) => !previous)}
                >
                    {expanded ? "Show less" : "Show full snippet"}
                </button>
            )}
        </div>
    );
}

/*
 * file:line list of a finding's evidence with code snippets. Every
 * package-controlled string is rendered as React text.
 */
export default function EvidenceViewer({ evidence = [], limit = 10 }) {
    const [showAll, setShowAll] = useState(false);

    if (!evidence.length) {
        return <p className="sg-muted">No evidence items were recorded for this finding.</p>;
    }

    const items = showAll ? evidence : evidence.slice(0, limit);

    return (
        <div className="sg-evidence" data-testid="evidence-viewer">
            <ol>
                {items.map((item, index) => {
                    const location = item.file
                        ? `${item.file}${item.line != null ? `:${item.line}` : ""}${item.column != null ? `:${item.column}` : ""}`
                        : null;
                    const artifacts = evidenceArtifacts(item);

                    return (
                        <li key={`${location}-${index}`}>
                            <div className="sg-evidence-head">
                                <span className="sg-chip">{humanize(item.kind)}</span>
                                {location && <code className="sg-evidence-location">{location}</code>}
                                {item.data?.rule_id && <span className="sg-muted sg-mono">{item.data.rule_id}</span>}
                            </div>
                            <p>{item.description}</p>
                            {artifacts.length > 0 && (
                                <p className="sg-muted">
                                    Artifact: {artifacts.map((artifact) => `${artifact.kind} ${artifact.name}`).join(" · ")}
                                </p>
                            )}
                            {typeof item.snippet === "string" && item.snippet !== "" && <Snippet text={item.snippet} />}
                        </li>
                    );
                })}
            </ol>
            {evidence.length > limit && (
                <button type="button" className="sg-link" onClick={() => setShowAll((previous) => !previous)}>
                    {showAll ? "Show fewer" : `Show all ${evidence.length} evidence items`}
                </button>
            )}
        </div>
    );
}
