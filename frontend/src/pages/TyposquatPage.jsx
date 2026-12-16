import { useMemo } from "react";
import { useOutletContext } from "react-router-dom";
import "../ScanResults.css";
import "./pages.css";
import "../components/ScoreGauge.css";
import CoverageBanner from "../components/CoverageBanner";
import DisclaimerNote from "../components/DisclaimerNote";
import EcosystemBadge from "../components/EcosystemBadge";
import FilterBar from "../components/FilterBar";
import { matchesEcosystem, matchesText, useUrlFilters } from "../hooks/useUrlFilters";
import { EmptyState, EngineUnavailable } from "../components/States";
import TyposquatSection from "../scan-results/overview/TyposquatSection";
import { alignNames } from "../utils/nameDiff";
import { formatUnit, humanize, normalizePypiName } from "../utils/format";

function Segments({ parts }) {
    return parts.map((part, index) =>
        part.changed ? <mark key={index}>{part.text}</mark> : <span key={index}>{part.text}</span>
    );
}

/*
 * Candidate vs target with the differing characters highlighted
 * (React spans, never HTML), plus the backend's edit operations.
 */
function NameDiff({ candidate, target, operations = [] }) {
    const aligned = alignNames(candidate, target);

    return (
        <div data-testid="name-diff">
            <dl className="sg-name-diff">
                <dt>Candidate</dt>
                <dd data-testid="name-diff-candidate"><Segments parts={aligned.candidate} /></dd>
                <dt>Target</dt>
                <dd data-testid="name-diff-target"><Segments parts={aligned.target} /></dd>
            </dl>
            {operations.length > 0 && (
                <p className="sg-muted" style={{ fontSize: 12, margin: "4px 0 0" }}>
                    Edit operations:{" "}
                    {operations
                        .map((op) => `${op.op} ${op.from ? `'${op.from}'` : ""}${op.to ? ` → '${op.to}'` : ""} at ${op.position}`)
                        .join("; ")}
                </p>
            )}
        </div>
    );
}

function Similarity({ label, value }) {
    const number = typeof value === "number" ? Math.max(0, Math.min(1, value)) : null;

    return (
        <div className="sg-meter">
            <span className="sg-muted" style={{ fontSize: 12 }}>{label}</span>
            <span className="sg-meter-row">
                <span className="sg-meter-track" aria-hidden="true">
                    <span className="sg-meter-fill" style={{ width: `${(number ?? 0) * 100}%` }} />
                </span>
                {formatUnit(number)}
            </span>
        </div>
    );
}

function Detection({ detection, ecosystem }) {
    const context = detection.context || {};

    return (
        <div className="sg-section" style={{ paddingTop: 8, borderTop: "1px solid var(--sg-border)" }}>
            <p style={{ margin: 0 }}>
                Resembles <strong className="sg-mono">{detection.similar_to}</strong>
                {detection.target_rank ? ` (popularity rank ${detection.target_rank})` : ""} · confidence{" "}
                <strong>{formatUnit(detection.confidence)}</strong>
                {detection.pathway ? ` · pathway ${humanize(detection.pathway)}` : ""}
            </p>
            <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
                {(detection.attack_types || []).map((type) => (
                    <span className="sg-chip" key={type} data-testid="attack-type">{humanize(type)}</span>
                ))}
            </div>
            <NameDiff candidate={detection.package} target={detection.similar_to} operations={detection.edit_operations || []} />
            <div className="sg-grid cols-3">
                <Similarity label="AI (sentence-transformer) similarity" value={detection.similarity} />
                <Similarity label="Lexical similarity" value={detection.lexical_similarity} />
                <div className="sg-stat"><strong>{detection.edit_distance ?? "—"}</strong><span>Edit distance{detection.transposition ? " (transposition)" : ""}</span></div>
            </div>
            {context.status && (
                <p className="sg-muted" style={{ fontSize: 13, margin: 0 }} data-testid="popularity-context">
                    Popularity context ({humanize(context.status)}):{" "}
                    {context.candidate_weekly_downloads != null ? `${context.candidate_weekly_downloads.toLocaleString()} weekly downloads vs ` : ""}
                    {context.target_weekly_downloads != null ? `${context.target_weekly_downloads.toLocaleString()} for the target` : "target downloads unknown"}
                    {context.candidate_age_days != null ? ` · package age ${Math.round(context.candidate_age_days)} days` : ""}
                    {context.decision ? ` · decision: ${humanize(context.decision)}` : ""}
                    {(context.reasons || []).length ? ` — ${context.reasons.join(" ")}` : ""}
                </p>
            )}
            {(detection.evidence || []).length > 0 && (
                <ul className="sg-muted" style={{ paddingLeft: 18, fontSize: 13 }}>
                    {detection.evidence.map((item) => <li key={item}>{item}</li>)}
                </ul>
            )}
            {ecosystem === "pypi" && (
                <p className="sg-muted" style={{ fontSize: 12, margin: 0 }}>
                    PyPI names are compared after PEP 503 normalization, so delimiter variants such as
                    &quot;Foo_Bar&quot;, &quot;foo.bar&quot; and &quot;foo-bar&quot; are the same project and are never
                    reported as typosquats of each other.
                </p>
            )}
        </div>
    );
}

function ResultCard({ result }) {
    const ecosystem = result.ecosystem || "npm";
    const normalized = ecosystem === "pypi" ? normalizePypiName(result.package) : null;

    return (
        <article className="sg-card sg-section" data-testid="typosquat-detection">
            <div style={{ display: "flex", gap: 8, alignItems: "center", flexWrap: "wrap" }}>
                <EcosystemBadge ecosystem={ecosystem} />
                <h3 className="sg-mono" style={{ margin: 0 }}>{result.package}</h3>
                <span className="sg-chip">{humanize(result.status)}</span>
                {normalized && <span className="sg-muted" data-testid="pypi-normalized">normalized: <span className="sg-mono">{normalized}</span></span>}
            </div>
            {(result.detections || []).map((detection) => (
                <Detection key={`${detection.similar_to}-${detection.pathway}`} detection={detection} ecosystem={ecosystem} />
            ))}
        </article>
    );
}

// A derived-like object for the reused legacy TyposquatSection.
function sectionSummary(coverage, detections) {
    const ecosystems = Object.values(coverage?.ecosystems || {});
    const checked = ecosystems.reduce((sum, entry) => sum + (entry.packages_checked || 0), 0);
    const suspicious = ecosystems.reduce((sum, entry) => sum + (entry.suspicious || 0), 0);
    const flagged = detections.filter((item) => item.status === "suspicious");

    return {
        typosquatFindings: flagged,
        typosquatPackagesChecked: checked,
        suspiciousTyposquatPackages: suspicious,
        totalTyposquatDetections: flagged.reduce((sum, item) => sum + (item.detections || []).length, 0),
        typosquatDetectionRate: checked ? (suspicious / checked) * 100 : 0,
    };
}

/*
 * #/scans/:scanId/typosquat: suspicious names with the candidate /
 * target diff, attack types, AI vs lexical similarity and popularity
 * context; contextually dismissed detections in a separate list.
 */
export default function TyposquatPage() {
    const { model } = useOutletContext();
    const [filters, setFilter, resetFilters] = useUrlFilters({});

    const detections = useMemo(
        () =>
            model.typosquat.detections
                .filter((item) => matchesEcosystem(filters.eco, item.ecosystem || "npm"))
                .filter((item) => matchesText(filters.q, item.package, ...(item.detections || []).map((d) => d.similar_to))),
        [model.typosquat.detections, filters]
    );

    if (!model.typosquat.coverage) {
        return <EngineUnavailable engine="typosquat" status={model.typosquat.status} detail={model.typosquat.detail} />;
    }

    const suspicious = detections.filter((item) => item.status === "suspicious");
    const dismissed = detections.filter((item) => item.status !== "suspicious" || (item.dismissed_detections || []).length);

    return (
        <>
            <div className="sg-page-header">
                <div>
                    <h2>AI Typosquat Detection</h2>
                    <p>
                        Package names that closely resemble a popular package of the same ecosystem. A similar name is a
                        reason to double-check the dependency, not proof of a malicious package.
                    </p>
                </div>
            </div>
            <CoverageBanner model={model} />
            <DisclaimerNote compact />

            <div className="sg-legacy-embed">
                <TyposquatSection derived={sectionSummary(model.typosquat.coverage, model.typosquat.detections)} />
            </div>

            <FilterBar
                fields={["eco", "q"]}
                values={filters}
                onChange={setFilter}
                onReset={resetFilters}
                ecosystems={model.ecosystems}
                resultCount={suspicious.length}
            />

            {suspicious.length === 0 ? (
                <EmptyState title="No suspicious package names">
                    No checked name resembled a popular package closely enough (after the family-member and popularity
                    filters).
                </EmptyState>
            ) : (
                <ul className="sg-list-plain">
                    {suspicious.map((result) => (
                        <li key={`${result.ecosystem}-${result.package}`}><ResultCard result={result} /></li>
                    ))}
                </ul>
            )}

            <details className="sg-details" data-testid="dismissed-detections">
                <summary>Contextually dismissed detections ({dismissed.length})</summary>
                {dismissed.length === 0 ? (
                    <p className="sg-muted">No detection was dismissed by popularity or age context.</p>
                ) : (
                    <ul className="sg-list-plain">
                        {dismissed.map((result) => (
                            <li key={`dismissed-${result.ecosystem}-${result.package}`}>
                                <ResultCard result={{ ...result, detections: [...(result.dismissed_detections || []), ...(result.status !== "suspicious" ? result.detections || [] : [])] }} />
                            </li>
                        ))}
                    </ul>
                )}
            </details>
        </>
    );
}
