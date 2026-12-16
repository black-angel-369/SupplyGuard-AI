import { useEffect, useRef } from "react";
import "./PackageDrawer.css";
import ConfidenceMeter from "./ConfidenceMeter";
import DisclaimerNote from "./DisclaimerNote";
import EcosystemBadge from "./EcosystemBadge";
import EngineStatusChip from "./EngineStatusChip";
import FindingCard from "./FindingCard";
import RiskBadge from "./RiskBadge";
import { ENGINE_LABELS, formatDay, formatScore, formatUnit, humanize } from "../utils/format";

function Section({ title, engineStatus, engine, children, testId }) {
    return (
        <section className="sg-drawer-section" data-testid={testId}>
            <header>
                <h3>{title}</h3>
                {engineStatus && <EngineStatusChip engine={engine} status={engineStatus} showLabel={false} />}
            </header>
            {children}
        </section>
    );
}

function Unavailable({ status, detail }) {
    return (
        <p className="sg-muted" data-testid="drawer-engine-unavailable">
            Not available for this package ({humanize(status || "missing")}
            {detail ? `: ${detail}` : ""}). This is a coverage gap, not a clean result.
        </p>
    );
}

function UnifiedSection({ pkg }) {
    return (
        <Section title="Unified assessment" testId="drawer-unified">
            <dl className="sg-drawer-facts">
                <div><dt>Level</dt><dd><RiskBadge level={pkg.level} /></dd></div>
                <div><dt>Priority</dt><dd>{formatScore(pkg.priority)} / 100</dd></div>
                <div><dt>Suspicion</dt><dd>{formatUnit(pkg.suspicion)}</dd></div>
                <div>
                    <dt>Confidence</dt>
                    <dd><ConfidenceMeter value={pkg.confidence} gaps={pkg.coverage_gaps} /></dd>
                </div>
            </dl>
            <p>{pkg.summary}</p>
            {pkg.escalation?.applied && (
                <p className="sg-muted">Escalation guard: capped at high — {pkg.escalation.reason}.</p>
            )}
            {pkg.corroborations?.length > 0 && (
                <ul className="sg-drawer-list">
                    {pkg.corroborations.map((item) => (
                        <li key={item.id}>
                            <strong>Corroborated ({item.id}, +{formatUnit(item.boost)}):</strong> {item.description}
                        </li>
                    ))}
                </ul>
            )}
            <table className="sg-mini-table">
                <thead>
                    <tr><th scope="col">Engine</th><th scope="col">Status</th><th scope="col">Signal</th><th scope="col">Confidence</th><th scope="col">Contribution</th></tr>
                </thead>
                <tbody>
                    {Object.entries(pkg.engine_signals || {}).map(([engine, entry]) => (
                        <tr key={engine}>
                            <td>{ENGINE_LABELS[engine] || engine}</td>
                            <td><EngineStatusChip engine={engine} status={entry.status} detail={entry.detail} showLabel={false} /></td>
                            <td>{formatUnit(entry.signal)}</td>
                            <td>{formatUnit(entry.confidence)}</td>
                            <td>{formatUnit(entry.contribution)}</td>
                        </tr>
                    ))}
                </tbody>
            </table>
            {pkg.uncertainty_notes?.length > 0 && (
                <ul className="sg-drawer-list sg-muted">
                    {pkg.uncertainty_notes.map((note) => <li key={note}>{note}</li>)}
                </ul>
            )}
        </Section>
    );
}

function BehavioralSection({ pkg, view }) {
    const signal = pkg.engine_signals?.behavioral;
    const diff = view?.diff_summary;
    // source_unavailable / timeout / error records exist but hold no diff.
    const analyzed = view && ["analyzed", "baseline_unavailable"].includes(view.status);

    return (
        <Section title="Behavioral diff" engine="behavioral" engineStatus={view?.status || signal?.status} testId="drawer-behavioral">
            {!analyzed ? (
                <Unavailable status={view?.status || signal?.status} detail={view?.limitations?.[0] || signal?.detail} />
            ) : (
                <>
                    <p>
                        Installed <code className="sg-mono">{view.version}</code> vs baseline{" "}
                        <code className="sg-mono">{view.baseline_version || "none"}</code>
                        {view.baseline_reason ? ` (${humanize(view.baseline_reason)})` : ""}.
                    </p>
                    {diff?.files?.counts && (
                        <p className="sg-muted">
                            Files: +{diff.files.counts.added} added, −{diff.files.counts.removed} removed,{" "}
                            {diff.files.counts.modified} modified, {diff.files.counts.renamed} renamed.
                            {diff.manifest?.scripts_added?.length ? ` Scripts added: ${diff.manifest.scripts_added.join(", ")}.` : ""}
                            {diff.manifest?.scripts_changed?.length ? ` Scripts changed: ${diff.manifest.scripts_changed.join(", ")}.` : ""}
                            {Object.keys(diff.manifest?.dependencies_added || {}).length
                                ? ` New dependencies: ${Object.keys(diff.manifest.dependencies_added).join(", ")}.`
                                : ""}
                        </p>
                    )}
                    {(view.limitations || []).length > 0 && (
                        <ul className="sg-drawer-list sg-muted">
                            {view.limitations.map((text) => <li key={text}>{text}</li>)}
                        </ul>
                    )}
                </>
            )}
        </Section>
    );
}

function MaintainerSection({ pkg, view }) {
    const signal = pkg.engine_signals?.maintainer;
    const observed = (view?.signals || []).filter((item) => item.status === "observed");

    return (
        <Section title="Maintainer timeline" engine="maintainer" engineStatus={view?.status || signal?.status} testId="drawer-maintainer">
            {!view || view.status !== "analyzed" ? (
                <Unavailable status={view?.status || signal?.status} detail={signal?.detail} />
            ) : (
                <>
                    <p>
                        Maintainer level <RiskBadge level={view.level === "unknown" ? "not_analyzed" : view.level} />{" "}
                        · trust score {formatScore(view.trust_score)} · confidence {formatUnit(view.confidence)}
                        {view.as_of ? ` · as of ${formatDay(view.as_of)}` : ""}
                    </p>
                    {observed.length > 0 ? (
                        <ul className="sg-drawer-list">
                            {observed.map((item) => (
                                <li key={item.id}>
                                    <strong>{item.id} {humanize(item.name)}</strong> ({formatUnit(item.strength)}): {item.explanation}
                                </li>
                            ))}
                        </ul>
                    ) : (
                        <p className="sg-muted">No maintainer signal was observed.</p>
                    )}
                    <table className="sg-mini-table">
                        <thead><tr><th scope="col">Version</th><th scope="col">Published</th><th scope="col">Publisher</th></tr></thead>
                        <tbody>
                            {(view.release_timeline || []).slice(0, 6).map((release) => (
                                <tr key={release.version}>
                                    <td className="sg-mono">{release.version}</td>
                                    <td>{formatDay(release.published_at)}</td>
                                    <td>{release.publisher || (pkg.ecosystem === "pypi" ? "not exposed by PyPI" : "—")}</td>
                                </tr>
                            ))}
                        </tbody>
                    </table>
                </>
            )}
        </Section>
    );
}

function TyposquatSection({ pkg, view, signal: typosquatSignal }) {
    const signal = pkg.engine_signals?.typosquat;
    const detections = view?.detections || [];

    return (
        <Section title="Typosquat evidence" engine="typosquat" engineStatus={signal?.status} testId="drawer-typosquat">
            {signal?.status !== "ran" ? (
                <Unavailable status={signal?.status} detail={signal?.detail} />
            ) : detections.length === 0 ? (
                <p className="sg-muted">
                    {typosquatSignal?.status === "contextually_dismissed"
                        ? "A similarity was found but dismissed by popularity / age context."
                        : "The name is not similar to a popular package."}
                </p>
            ) : (
                <ul className="sg-drawer-list">
                    {detections.map((detection) => (
                        <li key={`${detection.similar_to}-${detection.pathway}`}>
                            Similar to <strong className="sg-mono">{detection.similar_to}</strong> · confidence{" "}
                            {formatUnit(detection.confidence)}
                            {detection.attack_types?.length ? ` · ${detection.attack_types.map(humanize).join(", ")}` : ""}
                        </li>
                    ))}
                </ul>
            )}
        </Section>
    );
}

function ExposureSection({ pkg, reports }) {
    const exposure = pkg.exposure || {};

    return (
        <Section title="Exposure paths" engine="exposure" engineStatus={exposure.status === "available" ? "completed" : exposure.status} testId="drawer-exposure">
            {exposure.status !== "available" ? (
                <Unavailable status={exposure.status} detail={exposure.detail} />
            ) : (
                <>
                    <p>
                        Exposure {formatUnit(exposure.signal)} · scope {humanize(exposure.scope)}
                        {exposure.is_entry_point ? " · direct dependency (entry point)" : ""} · priority factor{" "}
                        {formatUnit(exposure.factor)}
                    </p>
                    {reports.slice(0, 1).map((report) => (
                        <div key={report.id}>
                            <p className="sg-muted">
                                Reverse impact (dependents): {report.reverse_dependents_count} package(s). Entry points:{" "}
                                {Array.isArray(report.affected_direct_dependencies)
                                    ? report.affected_direct_dependencies.join(", ") || "none"
                                    : "unknown"}
                            </p>
                            <ol className="sg-drawer-list">
                                {report.root_paths.slice(0, 3).map((path) => (
                                    <li key={path.nodes.join(">")} className="sg-mono">{path.packages.join(" → ")}</li>
                                ))}
                            </ol>
                        </div>
                    ))}
                </>
            )}
        </Section>
    );
}

/*
 * Side panel with every engine's view of one package (unified
 * assessment, behavioral diff, maintainer timeline, typosquat
 * evidence, exposure paths, actions, findings). Escape or the close
 * button closes it; focus moves into the panel when it opens.
 */
export default function PackageDrawer({ pkg, model, onClose }) {
    const closeRef = useRef(null);

    useEffect(() => {
        if (!pkg) {
            return undefined;
        }

        closeRef.current?.focus();

        const onKey = (event) => {
            if (event.key === "Escape") {
                onClose();
            }
        };

        document.addEventListener("keydown", onKey);

        return () => document.removeEventListener("keydown", onKey);
    }, [pkg, onClose]);

    if (!pkg) {
        return null;
    }

    const views = model?.viewsFor(pkg) || { findings: [], exposure: [] };

    return (
        <div className="sg-drawer-layer">
            <button type="button" className="sg-drawer-scrim" aria-label="Close package details" onClick={onClose} tabIndex={-1} />
            <aside
                className="sg-drawer"
                role="dialog"
                aria-modal="true"
                aria-labelledby="sg-drawer-title"
                data-testid="package-drawer"
            >
                <header className="sg-drawer-head">
                    <div>
                        <EcosystemBadge ecosystem={pkg.ecosystem} />
                        <h2 id="sg-drawer-title" className="sg-mono">{pkg.package}@{pkg.version}</h2>
                        <RiskBadge level={pkg.level} />
                    </div>
                    <button ref={closeRef} type="button" className="sg-button small" onClick={onClose}>
                        Close
                    </button>
                </header>
                <div className="sg-drawer-body">
                    <DisclaimerNote compact />
                    <UnifiedSection pkg={pkg} />
                    <BehavioralSection pkg={pkg} view={views.behavioral} />
                    <MaintainerSection pkg={pkg} view={views.maintainer} />
                    <TyposquatSection pkg={pkg} view={views.typosquat} signal={views.typosquatSignal} />
                    <ExposureSection pkg={pkg} reports={views.exposure} />
                    <Section title="Recommended actions" testId="drawer-actions">
                        {pkg.recommended_actions?.length ? (
                            <ol className="sg-drawer-list">
                                {pkg.recommended_actions.map((action) => (
                                    <li key={action.id}>
                                        <strong>{action.action}</strong>{" "}
                                        <span className="sg-muted">({action.effort} effort) — {action.rationale}</span>
                                    </li>
                                ))}
                            </ol>
                        ) : (
                            <p className="sg-muted">No action was generated for this package.</p>
                        )}
                    </Section>
                    <Section title={`Findings (${views.findings.length})`} testId="drawer-findings">
                        {views.findings.length ? (
                            views.findings.map((finding) => <FindingCard key={finding.id} finding={finding} />)
                        ) : (
                            <p className="sg-muted">No findings for this package.</p>
                        )}
                    </Section>
                </div>
            </aside>
        </div>
    );
}
