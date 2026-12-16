import { useState } from "react";
import { Link, useOutletContext } from "react-router-dom";
import "../ScanResults.css";
import "./pages.css";
import ConfidenceMeter from "../components/ConfidenceMeter";
import CoverageBanner from "../components/CoverageBanner";
import DataTable from "../components/DataTable";
import DisclaimerNote from "../components/DisclaimerNote";
import EcosystemBadge from "../components/EcosystemBadge";
import EngineStatusChip from "../components/EngineStatusChip";
import PackageDrawer from "../components/PackageDrawer";
import ReviewRequiredBanner from "../components/ReviewRequiredBanner";
import RiskBadge from "../components/RiskBadge";
import ScoreGauge from "../components/ScoreGauge";
import { EngineUnavailable } from "../components/States";
import KeyMetricCards from "../scan-results/summary/KeyMetricCards";
import ProjectHero from "../scan-results/summary/ProjectHero";
import { useScanResultsModel } from "../scan-results/useScanResultsModel";
import { ECOSYSTEM_LABELS, formatPercent, formatScore, formatUnit, LEVELS } from "../utils/format";

function LevelDistribution({ distribution = {}, total }) {
    const sum = total ?? LEVELS.reduce((count, level) => count + (distribution[level] || 0), 0);

    return (
        <div className="sg-level-bars" data-testid="level-distribution">
            {LEVELS.map((level) => {
                const count = distribution[level] || 0;

                return (
                    <div className="sg-level-bar" key={level}>
                        <RiskBadge level={level} />
                        <span className="track" aria-hidden="true">
                            <span className={`fill ${level}`} style={{ width: sum ? `${(count / sum) * 100}%` : "0%" }} />
                        </span>
                        <strong>{count}</strong>
                    </div>
                );
            })}
        </div>
    );
}

const PRIORITY_COLUMNS = [
    {
        key: "package",
        header: "Package",
        render: (row) => (
            <span style={{ display: "inline-flex", gap: 6, alignItems: "center", flexWrap: "wrap" }}>
                <EcosystemBadge ecosystem={row.ecosystem} />
                <span className="sg-mono">{row.package}@{row.version}</span>
            </span>
        ),
        sortValue: (row) => row.package,
    },
    { key: "level", header: "Level", render: (row) => <RiskBadge level={row.level} />, sortValue: (row) => LEVELS.length - LEVELS.indexOf(row.level) },
    { key: "priority", header: "Priority", align: "right", render: (row) => formatScore(row.priority), sortValue: (row) => row.priority },
    { key: "suspicion", header: "Suspicion", align: "right", render: (row) => formatUnit(row.suspicion), sortValue: (row) => row.suspicion },
    {
        key: "confidence",
        header: "Confidence",
        render: (row) => <ConfidenceMeter value={row.confidence} gaps={row.coverage_gaps} />,
        sortValue: (row) => row.confidence,
    },
];

function EngineCard({ to, engine, status, title, children }) {
    return (
        <Link to={to} className="sg-card sg-engine-card" data-testid={`engine-card-${engine}`}>
            <span style={{ display: "flex", justifyContent: "space-between", gap: 8, flexWrap: "wrap" }}>
                <strong>{title}</strong>
                <EngineStatusChip engine={engine} status={status} showLabel={false} />
            </span>
            <p>{children}</p>
        </Link>
    );
}

/*
 * #/scans/:scanId: unified score and level distribution, coverage and
 * disclaimers, per-ecosystem sub-scores, the top-10 review priorities
 * and one summary card per engine.
 */
export default function ResultsOverviewPage() {
    const { model } = useOutletContext();
    const [selected, setSelected] = useState(null);
    const legacyDerived = useScanResultsModel(model.legacyScan);
    const base = `/scans/${model.scanId}`;
    const unified = model.unified;

    if (!unified) {
        return (
            <>
                <EngineUnavailable engine="unified" status={model.engines.unified?.status} detail={model.engines.unified?.detail} />
                <p className="sg-muted">
                    This result has no unified assessment (stored before Phase 7, or the unified configuration was invalid).{" "}
                    <Link className="sg-link" to="/legacy">Open the legacy view</Link>
                </p>
            </>
        );
    }

    const behavioral = model.behavioral.coverage;
    const maintainer = model.maintainer.coverage;
    const counts = unified.counts?.by_engine || {};

    return (
        <>
            <ReviewRequiredBanner model={model} />
            <CoverageBanner model={model} />

            {model.flatInputs.length > 0 && (
                <div className="sg-banner info" role="status" data-testid="flat-input-banner">
                    <span className="sg-banner-icon" aria-hidden="true">ⓘ</span>
                    <div>
                        <strong>
                            {model.flatInputs.map((eco) => ECOSYSTEM_LABELS[eco]).join(", ")} input has no dependency graph.
                        </strong>
                        Exposure, entry points and impact paths are unavailable for it, so its priorities use the
                        conservative exposure factor and its confidence is lower. Upload uv.lock, poetry.lock or a
                        pip-compile requirements.txt with &quot;# via&quot; annotations to get a graph.
                    </div>
                </div>
            )}

            <section className="sg-card sg-hero">
                <ScoreGauge score={unified.project_score} level={unified.level} />
                <div className="sg-section">
                    <p data-testid="unified-statement">{unified.statement}</p>
                    <div style={{ display: "flex", gap: 12, alignItems: "center", flexWrap: "wrap" }}>
                        <span className="sg-muted">Project confidence</span>
                        <ConfidenceMeter value={unified.confidence} notes={unified.statements} />
                    </div>
                    <LevelDistribution distribution={unified.distribution} />
                    <DisclaimerNote compact>{unified.interpretation?.confirmed_malicious}</DisclaimerNote>
                </div>
            </section>

            {Object.keys(unified.ecosystems || {}).length > 0 && (
                <section className="sg-section">
                    <h2>Per-ecosystem assessment</h2>
                    <div className="sg-grid cols-2">
                        {Object.entries(unified.ecosystems).map(([ecosystem, entry]) => (
                            <article key={ecosystem} className="sg-card" data-testid={`ecosystem-card-${ecosystem}`}>
                                <div style={{ display: "flex", gap: 8, alignItems: "center", flexWrap: "wrap", marginBottom: 12 }}>
                                    <EcosystemBadge ecosystem={ecosystem} />
                                    <strong>Score {formatScore(entry.project_score)}</strong>
                                    <RiskBadge level={entry.level} />
                                    <span className="sg-muted">confidence {formatUnit(entry.confidence)}</span>
                                </div>
                                <p className="sg-muted" style={{ margin: "0 0 8px" }}>
                                    {entry.coverage.packages_total} packages · behavioral coverage{" "}
                                    {formatPercent(entry.coverage.engines?.behavioral?.percent, 1)} · {entry.counts.findings} findings
                                </p>
                                <LevelDistribution distribution={entry.distribution} />
                                {entry.statements?.length > 0 && (
                                    <ul className="sg-muted" style={{ paddingLeft: 18, marginTop: 8, fontSize: 13 }}>
                                        {entry.statements.map((text) => <li key={text}>{text}</li>)}
                                    </ul>
                                )}
                            </article>
                        ))}
                    </div>
                </section>
            )}

            <section className="sg-section">
                <div className="sg-section-head">
                    <h2>Top review priorities</h2>
                    <Link className="sg-link" to={`${base}/risk`}>All packages and actions</Link>
                </div>
                <DataTable
                    columns={PRIORITY_COLUMNS}
                    rows={model.top10}
                    getRowKey={(row) => row.key}
                    onRowClick={setSelected}
                    caption="Top 10 packages by review priority"
                    emptyMessage="No package has a non-zero priority."
                    testId="top-priorities"
                    rowTestId="priority-row"
                />
            </section>

            <section className="sg-section">
                <h2>Engines</h2>
                <div className="sg-grid cols-3">
                    <EngineCard to={`${base}/behavioral`} engine="behavioral" status={model.behavioral.status} title="Behavioral code analysis">
                        {behavioral
                            ? `${behavioral.analyzed + behavioral.baseline_unavailable} of ${behavioral.targets} deep-scan targets analyzed · ${behavioral.introduced_findings} introduced findings · coverage ${formatPercent(model.behavioralPercent, 1)} of packages`
                            : "No behavioral results in this scan."}
                    </EngineCard>
                    <EngineCard to={`${base}/maintainers`} engine="maintainer" status={model.maintainer.status} title="Maintainer trust">
                        {maintainer
                            ? `${maintainer.analyzed} of ${maintainer.requested} packages analyzed · ${counts.maintainer || 0} findings · average confidence ${formatUnit(maintainer.average_confidence)}`
                            : "No maintainer results in this scan."}
                    </EngineCard>
                    <EngineCard to={`${base}/typosquat`} engine="typosquat" status={model.typosquat.status} title="AI typosquat detection">
                        {model.typosquat.coverage
                            ? `${model.typosquat.signals.filter((item) => item.status === "observed").length} suspicious names · ${model.typosquat.detections.length} detections (incl. dismissed)`
                            : "No typosquat results in this scan."}
                    </EngineCard>
                    <EngineCard to={`${base}/graph`} engine="exposure" status={model.exposure.status} title="Dependency graph and exposure">
                        {model.graph
                            ? `${model.graph.nodes.length} nodes · ${model.graph.edges.length} edges · ${model.exposure.reports.length} impact reports`
                            : "No dependency graph for this scan (investigation or flat input)."}
                    </EngineCard>
                    <EngineCard to={`${base}/risk`} engine="unified" status={model.engines.unified?.status || "completed"} title="Unified risk assessment">
                        {`${unified.coverage.analyzed} assessed · ${unified.coverage.not_analyzed} not analyzed · ${unified.counts.findings} findings`}
                    </EngineCard>
                    <EngineCard to={`${base}/risk`} engine="integrity" status={model.acquisition.status} title="Artifact integrity">
                        {`${counts.integrity || 0} integrity findings · ${model.acquisition.coverage?.sources?.installed_available ?? 0} sources verified`}
                    </EngineCard>
                </div>
            </section>

            {model.legacyScan && (
                <details className="sg-details">
                    <summary>Legacy v1 summary (npm, blast radius + typosquat score)</summary>
                    <div className="sg-legacy-embed">
                        <ProjectHero derived={legacyDerived} file={{ name: model.scan.input_name }} />
                        <KeyMetricCards derived={legacyDerived} />
                    </div>
                    <p className="sg-muted">
                        The legacy score is kept unchanged for comparison. It measures structural reach, not suspicion.
                    </p>
                </details>
            )}

            <PackageDrawer pkg={selected} model={model} onClose={() => setSelected(null)} />
        </>
    );
}
