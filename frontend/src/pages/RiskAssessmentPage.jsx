import { useMemo, useState } from "react";
import { useOutletContext } from "react-router-dom";
import "../ScanResults.css";
import "./pages.css";
import ConfidenceMeter from "../components/ConfidenceMeter";
import CoverageBanner from "../components/CoverageBanner";
import DataTable from "../components/DataTable";
import DisclaimerNote from "../components/DisclaimerNote";
import EcosystemBadge from "../components/EcosystemBadge";
import FilterBar from "../components/FilterBar";
import { matchesEcosystem, matchesText, useUrlFilters } from "../hooks/useUrlFilters";
import { contributingEngines, groupActions, SUSPICION_ENGINES } from "../utils/results";
import PackageDrawer from "../components/PackageDrawer";
import RiskBadge from "../components/RiskBadge";
import { EngineUnavailable } from "../components/States";
import ScoreComparison from "../scan-results/ScoreComparison";
import { useScanResultsModel } from "../scan-results/useScanResultsModel";
import { ENGINE_LABELS, formatScore, formatUnit, humanize, LEVEL_LABELS, LEVELS } from "../utils/format";

const SCOPES = ["production", "development_only", "optional_only", "unknown"];

function ActionPlan({ groups }) {
    if (!groups.length) {
        return <p className="sg-muted">No recommended action was generated for the packages shown.</p>;
    }

    return (
        <ol className="sg-list-plain sg-actions-plan" data-testid="action-plan">
            {groups.map((group, index) => (
                <li key={group.id}>
                    <strong>
                        {index + 1}. {humanize(group.id)}
                    </strong>{" "}
                    <span className="sg-chip">{group.effort} effort</span>{" "}
                    <span className="sg-chip">max priority {formatScore(group.priority)}</span>
                    <ul style={{ paddingLeft: 18, marginTop: 6, fontSize: 14 }}>
                        {group.items.slice(0, 8).map(({ pkg, action }) => (
                            <li key={`${pkg.key}-${action.id}`}>
                                {action.action} <span className="sg-muted">({action.finding_ids.length} finding(s))</span>
                            </li>
                        ))}
                    </ul>
                    {group.items.length > 8 && <p className="sg-muted">…and {group.items.length - 8} more package(s).</p>}
                </li>
            ))}
        </ol>
    );
}

function Methodology({ methodology, disclaimer }) {
    if (!methodology) {
        return null;
    }

    const rows = [
        ["Suspicion", methodology.suspicion],
        ["Priority", methodology.priority],
        ["Level", methodology.level],
        ["Escalation guard", methodology.escalation_guard],
        ["Confidence", methodology.confidence],
        ["Project score", methodology.project_score],
        ["Weights", methodology.weights_origin],
    ];

    return (
        <details className="sg-details" data-testid="methodology">
            <summary>
                How the score is computed ({methodology.model}, config {methodology.config_version})
            </summary>
            <dl style={{ display: "grid", gap: 8, margin: 0 }}>
                {rows.map(([label, text]) => (
                    <div key={label}>
                        <dt style={{ fontWeight: 700 }}>{label}</dt>
                        <dd style={{ margin: 0 }} className="sg-mono">{text}</dd>
                    </div>
                ))}
            </dl>
            <h4 style={{ margin: "12px 0 4px" }}>Engine weights (expert-set, not learned)</h4>
            <p className="sg-mono" style={{ margin: 0 }}>
                {Object.entries(methodology.engine_weights || {}).map(([engine, weight]) => `${engine} ${weight}`).join(" · ")}
            </p>
            <h4 style={{ margin: "12px 0 4px" }}>Corroboration rules</h4>
            <ul style={{ paddingLeft: 18 }}>
                {(methodology.corroboration_rules || []).map((rule) => (
                    <li key={rule.id}>
                        <strong>{rule.id}</strong> (+{rule.boost}, {rule.ecosystems.join(", ")}): {rule.description}
                    </li>
                ))}
            </ul>
            <p className="sg-muted">{disclaimer}</p>
        </details>
    );
}

/*
 * #/scans/:scanId/risk: every package's unified assessment with
 * filters, the grouped action plan, the methodology and the legacy
 * V1/V2 comparison.
 */
export default function RiskAssessmentPage() {
    const { model } = useOutletContext();
    const [filters, setFilter, resetFilters] = useUrlFilters({});
    const [selected, setSelected] = useState(null);
    const legacyDerived = useScanResultsModel(model.legacyScan);

    const rows = useMemo(
        () =>
            model.packages
                .filter((pkg) => matchesEcosystem(filters.eco, pkg.ecosystem))
                .filter((pkg) => !filters.level || pkg.level === filters.level)
                .filter((pkg) => !filters.engine || contributingEngines(pkg).includes(filters.engine))
                .filter((pkg) => !filters.scope || pkg.exposure?.scope === filters.scope)
                .filter((pkg) => filters.direct !== "1" || pkg.exposure?.is_entry_point === true)
                .filter((pkg) => matchesText(filters.q, pkg.package, pkg.version)),
        [model.packages, filters]
    );

    const groups = useMemo(() => groupActions(rows), [rows]);

    if (!model.unified) {
        return <EngineUnavailable engine="unified" status={model.engines.unified?.status} detail={model.engines.unified?.detail} />;
    }

    const columns = [
        {
            key: "package",
            header: "Package",
            render: (row) => (
                <span style={{ display: "inline-flex", gap: 6, flexWrap: "wrap", alignItems: "center" }}>
                    <EcosystemBadge ecosystem={row.ecosystem} />
                    <span className="sg-mono">{row.package}@{row.version}</span>
                </span>
            ),
            sortValue: (row) => row.package,
        },
        { key: "priority", header: "Priority", align: "right", render: (row) => formatScore(row.priority), sortValue: (row) => row.priority },
        { key: "suspicion", header: "Suspicion", align: "right", render: (row) => formatUnit(row.suspicion), sortValue: (row) => row.suspicion },
        {
            key: "level",
            header: "Level",
            render: (row) => (
                <span>
                    <RiskBadge level={row.level} />
                    {row.escalation?.applied && <small className="sg-muted" title={row.escalation.reason}> capped</small>}
                </span>
            ),
            sortValue: (row) => LEVELS.length - LEVELS.indexOf(row.level),
        },
        { key: "confidence", header: "Confidence", render: (row) => <ConfidenceMeter value={row.confidence} gaps={row.coverage_gaps} />, sortValue: (row) => row.confidence },
        {
            key: "engines",
            header: "Engines contributing",
            render: (row) => {
                const engines = contributingEngines(row);

                return engines.length ? engines.map((engine) => <span key={engine} className="sg-chip">{ENGINE_LABELS[engine]}</span>) : <span className="sg-muted">none</span>;
            },
            sortValue: (row) => contributingEngines(row).length,
        },
        {
            key: "corroboration",
            header: "Corroborated",
            render: (row) =>
                row.corroborations?.length ? (
                    <span className="sg-chip" title={row.corroborations.map((item) => item.description).join("\n")} data-testid="corroborated">
                        ✓ {row.corroborations.map((item) => item.id).join(", ")}
                    </span>
                ) : (
                    <span className="sg-muted">—</span>
                ),
            sortValue: (row) => row.corroborations?.length || 0,
        },
        { key: "scope", header: "Exposure scope", render: (row) => humanize(row.exposure?.scope || row.exposure?.status), sortValue: (row) => row.exposure?.scope || "" },
    ];

    return (
        <>
            <div className="sg-page-header">
                <div>
                    <h2>Unified Risk Assessment</h2>
                    <p>
                        Suspicion combines the engines that ran; priority adds exposure. Levels above high need two
                        independent engines or a confident behavioral combination (escalation guard).
                    </p>
                </div>
            </div>
            <CoverageBanner model={model} />
            <DisclaimerNote>{model.unified.disclaimer}</DisclaimerNote>

            <FilterBar
                fields={["eco", "level", "engine", "scope", "direct", "q"]}
                options={{
                    level: LEVELS.map((level) => [level, LEVEL_LABELS[level]]),
                    engine: SUSPICION_ENGINES.map((engine) => [engine, ENGINE_LABELS[engine]]),
                    scope: SCOPES,
                }}
                values={filters}
                onChange={setFilter}
                onReset={resetFilters}
                ecosystems={model.ecosystems}
                resultCount={rows.length}
            />

            <DataTable
                columns={columns}
                rows={rows}
                getRowKey={(row) => row.key}
                onRowClick={setSelected}
                caption="Unified assessment per package"
                testId="risk-table"
                rowTestId="risk-row"
            />

            <section className="sg-card sg-section">
                <h3 style={{ margin: 0 }}>Recommended actions (grouped)</h3>
                <ActionPlan groups={groups} />
            </section>

            <Methodology methodology={model.unified.methodology} disclaimer={model.unified.disclaimer} />

            {model.legacyScan ? (
                <details className="sg-details" data-testid="legacy-comparison">
                    <summary>Legacy V1 / V2 scores (unchanged, npm)</summary>
                    <p className="sg-muted">
                        V1 = 60% blast radius + 40% typosquat; V2 = the experimental comparison. They rate structural
                        reach, not suspicion, and are kept for comparison only.
                    </p>
                    <div className="sg-legacy-embed">
                        <ScoreComparison derived={legacyDerived} />
                    </div>
                </details>
            ) : (
                <p className="sg-muted">No legacy V1/V2 score for this scan (no npm lockfile with a dependency graph).</p>
            )}

            <PackageDrawer pkg={selected} model={model} onClose={() => setSelected(null)} />
        </>
    );
}
