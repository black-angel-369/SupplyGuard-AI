import { useMemo, useState } from "react";
import { useOutletContext } from "react-router-dom";
import "./pages.css";
import CoverageBanner from "../components/CoverageBanner";
import DataTable from "../components/DataTable";
import DisclaimerNote from "../components/DisclaimerNote";
import EcosystemBadge from "../components/EcosystemBadge";
import FilterBar from "../components/FilterBar";
import { matchesEcosystem, matchesText, useUrlFilters } from "../hooks/useUrlFilters";
import { evidenceArtifacts } from "../utils/results";
import FindingCard from "../components/FindingCard";
import { SeverityBadge } from "../components/RiskBadge";
import { EmptyState, EngineUnavailable } from "../components/States";
import { categoryLabel, PYTHON_CATEGORY_GROUPS, pythonVector } from "../utils/categories";
import { formatUnit, humanize, SEVERITIES, SEVERITY_LABELS } from "../utils/format";

const PAGE_SIZE = 40;

function introducedTotal(summary) {
    return Object.values(summary || {}).reduce((sum, entry) => sum + (entry.introduced || 0), 0);
}

function DiffPanel({ pkg }) {
    if (!pkg) {
        return (
            <EmptyState title="Select a package">
                Choose a row in the table to see its version diff (files, scripts and dependencies).
            </EmptyState>
        );
    }

    const diff = pkg.diff_summary || {};
    const files = diff.files || {};
    const manifest = diff.manifest || {};
    const list = (items) => (items?.length ? items.slice(0, 15).map((item) => (typeof item === "string" ? item : `${item.from} → ${item.to}`)) : []);

    return (
        <article className="sg-card sg-section" data-testid="diff-panel">
            <div style={{ display: "flex", gap: 8, alignItems: "center", flexWrap: "wrap" }}>
                <EcosystemBadge ecosystem={pkg.ecosystem} />
                <h3 className="sg-mono" style={{ margin: 0 }}>{pkg.name}@{pkg.version}</h3>
            </div>
            <p className="sg-muted">
                Baseline {pkg.baseline_version || "none"} ({humanize(pkg.baseline_reason || "no baseline")}) · status{" "}
                {humanize(pkg.status)} · diff {humanize(diff.status || "not compared")}
            </p>
            {files.counts && (
                <div className="sg-grid cols-4">
                    {["added", "removed", "modified", "renamed"].map((key) => (
                        <div className="sg-stat" key={key}><strong>{files.counts[key]}</strong><span>Files {key}</span></div>
                    ))}
                </div>
            )}
            {[["Added files", list(files.added)], ["Removed files", list(files.removed)], ["Modified files", list(files.modified)],
                ["Renamed files", list(files.renamed)], ["New binaries", list(files.new_binaries)],
                ["New high-entropy files", list(files.new_high_entropy_files)], ["Scripts added", list(manifest.scripts_added)],
                ["Scripts changed", list(manifest.scripts_changed)], ["New dependencies", Object.keys(manifest.dependencies_added || {})],
                ["Removed dependencies", list(manifest.dependencies_removed)], ["Entry points to new files", list(manifest.entry_points_new_files)]]
                .filter(([, items]) => items.length)
                .map(([title, items]) => (
                    <div key={title}>
                        <h4 style={{ margin: "4px 0" }}>{title}</h4>
                        <ul className="sg-mono" style={{ paddingLeft: 18, fontSize: 12 }}>
                            {items.map((item) => <li key={item}>{item}</li>)}
                        </ul>
                    </div>
                ))}
            {(pkg.limitations || []).length > 0 && (
                <ul className="sg-muted" style={{ paddingLeft: 18, fontSize: 13 }}>
                    {pkg.limitations.map((item) => <li key={item}>{item}</li>)}
                </ul>
            )}
        </article>
    );
}

/*
 * #/scans/:scanId/behavioral: analyzed packages (installed vs
 * baseline), their version diff, Python-specific vectors and the
 * behavioral findings (introduced only by default) with evidence.
 */
export default function BehavioralPage() {
    const { model } = useOutletContext();
    const [filters, setFilter, resetFilters] = useUrlFilters({ introduced: "1" });
    const [selectedKey, setSelectedKey] = useState(null);
    const [shown, setShown] = useState(PAGE_SIZE);

    const findings = useMemo(
        () => model.findings.filter((finding) => finding.engine === "behavioral"),
        [model.findings]
    );

    const categories = useMemo(() => [...new Set(findings.map((item) => item.category))].sort(), [findings]);

    const filtered = useMemo(
        () =>
            findings
                .filter((finding) => matchesEcosystem(filters.eco, finding.ecosystem))
                .filter((finding) => !filters.severity || finding.severity === filters.severity)
                .filter((finding) => !filters.category || finding.category === filters.category)
                .filter((finding) => filters.introduced !== "1" || finding.introduced === true)
                .filter((finding) =>
                    matchesText(filters.q, finding.package, finding.title, ...(finding.evidence || []).map((item) => item.file))
                )
                .sort((a, b) => SEVERITIES.indexOf(a.severity) - SEVERITIES.indexOf(b.severity) || b.signal_strength - a.signal_strength),
        [findings, filters]
    );

    const packages = useMemo(
        () =>
            model.behavioral.packages
                .filter((pkg) => matchesEcosystem(filters.eco, pkg.ecosystem))
                .filter((pkg) => matchesText(filters.q, pkg.name)),
        [model.behavioral.packages, filters.eco, filters.q]
    );

    if (!model.behavioral.coverage) {
        return <EngineUnavailable engine="behavioral" status={model.behavioral.status} detail={model.behavioral.detail} />;
    }

    const coverage = model.behavioral.coverage;
    const selected = model.behavioral.packages.find((pkg) => pkg.key === selectedKey) || null;
    const pypiFindings = findings.filter((finding) => finding.ecosystem === "pypi");

    const columns = [
        {
            key: "name",
            header: "Package",
            render: (row) => (
                <span style={{ display: "inline-flex", gap: 6, flexWrap: "wrap", alignItems: "center" }}>
                    <EcosystemBadge ecosystem={row.ecosystem} />
                    <span className="sg-mono">{row.name}</span>
                </span>
            ),
        },
        { key: "version", header: "Installed", render: (row) => <span className="sg-mono">{row.version}</span> },
        {
            key: "baseline_version",
            header: "Baseline",
            render: (row) => (
                <span>
                    <span className="sg-mono">{row.baseline_version || "none"}</span>
                    <br />
                    <small className="sg-muted">{humanize(row.baseline_reason || "")}</small>
                </span>
            ),
        },
        { key: "status", header: "Status", render: (row) => humanize(row.status) },
        {
            key: "introduced",
            header: "Introduced by category",
            render: (row) => {
                const entries = Object.entries(row.capability_summary || {}).filter(([, value]) => value.introduced > 0);

                return entries.length ? (
                    <span style={{ display: "inline-flex", gap: 4, flexWrap: "wrap" }}>
                        {entries.map(([category, value]) => (
                            <span className="sg-chip" key={category}>{categoryLabel(category)}: {value.introduced}</span>
                        ))}
                    </span>
                ) : (
                    <span className="sg-muted">none</span>
                );
            },
            sortValue: (row) => introducedTotal(row.capability_summary),
        },
        { key: "package_signal", header: "Signal", align: "right", render: (row) => formatUnit(row.package_signal) },
        { key: "confidence", header: "Confidence", align: "right", render: (row) => formatUnit(row.confidence) },
    ];

    return (
        <>
            <div className="sg-page-header">
                <div>
                    <h2>Behavioral Code Analysis</h2>
                    <p>
                        Static analysis of the installed version compared with its baseline. Nothing is executed.{" "}
                        {coverage.analyzed + coverage.baseline_unavailable} of {coverage.targets} deep-scan targets analyzed
                        ({coverage.source_unavailable} without sources, {coverage.timed_out} timed out, {coverage.errors} errors).
                    </p>
                </div>
            </div>
            <CoverageBanner model={model} />
            <DisclaimerNote compact />

            <FilterBar
                fields={["eco", "severity", "category", "introduced", "q"]}
                options={{
                    severity: SEVERITIES.map((key) => [key, SEVERITY_LABELS[key]]),
                    category: categories.map((key) => [key, categoryLabel(key)]),
                }}
                values={filters}
                onChange={setFilter}
                onReset={resetFilters}
                ecosystems={model.ecosystems}
                resultCount={filtered.length}
            />

            <section className="sg-split">
                <div className="sg-section">
                    <h3 style={{ margin: 0 }}>Analyzed packages</h3>
                    <DataTable
                        columns={columns}
                        rows={packages}
                        getRowKey={(row) => row.key}
                        initialSort={{ key: "package_signal", dir: "desc" }}
                        onRowClick={(row) => setSelectedKey(row.key)}
                        caption="Behavioral analysis per package"
                        testId="behavioral-packages"
                        pageSize={15}
                    />
                </div>
                <DiffPanel pkg={selected} />
            </section>

            {pypiFindings.length > 0 && (
                <section className="sg-card sg-section" data-testid="python-vectors">
                    <h3 style={{ margin: 0 }}>Python-specific vectors</h3>
                    <div className="sg-grid cols-3">
                        {PYTHON_CATEGORY_GROUPS.map((group) => {
                            const items = pypiFindings.filter((finding) => group.categories.includes(finding.category));

                            return (
                                <div className="sg-stat" key={group.key}>
                                    <strong>{items.filter((item) => item.introduced === true).length} introduced</strong>
                                    <span>{group.label} ({items.length} total)</span>
                                </div>
                            );
                        })}
                    </div>
                </section>
            )}

            <section className="sg-section">
                <h3 style={{ margin: 0 }}>
                    Findings ({filtered.length}
                    {filters.introduced === "1" ? ", introduced in this version" : ""})
                </h3>
                {filtered.length === 0 ? (
                    <EmptyState title="No findings match the filters">
                        {filters.introduced === "1"
                            ? "Nothing new was introduced in the analyzed versions. Clear \"Introduced only\" to see pre-existing behavior."
                            : "Try clearing the filters."}
                    </EmptyState>
                ) : (
                    <ul className="sg-list-plain">
                        {filtered.slice(0, shown).map((finding) => {
                            const vector = pythonVector(finding);
                            const artifacts = (finding.evidence || []).flatMap(evidenceArtifacts);

                            return (
                                <li key={finding.id}>
                                    <FindingCard
                                        finding={finding}
                                        extra={
                                            finding.ecosystem === "pypi" ? (
                                                <p className="sg-muted" style={{ fontSize: 12 }}>
                                                    {vector ? <strong>{vector}. </strong> : null}
                                                    Artifact:{" "}
                                                    {artifacts.length
                                                        ? artifacts.map((item) => `${item.kind} ${item.name}`).join(" · ")
                                                        : "not recorded for this finding (the wheel is analyzed when one exists)"}
                                                </p>
                                            ) : null
                                        }
                                    />
                                </li>
                            );
                        })}
                    </ul>
                )}
                {filtered.length > shown && (
                    <button type="button" className="sg-button" onClick={() => setShown((value) => value + PAGE_SIZE)}>
                        Show more findings ({filtered.length - shown} left)
                    </button>
                )}
            </section>
            <p className="sg-muted" style={{ fontSize: 12 }}>
                Severity legend: {SEVERITIES.map((key) => <SeverityBadge key={key} severity={key} />)}
            </p>
        </>
    );
}
