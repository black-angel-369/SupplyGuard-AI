import { useMemo, useState } from "react";
import { Scatter } from "react-chartjs-2";
import { useOutletContext } from "react-router-dom";
import "./pages.css";
import { cssVar, SERIES_COLORS } from "../components/charts";
import CoverageBanner from "../components/CoverageBanner";
import DataTable from "../components/DataTable";
import DisclaimerNote from "../components/DisclaimerNote";
import EcosystemBadge from "../components/EcosystemBadge";
import FilterBar from "../components/FilterBar";
import { matchesEcosystem, matchesText, useUrlFilters } from "../hooks/useUrlFilters";
import { NOT_EXPOSED_TOOLTIP, SIGNAL_IDS, SIGNAL_STATES, signalState } from "../utils/results";
import RiskBadge from "../components/RiskBadge";
import { EmptyState, EngineUnavailable } from "../components/States";
import { formatDay, formatScore, formatUnit, humanize } from "../utils/format";

function SignalCell({ pkg, signal, id }) {
    const state = signalState(pkg, signal);
    const meta = SIGNAL_STATES[state];
    const tooltip =
        state === "not_exposed"
            ? NOT_EXPOSED_TOOLTIP
            : `${id} ${humanize(signal?.name || "")}: ${meta.label}${signal?.strength ? ` (strength ${formatUnit(signal.strength)})` : ""}`;

    return (
        <td>
            <span className={`sg-sig ${state}`} title={tooltip} data-state={state}>
                <span aria-hidden="true">{meta.icon}</span>
                <span className="sg-visually-hidden">{`${id}: ${meta.label}`}</span>
            </span>
        </td>
    );
}

function SignalMatrix({ packages }) {
    return (
        <div className="sg-section">
            <ul className="sg-legend" aria-label="Signal legend" data-testid="signal-legend">
                {Object.entries(SIGNAL_STATES).map(([state, meta]) => (
                    <li key={state} title={state === "not_exposed" ? NOT_EXPOSED_TOOLTIP : undefined}>
                        <span className={`sg-sig ${state}`} aria-hidden="true">{meta.icon}</span>
                        {meta.label}
                    </li>
                ))}
            </ul>
            <div className="sg-table-wrap" style={{ overflow: "auto" }}>
                <table className="sg-signal-matrix" data-testid="signal-matrix">
                    <caption className="sg-visually-hidden">Maintainer signals S1-S13 per package</caption>
                    <thead>
                        <tr>
                            <th scope="col">Package</th>
                            {SIGNAL_IDS.map((id) => <th scope="col" key={id}>{id}</th>)}
                        </tr>
                    </thead>
                    <tbody>
                        {packages.map((pkg) => {
                            const byId = Object.fromEntries((pkg.signals || []).map((signal) => [signal.id, signal]));

                            return (
                                <tr key={pkg.key}>
                                    <th scope="row">
                                        {pkg.ecosystem === "pypi" ? "🐍 " : "⬢ "}
                                        {pkg.name}@{pkg.version}
                                    </th>
                                    {SIGNAL_IDS.map((id) => <SignalCell key={id} pkg={pkg} signal={byId[id]} id={id} />)}
                                </tr>
                            );
                        })}
                    </tbody>
                </table>
            </div>
        </div>
    );
}

/*
 * Release timeline: one point per release (x = publish date), one row
 * per publisher; releases whose publisher differs from the previous
 * release are drawn as larger triangles ("publisher change").
 */
function ReleaseTimeline({ pkg }) {
    const releases = [...(pkg.release_timeline || [])]
        .filter((release) => release.published_at)
        .sort((a, b) => new Date(a.published_at) - new Date(b.published_at));

    if (!releases.length) {
        return <p className="sg-muted">No release dates were available.</p>;
    }

    const publisherOf = (release) => release.publisher || (pkg.ecosystem === "pypi" ? "not exposed by PyPI" : "unknown");
    const publishers = [...new Set(releases.map(publisherOf))];
    const changes = releases.filter((release, index) => index > 0 && publisherOf(release) !== publisherOf(releases[index - 1]));
    const point = (release) => ({ x: new Date(release.published_at).getTime(), y: publishers.indexOf(publisherOf(release)), version: release.version });
    const text = cssVar("--sg-text-muted", "#a3b1c6");
    const grid = cssVar("--sg-border", "#24324f");

    const data = {
        datasets: [
            ...publishers.map((publisher, index) => ({
                label: publisher,
                data: releases.filter((release) => publisherOf(release) === publisher).map(point),
                backgroundColor: SERIES_COLORS[index % SERIES_COLORS.length],
                pointRadius: 4,
            })),
            {
                label: "Publisher change",
                data: changes.map(point),
                backgroundColor: cssVar("--sg-sev-critical-solid", "#ff4d61"),
                pointStyle: "triangle",
                pointRadius: 8,
            },
        ],
    };

    const options = {
        responsive: true,
        maintainAspectRatio: false,
        animation: false,
        plugins: {
            legend: { labels: { color: text } },
            tooltip: {
                callbacks: {
                    label: (context) =>
                        `${context.raw.version} · ${formatDay(context.raw.x)} · ${publishers[context.raw.y]}`,
                },
            },
        },
        scales: {
            x: {
                type: "linear",
                ticks: { color: text, callback: (value) => formatDay(value), maxTicksLimit: 6 },
                grid: { color: grid },
            },
            y: {
                type: "linear",
                min: -0.5,
                max: publishers.length - 0.5,
                ticks: { color: text, stepSize: 1, callback: (value) => publishers[value] ?? "" },
                grid: { color: grid },
            },
        },
    };

    return (
        <figure style={{ margin: 0 }} data-testid="release-timeline">
            <div style={{ height: Math.max(180, 60 + publishers.length * 34) }}>
                <Scatter data={data} options={options} />
            </div>
            <figcaption className="sg-muted" style={{ fontSize: 12 }}>
                {releases.length} releases shown, {publishers.length} publisher(s), {changes.length} publisher change(s).
                {releases.length >= 12 ? " Only the most recent releases are included in the result." : ""}
            </figcaption>
        </figure>
    );
}

function PackageDetail({ pkg }) {
    const observed = (pkg.signals || []).filter((signal) => signal.status === "observed");
    const publishers = Object.entries(pkg.publishers_summary?.publishers || {});
    const attested = (pkg.release_timeline || []).filter((release) => release.has_provenance);

    return (
        <article className="sg-card sg-section" data-testid="maintainer-detail">
            <div style={{ display: "flex", gap: 8, flexWrap: "wrap", alignItems: "center" }}>
                <EcosystemBadge ecosystem={pkg.ecosystem} />
                <h3 className="sg-mono" style={{ margin: 0 }}>{pkg.name}@{pkg.version}</h3>
                <RiskBadge level={pkg.level === "unknown" ? "not_analyzed" : pkg.level} />
            </div>
            <p className="sg-muted">
                Trust score {formatScore(pkg.trust_score)} / 100 · maintainer risk {formatScore(pkg.maintainer_risk)} ·
                confidence {formatUnit(pkg.confidence)} · baseline {pkg.baseline_version || "none"}
                {pkg.as_of ? ` · history as of ${formatDay(pkg.as_of)}` : ""}
            </p>

            {observed.length > 0 ? (
                <ul style={{ paddingLeft: 18, fontSize: 14 }}>
                    {observed.map((signal) => (
                        <li key={signal.id}>
                            <strong>{signal.id} {humanize(signal.name)}</strong> ({formatUnit(signal.strength)}): {signal.explanation}
                        </li>
                    ))}
                </ul>
            ) : (
                <p>No maintainer signal was observed for this version.</p>
            )}

            <h4 style={{ margin: "8px 0 0" }}>Release timeline</h4>
            <ReleaseTimeline pkg={pkg} />

            <h4 style={{ margin: "8px 0 0" }}>Publishers</h4>
            {publishers.length ? (
                <table className="sg-mini-table">
                    <thead><tr><th scope="col">Publisher</th><th scope="col">Versions</th><th scope="col">First</th><th scope="col">Last</th></tr></thead>
                    <tbody>
                        {publishers.map(([name, entry]) => (
                            <tr key={name}>
                                <td className="sg-mono">{name}</td>
                                <td>{entry.versions}</td>
                                <td>{formatDay(entry.first_published)}</td>
                                <td>{formatDay(entry.last_published)}</td>
                            </tr>
                        ))}
                    </tbody>
                </table>
            ) : (
                <p className="sg-muted">{pkg.publishers_summary?.note || "No publisher information."}</p>
            )}

            {pkg.ecosystem === "pypi" && (
                <>
                    <h4 style={{ margin: "8px 0 0" }}>Trusted Publisher identity history</h4>
                    {attested.length ? (
                        <p data-testid="trusted-publisher">
                            {attested.length} of the {pkg.release_timeline.length} listed releases carry PEP 740 provenance
                            (latest: {attested[0].version}). Identity changes between attested releases are signal S1.
                        </p>
                    ) : (
                        <p className="sg-muted" data-testid="trusted-publisher">
                            No release in the timeline has PEP 740 attestations, so there is no Trusted Publisher identity
                            history to show.
                        </p>
                    )}
                </>
            )}

            <details className="sg-details">
                <summary>Applicability matrix ({pkg.ecosystem === "pypi" ? "PyPI" : "npm"} data sources)</summary>
                <table className="sg-mini-table" data-testid="applicability-matrix">
                    <thead><tr><th scope="col">Signal</th><th scope="col">Name</th><th scope="col">What it is computed from</th></tr></thead>
                    <tbody>
                        {(pkg.signals || []).map((signal) => (
                            <tr key={signal.id}>
                                <td>{signal.id}</td>
                                <td>{humanize(signal.name)}{signal.weak ? " (weak)" : ""}</td>
                                <td>{pkg.applicability?.[signal.id] || "—"}</td>
                            </tr>
                        ))}
                    </tbody>
                </table>
            </details>

            {(pkg.limitations || []).length > 0 && (
                <ul className="sg-muted" style={{ paddingLeft: 18, fontSize: 13 }}>
                    {pkg.limitations.map((item) => <li key={item}>{item}</li>)}
                </ul>
            )}
        </article>
    );
}

/*
 * #/scans/:scanId/maintainers: trust score and level per package, the
 * S1-S13 signal matrix (PyPI-unavailable signals labelled "Not exposed
 * by PyPI"), the release timeline and publishers of one package.
 */
export default function MaintainerPage() {
    const { model } = useOutletContext();
    const [filters, setFilter, resetFilters] = useUrlFilters({});
    const [selectedKey, setSelectedKey] = useState(null);

    const packages = useMemo(
        () =>
            model.maintainer.packages
                .filter((pkg) => matchesEcosystem(filters.eco, pkg.ecosystem))
                .filter((pkg) => !filters.level || pkg.level === filters.level)
                .filter((pkg) => matchesText(filters.q, pkg.name))
                .sort((a, b) => b.maintainer_risk - a.maintainer_risk || a.name.localeCompare(b.name)),
        [model.maintainer.packages, filters]
    );

    if (!model.maintainer.coverage) {
        return <EngineUnavailable engine="maintainer" status={model.maintainer.status} detail={model.maintainer.detail} />;
    }

    const coverage = model.maintainer.coverage;
    const selected = packages.find((pkg) => pkg.key === selectedKey) || packages.find((pkg) => pkg.status === "analyzed") || null;

    const columns = [
        {
            key: "name",
            header: "Package",
            render: (row) => (
                <span style={{ display: "inline-flex", gap: 6, flexWrap: "wrap", alignItems: "center" }}>
                    <EcosystemBadge ecosystem={row.ecosystem} />
                    <span className="sg-mono">{row.name}@{row.version}</span>
                </span>
            ),
        },
        { key: "status", header: "Status", render: (row) => humanize(row.status) },
        { key: "trust_score", header: "Trust score", align: "right", render: (row) => formatScore(row.trust_score) },
        { key: "level", header: "Level", render: (row) => <RiskBadge level={row.level === "unknown" ? "not_analyzed" : row.level} />, sortValue: (row) => row.maintainer_risk },
        { key: "confidence", header: "Confidence", align: "right", render: (row) => formatUnit(row.confidence) },
        {
            key: "observed",
            header: "Observed signals",
            render: (row) => (row.signals || []).filter((signal) => signal.status === "observed").map((signal) => signal.id).join(", ") || "—",
            sortValue: (row) => (row.signals || []).filter((signal) => signal.status === "observed").length,
        },
    ];

    return (
        <>
            <div className="sg-page-header">
                <div>
                    <h2>Maintainer Trust Analysis</h2>
                    <p>
                        Publisher and release-history signals from registry metadata ({coverage.analyzed} of{" "}
                        {coverage.requested} packages analyzed, {coverage.metadata_unavailable} without metadata
                        {coverage.offline ? ", offline: cache only" : ""}). Changes are common in healthy projects; these
                        are review signals, not proof of compromise.
                    </p>
                </div>
            </div>
            <CoverageBanner model={model} />
            <DisclaimerNote compact />

            <FilterBar
                fields={["eco", "level", "q"]}
                options={{ level: ["critical", "high", "medium", "low", "unknown"] }}
                values={filters}
                onChange={setFilter}
                onReset={resetFilters}
                ecosystems={model.ecosystems}
                resultCount={packages.length}
            />

            <section className="sg-split">
                <DataTable
                    columns={columns}
                    rows={packages}
                    getRowKey={(row) => row.key}
                    onRowClick={(row) => setSelectedKey(row.key)}
                    caption="Maintainer trust per package"
                    testId="maintainer-packages"
                    pageSize={15}
                />
                {selected ? <PackageDetail pkg={selected} /> : <EmptyState title="No analyzed package">Registry metadata was unavailable for every package.</EmptyState>}
            </section>

            <section className="sg-card sg-section">
                <h3 style={{ margin: 0 }}>Signal matrix</h3>
                <SignalMatrix packages={packages.slice(0, 40)} />
                {packages.length > 40 && <p className="sg-muted">Showing the 40 highest-risk packages; filter to see others.</p>}
            </section>
        </>
    );
}
