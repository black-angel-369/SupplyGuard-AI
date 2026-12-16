import { useRef, useState } from "react";
import { useNavigate } from "react-router-dom";
import "./pages.css";
import { submitScan } from "../api/scanApiV2";
import { useShell } from "../app/shellContext";
import EcosystemBadge from "../components/EcosystemBadge";
import { formatBytes } from "../utils/format";
import { normalizePypiName } from "../utils/pypiName";
import { MAX_INVESTIGATION_PACKAGES, rowErrors } from "../utils/results";
import { FORMAT_NOTES, MAX_FILES, SUPPORTED_FILES_TEXT, validateSelection } from "../utils/scanFiles";

const EMPTY_ROW = { ecosystem: "npm", name: "", version: "", baseline: "" };

let rowCounter = 0;

function newRow(values = {}) {
    rowCounter += 1;

    return { id: rowCounter, ...EMPTY_ROW, ...values };
}

function BackendNote({ health }) {
    if (!health || health.status === "online" || health.status === "checking") {
        return null;
    }

    return (
        <p className="sg-alert" role="status">
            {health.status === "offline"
                ? "The backend is offline: start it with 'uvicorn backend.main:app' before scanning."
                : "Some engines are unavailable; the scan will run and report them as coverage gaps."}
        </p>
    );
}

function UploadTab({ onSubmit, busy }) {
    const [files, setFiles] = useState([]);
    const [dragging, setDragging] = useState(false);
    const inputRef = useRef(null);
    const { files: accepted, errors } = validateSelection(files);
    const hasLockfile = accepted.some((item) => item.info.role === "lockfile");

    const addFiles = (list) => {
        const incoming = Array.from(list || []);

        setFiles((previous) => {
            // A newly chosen file replaces one with the same name.
            const names = new Set(incoming.map((file) => file.name));

            return [...previous.filter((file) => !names.has(file.name)), ...incoming];
        });
    };

    return (
        <form
            className="sg-section"
            onSubmit={(event) => {
                event.preventDefault();

                if (!errors.length && hasLockfile) {
                    onSubmit(accepted.map((item) => item.file));
                }
            }}
        >
            <div
                className={`sg-dropzone${dragging ? " dragging" : ""}`}
                onDragOver={(event) => {
                    event.preventDefault();
                    setDragging(true);
                }}
                onDragLeave={() => setDragging(false)}
                onDrop={(event) => {
                    event.preventDefault();
                    setDragging(false);
                    addFiles(event.dataTransfer.files);
                }}
            >
                <strong>Drop up to {MAX_FILES} dependency files here</strong>
                <span className="sg-muted">Supported: {SUPPORTED_FILES_TEXT}</span>
                <label className="sg-button" htmlFor="sg-upload-input">
                    Choose files
                </label>
                <input
                    ref={inputRef}
                    id="sg-upload-input"
                    className="sg-visually-hidden"
                    type="file"
                    multiple
                    data-testid="upload-input"
                    onChange={(event) => {
                        addFiles(event.target.files);
                        // Allow choosing the same file again after removing it.
                        event.target.value = "";
                    }}
                />
            </div>

            {files.length > 0 && (
                <ul className="sg-list-plain sg-file-list" aria-label="Selected files" data-testid="selected-files">
                    {files.map((file) => {
                        const item = accepted.find((entry) => entry.file === file);

                        return (
                            <li key={file.name} data-testid="selected-file">
                                {item ? <EcosystemBadge ecosystem={item.info.ecosystem} /> : <span className="sg-chip">Unsupported</span>}
                                <strong className="sg-mono">{item?.info.name || file.name}</strong>
                                <span className="sg-muted">{formatBytes(file.size)}</span>
                                {item && <span className="sg-chip">{item.info.role === "lockfile" ? "Lockfile" : "Manifest"}</span>}
                                <button
                                    type="button"
                                    className="sg-button small"
                                    onClick={() => setFiles((previous) => previous.filter((entry) => entry !== file))}
                                    aria-label={`Remove ${file.name}`}
                                >
                                    Remove
                                </button>
                                {item && <span className="note">{FORMAT_NOTES[item.info.format]}</span>}
                            </li>
                        );
                    })}
                </ul>
            )}

            {errors.length > 0 && (
                <div className="sg-alert" role="alert" data-testid="upload-errors">
                    <strong>These files cannot be scanned as selected:</strong>
                    <ul>{errors.map((error) => <li key={error}>{error}</li>)}</ul>
                </div>
            )}

            <details className="sg-details">
                <summary>Which Python formats give a dependency graph?</summary>
                <ul style={{ paddingLeft: 20 }}>
                    <li><strong>uv.lock</strong> and <strong>poetry.lock</strong>: full graph (exposure and impact paths).</li>
                    <li><strong>requirements.txt</strong>: a graph only when generated by pip-compile with &quot;# via&quot; annotations.</li>
                    <li><strong>Pipfile.lock</strong>: no graph; exposure is unavailable and confidence is lower.</li>
                    <li><strong>pyproject.toml / Pipfile</strong>: only mark direct dependencies, together with a lockfile.</li>
                </ul>
            </details>

            <div>
                <button
                    type="submit"
                    className="sg-button primary"
                    disabled={busy || !hasLockfile || errors.length > 0}
                    data-testid="start-scan"
                >
                    {busy ? "Starting…" : "Start security scan"}
                </button>
            </div>
        </form>
    );
}

function InvestigateTab({ onSubmit, busy }) {
    const [rows, setRows] = useState(() => [newRow()]);
    const [asOf, setAsOf] = useState("");
    const [touched, setTouched] = useState(false);
    const errors = rows.map(rowErrors);
    const valid = errors.every((entry) => Object.keys(entry).length === 0);

    const update = (id, key, value) =>
        setRows((previous) => previous.map((row) => (row.id === id ? { ...row, [key]: value } : row)));

    return (
        <form
            className="sg-section"
            noValidate
            onSubmit={(event) => {
                event.preventDefault();
                setTouched(true);

                if (!valid) {
                    return;
                }

                onSubmit({
                    mode: "investigate",
                    packages: rows.map((row) => ({
                        ecosystem: row.ecosystem,
                        name: row.name,
                        version: row.version,
                        ...(row.baseline ? { baseline_version: row.baseline } : {}),
                    })),
                    ...(asOf ? { as_of: asOf } : {}),
                });
            }}
        >
            <p className="sg-muted">
                Analyze up to {MAX_INVESTIGATION_PACKAGES} named package versions without a lockfile (historical
                cases, ad-hoc checks). There is no dependency graph, so exposure is not applicable.
            </p>

            <div role="list" aria-label="Packages to investigate">
                {rows.map((row, index) => {
                    const rowError = touched ? errors[index] : {};

                    return (
                        <div key={row.id} className="sg-investigate-row" role="listitem" data-testid="investigate-row">
                            <label className="sg-field">
                                <span>Ecosystem</span>
                                <select
                                    value={row.ecosystem}
                                    onChange={(event) => update(row.id, "ecosystem", event.target.value)}
                                    data-testid="investigate-ecosystem"
                                >
                                    <option value="npm">npm</option>
                                    <option value="pypi">PyPI</option>
                                </select>
                            </label>
                            <label className="sg-field">
                                <span>Package name</span>
                                <input
                                    value={row.name}
                                    onChange={(event) => update(row.id, "name", event.target.value)}
                                    aria-invalid={Boolean(rowError.name)}
                                    placeholder={row.ecosystem === "npm" ? "event-stream" : "requests"}
                                    data-testid="investigate-name"
                                />
                                {rowError.name && <span className="sg-field-error">{rowError.name}</span>}
                                {row.ecosystem === "pypi" && row.name && !rowError.name && normalizePypiName(row.name) !== row.name && (
                                    <span>Normalized: {normalizePypiName(row.name)}</span>
                                )}
                            </label>
                            <label className="sg-field">
                                <span>Version</span>
                                <input
                                    value={row.version}
                                    onChange={(event) => update(row.id, "version", event.target.value)}
                                    aria-invalid={Boolean(rowError.version)}
                                    placeholder="1.2.3"
                                    data-testid="investigate-version"
                                />
                                {rowError.version && <span className="sg-field-error">{rowError.version}</span>}
                            </label>
                            <label className="sg-field">
                                <span>Baseline (optional)</span>
                                <input
                                    value={row.baseline}
                                    onChange={(event) => update(row.id, "baseline", event.target.value)}
                                    aria-invalid={Boolean(rowError.baseline)}
                                    placeholder="previous release"
                                />
                                {rowError.baseline && <span className="sg-field-error">{rowError.baseline}</span>}
                            </label>
                            <div className="sg-field">
                                <span aria-hidden="true">&nbsp;</span>
                                <button
                                    type="button"
                                    className="sg-button small"
                                    disabled={rows.length === 1}
                                    onClick={() => setRows((previous) => previous.filter((entry) => entry.id !== row.id))}
                                    aria-label={`Remove row ${index + 1}`}
                                >
                                    Remove
                                </button>
                            </div>
                        </div>
                    );
                })}
            </div>

            <div style={{ display: "flex", flexWrap: "wrap", gap: 12, alignItems: "flex-end" }}>
                <button
                    type="button"
                    className="sg-button"
                    disabled={rows.length >= MAX_INVESTIGATION_PACKAGES}
                    onClick={() => setRows((previous) => [...previous, newRow({ ecosystem: previous[previous.length - 1]?.ecosystem })])}
                    data-testid="investigate-add-row"
                >
                    + Add package ({rows.length}/{MAX_INVESTIGATION_PACKAGES})
                </button>
                <label className="sg-field">
                    <span>Maintainer history as of (optional)</span>
                    <input type="date" value={asOf} onChange={(event) => setAsOf(event.target.value)} data-testid="investigate-as-of" />
                </label>
            </div>

            {touched && !valid && (
                <p className="sg-alert" role="alert">Fix the highlighted fields before starting the investigation.</p>
            )}

            <div>
                <button type="submit" className="sg-button primary" disabled={busy} data-testid="start-investigation">
                    {busy ? "Starting…" : "Start investigation"}
                </button>
            </div>
        </form>
    );
}

/*
 * #/scan/new: upload 1-5 dependency files (npm and Python) or
 * investigate named packages. Starts an /api/v2 job and opens its
 * progress page.
 */
export default function NewScanPage() {
    const navigate = useNavigate();
    const { health } = useShell();
    const [tab, setTab] = useState("upload");
    const [busy, setBusy] = useState(false);
    const [error, setError] = useState("");

    const start = async (input) => {
        setBusy(true);
        setError("");

        try {
            const accepted = await submitScan(input);

            navigate(`/scans/${accepted.scan_id}/progress`);
        } catch (err) {
            setError(err.message || "The scan could not be started.");
            setBusy(false);
        }
    };

    return (
        <div className="sg-page">
            <header className="sg-page-header">
                <div>
                    <p className="sg-eyebrow">Supply chain security</p>
                    <h1>New Security Scan</h1>
                    <p>
                        Upload npm and Python dependency files, or investigate named package versions. Results are
                        heuristic suspicion indicators for review, not confirmed vulnerabilities.
                    </p>
                </div>
            </header>

            <BackendNote health={health} />

            <div className="sg-tabs" role="tablist" aria-label="Scan type">
                {[["upload", "Upload dependency files"], ["investigate", "Investigate packages"]].map(([key, label]) => (
                    <button
                        key={key}
                        type="button"
                        role="tab"
                        id={`tab-${key}`}
                        aria-selected={tab === key}
                        aria-controls={`panel-${key}`}
                        onClick={() => setTab(key)}
                        data-testid={`tab-${key}`}
                    >
                        {label}
                    </button>
                ))}
            </div>

            {error && (
                <div className="sg-alert" role="alert" data-testid="scan-error">
                    <strong>Scan failed to start.</strong> {error}
                </div>
            )}

            <section className="sg-card" role="tabpanel" id={`panel-${tab}`} aria-labelledby={`tab-${tab}`}>
                {tab === "upload" ? <UploadTab onSubmit={start} busy={busy} /> : <InvestigateTab onSubmit={start} busy={busy} />}
            </section>
        </div>
    );
}
