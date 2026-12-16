import "./FilterBar.css";
import { FILTER_KEYS } from "../hooks/useUrlFilters";
import { ECOSYSTEM_LABELS, humanize } from "../utils/format";

function Select({ id, label, value, options, onChange }) {
    return (
        <label className="sg-filter" htmlFor={id}>
            <span>{label}</span>
            <select id={id} value={value} onChange={(event) => onChange(event.target.value)}>
                <option value="">All</option>
                {options.map((option) => {
                    const [optionValue, optionLabel] = Array.isArray(option) ? option : [option, humanize(option)];

                    return (
                        <option key={optionValue} value={optionValue}>
                            {optionLabel}
                        </option>
                    );
                })}
            </select>
        </label>
    );
}

/*
 * fields: which controls to show, in order. options: {engine: [...],
 * severity: [...], level: [...], category: [...], scope: [...]} as
 * values or [value, label] pairs.
 */
export default function FilterBar({ fields, options = {}, values, onChange, onReset, ecosystems = ["npm", "pypi"], resultCount }) {
    const active = FILTER_KEYS.some((key) => values[key]);

    return (
        <div className="sg-filterbar" role="search" data-testid="filter-bar">
            {fields.includes("eco") && (
                <div className="sg-filter" role="radiogroup" aria-label="Ecosystem">
                    <span>Ecosystem</span>
                    <div className="sg-segmented">
                        {["all", ...ecosystems].map((eco) => {
                            const checked = (values.eco || "all") === eco;

                            return (
                                <button
                                    key={eco}
                                    type="button"
                                    role="radio"
                                    aria-checked={checked}
                                    className={checked ? "active" : ""}
                                    data-testid={`filter-eco-${eco}`}
                                    onClick={() => onChange("eco", eco === "all" ? "" : eco)}
                                >
                                    {eco === "all" ? "All" : ECOSYSTEM_LABELS[eco]}
                                </button>
                            );
                        })}
                    </div>
                </div>
            )}
            {["engine", "severity", "level", "category", "scope"]
                .filter((key) => fields.includes(key))
                .map((key) => (
                    <Select
                        key={key}
                        id={`filter-${key}`}
                        label={humanize(key)}
                        value={values[key]}
                        options={options[key] || []}
                        onChange={(value) => onChange(key, value)}
                    />
                ))}
            {fields.includes("introduced") && (
                <label className="sg-filter checkbox">
                    <input
                        type="checkbox"
                        checked={values.introduced === "1"}
                        onChange={(event) => onChange("introduced", event.target.checked)}
                    />
                    <span>Introduced only</span>
                </label>
            )}
            {fields.includes("direct") && (
                <label className="sg-filter checkbox">
                    <input
                        type="checkbox"
                        checked={values.direct === "1"}
                        onChange={(event) => onChange("direct", event.target.checked)}
                    />
                    <span>Direct only</span>
                </label>
            )}
            {fields.includes("q") && (
                <label className="sg-filter grow" htmlFor="filter-q">
                    <span>Search</span>
                    <input
                        id="filter-q"
                        type="search"
                        placeholder="Package, title, file…"
                        value={values.q}
                        onChange={(event) => onChange("q", event.target.value)}
                    />
                </label>
            )}
            <div className="sg-filter-actions">
                {typeof resultCount === "number" && (
                    <span className="sg-muted" aria-live="polite">{resultCount} shown</span>
                )}
                {active && onReset && (
                    <button type="button" className="sg-button small" onClick={onReset}>
                        Clear filters
                    </button>
                )}
            </div>
        </div>
    );
}
