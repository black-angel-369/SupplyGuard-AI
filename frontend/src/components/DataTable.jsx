import { useMemo, useState } from "react";
import "./DataTable.css";

/*
 * Sortable, paginated table with a sticky header.
 *
 * columns: [{key, header, render(row), sortValue(row), align, sortable}]
 * Sorting uses sortValue (numbers sort numerically; null/undefined
 * always last). Header sort controls are buttons with aria-sort on the
 * <th>. Rows with onRowClick are focusable and open on Enter / Space.
 */
export default function DataTable({
    columns,
    rows,
    getRowKey,
    initialSort = null,
    pageSize = 25,
    onRowClick,
    caption,
    emptyMessage = "No rows match the current filters.",
    testId,
    rowTestId,
}) {
    const [sort, setSort] = useState(initialSort);
    const [page, setPage] = useState(0);

    const sorted = useMemo(() => {
        if (!sort) {
            return rows;
        }

        const column = columns.find((item) => item.key === sort.key);
        const valueOf = column?.sortValue || ((row) => row[sort.key]);
        const direction = sort.dir === "desc" ? -1 : 1;

        return [...rows].sort((left, right) => {
            const a = valueOf(left);
            const b = valueOf(right);

            if (a === b) return 0;
            if (a === null || a === undefined) return 1;
            if (b === null || b === undefined) return -1;
            if (typeof a === "number" && typeof b === "number") return (a - b) * direction;

            return String(a).localeCompare(String(b)) * direction;
        });
    }, [rows, sort, columns]);

    const pageCount = Math.max(1, Math.ceil(sorted.length / pageSize));
    const current = Math.min(page, pageCount - 1);
    const visible = sorted.slice(current * pageSize, current * pageSize + pageSize);

    const toggleSort = (key) => {
        setPage(0);
        setSort((previous) =>
            previous?.key === key
                ? { key, dir: previous.dir === "asc" ? "desc" : "asc" }
                : { key, dir: "desc" }
        );
    };

    return (
        <div className="sg-table-wrap" data-testid={testId}>
            <div className="sg-table-scroll">
                <table className="sg-table">
                    {caption ? <caption className="sg-visually-hidden">{caption}</caption> : null}
                    <thead>
                        <tr>
                            {columns.map((column) => {
                                const sortable = column.sortable !== false;
                                const active = sort?.key === column.key;

                                return (
                                    <th
                                        key={column.key}
                                        scope="col"
                                        className={column.align === "right" ? "right" : undefined}
                                        aria-sort={active ? (sort.dir === "asc" ? "ascending" : "descending") : undefined}
                                    >
                                        {sortable ? (
                                            <button type="button" onClick={() => toggleSort(column.key)}>
                                                {column.header}
                                                <span aria-hidden="true" className="sg-sort-icon">
                                                    {active ? (sort.dir === "asc" ? "▲" : "▼") : "↕"}
                                                </span>
                                            </button>
                                        ) : (
                                            column.header
                                        )}
                                    </th>
                                );
                            })}
                        </tr>
                    </thead>
                    <tbody>
                        {visible.length === 0 ? (
                            <tr>
                                <td colSpan={columns.length} className="sg-table-empty">{emptyMessage}</td>
                            </tr>
                        ) : (
                            visible.map((row) => (
                                <tr
                                    key={getRowKey(row)}
                                    className={onRowClick ? "clickable" : undefined}
                                    tabIndex={onRowClick ? 0 : undefined}
                                    data-testid={rowTestId}
                                    onClick={onRowClick ? () => onRowClick(row) : undefined}
                                    onKeyDown={
                                        onRowClick
                                            ? (event) => {
                                                if (event.key === "Enter" || event.key === " ") {
                                                    event.preventDefault();
                                                    onRowClick(row);
                                                }
                                            }
                                            : undefined
                                    }
                                >
                                    {columns.map((column) => (
                                        <td key={column.key} className={column.align === "right" ? "right" : undefined}>
                                            {column.render ? column.render(row) : row[column.key]}
                                        </td>
                                    ))}
                                </tr>
                            ))
                        )}
                    </tbody>
                </table>
            </div>
            {pageCount > 1 && (
                <nav className="sg-pagination" aria-label="Table pages">
                    <button
                        type="button"
                        className="sg-button small"
                        disabled={current === 0}
                        onClick={() => setPage(current - 1)}
                    >
                        Previous
                    </button>
                    <span>
                        Page {current + 1} of {pageCount} · {sorted.length} rows
                    </span>
                    <button
                        type="button"
                        className="sg-button small"
                        disabled={current >= pageCount - 1}
                        onClick={() => setPage(current + 1)}
                    >
                        Next
                    </button>
                </nav>
            )}
        </div>
    );
}
