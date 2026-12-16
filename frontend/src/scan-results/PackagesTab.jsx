import { useMemo } from "react";
import {
    formatPercentage,
    getRiskClass,
    getDependencyTypeLabel,
    getDependencyTypeClass,
} from "./formatters";

// Packages tab: searchable inventory of every installed package.
function PackagesTab({ derived, searchQuery, setSearchQuery, handlePackageClick }) {

    const {
        packageInventory,
    } = derived;

    // ============================================================
    // SEARCH ALL INSTALLED PACKAGE INSTANCES
    // ============================================================

    const filteredPackages = useMemo(() => {

        const query = searchQuery.trim().toLowerCase();

        const rankedPackages = [...packageInventory].sort(
            (a, b) =>

                Number(b.impact_radius ?? -1) -
                Number(a.impact_radius ?? -1)

                ||

                Number(b.blast_radius || 0) -
                Number(a.blast_radius || 0)
        );

        if (!query) {
            return rankedPackages;
        }

        return rankedPackages.filter((pkg) => {

            const searchableFields = [

                pkg.package,

                pkg.package_path,

                pkg.version,

                pkg.risk_band,

                pkg.impact_band,

                pkg.direct
                    ? "direct"
                    : "transitive",

            ];

            return searchableFields.some((field) =>

                String(field ?? "")
                    .toLowerCase()
                    .includes(query)

            );

        });

    }, [
        searchQuery,
        packageInventory,
    ]);

    return (
        <div className="panel">

            <div className="panel-header">

                <div>

                    <div className="section-label">
                        DEPENDENCY INVENTORY
                    </div>

                    <h3>
                        Analyzed Packages
                    </h3>

                </div>


                <div className="package-table-actions">

                    <input
                        type="text"
                        value={searchQuery}
                        onChange={(event) =>
                            setSearchQuery(
                                event.target.value
                            )
                        }
                        placeholder="Search package, version, risk..."
                        className="package-search"
                    />

                </div>

            </div>


            <div className="table-wrapper">

                <table className="packages-table">

                    <thead>

                        <tr>

                            <th>
                                #
                            </th>

                            <th>
                                Package
                            </th>

                            <th>
                                Version
                            </th>

                            <th>
                                Type
                            </th>

                            <th>
                                Reachable
                            </th>

                            <th>
                                Blast Radius
                            </th>

                            <th>
                                Reach Band
                            </th>

                            <th>
                                Dependents
                            </th>

                            <th>
                                Reverse Impact
                            </th>

                        </tr>

                    </thead>


                    <tbody>

                        {filteredPackages.length > 0
                            ? (

                                filteredPackages.map(
                                    (
                                        pkg,
                                        index
                                    ) => (

                                        <tr
                                            key={`${pkg.package}-${pkg.package_path || index}`}
                                            onClick={() =>
                                                handlePackageClick(
                                                    pkg
                                                )
                                            }
                                            className="clickable-row"
                                        >

                                            <td>
                                                {index + 1}
                                            </td>


                                            <td>

                                                <div className="table-package-name">

                                                    <strong>
                                                        {pkg.package}
                                                    </strong>

                                                    <span>
                                                        {pkg.package_path ||
                                                            "Path unavailable"}
                                                    </span>

                                                </div>

                                            </td>


                                            <td>

                                                {pkg.version &&
                                                    pkg.version !== "unknown"
                                                    ? pkg.version
                                                    : "—"}

                                            </td>


                                            <td>

                                                <span
                                                    className={`dependency-type ${getDependencyTypeClass(
                                                        pkg
                                                    )}`}
                                                >

                                                    {getDependencyTypeLabel(
                                                        pkg
                                                    )}

                                                </span>

                                            </td>


                                            <td>

                                                {pkg.reachable_nodes}
                                                {" / "}
                                                {pkg.total_nodes}

                                            </td>


                                            <td>

                                                <strong>
                                                    {formatPercentage(
                                                        pkg.blast_radius
                                                    )}
                                                </strong>

                                            </td>


                                            <td>

                                                <span
                                                    className={`risk-badge ${getRiskClass(
                                                        pkg.risk_band
                                                    )}`}
                                                >
                                                    {pkg.risk_band}
                                                </span>

                                            </td>

                                            <td>
                                                {pkg.impacted_nodes ?? "—"}
                                            </td>

                                            <td>

                                                <strong>

                                                    {pkg.impact_radius == null

                                                        ? "—"

                                                        : formatPercentage(
                                                            pkg.impact_radius
                                                        )}

                                                </strong>

                                                {pkg.impact_band && (

                                                    <span
                                                        className={`risk-badge ${getRiskClass(
                                                            pkg.impact_band
                                                        )}`}
                                                        style={{
                                                            marginLeft: "8px",
                                                        }}
                                                    >

                                                        {pkg.impact_band}

                                                    </span>

                                                )}

                                            </td>

                                        </tr>

                                    )
                                )

                            )
                            : (

                                <tr>

                                    <td
                                        colSpan="9"
                                        className="empty-table"
                                    >

                                        No matching packages found.

                                    </td>

                                </tr>

                            )}

                    </tbody>

                </table>

            </div>

        </div>
    );
}

export default PackagesTab;
