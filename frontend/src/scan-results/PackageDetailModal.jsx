import {
    formatPercentage,
    getDependencyTypeLabel,
} from "./formatters";

// Package detail overlay (open while a package is selected).
function PackageDetailModal({ activePackage, setActivePackage }) {

    return (
        <div
            className="package-modal-overlay"
            onClick={() =>
                setActivePackage(null)
            }
        >

            <div
                className="package-modal"
                onClick={(event) =>
                    event.stopPropagation()
                }
            >

                <div className="package-modal-header">

                    <div>

                        <div className="section-label">
                            PACKAGE DETAILS
                        </div>

                        <h2>
                            {activePackage.package}
                        </h2>

                    </div>


                    <button
                        className="modal-close"
                        onClick={() =>
                            setActivePackage(null)
                        }
                    >
                        ×
                    </button>

                </div>


                <div className="package-detail-grid">

                    <div>

                        <span>
                            Version
                        </span>

                        <strong>
                            {activePackage.version ||
                                "unknown"}
                        </strong>

                    </div>


                    <div>

                        <span>
                            Dependency Type
                        </span>

                        <strong>
                            {getDependencyTypeLabel(
                                activePackage
                            )}
                        </strong>

                    </div>


                    <div>

                        <span>
                            Reachable Nodes
                        </span>

                        <strong>
                            {
                                activePackage.reachable_nodes
                            }
                        </strong>

                    </div>


                    <div>

                        <span>
                            Total Nodes
                        </span>

                        <strong>
                            {
                                activePackage.total_nodes
                            }
                        </strong>

                    </div>


                    <div>

                        <span>
                            Blast Radius
                        </span>

                        <strong>
                            {formatPercentage(
                                activePackage.blast_radius
                            )}
                        </strong>

                    </div>


                    <div>

                        <span>
                            Risk Band
                        </span>

                        <strong>
                            {
                                activePackage.risk_band
                            }
                        </strong>

                    </div>

                    <div>

                        <span>
                            Dependent Packages
                        </span>

                        <strong>
                            {activePackage.impacted_nodes ?? "—"}
                        </strong>

                    </div>


                    <div>

                        <span>
                            Reverse Impact
                        </span>

                        <strong>

                            {activePackage.impact_radius == null

                                ? "—"

                                : formatPercentage(
                                    activePackage.impact_radius
                                )}

                        </strong>

                    </div>


                    <div>

                        <span>
                            Impact Band
                        </span>

                        <strong>
                            {activePackage.impact_band ?? "Unavailable"}
                        </strong>

                    </div>

                </div>


                <div className="package-detail-path">

                    <span>
                        Lockfile Path
                    </span>

                    <code>
                        {
                            activePackage.package_path ||
                            "Unavailable"
                        }
                    </code>

                </div>


                <div className="package-detail-method">

                    Analysis method:
                    {" "}
                    <strong>
                        {
                            activePackage.method ||
                            "BFS"
                        }
                    </strong>

                </div>

            </div>

        </div>
    );
}

export default PackageDetailModal;
