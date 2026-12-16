import { Bar } from "react-chartjs-2";
import {
    formatPercentage,
    getRiskClass,
} from "../formatters";

// Overview: top Blast Radius packages and bar chart.
function BlastRadiusTable({ derived, handlePackageClick }) {

    const {
        topDependencies,
        prioritizedPackages,
        barChartData,
        barChartOptions,
    } = derived;

    return (
        <div className="overview-grid">

            <div className="panel">

                <div className="panel-header">

                    <div>

                        <div className="section-label">
                            TOP IMPACTED PACKAGES
                        </div>

                        <h3>
                            Blast Radius Analysis
                        </h3>

                    </div>

                    <span className="panel-count">
                        {topDependencies.length}
                    </span>

                </div>


                <div className="top-packages-list">

                    {prioritizedPackages
                        .slice(0, 5)
                        .map(
                            (
                                pkg,
                                index
                            ) => (

                                <div
                                    className="top-package-row"
                                    key={`${pkg.package}-${index}`}
                                    onClick={() =>
                                        handlePackageClick(
                                            pkg
                                        )
                                    }
                                    style={{
                                        cursor: "pointer",
                                    }}
                                >

                                    <div className="package-rank">
                                        #{index + 1}
                                    </div>


                                    <div className="package-main">

                                        <strong>
                                            {pkg.package}
                                        </strong>

                                        <span>

                                            {pkg.version &&
                                                pkg.version !== "unknown"
                                                ? `v${pkg.version}`
                                                : "Version unavailable"}

                                        </span>

                                    </div>


                                    <div className="package-radius">

                                        <strong>
                                            {formatPercentage(
                                                pkg.blast_radius
                                            )}
                                        </strong>

                                        <span>
                                            {pkg.reachable_nodes}
                                            /
                                            {pkg.total_nodes}
                                        </span>

                                    </div>


                                    <div
                                        className={`risk-badge ${getRiskClass(
                                            pkg.risk_band
                                        )}`}
                                    >
                                        {pkg.risk_band}
                                    </div>

                                </div>

                            )
                        )}


                    {topDependencies.length === 0 && (

                        <div className="empty-state">
                            No blast radius data available.
                        </div>

                    )}

                </div>

            </div>


            <div className="panel">

                <div className="panel-header">

                    <div>

                        <div className="section-label">
                            IMPACT COMPARISON
                        </div>

                        <h3>
                            Top Blast Radius
                        </h3>

                    </div>

                </div>


                <div
                    className="bar-chart-wrapper"
                >

                    {topDependencies.length > 0 ? (

                        <Bar
                            data={barChartData}
                            options={barChartOptions}
                        />

                    ) : (

                        <div className="empty-state">
                            No blast radius data available.
                        </div>

                    )}

                </div>

            </div>

        </div>
    );
}

export default BlastRadiusTable;
