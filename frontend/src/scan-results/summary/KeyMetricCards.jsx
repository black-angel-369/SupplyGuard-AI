import {
    formatNumber,
    formatPercentage,
} from "../formatters";

// Summary cards: package totals and Blast Radius extremes.
function KeyMetricCards({ derived }) {

    const {
        totalPackages,
        directDependencies,
        transitiveDependencies,
        maxBlastRadius,
        maxBlastPackage,
        highImpactPackages,
        lowImpactPackages,
    } = derived;

    return (
        <div className="metrics-grid">

            <div className="metric-card">

                <div className="metric-label">
                    TOTAL PACKAGES
                </div>

                <div className="metric-value">
                    {formatNumber(
                        totalPackages
                    )}
                </div>

                <div className="metric-subtext">
                    {formatNumber(
                        directDependencies
                    )}
                    {" "}
                    direct
                    {" · "}
                    {formatNumber(
                        transitiveDependencies
                    )}
                    {" "}
                    transitive
                </div>

            </div>


            <div className="metric-card">

                <div className="metric-label">
                    HIGH IMPACT
                </div>

                <div className="metric-value">
                    {formatNumber(
                        highImpactPackages
                    )}
                </div>

                <div className="metric-subtext">
                    Critical + High blast radius
                </div>

            </div>


            <div className="metric-card">

                <div className="metric-label">
                    MAX BLAST RADIUS
                </div>

                <div className="metric-value">
                    {formatPercentage(
                        maxBlastRadius
                    )}
                </div>

                <div className="metric-subtext">
                    {maxBlastPackage
                        ? maxBlastPackage.package
                        : "No hotspot detected"}
                </div>

            </div>


            <div className="metric-card">

                <div className="metric-label">
                    LOW IMPACT
                </div>

                <div className="metric-value">
                    {formatNumber(
                        lowImpactPackages
                    )}
                </div>

                <div className="metric-subtext">
                    Low blast radius packages
                </div>

            </div>

        </div>
    );
}

export default KeyMetricCards;
