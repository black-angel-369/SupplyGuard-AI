import {
    formatNumber,
    formatPercentage,
} from "../formatters";

// Summary card: project, package and relationship totals.
function ProjectHero({ derived, file }) {

    const {
        scanData,
        project,
        totalPackages,
        totalRelationships,
        maxBlastRadius,
    } = derived;

    return (
        <div className="results-hero-card">

            <div className="hero-project">

                <div className="hero-label">
                    PROJECT
                </div>

                <div className="hero-value">

                    {project.name ||
                        "Unknown Project"}

                </div>

                <div className="hero-meta">

                    <span>
                        Target:
                        {" "}
                        {file?.name ||
                            scanData.file?.filename ||
                            "package-lock.json"}
                    </span>

                    <span>
                        Lockfile v
                        {project.lockfile_version ??
                            "—"}
                    </span>

                </div>

            </div>


            <div className="hero-stat">

                <div className="hero-label">
                    PACKAGES
                </div>

                <strong>
                    {formatNumber(
                        totalPackages
                    )}
                </strong>

                <span>
                    Total dependencies
                </span>

            </div>


            <div className="hero-stat">

                <div className="hero-label">
                    RELATIONSHIPS
                </div>

                <strong>
                    {formatNumber(
                        totalRelationships
                    )}
                </strong>

                <span>
                    Dependency edges
                </span>

            </div>


            <div className="hero-stat">

                <div className="hero-label">
                    MAX BLAST
                </div>

                <strong>
                    {formatPercentage(
                        maxBlastRadius
                    )}
                </strong>

                <span>
                    Highest impact
                </span>

            </div>

        </div>
    );
}

export default ProjectHero;
