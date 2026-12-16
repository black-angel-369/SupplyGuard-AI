// Recommended next action.
function NextActionCard({ derived, onNewScan }) {

    const {
        maxBlastPackage,
    } = derived;

    return (
        <div className="next-action-card">

            <div>

                <div className="section-label">
                    RECOMMENDED NEXT ACTION
                </div>


                <h3>

                    {maxBlastPackage
                        ? (
                            <>
                                Investigate
                                {" "}
                                <strong>
                                    {
                                        maxBlastPackage.package
                                    }
                                </strong>
                                {" "}
                                first.
                            </>
                        )
                        : (
                            "No immediate blast-radius hotspot identified."
                        )}

                </h3>


                <p>

                    Review the highest-impact dependency first,
                    then investigate any suspicious package-name
                    findings. The displayed overall score is the
                    backend-generated SupplyGuard risk aggregation
                    result.

                </p>

            </div>


            <button
                className="primary-button"
                onClick={onNewScan}
            >
                Run Another Scan
            </button>

        </div>
    );
}

export default NextActionCard;
