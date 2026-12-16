// Page header: back, new scan and export buttons.
function ResultsHeader({ onBack, onNewScan, handleExport }) {

    return (
        <div className="results-header">

            <div className="results-header-left">

                <div className="results-brand-icon">

                    <span>🛡</span>

                    <div className="brand-pulse"></div>

                </div>


                <div>

                    <div className="results-eyebrow">

                        <span className="eyebrow-dot"></span>

                        SUPPLYCHAIN SECURITY ANALYSIS

                    </div>


                    <h1>
                        Scan Results
                    </h1>


                    <p>
                        Real dependency analysis
                        generated from the uploaded
                        package-lock.json.
                    </p>

                </div>

            </div>


            <div className="results-header-actions">

                <button
                    className="secondary-button"
                    onClick={onBack}
                >
                    ← Dashboard
                </button>


                <button
                    className="primary-button"
                    onClick={onNewScan}
                >
                    + New Scan
                </button>


                <button
                    className="secondary-button export-btn"
                    onClick={handleExport}
                >
                    📥 Export Report
                </button>

            </div>

        </div>
    );
}

export default ResultsHeader;
