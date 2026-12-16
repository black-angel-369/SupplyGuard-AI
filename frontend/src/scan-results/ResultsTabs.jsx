// Overview / Packages / Engine Status tab bar.
function ResultsTabs({ selectedTab, setSelectedTab }) {

    return (
        <div className="results-tabs">

            <button
                className={
                    selectedTab === "overview"
                        ? "active"
                        : ""
                }
                onClick={() =>
                    setSelectedTab(
                        "overview"
                    )
                }
            >
                Overview
            </button>


            <button
                className={
                    selectedTab === "packages"
                        ? "active"
                        : ""
                }
                onClick={() =>
                    setSelectedTab(
                        "packages"
                    )
                }
            >
                Packages
            </button>


            <button
                className={
                    selectedTab === "engines"
                        ? "active"
                        : ""
                }
                onClick={() =>
                    setSelectedTab(
                        "engines"
                    )
                }
            >
                Engine Status
            </button>

        </div>
    );
}

export default ResultsTabs;
