import DependencyGraph from "../../DependencyGraph";
import GraphErrorBoundary from "../GraphErrorBoundary";

// Overview: interactive dependency graph (inside its error boundary).
function DependencyGraphPanel({ derived }) {

    const {
        scanData,
    } = derived;

    return (
        <GraphErrorBoundary>

            <DependencyGraph
                dependencyGraph={
                    scanData?.dependency_graph
                }

                onPackageSelect={
                    (packageData) => {

                        if (packageData) {

                            console.log(
                                "Selected dependency:",
                                packageData
                            );

                        }
                    }
                }
            />

        </GraphErrorBoundary>
    );
}

export default DependencyGraphPanel;
