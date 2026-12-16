import ErrorBoundary from "../components/ErrorBoundary";

// Keeps a DependencyGraph rendering error from taking down the page.
// Phase 8: a thin wrapper over the general components/ErrorBoundary,
// with the original fallback and log message.

function GraphFallback({ error }) {
    return (
        <div
            style={{
                padding: "24px",
                margin: "24px 0",
                background: "rgba(15, 23, 42, 0.8)",
                border: "1px solid rgba(255, 42, 95, 0.3)",
                borderRadius: "16px",
                textAlign: "center",
                color: "#f8fafc",
            }}
        >
            <h3
                style={{
                    color: "#ff3366",
                    margin: "0 0 8px",
                }}
            >
                Dependency Graph Temporarily Unavailable
            </h3>

            <p
                style={{
                    color: "#94a3b8",
                    margin: 0,
                    fontSize: "13px",
                }}
            >
                {error?.message ||
                    "An unexpected error occurred while rendering the graph."}
            </p>
        </div>
    );
}

function GraphErrorBoundary({ children, resetKey }) {
    return (
        <ErrorBoundary
            label="DependencyGraph"
            resetKey={resetKey}
            fallback={(error) => <GraphFallback error={error} />}
        >
            {children}
        </ErrorBoundary>
    );
}

export default GraphErrorBoundary;
