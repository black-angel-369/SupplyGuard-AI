import { Component } from "react";
import { ErrorState } from "./States";

/*
 * Generalized from scan-results/GraphErrorBoundary.jsx: keeps one
 * page or panel's rendering error from taking down the app. resetKey
 * clears the error when it changes (e.g. the route).
 */
export default class ErrorBoundary extends Component {
    constructor(props) {
        super(props);
        this.state = { error: null, resetKey: props.resetKey };
    }

    static getDerivedStateFromError(error) {
        return { error };
    }

    static getDerivedStateFromProps(props, state) {
        if (props.resetKey !== state.resetKey) {
            return { error: null, resetKey: props.resetKey };
        }

        return null;
    }

    componentDidCatch(error, errorInfo) {
        console.error(`SupplyGuard ${this.props.label || "page"} Error:`, error, errorInfo);
    }

    render() {
        if (this.state.error) {
            if (this.props.fallback) {
                return this.props.fallback(this.state.error);
            }

            return (
                <ErrorState
                    title={this.props.title || "This view could not be displayed"}
                    message={this.state.error?.message || "An unexpected error occurred while rendering."}
                    onRetry={() => this.setState({ error: null })}
                />
            );
        }

        return this.props.children;
    }
}
