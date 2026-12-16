import "./States.css";
import { ENGINE_LABELS, humanize } from "../utils/format";

// Loading skeleton: grey blocks with an accessible busy status.
export function LoadingState({ label = "Loading…", rows = 4 }) {
    return (
        <div className="sg-state" role="status" aria-busy="true" data-testid="loading-state">
            <span className="sg-visually-hidden">{label}</span>
            <div className="sg-skeleton title" />
            {Array.from({ length: rows }, (_, index) => (
                <div className="sg-skeleton" key={index} style={{ width: `${92 - index * 9}%` }} />
            ))}
        </div>
    );
}

export function EmptyState({ title, children, action }) {
    return (
        <div className="sg-state empty" data-testid="empty-state">
            <div className="sg-state-icon" aria-hidden="true">◌</div>
            <h3>{title}</h3>
            {children ? <div className="sg-muted">{children}</div> : null}
            {action ? <div className="sg-state-action">{action}</div> : null}
        </div>
    );
}

export function ErrorState({ title = "Something went wrong", message, onRetry, children }) {
    return (
        <div className="sg-state error" role="alert" data-testid="error-state">
            <div className="sg-state-icon" aria-hidden="true">⚠</div>
            <h3>{title}</h3>
            {message ? <p>{message}</p> : null}
            {children}
            {onRetry ? (
                <button type="button" className="sg-button" onClick={onRetry}>
                    Try again
                </button>
            ) : null}
        </div>
    );
}

/*
 * A result without this engine's section (unavailable, skipped, not
 * applicable, or a result stored before the engine existed).
 */
export function EngineUnavailable({ engine, status, detail }) {
    const label = ENGINE_LABELS[engine] || humanize(engine);

    return (
        <div className="sg-state empty" data-testid="engine-unavailable" data-engine={engine}>
            <div className="sg-state-icon" aria-hidden="true">–</div>
            <h3>{label} is unavailable for this scan</h3>
            <p className="sg-muted">
                Status: {humanize(status || "missing")}
                {detail ? ` — ${detail}` : ""}. Nothing here means "not analyzed", not "safe".
            </p>
        </div>
    );
}
