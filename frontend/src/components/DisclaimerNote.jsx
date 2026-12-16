import "./Notes.css";
import { DISCLAIMER_TEXT } from "../utils/format";

/*
 * The standard "suspicious, not confirmed" note shown wherever a score
 * appears.
 */
export default function DisclaimerNote({ compact = false, children }) {
    return (
        <p className={`sg-disclaimer${compact ? " compact" : ""}`} data-testid="disclaimer-note">
            <span aria-hidden="true">ⓘ </span>
            <strong>{DISCLAIMER_TEXT}</strong>
            {children ? <> {children}</> : null}
        </p>
    );
}
