import { useId, useState } from "react";
import "./ScoreGauge.css";
import { formatUnit } from "../utils/format";

/*
 * Confidence (0-1) as a bar and a number, with a "why" toggle listing
 * the coverage gaps that lowered it (keyboard accessible: a button,
 * not a hover-only tooltip).
 */
export default function ConfidenceMeter({ value, gaps = [], notes = [] }) {
    const [open, setOpen] = useState(false);
    const popoverId = useId();
    const number = typeof value === "number" && Number.isFinite(value) ? Math.max(0, Math.min(1, value)) : null;
    const reasons = [...gaps, ...notes];

    return (
        <span className="sg-meter">
            <span className="sg-meter-row">
                <span className="sg-meter-track" aria-hidden="true">
                    <span className="sg-meter-fill" style={{ width: `${(number ?? 0) * 100}%` }} />
                </span>
                <span aria-label={`Confidence ${number === null ? "not available" : formatUnit(number)}`}>
                    {number === null ? "—" : formatUnit(number)}
                </span>
                {reasons.length > 0 && (
                    <span className="sg-meter-why">
                        <button
                            type="button"
                            className="sg-link"
                            aria-expanded={open}
                            aria-controls={popoverId}
                            onClick={() => setOpen((previous) => !previous)}
                        >
                            why?
                        </button>
                        {open && (
                            <span className="sg-meter-popover" id={popoverId} role="note">
                                <strong>Confidence is lowered by:</strong>
                                <ul>
                                    {reasons.map((reason) => (
                                        <li key={reason}>{reason}</li>
                                    ))}
                                </ul>
                            </span>
                        )}
                    </span>
                )}
            </span>
        </span>
    );
}
