import { useCallback, useMemo } from "react";
import { useSearchParams } from "react-router-dom";

/*
 * Filters persisted in the URL query (?eco=pypi&level=high&q=...), so
 * a filtered view can be bookmarked and survives navigation.
 *
 * Keys: eco (all / npm / pypi), engine, severity, level, category,
 * scope (select); introduced, direct (checkbox: "1" when on); q (text).
 * A default-on checkbox switched off is stored as an empty value.
 */

export const FILTER_KEYS = ["eco", "engine", "severity", "level", "category", "scope", "introduced", "direct", "q"];

export function useUrlFilters(defaults = {}) {
    const [params, setParams] = useSearchParams();
    const defaultsKey = JSON.stringify(defaults);

    const values = useMemo(() => {
        const parsedDefaults = JSON.parse(defaultsKey);
        const result = {};

        for (const key of FILTER_KEYS) {
            result[key] = params.get(key) ?? parsedDefaults[key] ?? "";
        }

        return result;
    }, [params, defaultsKey]);

    const setValue = useCallback(
        (key, value) => {
            const parsedDefaults = JSON.parse(defaultsKey);

            setParams(
                (previous) => {
                    const next = new URLSearchParams(previous);

                    if (value === "" || value === undefined || value === null || value === false) {
                        if (parsedDefaults[key]) {
                            next.set(key, "");
                        } else {
                            next.delete(key);
                        }
                    } else {
                        next.set(key, value === true ? "1" : String(value));
                    }

                    return next;
                },
                { replace: true }
            );
        },
        [setParams, defaultsKey]
    );

    const reset = useCallback(() => {
        setParams(
            (previous) => {
                const next = new URLSearchParams(previous);

                FILTER_KEYS.forEach((key) => next.delete(key));

                return next;
            },
            { replace: true }
        );
    }, [setParams]);

    return [values, setValue, reset];
}

// Text search over the given string fields (case-insensitive).
export function matchesText(query, ...fields) {
    const needle = String(query || "").trim().toLowerCase();

    return !needle || fields.some((field) => String(field ?? "").toLowerCase().includes(needle));
}

export function matchesEcosystem(value, ecosystem) {
    return !value || value === "all" || value === ecosystem;
}
