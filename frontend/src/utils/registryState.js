// Maintainer S12 evidence states meaning "the registry does not serve this
// version" (mirrors REGISTRY_MISSING_STATES in unified_risk.py).
const REGISTRY_MISSING_STATES = new Set(["installed_not_in_registry", "unpublished", "tombstoned"]);

/*
 * Sorted "name@version" labels of the package versions the registry no
 * longer serves, from the maintainer findings' evidence.
 */
export function removedVersions(findings = []) {
    const seen = new Map();

    for (const finding of findings) {
        if (finding?.engine !== "maintainer" || finding.status !== "observed") {
            continue;
        }

        const state = (finding.evidence || []).map((item) => item?.data?.state).find((value) => REGISTRY_MISSING_STATES.has(value));

        if (state) {
            const label = `${finding.package}@${finding.version}`;
            seen.set(`${finding.ecosystem}::${label}`, label);
        }
    }

    return [...seen.values()].sort();
}
