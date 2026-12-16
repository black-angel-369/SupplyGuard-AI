/*
 * Human labels for finding categories (behavioral rule table
 * ml_engines/behavioral/capability_rules.py, maintainer signal names,
 * typosquat, integrity) and the Python-specific behavioral vectors.
 */

import { humanize } from "./format";

const CATEGORY_LABELS = {
    // behavioral
    install_script: "Install-time execution",
    import_time_execution: "Import-time side effect",
    release_artifact: "Release artifact anomaly",
    network_access: "Network access",
    process_execution: "Process execution",
    dynamic_code_execution: "Dynamic code execution",
    obfuscation: "Obfuscation",
    env_access: "Environment access",
    credential_access: "Credential access",
    filesystem_destructive: "Destructive filesystem access",
    combination: "Combination pattern",
    native_binary: "Native binary",
    compiled_bytecode: "Compiled bytecode",
    minified_code: "Minified code",
    archive_anomaly: "Archive anomaly",
    entry_point_change: "Entry point change",
    dependency_change: "Dependency change",
    // typosquat / integrity
    typosquat: "Typosquat suspicion",
    lockfile_integrity_mismatch: "Lockfile integrity mismatch",
    registry_integrity_mismatch: "Registry integrity mismatch",
};

// Python-specific vectors, by behavioral rule id.
export const PYTHON_VECTORS = {
    "py.setup.cmdclass_override": "Install-time vector: setup.py command override",
    "py.pth.exec_line": "Import-time side effect: .pth file runs at every interpreter start",
    "combo.import_time_exfiltration": "Import-time side effect: network + environment access in __init__.py",
    "release.artifact_divergence": "sdist / wheel divergence",
    "release.sdist_only": "sdist-only release (build code runs at install)",
    "combo.sdist_only_setup_change": "sdist-only release with a changed setup.py",
    "combo.install_time_network": "Install-time vector: network or process access in install code",
};

// Python-specific category groups shown on the behavioral page.
export const PYTHON_CATEGORY_GROUPS = [
    { key: "install", label: "Install-time vectors", categories: ["install_script"] },
    { key: "import", label: "Import-time side effects (incl. .pth)", categories: ["import_time_execution"] },
    { key: "artifact", label: "sdist / wheel divergence and release anomalies", categories: ["release_artifact"] },
];

export function categoryLabel(category) {
    if (!category) {
        return "Unknown";
    }

    if (category.startsWith("combination:")) {
        return `Maintainer combination: ${humanize(category.slice("combination:".length))}`;
    }

    return CATEGORY_LABELS[category] || humanize(category);
}

// The rule ids a finding's evidence names.
export function findingRuleIds(finding) {
    return [...new Set((finding?.evidence || []).map((item) => item?.data?.rule_id).filter(Boolean))];
}

export function pythonVector(finding) {
    if (finding?.ecosystem !== "pypi") {
        return null;
    }

    return findingRuleIds(finding).map((id) => PYTHON_VECTORS[id]).find(Boolean) || null;
}
