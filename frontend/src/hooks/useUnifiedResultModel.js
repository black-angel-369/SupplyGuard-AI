import { useMemo } from "react";
import { packageKey } from "../utils/format";

/*
 * Everything the Phase 8 pages derive from one /api/v2 result
 * (UnifiedScanResult, schema "3.0"), computed once per result.
 *
 * Engine sections may be missing (engine unavailable, older stored
 * result, investigation mode): every accessor returns null / [] then,
 * and pages render an "engine unavailable for this scan" state.
 */

const asArray = (value) => (Array.isArray(value) ? value : []);

const asObject = (value) => (value && typeof value === "object" && !Array.isArray(value) ? value : {});

function indexBy(items, keyOf) {
    const map = new Map();

    for (const item of items) {
        map.set(keyOf(item), item);
    }

    return map;
}

function engineSection(engines, name) {
    const entry = engines[name];

    if (!entry) {
        return { status: "missing", detail: null, coverage: null };
    }

    return { status: entry.status, detail: entry.detail ?? null, coverage: entry.coverage ?? null };
}

export function buildUnifiedModel(result) {
    if (!result || typeof result !== "object") {
        return null;
    }

    const engines = asObject(result.engines);
    const unified = result.unified || null;
    const packages = asArray(result.packages);
    const findings = asArray(result.findings);
    const project = asObject(result.project);
    const scan = asObject(result.scan);

    const findingsById = indexBy(findings, (finding) => finding.id);

    const behavioral = engineSection(engines, "behavioral");
    const maintainer = engineSection(engines, "maintainer");
    const typosquat = engineSection(engines, "typosquat");
    const exposure = engineSection(engines, "exposure");
    const acquisition = engineSection(engines, "package_acquisition");

    const behavioralPackages = asArray(behavioral.coverage?.packages);
    const maintainerPackages = asArray(maintainer.coverage?.packages);
    const typosquatSignals = asArray(typosquat.coverage?.package_signals);
    const typosquatDetections = asArray(typosquat.coverage?.detections);
    const exposureReports = asArray(exposure.coverage?.reports);

    const behavioralByKey = indexBy(behavioralPackages, (item) => packageKey(item.ecosystem, item.name, item.version));
    const maintainerByKey = indexBy(maintainerPackages, (item) => packageKey(item.ecosystem, item.name, item.version));
    const typosquatByName = indexBy(
        typosquatDetections,
        (item) => packageKey(item.ecosystem || "npm", item.package, "*")
    );
    const typosquatSignalByName = indexBy(
        typosquatSignals,
        (item) => packageKey(item.ecosystem || "npm", item.package, "*")
    );
    const exposureById = indexBy(exposureReports, (report) => report.id);

    const ecosystems = Object.keys(asObject(project.ecosystems)).length
        ? Object.keys(project.ecosystems)
        : [...new Set(packages.map((item) => item.ecosystem))];

    const flatInputs = Object.entries(asObject(project.ecosystems))
        .filter(([, entry]) => entry.graph_available === false && project.mode !== "investigate")
        .map(([ecosystem]) => ecosystem);

    const analyzed = packages.filter((item) => item.status === "analyzed");
    const budget = asObject(scan.budget);

    const findingsFor = (pkg) => asArray(pkg?.findings_ids).map((id) => findingsById.get(id)).filter(Boolean);

    const viewsFor = (pkg) => {
        if (!pkg) {
            return null;
        }

        const key = packageKey(pkg.ecosystem, pkg.package, pkg.version);
        const nameKey = packageKey(pkg.ecosystem, pkg.package, "*");

        return {
            behavioral: behavioralByKey.get(key) || null,
            maintainer: maintainerByKey.get(key) || null,
            typosquat: typosquatByName.get(nameKey) || null,
            typosquatSignal: typosquatSignalByName.get(nameKey) || null,
            exposure: asArray(pkg.node_ids).map((id) => exposureById.get(id)).filter(Boolean),
            findings: findingsFor(pkg),
        };
    };

    return {
        result,
        scanId: result.scan_id,
        schemaVersion: result.schema_version,
        isV3: Boolean(unified && Array.isArray(result.packages)),
        mode: scan.mode || project.mode || "scan",
        scan,
        project,
        projectName: project.name || scan.input_name || "Scan",
        unified,
        legacyScan: result.legacy_scan || null,
        ecosystemResults: asObject(result.ecosystems),
        graph: result.graph || null,
        engines,
        packages,
        analyzed,
        top10: analyzed.filter((item) => (item.priority ?? 0) > 0).slice(0, 10),
        findings,
        findingsById,
        findingsFor,
        viewsFor,
        packageByKey: indexBy(packages, (item) => packageKey(item.ecosystem, item.package, item.version)),
        packageByNode: new Map(packages.flatMap((item) => asArray(item.node_ids).map((id) => [id, item]))),
        ecosystems,
        flatInputs,
        coverage: unified?.coverage || null,
        behavioralPercent: unified?.coverage?.engines?.behavioral?.percent ?? null,
        partial: Boolean(budget.partial),
        partialReasons: asArray(budget.reasons),
        behavioral: { ...behavioral, packages: behavioralPackages, byKey: behavioralByKey },
        maintainer: { ...maintainer, packages: maintainerPackages, byKey: maintainerByKey },
        typosquat: { ...typosquat, signals: typosquatSignals, detections: typosquatDetections },
        exposure: { ...exposure, reports: exposureReports, byId: exposureById },
        acquisition,
    };
}

export function useUnifiedResultModel(result) {
    return useMemo(() => buildUnifiedModel(result), [result]);
}
