/*
 * Client-side mirror of backend/services/scan_inputs.py: which upload
 * names /api/v2/scans accepts and how they are routed. The backend
 * re-validates everything; this only avoids a pointless upload.
 */

export const MAX_FILES = 5;

export const SUPPORTED_FILES_TEXT =
    "package-lock.json, uv.lock, poetry.lock, Pipfile.lock, requirements.txt, " +
    "requirements-*.txt, requirements/*.txt, pyproject.toml, Pipfile";

// Lower-cased basename -> [ecosystem, role, format].
const EXACT_NAMES = {
    "package-lock.json": ["npm", "lockfile", "package-lock.json"],
    "uv.lock": ["pypi", "lockfile", "uv.lock"],
    "poetry.lock": ["pypi", "lockfile", "poetry.lock"],
    "pipfile.lock": ["pypi", "lockfile", "Pipfile.lock"],
    "requirements.txt": ["pypi", "lockfile", "requirements.txt"],
    "pyproject.toml": ["pypi", "manifest", "pyproject.toml"],
    pipfile: ["pypi", "manifest", "Pipfile"],
};

const REQUIREMENTS_VARIANT = /^requirements-[A-Za-z0-9._-]+\.txt$/i;

const REQUIREMENTS_DIRECTORY_FILE = /^[A-Za-z0-9._-]+\.txt$/i;

// What each format gives the analysis (shown next to the file).
export const FORMAT_NOTES = {
    "package-lock.json": "npm lockfile v3: full dependency graph",
    "uv.lock": "Python lockfile: full dependency graph",
    "poetry.lock": "Python lockfile: dependency graph (direct dependencies need pyproject.toml)",
    "Pipfile.lock": "Python lockfile: no dependency graph (no exposure or impact paths)",
    "requirements.txt":
        "Python requirements: a graph only with pip-compile '# via' annotations; only == pins are resolved",
    "pyproject.toml": "Manifest: marks direct dependencies; needs a Python lockfile",
    Pipfile: "Manifest: marks direct dependencies; needs a Python lockfile",
};

/*
 * {name, ecosystem, role, format} for a supported file name (the
 * backend's classify_filename), or null.
 */
export function classifyFilename(filename) {
    if (!filename) {
        return null;
    }

    const parts = String(filename)
        .replace(/\\/g, "/")
        .split("/")
        .filter((part) => part !== "" && part !== ".");
    const basename = parts.length ? parts[parts.length - 1] : "";
    const lowered = basename.toLowerCase();

    if (Object.prototype.hasOwnProperty.call(EXACT_NAMES, lowered)) {
        const [ecosystem, role, format] = EXACT_NAMES[lowered];

        return { name: basename, ecosystem, role, format };
    }

    if (REQUIREMENTS_VARIANT.test(basename)) {
        return { name: basename, ecosystem: "pypi", role: "lockfile", format: "requirements.txt" };
    }

    if (parts.length >= 2 && parts[parts.length - 2].toLowerCase() === "requirements" &&
        REQUIREMENTS_DIRECTORY_FILE.test(basename)) {
        return { name: `requirements/${basename}`, ecosystem: "pypi", role: "lockfile", format: "requirements.txt" };
    }

    return null;
}

/*
 * Validate a whole selection like build_scan_input does. Returns
 * {files: [{file, info}], errors: [message]}.
 */
export function validateSelection(files, maxBytes = 10 * 1024 * 1024) {
    const errors = [];
    const accepted = [];

    for (const file of files) {
        const info = classifyFilename(file.name);

        if (!info) {
            errors.push(`"${file.name}" is not a supported file. Supported: ${SUPPORTED_FILES_TEXT}.`);
            continue;
        }

        if (file.size === 0) {
            errors.push(`${info.name} is empty.`);
            continue;
        }

        accepted.push({ file, info });
    }

    if (files.length > MAX_FILES) {
        errors.push(`A scan accepts at most ${MAX_FILES} files.`);
    }

    for (const ecosystem of ["npm", "pypi"]) {
        const lockfiles = accepted.filter((item) => item.info.ecosystem === ecosystem && item.info.role === "lockfile");

        if (lockfiles.length > 1) {
            errors.push(`Upload at most one ${ecosystem === "npm" ? "npm" : "Python"} lockfile per scan.`);
        }
    }

    const manifests = accepted.filter((item) => item.info.role === "manifest").map((item) => item.info.format);

    if (new Set(manifests).size !== manifests.length) {
        errors.push("Each project manifest can be uploaded only once.");
    }

    if (manifests.length && !accepted.some((item) => item.info.ecosystem === "pypi" && item.info.role === "lockfile")) {
        errors.push(
            "pyproject.toml and Pipfile are only used together with a Python lockfile " +
            "(uv.lock, poetry.lock, Pipfile.lock or requirements.txt)."
        );
    }

    const total = accepted.reduce((sum, item) => sum + item.file.size, 0);

    if (total > maxBytes) {
        errors.push(`The selected files are too large (maximum total ${Math.round(maxBytes / 1024 / 1024)} MB).`);
    }

    if (!accepted.some((item) => item.info.role === "lockfile") && accepted.length) {
        errors.push("Add a lockfile: package-lock.json or a Python lockfile.");
    }

    return { files: accepted, errors };
}
