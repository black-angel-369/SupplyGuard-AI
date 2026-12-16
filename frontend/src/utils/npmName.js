/*
 * npm package-name validation, mirroring the Phase 2 validator
 * (ml_engines/package_acquisition/names.py::validate_npm_name).
 *
 * Rules: optional "@scope/"; at most 214 characters; URL-safe
 * characters only (a-z 0-9 - . _ ~); no leading "." or "_"; no path
 * separators other than the single scope "/"; no ".." or "\".
 * legacy=true (what investigation mode uses) also accepts uppercase
 * letters in the unscoped part, for old packages such as "JSONStream".
 *
 * validateNpmName returns "" for a valid name, else a message that
 * does not repeat the name.
 */

export const MAX_NPM_NAME_LENGTH = 214;

const PART = "[a-z0-9~-][a-z0-9._~-]*";

const PART_LEGACY = "[A-Za-z0-9~-][A-Za-z0-9._~-]*";

const NPM_NAME = new RegExp(`^(?:@${PART}/)?${PART}$`);

const NPM_NAME_LEGACY = new RegExp(`^(?:@${PART}/)?${PART_LEGACY}$`);

export function validateNpmName(name, { legacy = true } = {}) {
    if (typeof name !== "string" || !name) {
        return "Enter an npm package name.";
    }

    if (name.length > MAX_NPM_NAME_LENGTH) {
        return `npm package names are at most ${MAX_NPM_NAME_LENGTH} characters.`;
    }

    const slashes = (name.match(/\//g) || []).length;

    if (name.includes("..") || name.includes("\\") || slashes > (name.startsWith("@") ? 1 : 0)) {
        return "npm package names cannot contain path components.";
    }

    if (!(legacy ? NPM_NAME_LEGACY : NPM_NAME).test(name)) {
        return "Not a valid npm package name (lowercase letters, digits, - . _ ~, optional @scope/).";
    }

    return "";
}

export function isValidNpmName(name, options) {
    return validateNpmName(name, options) === "";
}

// SemVer 2.0, as names.py::validate_version (npm publishes SemVer only).
const SEMVER =
    /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$/;

export function validateNpmVersion(version) {
    if (typeof version !== "string" || !version) {
        return "Enter a version.";
    }

    if (version.length > 128 || !SEMVER.test(version)) {
        return "npm versions must be SemVer, such as 1.2.3.";
    }

    return "";
}
