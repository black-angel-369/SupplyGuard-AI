/*
 * PyPI project-name validation, mirroring the backend
 * (ml_engines/package_acquisition/names.py::validate_pypi_name and
 * ml_engines/common/ecosystem.py): PEP 508 names (letters, digits,
 * ".", "_", "-", starting and ending with a letter or digit, case
 * insensitive), at most 200 characters, no surrounding whitespace or
 * control characters. PEP 503 normalization gives the canonical name:
 * "Requests_OAuthlib" and "requests-oauthlib" are the same project.
 *
 * Versions follow PEP 440 (names.py::validate_version uses
 * packaging.version.Version); pep440Pattern is the regex from PEP 440
 * Appendix B.
 */

export const MAX_PYPI_NAME_LENGTH = 200;

const PEP508_NAME = /^([A-Z0-9]|[A-Z0-9][A-Z0-9._-]*[A-Z0-9])$/i;

const PEP440_VERSION =
    /^v?(?:(?:[0-9]+)!)?[0-9]+(?:\.[0-9]+)*(?:[-_.]?(?:a|b|c|rc|alpha|beta|pre|preview)[-_.]?[0-9]*)?(?:(?:-[0-9]+)|(?:[-_.]?(?:post|rev|r)[-_.]?[0-9]*))?(?:[-_.]?dev[-_.]?[0-9]*)?(?:\+[a-z0-9]+(?:[-_.][a-z0-9]+)*)?$/i;

// eslint-disable-next-line no-control-regex
const CONTROL = /[\u0000-\u001f\u007f-\u009f]/;

export function normalizePypiName(name) {
    return String(name || "").replace(/[-_.]+/g, "-").toLowerCase();
}

export function validatePypiName(name) {
    if (typeof name !== "string" || !name) {
        return "Enter a PyPI project name.";
    }

    if (name.length > MAX_PYPI_NAME_LENGTH) {
        return `PyPI project names are at most ${MAX_PYPI_NAME_LENGTH} characters.`;
    }

    if (name !== name.trim() || CONTROL.test(name)) {
        return "PyPI project names cannot have surrounding spaces or control characters.";
    }

    if (!PEP508_NAME.test(name)) {
        return "Not a valid PyPI project name (letters, digits, . _ -, starting and ending with a letter or digit).";
    }

    return "";
}

export function isValidPypiName(name) {
    return validatePypiName(name) === "";
}

export function validatePypiVersion(version) {
    if (typeof version !== "string" || !version) {
        return "Enter a version.";
    }

    if (version.length > 128 || !/^[A-Za-z0-9.+!_-]+$/.test(version) || !PEP440_VERSION.test(version)) {
        return "PyPI versions must follow PEP 440, such as 1.2.3.";
    }

    return "";
}
