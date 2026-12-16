"""
Package-name validation and registry URL paths.

Every URL the acquisition layer builds goes through these functions;
callers must never put an unvalidated name into a URL.
"""

import re
from urllib.parse import quote

from ml_engines.common.ecosystem import Ecosystem, normalize_name


MAX_NPM_NAME_LENGTH = 214

# URL-safe characters npm allows in a name (validate-npm-package-name).
NPM_PART = r"[a-z0-9~-][a-z0-9._~-]*"

NPM_PART_LEGACY = r"[A-Za-z0-9~-][A-Za-z0-9._~-]*"

NPM_NAME = re.compile(rf"^(?:@{NPM_PART}/)?{NPM_PART}$")

NPM_NAME_LEGACY = re.compile(rf"^(?:@{NPM_PART}/)?{NPM_PART_LEGACY}$")

MAX_PYPI_NAME_LENGTH = 200


class InvalidPackageName(ValueError):
    """
    The name cannot be used to build a registry URL. The message never
    repeats the name.
    """


def validate_npm_name(name: str, legacy: bool = False) -> str:
    """
    Return name if it follows npm's naming rules, else raise
    InvalidPackageName.

    Rules: lowercase; optional "@scope/"; at most 214 characters;
    URL-safe characters only (a-z 0-9 - . _ ~); no leading "." or "_";
    no path separators other than the single scope "/", no "..", no
    whitespace or control characters.

    legacy=True also accepts uppercase letters in the unscoped part:
    npm no longer allows them for new packages, but old packages such
    as "JSONStream" still exist and are installed from the registry.
    """

    if not isinstance(name, str) or not name:
        raise InvalidPackageName("npm package name must be a non-empty string.")

    if len(name) > MAX_NPM_NAME_LENGTH:
        raise InvalidPackageName(
            f"npm package names are at most {MAX_NPM_NAME_LENGTH} characters."
        )

    if ".." in name or "\\" in name or name.count("/") > (1 if name.startswith("@") else 0):
        raise InvalidPackageName("npm package name contains a path component.")

    pattern = NPM_NAME_LEGACY if legacy else NPM_NAME

    if not pattern.match(name):
        raise InvalidPackageName("npm package name does not follow npm naming rules.")

    return name


def registry_path(name: str) -> str:
    """
    URL path segment for a packument: "express", "@babel%2Fcore".
    """

    validate_npm_name(name, legacy=True)

    if name.startswith("@"):
        scope, package = name.split("/", 1)
        return f"{scope}%2F{package}"

    return name


def tarball_basename(name: str) -> str:
    """
    The file-name part of an npm tarball: "core" for "@babel/core".
    """

    validate_npm_name(name, legacy=True)

    return name.split("/")[-1]


def downloads_path(name: str) -> str:
    """
    Path segment for api.npmjs.org/downloads/point/<period>/<name>
    (scoped names keep their "/").
    """

    validate_npm_name(name, legacy=True)

    return name


def validate_pypi_name(name: str) -> str:
    """
    PEP 503 normalized project name, or InvalidPackageName.
    """

    if not isinstance(name, str) or len(name) > MAX_PYPI_NAME_LENGTH:
        raise InvalidPackageName("PyPI project name is invalid.")

    try:
        return normalize_name(Ecosystem.PYPI, name)
    except ValueError:
        raise InvalidPackageName("PyPI project name is invalid.") from None


MAX_VERSION_LENGTH = 128

# SemVer 2.0 (npm publishes only valid SemVer versions).
NPM_VERSION = re.compile(
    r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)"
    r"(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$"
)

PYPI_VERSION_CHARACTERS = re.compile(r"^[A-Za-z0-9.+!_-]+$")


class InvalidPackageVersion(ValueError):
    """
    The version is not a valid version of the ecosystem. The message
    never repeats the version.
    """


def validate_version(ecosystem, version: str) -> str:
    """
    Return version if it is a concrete SemVer (npm) or PEP 440 (PyPI)
    version, else raise InvalidPackageVersion (Phase 7, investigation
    mode input).
    """

    if not isinstance(version, str) or not version or len(version) > MAX_VERSION_LENGTH:
        raise InvalidPackageVersion("Package version is invalid.")

    if Ecosystem(ecosystem) is Ecosystem.NPM:
        if not NPM_VERSION.match(version):
            raise InvalidPackageVersion("npm version must be a SemVer version such as 1.2.3.")

        return version

    from packaging.version import InvalidVersion, Version

    if not PYPI_VERSION_CHARACTERS.match(version):
        raise InvalidPackageVersion("PyPI version must be a PEP 440 version such as 1.2.3.")

    try:
        Version(version)
    except InvalidVersion:
        raise InvalidPackageVersion("PyPI version must be a PEP 440 version such as 1.2.3.") from None

    return version


def pypi_path(name: str) -> str:
    """
    URL path segment for a normalized PyPI project name.
    """

    return quote(validate_pypi_name(name), safe="")
