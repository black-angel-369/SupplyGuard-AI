"""
Package ecosystems supported by SupplyGuard (stdlib only).

Import with package-style imports:

    from ml_engines.common.ecosystem import Ecosystem, normalize_name
"""

import re
from dataclasses import dataclass
from enum import Enum


class Ecosystem(str, Enum):

    NPM = "npm"
    PYPI = "pypi"


# npm's own limit for package names (validate-npm-package-name).
MAX_NPM_NAME_LENGTH = 214

# PEP 508 project name: letters, digits, ".", "_", "-", starting and
# ending with a letter or digit.
PYPI_NAME_PATTERN = re.compile(
    r"^([A-Z0-9]|[A-Z0-9][A-Z0-9._-]*[A-Z0-9])$",
    re.IGNORECASE,
)

PYPI_SEPARATORS = re.compile(r"[-_.]+")


def to_ecosystem(value):
    """
    Return value as an Ecosystem; ValueError if it is not one.
    """

    if isinstance(value, Ecosystem):
        return value

    try:
        return Ecosystem(value)
    except ValueError:
        raise ValueError(
            f"Unknown ecosystem {value!r}; expected one of "
            f"{', '.join(item.value for item in Ecosystem)}."
        ) from None


def has_control_characters(text):

    return any(
        ord(character) < 32 or 0x7F <= ord(character) <= 0x9F
        for character in text
    )


def normalize_name(ecosystem, name):
    """
    Canonical package name for comparisons and node IDs.

    npm:  unchanged once validated (npm names are case-sensitive
          historically, and scoped names keep their "@scope/").
    pypi: PEP 503 normalization, re.sub(r"[-_.]+", "-", name).lower().

    Raises ValueError for names the ecosystem cannot contain.
    """

    ecosystem = to_ecosystem(ecosystem)

    if not isinstance(name, str) or not name:
        raise ValueError("Package name must be a non-empty string.")

    if name != name.strip() or has_control_characters(name):
        raise ValueError(
            "Package name must not contain surrounding whitespace "
            "or control characters."
        )

    if ecosystem is Ecosystem.NPM:

        if len(name) > MAX_NPM_NAME_LENGTH or " " in name:
            raise ValueError("Invalid npm package name.")

        return name

    if not PYPI_NAME_PATTERN.match(name):
        raise ValueError("Invalid PyPI project name.")

    return PYPI_SEPARATORS.sub("-", name).lower()


@dataclass(frozen=True)
class PackageRef:
    """
    One package version in one ecosystem. name is stored as given;
    key uses the normalized name.
    """

    ecosystem: Ecosystem
    name: str
    version: str

    def __post_init__(self):

        object.__setattr__(self, "ecosystem", to_ecosystem(self.ecosystem))

        # Validates the name.
        normalize_name(self.ecosystem, self.name)

        if not isinstance(self.version, str) or not self.version:
            raise ValueError("Package version must be a non-empty string.")

    @property
    def normalized_name(self):
        return normalize_name(self.ecosystem, self.name)

    @property
    def key(self):
        """
        "<ecosystem>::<normalized name>@<version>".
        """

        return (
            f"{self.ecosystem.value}::{self.normalized_name}"
            f"@{self.version}"
        )
