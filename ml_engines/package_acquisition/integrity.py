"""
Artifact integrity: Subresource Integrity strings (npm), hex digests
(PyPI, npm legacy shasum), and the integrity Finding raised on a
mismatch.

Digests are compared with hmac.compare_digest. sha1 is accepted only
when nothing stronger is available, and such a verification is
marked weak.
"""

import base64
import binascii
import hashlib
import hmac
import re
from dataclasses import dataclass

from ml_engines.common.finding import Evidence, Finding


# Strongest first.
ALGORITHMS = ("sha512", "sha384", "sha256", "sha1")

WEAK_ALGORITHMS = ("sha1",)

DIGEST_BYTES = {"sha512": 64, "sha384": 48, "sha256": 32, "sha1": 20}

SRI_TOKEN = re.compile(r"^(sha512|sha384|sha256|sha1)-([A-Za-z0-9+/]+={0,2})(?:\?.*)?$")

HEX_DIGEST = re.compile(r"^[0-9a-fA-F]+$")


class MalformedIntegrity(ValueError):
    """
    An integrity string that cannot be parsed.
    """


@dataclass(frozen=True)
class ExpectedDigest:
    """
    One digest to check against: algorithm, raw digest bytes, and
    where it came from (lockfile | registry).
    """

    algorithm: str
    digest: bytes
    source: str

    @property
    def weak(self) -> bool:
        return self.algorithm in WEAK_ALGORITHMS

    @property
    def hex(self) -> str:
        return self.digest.hex()

    def sri(self) -> str:
        return f"{self.algorithm}-{base64.b64encode(self.digest).decode('ascii')}"


@dataclass(frozen=True)
class VerificationResult:

    verified: bool
    algorithm: str
    source: str
    weak: bool
    expected_hex: str
    actual_hex: str

    def to_dict(self) -> dict:
        return {
            "verified": self.verified,
            "algorithm": self.algorithm,
            "source": self.source,
            "weak": self.weak,
        }


def parse_sri(value: str, source: str) -> ExpectedDigest:
    """
    The strongest digest in an SRI string ("sha512-<base64>", possibly
    several space-separated). Raises MalformedIntegrity.
    """

    if not isinstance(value, str) or not value.strip():
        raise MalformedIntegrity("integrity string is empty")

    found = {}

    for token in value.split():

        match = SRI_TOKEN.match(token)

        if not match:
            raise MalformedIntegrity("integrity string is not valid Subresource Integrity")

        algorithm = match.group(1)

        try:
            digest = base64.b64decode(match.group(2), validate=True)
        except (binascii.Error, ValueError):
            raise MalformedIntegrity("integrity digest is not valid base64") from None

        if len(digest) != DIGEST_BYTES[algorithm]:
            raise MalformedIntegrity("integrity digest has the wrong length")

        found.setdefault(algorithm, digest)

    for algorithm in ALGORITHMS:
        if algorithm in found:
            return ExpectedDigest(algorithm, found[algorithm], source)

    raise MalformedIntegrity("integrity string has no supported algorithm")


def parse_hex_digest(algorithm: str, value: str, source: str) -> ExpectedDigest:
    """
    ExpectedDigest from a hex digest (PyPI sha256, npm shasum).
    """

    if (
        algorithm not in DIGEST_BYTES
        or not isinstance(value, str)
        or not HEX_DIGEST.match(value)
        or len(value) != DIGEST_BYTES[algorithm] * 2
    ):
        raise MalformedIntegrity(f"{algorithm} digest is malformed")

    return ExpectedDigest(algorithm, bytes.fromhex(value), source)


def verify(data: bytes, expected: ExpectedDigest) -> VerificationResult:
    """
    Compare data's digest with expected (constant time).
    """

    actual = hashlib.new(expected.algorithm, data).digest()

    return VerificationResult(
        verified=hmac.compare_digest(actual, expected.digest),
        algorithm=expected.algorithm,
        source=expected.source,
        weak=expected.weak,
        expected_hex=expected.hex,
        actual_hex=actual.hex(),
    )


def sri_of(data: bytes) -> str:
    """
    "sha512-<base64>" of data.
    """

    return "sha512-" + base64.b64encode(hashlib.sha512(data).digest()).decode("ascii")


def integrity_finding(
    ecosystem: str,
    package: str,
    version: str,
    result: VerificationResult,
    artifact: str,
    url_host: str | None,
) -> Finding:
    """
    High-severity finding for a downloaded artifact that does not
    match its expected digest. Evidence holds the algorithm and digest
    prefixes, never artifact content.
    """

    from_lockfile = result.source == "lockfile"
    category = "lockfile_integrity_mismatch" if from_lockfile else "registry_integrity_mismatch"
    expected_from = "the lockfile" if from_lockfile else "the registry metadata"

    return Finding(
        engine="integrity",
        ecosystem=ecosystem,
        package=package,
        version=version,
        category=category,
        title="Downloaded package does not match its recorded integrity",
        description=(
            f"The {result.algorithm} digest of {artifact} downloaded from the "
            f"registry differs from the digest in {expected_from}. The artifact "
            "was not analyzed."
        ),
        severity="high",
        signal_strength=1.0,
        confidence=0.9 if not result.weak else 0.7,
        status="observed",
        evidence=[
            Evidence(
                kind="integrity_mismatch",
                description=f"expected digest from {expected_from} vs downloaded artifact",
                data={
                    "artifact": artifact,
                    "algorithm": result.algorithm,
                    "expected_prefix": result.expected_hex[:16],
                    "actual_prefix": result.actual_hex[:16],
                    "expected_source": result.source,
                    "registry_host": url_host,
                    "weak_algorithm": result.weak,
                },
            )
        ],
        recommendations=[
            "Do not install this lockfile until the mismatch is explained.",
            "Regenerate the lockfile from a trusted environment and compare.",
        ],
        limitations=[
            "A mismatch can also come from a republished artifact or a "
            "corrupted lockfile; it is not proof of tampering by itself.",
        ] + (["The expected digest is sha1, which is a weak algorithm."] if result.weak else []),
    )
