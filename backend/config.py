"""
Centralized SupplyGuard configuration.

Every setting comes from a SUPPLYGUARD_* environment variable, read
once at startup by load_settings(). Invalid values raise
RuntimeError so a misconfigured server fails to start instead of
running with a surprising limit.

backend/main.py re-exports get_cors_origins, get_positive_int_env,
format_byte_size and DEFAULT_CORS_ORIGINS for backward compatibility.
"""

import os
from dataclasses import dataclass
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parent.parent

DEFAULT_CORS_ORIGINS = [
    "http://localhost:5173",
    "http://127.0.0.1:5173",
    "http://localhost:5174",
    "http://127.0.0.1:5174",
    "http://localhost:3000",
    "http://127.0.0.1:3000",
]

DEFAULT_DATA_DIR = PROJECT_ROOT / ".supplyguard" / "data"

DEFAULT_CACHE_DIR = PROJECT_ROOT / ".supplyguard" / "cache"

DEFAULT_REGISTRY_URL = "https://registry.npmjs.org"

TRUE_VALUES = {"1", "true", "yes", "on"}

FALSE_VALUES = {"0", "false", "no", "off"}


def get_cors_origins():
    """
    Comma-separated SUPPLYGUARD_CORS_ORIGINS, or the local
    development origins when unset or empty.
    """

    configured = os.environ.get(
        "SUPPLYGUARD_CORS_ORIGINS",
        ""
    )

    origins = [
        origin.strip().rstrip("/")
        for origin in configured.split(",")
        if origin.strip()
    ]

    return origins or list(DEFAULT_CORS_ORIGINS)


def get_positive_int_env(name, default):

    value = os.environ.get(name)

    if value is None or not value.strip():
        return default

    try:
        number = int(value)
    except ValueError:
        raise RuntimeError(
            f"{name} must be a positive integer, got {value!r}."
        ) from None

    if number <= 0:
        raise RuntimeError(
            f"{name} must be a positive integer, got {value!r}."
        )

    return number


def get_bool_env(name, default):
    """
    0/1 (also false/true, no/yes, off/on), case-insensitive.
    """

    value = os.environ.get(name)

    if value is None or not value.strip():
        return default

    normalized = value.strip().lower()

    if normalized in TRUE_VALUES:
        return True

    if normalized in FALSE_VALUES:
        return False

    raise RuntimeError(
        f"{name} must be 0 or 1, got {value!r}."
    )


def get_directory_env(name, default):
    """
    Absolute directory path. Relative values are resolved against
    the project root, not the current working directory, so the
    backend finds the same data whichever folder it starts from.
    """

    value = os.environ.get(name)

    if value is None or not value.strip():
        return Path(default).resolve()

    path = Path(value.strip())

    if not path.is_absolute():
        path = PROJECT_ROOT / path

    return path.resolve()


def get_url_env(name, default):

    value = os.environ.get(name)

    if value is None or not value.strip():
        return default

    url = value.strip().rstrip("/")

    scheme, _, host = url.partition("://")

    if scheme not in ("https", "http") or not host:
        raise RuntimeError(
            f"{name} must be an http(s) URL, got {value!r}."
        )

    return url


def format_byte_size(size):
    """
    "10 MB" for whole megabytes, otherwise "51,200 bytes".
    """

    megabyte = 1024 * 1024

    if size % megabyte == 0:
        return f"{size // megabyte} MB"

    return f"{size:,} bytes"


def ensure_directory(path, base):
    """
    Create path (and parents) if needed and return it resolved.
    Raises RuntimeError if it does not resolve inside base, e.g.
    through a symlink or "..".
    """

    resolved_base = Path(base).resolve()
    resolved = Path(path).resolve()

    if not resolved.is_relative_to(resolved_base):
        raise RuntimeError(
            f"{resolved} is outside the configured directory "
            f"{resolved_base}."
        )

    resolved.mkdir(parents=True, exist_ok=True)

    # Re-check after creation in case a component was a symlink.
    if not resolved.resolve().is_relative_to(resolved_base):
        raise RuntimeError(
            f"{resolved} is outside the configured directory "
            f"{resolved_base}."
        )

    return resolved


@dataclass(frozen=True)
class Settings:
    """
    Startup configuration. See CLAUDE.md for the variable table.
    """

    cors_origins: tuple

    # Upload / parse limits (v1 and v2).
    max_upload_bytes: int = 10 * 1024 * 1024
    max_packages: int = 20_000

    # Local storage.
    data_dir: Path = DEFAULT_DATA_DIR
    cache_dir: Path = DEFAULT_CACHE_DIR

    # Registry access (used from Phase 2 on).
    offline: bool = False
    registry_url: str = DEFAULT_REGISTRY_URL
    http_timeout_seconds: int = 15
    fetch_concurrency: int = 12
    deep_scan_limit: int = 50

    # Job runner and storage.
    scan_workers: int = 2
    job_retention: int = 50

    # Package acquisition limits (used from Phase 2 on).
    max_tarball_bytes: int = 20 * 1024 * 1024
    max_extracted_bytes: int = 100 * 1024 * 1024
    max_archive_files: int = 5000
    max_packument_bytes: int = 64 * 1024 * 1024
    packument_ttl_hours: int = 24

    # Phase 7: soft time budget of one /api/v2 scan (seconds).
    scan_budget_seconds: float = 150.0

    # Phase 10: POST /api/v2/scans submissions per client IP per minute.
    scan_rate_limit_per_minute: int = 10

    @property
    def database_path(self):
        return self.data_dir / "supplyguard.db"


def load_settings():
    """
    Read every SUPPLYGUARD_* variable. Raises RuntimeError on an
    invalid value.
    """

    return Settings(
        cors_origins=tuple(get_cors_origins()),
        max_upload_bytes=get_positive_int_env(
            "SUPPLYGUARD_MAX_UPLOAD_BYTES", 10 * 1024 * 1024
        ),
        max_packages=get_positive_int_env(
            "SUPPLYGUARD_MAX_PACKAGES", 20_000
        ),
        data_dir=get_directory_env(
            "SUPPLYGUARD_DATA_DIR", DEFAULT_DATA_DIR
        ),
        cache_dir=get_directory_env(
            "SUPPLYGUARD_CACHE_DIR", DEFAULT_CACHE_DIR
        ),
        offline=get_bool_env("SUPPLYGUARD_OFFLINE", False),
        registry_url=get_url_env(
            "SUPPLYGUARD_REGISTRY_URL", DEFAULT_REGISTRY_URL
        ),
        http_timeout_seconds=get_positive_int_env(
            "SUPPLYGUARD_HTTP_TIMEOUT_SECONDS", 15
        ),
        fetch_concurrency=get_positive_int_env(
            "SUPPLYGUARD_FETCH_CONCURRENCY", 12
        ),
        deep_scan_limit=get_positive_int_env(
            "SUPPLYGUARD_DEEP_SCAN_LIMIT", 50
        ),
        scan_workers=get_positive_int_env(
            "SUPPLYGUARD_SCAN_WORKERS", 2
        ),
        job_retention=get_positive_int_env(
            "SUPPLYGUARD_JOB_RETENTION", 50
        ),
        max_tarball_bytes=get_positive_int_env(
            "SUPPLYGUARD_MAX_TARBALL_BYTES", 20 * 1024 * 1024
        ),
        max_extracted_bytes=get_positive_int_env(
            "SUPPLYGUARD_MAX_EXTRACTED_BYTES", 100 * 1024 * 1024
        ),
        max_archive_files=get_positive_int_env(
            "SUPPLYGUARD_MAX_ARCHIVE_FILES", 5000
        ),
        max_packument_bytes=get_positive_int_env(
            "SUPPLYGUARD_MAX_PACKUMENT_BYTES", 64 * 1024 * 1024
        ),
        packument_ttl_hours=get_positive_int_env(
            "SUPPLYGUARD_PACKUMENT_TTL_HOURS", 24
        ),
        scan_budget_seconds=float(get_positive_int_env(
            "SUPPLYGUARD_SCAN_BUDGET_SECONDS", 150
        )),
        scan_rate_limit_per_minute=get_positive_int_env(
            "SUPPLYGUARD_SCAN_RATE_LIMIT_PER_MINUTE", 10
        ),
    )
