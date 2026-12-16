from pathlib import Path

import pytest

from backend.config import (
    DEFAULT_CACHE_DIR,
    DEFAULT_DATA_DIR,
    PROJECT_ROOT,
    ensure_directory,
    load_settings,
)


POSITIVE_INT_SETTINGS = {
    "SUPPLYGUARD_HTTP_TIMEOUT_SECONDS": ("http_timeout_seconds", 15),
    "SUPPLYGUARD_FETCH_CONCURRENCY": ("fetch_concurrency", 12),
    "SUPPLYGUARD_DEEP_SCAN_LIMIT": ("deep_scan_limit", 50),
    "SUPPLYGUARD_SCAN_WORKERS": ("scan_workers", 2),
    "SUPPLYGUARD_MAX_TARBALL_BYTES": ("max_tarball_bytes", 20971520),
    "SUPPLYGUARD_MAX_EXTRACTED_BYTES": ("max_extracted_bytes", 104857600),
    "SUPPLYGUARD_MAX_ARCHIVE_FILES": ("max_archive_files", 5000),
    "SUPPLYGUARD_MAX_PACKUMENT_BYTES": ("max_packument_bytes", 67108864),
    "SUPPLYGUARD_PACKUMENT_TTL_HOURS": ("packument_ttl_hours", 24),
    "SUPPLYGUARD_JOB_RETENTION": ("job_retention", 50),
    "SUPPLYGUARD_MAX_UPLOAD_BYTES": ("max_upload_bytes", 10485760),
    "SUPPLYGUARD_MAX_PACKAGES": ("max_packages", 20000),
}


@pytest.fixture
def clean_environment(monkeypatch):

    for name in list(POSITIVE_INT_SETTINGS) + [
        "SUPPLYGUARD_DATA_DIR",
        "SUPPLYGUARD_CACHE_DIR",
        "SUPPLYGUARD_OFFLINE",
        "SUPPLYGUARD_REGISTRY_URL",
    ]:
        monkeypatch.delenv(name, raising=False)


def test_defaults(clean_environment):

    settings = load_settings()

    for attribute, default in POSITIVE_INT_SETTINGS.values():
        assert getattr(settings, attribute) == default, attribute

    assert settings.data_dir == DEFAULT_DATA_DIR.resolve()
    assert settings.cache_dir == DEFAULT_CACHE_DIR.resolve()
    assert settings.data_dir == PROJECT_ROOT / ".supplyguard" / "data"
    assert settings.offline is False
    assert settings.registry_url == "https://registry.npmjs.org"
    assert settings.database_path == settings.data_dir / "supplyguard.db"


def test_settings_are_frozen(clean_environment):

    with pytest.raises(AttributeError):
        load_settings().scan_workers = 9


@pytest.mark.parametrize("name", sorted(POSITIVE_INT_SETTINGS))
@pytest.mark.parametrize("value", ["abc", "0", "-5", "1.5"])
def test_invalid_positive_integers_raise(clean_environment, monkeypatch, name, value):

    monkeypatch.setenv(name, value)

    with pytest.raises(RuntimeError, match=name):
        load_settings()


@pytest.mark.parametrize("name", sorted(POSITIVE_INT_SETTINGS))
def test_positive_integers_from_environment(clean_environment, monkeypatch, name):

    monkeypatch.setenv(name, "7")

    attribute, _ = POSITIVE_INT_SETTINGS[name]

    assert getattr(load_settings(), attribute) == 7


@pytest.mark.parametrize("value, expected", [
    ("1", True), ("true", True), ("YES", True), ("0", False), ("off", False), ("", False),
])
def test_offline_flag(clean_environment, monkeypatch, value, expected):

    monkeypatch.setenv("SUPPLYGUARD_OFFLINE", value)

    assert load_settings().offline is expected


def test_invalid_offline_flag_raises(clean_environment, monkeypatch):

    monkeypatch.setenv("SUPPLYGUARD_OFFLINE", "maybe")

    with pytest.raises(RuntimeError, match="SUPPLYGUARD_OFFLINE"):
        load_settings()


def test_registry_url(clean_environment, monkeypatch):

    monkeypatch.setenv("SUPPLYGUARD_REGISTRY_URL", " https://npm.example.com/ ")

    assert load_settings().registry_url == "https://npm.example.com"


@pytest.mark.parametrize("value", ["ftp://npm.example.com", "npm.example.com", "https://"])
def test_invalid_registry_url_raises(clean_environment, monkeypatch, value):

    monkeypatch.setenv("SUPPLYGUARD_REGISTRY_URL", value)

    with pytest.raises(RuntimeError, match="SUPPLYGUARD_REGISTRY_URL"):
        load_settings()


def test_directories_from_environment(clean_environment, monkeypatch, tmp_path):

    monkeypatch.setenv("SUPPLYGUARD_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("SUPPLYGUARD_CACHE_DIR", "relative/cache")

    settings = load_settings()

    assert settings.data_dir == (tmp_path / "data").resolve()
    # Relative paths resolve against the project root.
    assert settings.cache_dir == (PROJECT_ROOT / "relative" / "cache").resolve()


def test_ensure_directory_creates_and_confines(tmp_path):

    created = ensure_directory(tmp_path / "a" / "b", tmp_path)

    assert created.is_dir()

    with pytest.raises(RuntimeError, match="outside the configured directory"):
        ensure_directory(tmp_path / ".." / "escape", tmp_path)

    assert not Path(tmp_path.parent / "escape").exists()
