"""
Root pytest configuration.

- Puts the project root on sys.path, so package-style imports
  (ml_engines.common.*, ml_engines.python_deps.*, backend.*) work
  from any test. The legacy engines' sibling imports keep working
  through pytest's default rootdir insertion.
- Points SUPPLYGUARD_DATA_DIR / SUPPLYGUARD_CACHE_DIR at a temporary
  directory (unless already set), so test runs never write job data
  into the repository's .supplyguard/ folder.
- Sets SUPPLYGUARD_OFFLINE=1 (unless set), so no test reaches a real
  registry by accident.
- Registers the "network", "slow" and "integration" markers. Network
  tests are skipped unless SUPPLYGUARD_RUN_NETWORK_TESTS=1, integration
  tests unless selected with -m integration.
"""

import os
import shutil
import sys
import tempfile
from pathlib import Path

import pytest


PROJECT_ROOT = Path(__file__).resolve().parent

if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

TEST_STORAGE_DIR = None


def pytest_configure(config):

    global TEST_STORAGE_DIR

    config.addinivalue_line(
        "markers",
        "network: needs live internet access; skipped unless "
        "SUPPLYGUARD_RUN_NETWORK_TESTS=1",
    )
    config.addinivalue_line(
        "markers",
        "slow: slow test (loads models or runs full scans)",
    )
    config.addinivalue_line(
        "markers",
        "integration: end-to-end backend test (backend/tests_integration)",
    )

    # Many tests submit scans back to back; the rate limit has its own
    # tests with a low limit.
    os.environ.setdefault("SUPPLYGUARD_SCAN_RATE_LIMIT_PER_MINUTE", "100000")

    # Tests never reach a registry unless they opt in (network marker
    # tests build their own online services).
    os.environ.setdefault("SUPPLYGUARD_OFFLINE", "1")

    if not os.environ.get("SUPPLYGUARD_DATA_DIR"):
        TEST_STORAGE_DIR = tempfile.mkdtemp(prefix="supplyguard-tests-")
        os.environ["SUPPLYGUARD_DATA_DIR"] = os.path.join(TEST_STORAGE_DIR, "data")
        os.environ.setdefault(
            "SUPPLYGUARD_CACHE_DIR", os.path.join(TEST_STORAGE_DIR, "cache")
        )


def pytest_collection_modifyitems(config, items):

    run_network = os.environ.get("SUPPLYGUARD_RUN_NETWORK_TESTS") == "1"

    # Integration tests (backend/tests_integration, Phase 10) run full
    # offline scans; they run only when selected: -m integration.
    run_integration = "integration" in (config.getoption("-m") or "")

    skip_network = pytest.mark.skip(
        reason="network test; set SUPPLYGUARD_RUN_NETWORK_TESTS=1 to run"
    )
    skip_integration = pytest.mark.skip(
        reason="integration test; run with python -m pytest -m integration"
    )

    for item in items:
        if "network" in item.keywords and not run_network:
            item.add_marker(skip_network)
        if "integration" in item.keywords and not run_integration:
            item.add_marker(skip_integration)


def pytest_unconfigure(config):

    # Close the app's job database so its files can be removed.
    main = sys.modules.get("backend.main")

    if main is not None:
        main.shutdown_v2_services()

    if TEST_STORAGE_DIR:
        shutil.rmtree(TEST_STORAGE_DIR, ignore_errors=True)
