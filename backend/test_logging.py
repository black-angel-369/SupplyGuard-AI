import ast
import json
import logging
import re
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

import backend.main as main
from backend.main import app


PROJECT_ROOT = Path(__file__).resolve().parent.parent

# Must never appear in logs, wherever it is placed in a lockfile.
SECRET = "SECRET-LOCKFILE-MARKER-7f3a9c"

SCAN_ID_PATTERN = re.compile(r"\[scan=([0-9a-f]{12})\]")


@pytest.fixture(scope="module")
def client():
    return TestClient(app)


@pytest.fixture
def captured_logs():
    """
    Collect formatted SupplyGuard log lines, using the same format
    and scan-ID filter as the real handler.
    """

    lines = []

    class ListHandler(logging.Handler):
        def emit(self, record):
            lines.append(self.format(record))

    handler = ListHandler(level=logging.DEBUG)
    handler.setFormatter(logging.Formatter(main.LOG_FORMAT))
    handler.addFilter(main.ScanIdFilter())

    supplyguard_logger = logging.getLogger("supplyguard")
    previous_level = supplyguard_logger.level
    supplyguard_logger.setLevel(logging.DEBUG)
    supplyguard_logger.addHandler(handler)

    try:
        yield lines
    finally:
        supplyguard_logger.removeHandler(handler)
        supplyguard_logger.setLevel(previous_level)


def upload(client, content):
    return client.post(
        "/api/v1/scan",
        files={"file": ("package-lock.json", content, "application/json")},
    )


def secret_lockfile(**overrides):
    lockfile = {
        "name": f"project-{SECRET}",
        "lockfileVersion": 3,
        "packages": {
            "": {
                "name": f"project-{SECRET}",
                "dependencies": {f"pkg-{SECRET.lower()}": "^1.0.0"},
            },
            f"node_modules/pkg-{SECRET.lower()}": {
                "version": f"1.0.0-{SECRET}",
                "resolved": f"https://registry.example.com/{SECRET}.tgz",
                "integrity": f"sha512-{SECRET}",
            },
        },
    }
    lockfile.update(overrides)
    return json.dumps(lockfile).encode()


def assert_no_secret(lines):
    leaked = [line for line in lines if SECRET.lower() in line.lower()]
    assert not leaked, f"lockfile content leaked into logs: {leaked}"


def scan_ids(lines):
    return {
        match.group(1)
        for line in lines
        for match in [SCAN_ID_PATTERN.search(line)]
        if match
    }


# ------------------------------------------------------------
# SCAN ID AND CONTENT SAFETY
# ------------------------------------------------------------

def test_successful_scan_logs_metadata_with_scan_id(client, captured_logs):

    response = upload(client, secret_lockfile())

    assert response.status_code == 200
    assert_no_secret(captured_logs)

    scan_lines = [line for line in captured_logs if "supplyguard.api" in line]
    messages = "\n".join(scan_lines)

    assert "Scan started" in messages
    assert re.search(r"Received upload: \d+ bytes", messages)
    assert "Parsed lockfile: 1 installed packages" in messages
    assert re.search(r"Scan completed in \d+\.\d\ds", messages)

    # Every scan log line carries the same, real scan ID.
    assert all(SCAN_ID_PATTERN.search(line) for line in scan_lines)
    assert len(scan_ids(scan_lines)) == 1


def test_each_scan_gets_a_new_scan_id(client, captured_logs):

    upload(client, secret_lockfile())
    upload(client, secret_lockfile())

    assert len(scan_ids(captured_logs)) == 2


def test_rejected_lockfile_message_is_returned_but_not_logged(client, captured_logs):

    response = upload(client, secret_lockfile(lockfileVersion=SECRET))

    assert response.status_code == 400
    assert SECRET in response.json()["detail"]

    assert_no_secret(captured_logs)
    assert any("Scan failed with HTTP 400" in line for line in captured_logs)


def test_invalid_json_is_not_logged(client, captured_logs):

    response = upload(client, f'{{"name": "{SECRET}", '.encode())

    assert response.status_code == 400
    assert_no_secret(captured_logs)


def test_unexpected_error_logs_type_and_frames_but_not_message(
    client, captured_logs, monkeypatch
):

    def failing_graph(dependencies):
        raise KeyError(f"node_modules/{SECRET}")

    monkeypatch.setattr(main, "create_dependency_graph", failing_graph)

    response = upload(client, secret_lockfile())

    assert response.status_code == 500
    assert_no_secret(captured_logs)

    error_log = "\n".join(captured_logs)

    assert "Unexpected scan error: KeyError" in error_log
    assert "in failing_graph" in error_log
    assert "Scan failed with HTTP 500" in error_log


def test_typosquat_failure_is_logged_without_message(
    client, captured_logs, monkeypatch
):

    def failing_detect_batch(*args, **kwargs):
        raise RuntimeError(f"could not score {SECRET}")

    monkeypatch.setattr(
        main.typosquat_detector, "detect_batch", failing_detect_batch
    )

    response = upload(client, secret_lockfile())

    assert response.status_code == 500
    assert_no_secret(captured_logs)
    assert any(
        "Typosquat Engine failed: RuntimeError" in line
        for line in captured_logs
    )


def test_logs_outside_a_scan_use_placeholder_id(client, captured_logs):

    main.logger.info("outside any scan")

    assert captured_logs[-1].endswith("[scan=-] outside any scan")


# ------------------------------------------------------------
# CONFIGURATION
# ------------------------------------------------------------

@pytest.mark.parametrize("value, expected", [
    ("DEBUG", logging.DEBUG),
    ("warning", logging.WARNING),
    (" error ", logging.ERROR),
    ("", logging.INFO),
])
def test_log_level_from_environment(monkeypatch, value, expected):

    monkeypatch.setenv("SUPPLYGUARD_LOG_LEVEL", value)

    assert main.get_log_level() == expected


def test_log_level_default(monkeypatch):

    monkeypatch.delenv("SUPPLYGUARD_LOG_LEVEL", raising=False)

    assert main.get_log_level() == logging.INFO


def test_invalid_log_level_raises(monkeypatch):

    monkeypatch.setenv("SUPPLYGUARD_LOG_LEVEL", "LOUD")

    with pytest.raises(RuntimeError, match="SUPPLYGUARD_LOG_LEVEL"):
        main.get_log_level()


def test_configure_logging_is_idempotent(monkeypatch):

    supplyguard_logger = logging.getLogger("supplyguard")
    previous_level = supplyguard_logger.level

    monkeypatch.setenv("SUPPLYGUARD_LOG_LEVEL", "WARNING")

    try:
        main.configure_logging()
        main.configure_logging()

        handlers = [
            handler
            for handler in supplyguard_logger.handlers
            if getattr(handler, "_supplyguard", False)
        ]

        assert len(handlers) == 1
        assert supplyguard_logger.level == logging.WARNING
        assert supplyguard_logger.propagate is False
    finally:
        supplyguard_logger.setLevel(previous_level)


# ------------------------------------------------------------
# NO print() OUTSIDE CLI CODE
# ------------------------------------------------------------

# Standalone CLI/demo scripts whose console output is their purpose.
CLI_SCRIPTS = {
    "ml_engines/blast_radius/dependency_input.py",
    "ml_engines/blast_radius/integration_test.py",
    "ml_engines/blast_radius/parse_test.py",
    "ml_engines/typosquat/build_embeddings.py",
    "ml_engines/typosquat/build_package_lists.py",
    "ml_engines/typosquat/migrate_embeddings_cache.py",
    "ml_engines/behavioral/cli.py",
    "ml_engines/maintainer/cli.py",
    # Outside the scanned folders, listed for completeness.
    "evaluation/tools/seed_cache.py",
    # Phase 9 historical validation CLIs (evaluation/historical/).
    "evaluation/historical/intake.py",
    "evaluation/historical/run_historical_validation.py",
}


def find_library_prints(path):
    """
    Return line numbers of print() calls that are not inside an
    `if __name__ == "__main__":` block or a print_* CLI helper.
    """

    tree = ast.parse(path.read_text(encoding="utf-8"))
    found = []

    def visit(node, allowed):
        for child in ast.iter_child_nodes(node):
            child_allowed = allowed

            if isinstance(child, ast.If) and "__name__" in ast.unparse(child.test):
                child_allowed = True

            if isinstance(child, ast.FunctionDef) and child.name.startswith("print_"):
                child_allowed = True

            if (
                isinstance(child, ast.Call)
                and getattr(child.func, "id", None) == "print"
                and not allowed
            ):
                found.append(child.lineno)

            visit(child, child_allowed)

    visit(tree, False)
    return found


def test_no_print_outside_cli_code():

    offenders = {}

    for folder in ("backend", "ml_engines"):
        for path in (PROJECT_ROOT / folder).rglob("*.py"):
            relative = path.relative_to(PROJECT_ROOT).as_posix()

            if relative in CLI_SCRIPTS or path.name.startswith("test_"):
                continue

            lines = find_library_prints(path)

            if lines:
                offenders[relative] = lines

    assert offenders == {}


# ------------------------------------------------------------
# LOG INJECTION (Phase 10)
# ------------------------------------------------------------

def test_package_names_cannot_forge_log_lines(client, captured_logs):
    """
    At DEBUG level some stages log package names. A name containing
    CR / LF must not start a new, forged log line: the real handler's
    ControlCharacterFilter replaces control characters.
    """

    from backend.security import ControlCharacterFilter

    forged = "evil\n2026-01-01 00:00:00,000 CRITICAL supplyguard.api [scan=-] FORGED\r"
    handler = logging.getLogger("supplyguard").handlers[-1]
    handler.addFilter(ControlCharacterFilter())

    lockfile = json.dumps({
        "name": "project",
        "lockfileVersion": 3,
        "packages": {
            "": {"name": "project", "dependencies": {forged: "1.0.0"}},
            f"node_modules/{forged}": {"version": "1.0.0"},
        },
    }).encode()

    upload(client, lockfile)
    logger = logging.getLogger("supplyguard.test_injection")
    logger.debug("Package %s analyzed", forged)

    physical_lines = [part for line in captured_logs for part in line.split("\n")]

    assert not any(part.startswith("2026-01-01") and "FORGED" in part for part in physical_lines)
    assert any("evil?2026-01-01" in line for line in captured_logs)
