"""
Maintainer CLI (Phase 10 coverage): runs main() against fixture histories
through a stand-in acquisition service (no network, no cache).
"""

import json

import pytest

import ml_engines.maintainer.cli as cli
from ml_engines.maintainer.testing_histories import load_history
from ml_engines.package_acquisition.models import Unavailable


class FakeService:
    """
    The AcquisitionService surface the CLI uses.
    """

    def __init__(self, history):
        self.history = history
        self.adapters = {"pypi": self, "npm": self}
        self.closed = False
        self.enriched = []

    def __call__(self, settings):
        return self

    def get_history(self, ecosystem, name):
        return self.history

    def enrich(self, history, versions):
        self.enriched.append(tuple(versions))

    def acquire_downloads(self, names, ecosystem):
        return {name: 123456 for name in names}

    def close(self):
        self.closed = True


@pytest.fixture
def service(monkeypatch):

    def install(history):
        fake = FakeService(history)
        monkeypatch.setattr(cli, "AcquisitionService", fake)
        return fake

    return install


def test_text_report_for_a_new_publisher_after_dormancy(service, capsys):

    fake = service(load_history("npm_new_publisher_dormancy"))
    code = cli.main(["demo-lib", "--offline"])
    out = capsys.readouterr().out

    assert code == 0
    assert fake.closed
    assert "status:      analyzed" in out
    assert "[X]" in out and "S1" in out
    assert "limitations:" in out


def test_json_report_and_as_of(service, capsys):

    history = load_history("npm_maintainer_change")
    service(history)
    version = cli.latest_version(history)
    code = cli.main(["demo-lib", "--version", version, "--as-of", "2030-01-01", "--json"])
    data = json.loads(capsys.readouterr().out)

    assert code == 0
    assert data["version"] == version
    assert data["as_of"].startswith("2030-01-01")
    # No e-mail addresses in CLI output either.
    assert "@" not in json.dumps(data["publishers_summary"])


def test_pypi_history_is_enriched_for_installed_and_baseline(service, capsys):

    history = load_history("pypi_stable") if (cli.PROJECT_ROOT / "ml_engines/maintainer/tests/fixtures/pypi_stable.json").exists() else None

    if history is None:
        pytest.skip("no PyPI fixture history")

    fake = service(history)
    cli.main(["demo", "--ecosystem", "pypi", "--offline"])
    capsys.readouterr()

    assert fake.enriched


def test_unavailable_history_exits_with_a_message(service, capsys):

    service(Unavailable("not_found"))
    code = cli.main(["missing-package", "--offline"])

    assert code == 1
    assert "No version to analyze (not_found)" in capsys.readouterr().out
