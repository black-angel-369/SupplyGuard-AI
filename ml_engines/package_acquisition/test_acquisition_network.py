"""
Live registry tests. Skipped unless SUPPLYGUARD_RUN_NETWORK_TESTS=1.
"""

from dataclasses import replace

import pytest

from backend.config import load_settings
from ml_engines.package_acquisition.acquisition_service import AcquisitionService, SourceRequest
from ml_engines.package_acquisition.adapters.base import LockEvidence
from ml_engines.package_acquisition.models import PackageHistory


pytestmark = pytest.mark.network

# lodash@4.17.21 as recorded in real package-lock.json files.
LODASH_INTEGRITY = (
    "sha512-v2kDEe57lecTulaDIuNTPy3Ry4gLGJ6Z1O3vE1krgXZNrsQ+LFTGHVxVjcXPs17LhbZVGedAJv8XZ1tvj5FvSg=="
)


@pytest.fixture
def service(tmp_path):

    acquisition = AcquisitionService(replace(load_settings(), cache_dir=tmp_path, offline=False))
    yield acquisition
    acquisition.close()


def test_express_and_babel_core_packuments(service):

    histories = service.acquire_metadata(["express", "@babel/core"])

    for name in ("express", "@babel/core"):
        history = histories[name]
        assert isinstance(history, PackageHistory), name
        assert history.versions
        assert history.created is not None

    assert histories["express"].versions["4.18.2"].publisher == "dougwilson"
    assert any(record.has_provenance for record in histories["@babel/core"].versions.values())


def test_lodash_tarball_download_and_verify(service):

    lock = LockEvidence(
        resolved_url="https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz",
        integrity=LODASH_INTEGRITY,
    )

    pair = service.acquire_sources([SourceRequest("npm", "lodash", "4.17.21", lock)])["npm::lodash@4.17.21"]

    assert pair.installed.status == "ok"
    assert pair.installed.artifacts[0].fetch.verification.verified
    assert pair.installed.artifacts[0].fetch.verification.source == "lockfile"
    assert pair.installed_snapshot.package_json["version"] == "4.17.21"
    assert pair.selection.baseline_version == "4.17.20"


def test_requests_and_flask_history(service):

    histories = service.acquire_metadata(["requests", "flask"], ecosystem="pypi")

    assert histories["requests"].versions["2.32.0"].deprecated is True
    assert histories["flask"].versions
    assert histories["flask"].versions["3.0.0"].publisher is None


def test_pypi_wheel_and_sdist_download_and_verify(service):

    pair = service.acquire_sources([SourceRequest("pypi", "requests", "2.32.3")])["pypi::requests@2.32.3"]

    kinds = {item.fetch.kind: item for item in pair.installed.artifacts}

    assert kinds["sdist"].status == "ok" and kinds["sdist"].fetch.verification.verified
    assert kinds["wheel"].status == "ok" and kinds["wheel"].fetch.verification.verified
    assert "requests/__init__.py" in kinds["wheel"].snapshot.files
