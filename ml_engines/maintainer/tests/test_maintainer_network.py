"""
Maintainer analysis of real packages against the live registries
(opt-in: SUPPLYGUARD_RUN_NETWORK_TESTS=1 and SUPPLYGUARD_OFFLINE=0).

The assertions only require a complete, email-free analysis; the
outputs are printed (-s) and recorded in docs/upgrade/MAINTAINER_ENGINE.md
as they are.
"""

import json
import re
from dataclasses import replace

import pytest

from backend.config import load_settings
from ml_engines.maintainer.cli import latest_version
from ml_engines.maintainer.maintainer_engine import MaintainerEngine
from ml_engines.package_acquisition.acquisition_service import AcquisitionService
from ml_engines.package_acquisition.models import PackageHistory
from ml_engines.package_acquisition.version_selector import select_baseline


pytestmark = pytest.mark.network

EMAIL_LIKE = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9\-]+(?:\.[A-Za-z0-9\-]+)*\.[A-Za-z]{2,}\b")

PACKAGES = [
    ("npm", "express", None),
    ("npm", "lodash", None),
    ("npm", "chalk", None),
    ("npm", "event-stream", "3.3.5"),
    ("pypi", "requests", None),
    ("pypi", "flask", None),
]


@pytest.mark.parametrize("ecosystem, name, version", PACKAGES)
def test_real_package(tmp_path, ecosystem, name, version):

    service = AcquisitionService(replace(load_settings(), offline=False, cache_dir=tmp_path / "cache"))

    try:
        history = service.get_history(ecosystem, name)
        assert isinstance(history, PackageHistory)

        version = version or latest_version(history)

        if ecosystem == "pypi":
            baseline = select_baseline(history, version).baseline_version
            service.adapters["pypi"].enrich(history, [item for item in (version, baseline) if item])

        downloads = service.acquire_downloads([name], ecosystem).get(name)
    finally:
        service.close()

    result = MaintainerEngine().analyze(name, version, history, downloads)
    observed = [f"{s['id']} {s['name']} ({s['strength']})" for s in result.signals if s["status"] == "observed"]
    unavailable = [s["id"] for s in result.signals if s["status"] in ("unavailable", "uncertain")]

    print(f"\n{ecosystem}:{name}@{version} baseline={result.baseline_version} level={result.level} "
          f"risk={result.maintainer_risk} trust={result.trust_score} confidence={result.confidence}")
    print(f"  observed: {observed}")
    print(f"  unavailable/uncertain: {unavailable}")
    print(f"  combinations: {[item['id'] for item in result.combinations]}")

    assert result.status == "analyzed"
    assert not EMAIL_LIKE.search(json.dumps(result.to_dict()))
