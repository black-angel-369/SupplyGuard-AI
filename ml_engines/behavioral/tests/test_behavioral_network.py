"""
Benign upgrades analyzed against the live registries (opt-in:
SUPPLYGUARD_RUN_NETWORK_TESTS=1 and SUPPLYGUARD_OFFLINE=0).

These are false-positive checks. The assertions only require that the
analysis completes against a real baseline; the findings themselves are
written to the test log (-s) and recorded in
docs/upgrade/BEHAVIORAL_ENGINE.md, whatever they are.
"""

from dataclasses import replace

import pytest

from backend.config import load_settings
from ml_engines.behavioral.behavioral_engine import BehavioralEngine
from ml_engines.package_acquisition.acquisition_service import AcquisitionService, SourceRequest


pytestmark = pytest.mark.network

BENIGN_UPGRADES = [
    ("npm", "lodash", "4.17.21", "4.17.20"),
    ("npm", "express", "4.19.2", "4.18.2"),
    ("pypi", "requests", "2.32.3", "2.31.0"),
    ("pypi", "flask", "3.1.0", "3.0.3"),
]


def print_findings(result):

    print(f"\n{result.key} vs {result.baseline_version}: status={result.status} "
          f"signal={result.package_signal} confidence={result.confidence} {result.duration_seconds}s")

    for finding in result.findings:
        if finding.severity.value != "info":
            print(f"  [{finding.severity.value}] introduced={finding.introduced} {finding.title} "
                  f"@ {finding.evidence[0].file}:{finding.evidence[0].line}")


@pytest.mark.parametrize("ecosystem, name, installed, baseline", BENIGN_UPGRADES)
def test_benign_upgrade(tmp_path, ecosystem, name, installed, baseline):

    settings = replace(load_settings(), offline=False, cache_dir=tmp_path / "cache")
    service = AcquisitionService(settings)

    try:
        request = SourceRequest(ecosystem, name, installed, baseline_policy="explicit", explicit_baseline=baseline)
        pair = service.acquire_sources([request], budget_seconds=120)[request.key]
    finally:
        service.close()

    result = BehavioralEngine(isolation="process", timeout_seconds=60).analyze(pair)
    print_findings(result)

    assert result.status == "analyzed"
    assert result.baseline_version == baseline
