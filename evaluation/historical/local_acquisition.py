"""
Local-artifact acquisition for historical runs (Phase 9).

LocalArtifactAcquisition is the real Phase 2 AcquisitionService in
offline mode (metadata, downloads and PyPI per-version data come from
the harness cache filled by `intake snapshot-metadata`, through the
production normalizers), with two overrides:

    _side        the artifacts of one version come from hash-verified
                 local files (artifacts.lock.json) instead of a
                 download, and are read with the production reader plan
                 (adapter.artifact_reader_for + SafeArchiveReader /
                 SafeZipReader, same limits). A version with no local
                 file is "artifact_unavailable".
    get_history  a user-supplied archived packument (npm), when the
                 manifest names one, is normalized with the production
                 normalize_packument instead of the cached live one.

Everything else (baseline selection, coverage accounting) is the
unchanged service code, so the orchestrator's investigation path runs
exactly as in production.
"""

import json
from pathlib import Path

from ml_engines.package_acquisition.acquisition_service import (
    AcquisitionService,
    AnalyzedArtifact,
    SourceSide,
    side_unavailable,
)
from ml_engines.package_acquisition.packuments import normalize_packument
from ml_engines.package_acquisition.tarballs import ArtifactResult

from evaluation.historical.intake import read_verified


class LocalArtifactAcquisition(AcquisitionService):
    """
    artifacts: {(ecosystem, name, version): [Path]} of local files.
    packuments: {(ecosystem, name): Path} of user-supplied archived
    packument JSON (npm only).
    """

    def __init__(self, settings, artifacts, lock, packuments=None, root=None):

        super().__init__(settings)
        self.local_artifacts = artifacts
        self.lock = lock
        self.packuments = packuments or {}
        self.root = root
        self.used_files = []

    def get_history(self, ecosystem, name, focus_versions=()):

        path = self.packuments.get((ecosystem, name))

        if path is not None and ecosystem == "npm":
            key = (ecosystem, name)

            with self._history_lock:
                if key in self._histories:
                    return self._histories[key]

            data = read_verified(path, self.lock, self.root) if self.root else read_verified(path, self.lock)
            history = normalize_packument(name, json.loads(data.decode("utf-8")), "snapshot")

            with self._history_lock:
                self._histories[key] = history

            return history

        return super().get_history(ecosystem, name, focus_versions)

    def _side(self, request, version, history, lock, findings):

        paths = self.local_artifacts.get((request.ecosystem, request.name, version)) or []

        if not paths:
            return side_unavailable(version, "artifact_unavailable", "no hash-verified local artifact was supplied")

        adapter = self.adapters[request.ecosystem]
        artifacts = []

        for path in paths:
            data = read_verified(path, self.lock, self.root) if self.root else read_verified(path, self.lock)
            fetched = ArtifactResult(
                status="ok",
                filename=Path(path).name,
                data=data,
                integrity=f"sha256:{self.lock['artifacts'][self._key(path)]['sha256']}",
                from_cache=True,
                detail="local hash-verified artifact",
            )
            snapshot, status, detail = self._read(adapter, request.name, version, fetched)
            artifacts.append(AnalyzedArtifact(fetched, snapshot, status, detail))
            fetched.data = None
            self.used_files.append(self._key(path))

        ok = [artifact for artifact in artifacts if artifact.status == "ok"]

        return SourceSide(version=version, status="ok" if ok else artifacts[0].status, artifacts=artifacts)

    def _key(self, path):

        from evaluation.historical.intake import relative_key

        return relative_key(path, self.root) if self.root else relative_key(path)
