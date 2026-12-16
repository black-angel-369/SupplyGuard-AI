# SupplyGuard — Package Acquisition Layer (Phase 2)

A lockfile contains no source code. This layer fetches what the later engines analyze:
- registry history (npm packuments, PyPI project data)
- weekly download counts
- the installed and baseline package sources

It downloads only from allowlisted registries, verifies every artifact's integrity, reads archives **in memory only**, caches everything on disk, and supports a deterministic offline mode. It never executes package code, lifecycle scripts or downloaded content, and never extracts archives to disk.

Code: `ml_engines/package_acquisition/` (package-style imports). Orchestrator stage: `backend/services/acquisition_stage.py`.

---

## 1. Modules

| Module | Responsibility |
|---|---|
| `http_client.py` | `RegistryHttpClient`: https-only allowlist, manual redirects (≤3, each re-checked), timeouts, byte caps, retries, offline mode, typed results |
| `names.py` | `validate_npm_name`, `registry_path`, `tarball_basename`, `validate_pypi_name`, `pypi_path` |
| `cache.py` | `AcquisitionCache`: content-addressed artifacts and `metadata.db` (sqlite, WAL) |
| `documents.py` | TTL / ETag / offline / stale-fallback fetching, size-limited JSON loader, email scrubbing |
| `packuments.py` | `PackumentService` (npm), trimming, `normalize_packument`, `normalize_repository_url` |
| `downloads.py` | `DownloadsService`: npm point API, pypistats |
| `version_selector.py` | `select_baseline`: publish-time ordering, SemVer 2.0 / PEP 440 fallback, explicit policy |
| `integrity.py` | SRI and hex-digest parsing, `verify` (constant time), integrity `Finding` |
| `tarballs.py` | `TarballService` (npm URL rules, cache, download, verify), `ArtifactResult` |
| `archive_reader.py` | `SafeArchiveReader` (.tgz / .tar.gz / .tar.bz2), `SafeZipReader` (.whl / .zip), `ArchiveSnapshot` |
| `adapters/base.py` | `EcosystemAdapter` protocol, `LockEvidence`, `ReaderPlan` |
| `adapters/npm_adapter.py` | wraps `PackumentService` / `TarballService` / downloads (npm behavior is unchanged) |
| `adapters/pypi_adapter.py` | PyPI history, artifact selection and verification |
| `acquisition_service.py` | `AcquisitionService` facade, `SourceRequest`, `SourcePair`, `SourceSide` |
| `selection.py` | `select_deep_scan_targets` |
| `fake_registry.py`, `testing_archives.py` | in-process fake registry and synthetic archive builders (tests, offline demos) |

---

## 2. External services

No credentials or tokens are used. All are public read-only endpoints.

| Host | Used for | Allowlisted for |
|---|---|---|
| host of `SUPPLYGUARD_REGISTRY_URL` (default `registry.npmjs.org`) | npm packuments and tarballs | packuments, tarballs |
| `api.npmjs.org` | npm weekly downloads | downloads only |
| `pypi.org` | PyPI project, per-version, Simple and provenance JSON | metadata only |
| `files.pythonhosted.org` | PyPI sdists and wheels | artifacts only |
| `pypistats.org` | PyPI weekly downloads (rate-limited: at most 1 concurrent request) | downloads only |

Each call narrows the allowlist to the hosts that call needs. For example, a tarball URL on `api.npmjs.org` is blocked.

### Verified response shapes (live, 2026-10-28)

- **npm packument** (`GET /express`, full document, `Accept: application/json`):
  - Top-level keys: `_id, _rev, name, dist-tags, time, maintainers[{name,email}], repository, versions, readme, users, …`.
  - Each `versions[v]` has `_npmUser{name,email}`, `maintainers[{name,email}]`, `dist{tarball, integrity, shasum, signatures, fileCount, unpackedSize}`, `scripts`, `repository`, `dependencies` and optionally `deprecated`.
  - Packages with provenance have `dist.attestations{url, provenance{predicateType}}`.
  - A weak `ETag` is returned, and `If-None-Match` gets a 304.
  - A missing package returns 404 `{"error":"Not found"}`.
- **npm tombstone** (`test-unpublish`): there is no `versions` key, and `time.unpublished = {time, versions[]}`.
- **npm downloads**: `GET https://api.npmjs.org/downloads/point/last-week/@babel/core` returns `{"downloads": N, "start", "end", "package"}`. A missing package returns 404 `{"error": …}`.
- **npm tarball**: `application/octet-stream`, no content-encoding.
- **PyPI project JSON** (`/pypi/requests/json`):
  - Top-level keys: `info, last_serial, ownership{organization, roles[{role,user}]}, releases, urls, vulnerabilities`.
  - `info` has `author, author_email, maintainer, maintainer_email, home_page, project_urls, requires_dist, version, yanked, yanked_reason, …`.
  - `releases[v][]` has `filename, packagetype, upload_time_iso_8601, digests{sha256,…}, url, yanked, yanked_reason, size`. PyPI documents `releases` as deprecated, but it is still served.
- **PyPI per-version JSON** (`/pypi/requests/2.31.0/json`): `info.requires_dist` (e.g. `"PySocks (!=1.5.7,>=1.5.6) ; extra == 'socks'"`) plus `urls`.
- **PyPI Simple JSON** (`/simple/requests/`, `Accept: application/vnd.pypi.simple.v1+json`):
  - Top-level keys: `meta{api-version "1.4"}, name, versions[], files[], project-status`.
  - Each file has `filename, url, hashes{sha256}, upload-time, yanked (false | reason string), provenance (URL | null), size, requires-python`.
  - A non-normalized name gets a 301 redirect to the normalized one. SupplyGuard always normalizes first.
- **PyPI provenance** (the file's `provenance` URL, `https://pypi.org/integrity/<project>/<version>/<file>/provenance`) returns `{version, attestation_bundles[{publisher{kind, repository, workflow, environment}, attestations[]}]}`.
- **pypistats**: `/api/packages/requests/recent` returns `{"data": {"last_day", "last_week", "last_month"}, "package", "type"}`.

If a field is absent, the matching signal is reported as unavailable (`None`, or listed in `PackageHistory.unavailable_signals`). It is never assumed.

---

## 3. HTTP client

- `requests.Session` with **`trust_env=False`**: proxy variables, `REQUESTS_CA_BUNDLE` overrides and `~/.netrc` are ignored. No environment credential can reach a registry, and traffic cannot be silently re-routed. The trade-off is that a mandatory corporate proxy is not supported.
- Only https on port 443, with no userinfo, to allowlisted hosts.
- Redirects are followed by hand (`allow_redirects=False`), at most 3 hops, and every hop is re-validated.
- Timeouts are `(SUPPLYGUARD_HTTP_TIMEOUT_SECONDS, same)` for connect and read.
- Responses are streamed with `iter_content`. `Content-Length` is checked first, but the limit is enforced on the bytes actually received.
- Retries: 3 attempts with backoff 0.5 s, 1 s, only for connection errors, 429 and 5xx. `Retry-After` (seconds or an HTTP date) is honored, capped at 10 s.
- User-Agent: `SupplyGuard/2.0 (academic research)`.
- Results are `Ok`, `NotModified`, `NotFound`, `Gone`, `TooLarge`, `Blocked`, `Timeout`, `Error` or `OfflineUnavailable`. None of them are raised.
- **Offline** (`SUPPLYGUARD_OFFLINE=1`): every call returns `OfflineUnavailable` without touching the network. A test patches `socket.socket` to prove it.

---

## 4. Cache (`SUPPLYGUARD_CACHE_DIR`)

```
tarballs/<h0h1>/<h2h3>/<sha512-hex><ext>   immutable, content-addressed (.tgz .tar.gz .tar.bz2 .zip .whl)
metadata.db                               sqlite3, WAL
  packuments(ecosystem, name, kind, fetched_at, etag, status, body_zlib, size)   PK (ecosystem, name, kind)
  downloads(ecosystem, name, period, fetched_at, count)
  artifacts(digest "algo:hex", sha512_hex, extension, size, stored_at, accessed_at)
  analysis(key, analyzer, analyzer_version, created_at, body_zlib)               reserved for Phases 3–5
```

**Differences from the Phase 2 brief**

- The tables carry an `ecosystem` column (and `packuments` a `kind`), so one database holds npm and PyPI. The PyPI document kinds are `project`, `simple`, `version:<v>` and `provenance:<file>`.
- The `artifacts` index maps every digest (sha512, sha384, sha256, sha1) to the sha512 path. PyPI sha256 and npm legacy sha1 lookups therefore also hit the content-addressed store.

**Behavior**

- **Writes:** artifacts are written atomically: a temporary file in the same folder, `fsync`, then `os.replace`. This works on Windows.
- **Paths:** every path is checked to resolve under the cache root.
- **Tampering:** loading an artifact re-hashes it, so a tampered file is treated as a miss.
- **Registry documents:**
  - Stored **trimmed and email-free**: readme and other large text are dropped, and email keys and addresses are removed.
  - The TTL is `SUPPLYGUARD_PACKUMENT_TTL_HOURS`; after it, the document is revalidated with `If-None-Match`.
  - Not-found answers are cached for 1 hour.
  - If the network fails, a stale copy is used and marked `source="stale_cache"`.
- **Downloads:** cached for 24 hours; only real answers are cached.
- **Size:** `size_report()` gives the artifact and database bytes. `prune(max_bytes)` removes the least-recently-accessed artifacts.
- **Threads:** one connection is shared by the fetch threads, and every statement *and its row fetch* runs under one lock.

**Offline mode** serves anything cached, ignoring TTLs, so results are deterministic. Seed the cache with:

```powershell
python evaluation\tools\seed_cache.py seed --lockfile dependency_test\package-lock.json --with-baselines
python evaluation\tools\seed_cache.py seed --lockfile uv.lock --ecosystem pypi
set SUPPLYGUARD_OFFLINE=1
```

`export-fixture <name>@<version> [--ecosystem pypi] [--keep 4]` writes a trimmed, email-free document set (the given version plus the 3 published before it) to `ml_engines/package_acquisition/fixtures/`. The committed fixtures were exported from the live registries on 2026-10-28:
- `express@4.18.2` (unscoped)
- `@babel/core@7.24.0` (scoped)
- `request@2.88.2` (deprecated versions)
- `test-unpublish` (real tombstone)
- `requests@2.32.0` (yanked)
- `requests@2.34.2` (PEP 740 provenance, prerelease)
- `flask@3.1.0`

---

## 5. Normalized history

`PackageHistory`: `ecosystem, name, status (ok|unpublished), dist_tags, created, modified, current_maintainers [{name}], versions {v: VersionRecord}, unpublished_versions, raw_available_fields, unavailable_signals, self_declared, registry_ownership, source`.

`VersionRecord`: `version, published_at, publisher, maintainers [names], deprecated, deprecation_message, tarball_url, integrity, shasum, has_install_scripts, scripts (lifecycle keys, ≤1 KB each), repository_url, has_provenance, provenance_publishers, dependencies, artifacts [ArtifactInfo], self_declared` (PyPI, Phase 4: `author`, `maintainer` and the display names of `author_email` / `maintainer_email` for the enriched versions; addresses are dropped before storage).

How the fields are filled for each ecosystem:

| Field | npm | PyPI |
|---|---|---|
| `published_at` | `time[v]` | earliest upload time of the version's files |
| `publisher` | `_npmUser.name` | **None**: PyPI does not expose the uploader; it is never inferred |
| `maintainers` / `current_maintainers` | usernames | **[]**: not exposed. `info.author` / `info.maintainer` go only into `self_declared`, marked as free text |
| `registry_ownership` | — | `ownership{organization, roles[{role,user}]}` as served today (current account roles, not history) |
| `deprecated` | `deprecated` message present | all files yanked, with the yanked reason (truncated to 300 characters) |
| `has_install_scripts` | `preinstall` / `install` / `postinstall` present | True if only an sdist exists (pip must build it); **None** if wheels exist (Phase 3 decides from content) |
| `has_provenance` | `bool(dist.attestations)` | any file has a PEP 740 `provenance` URL; None if the Simple API does not report it |
| `provenance_publishers` | — | `{kind, repository, workflow, workflow_filepath, environment}` from the provenance object (focus versions only); no emails |
| `dependencies` | `dependencies` map | `requires_dist` from the latest version (project JSON) and from per-version JSON. **None** = not fetched |
| `unpublished_versions` | in `time` but not in `versions`, plus tombstone versions | deleted releases simply disappear; the installed version then gets `installed_not_in_registry` |

**PyPI request volume.** Per-version JSON is fetched only for the installed version, the baseline and the 20 most recent versions, and only for deep-scan targets. Plain metadata acquisition uses only the project and Simple JSON (2 requests per name). Provenance objects are fetched only for the installed and baseline versions.

---

## 6. Baseline selection (`select_baseline`)

- **`previous_published`:** the latest version published strictly before the installed one, ordered by publish time.
  - Version strings are never sorted lexically.
  - Prereleases are excluded unless the installed version is a prerelease.
- **Fallback ordering:** if any candidate lacks a publish time, versions are ordered by precedence (SemVer 2.0 for npm, implemented in the module; `packaging.version.Version` / PEP 440 for PyPI), and the result is marked low confidence.
- **Releases that can't be baselines:** a PyPI release with no files and no time is ignored.
- **`explicit`:** `user_specified` with a caller-chosen baseline, for Phase 7 investigation mode and Phase 9.
- **Reasons:** `previous_published`, `first_release`, `installed_not_in_registry`, `history_unavailable`, `user_specified`.

---

## 7. Artifacts and integrity

**npm tarballs**

1. **URL:**
   - The lockfile `resolved` URL is used only when it is https on the registry host with the path `<base>/<name>/-/<basename>-<version>.tgz`. Otherwise `dist.tarball` is used, under the same rule.
   - `git+`, `file:`, `link:`, `http:` or another host returns **`source_unsupported`**. These sources are never fetched, and the registry copy does not replace them.
2. **Integrity:** verified against the lockfile SRI, else the registry SRI, else the legacy `shasum` (sha1, marked `weak`). With none of these the result is `integrity_unavailable`, and the tarball is not analyzed.
3. **Mismatch:** `integrity_mismatch`, plus an `integrity` Finding with severity high:
   - Category `lockfile_integrity_mismatch`, or `registry_integrity_mismatch` when no lockfile digest was given.
   - Evidence holds the algorithm and 16-hex prefixes of the expected and actual digests.
   - The artifact is neither cached nor analyzed.

**PyPI files**

- **Selection:** the sdist (it carries install-time build code), plus one wheel: `py3-none-any`, else another `none-any`, else the first wheel. Each artifact records its `selection_reason`.
- **Unsupported types:** `.egg`, `.exe`, `.msi`, `.rpm`, `.dmg` and `.deb` are recorded as `unsupported_type` and skipped.
- **URLs:** files must be https on `files.pythonhosted.org`, with the file name as the last path segment.
- **Verification:**
  1. The download is checked against the API sha256. A mismatch raises `registry_integrity_mismatch`.
  2. When the lockfile lists hashes, the file's sha256 must also be among them. Otherwise it is `lockfile_integrity_mismatch`, with the same Finding shape and `ecosystem: "pypi"`.

---

## 8. Safe archive readers

`SafeArchiveReader` (.tgz / .tar.gz / .tar.bz2) and `SafeZipReader` (.whl / .zip) both produce an `ArchiveSnapshot`:
- `files {path: FileEntry(size, sha256, kind)}`
- `text_contents` (non-binary files ≤ 2 MB, UTF-8 with `errors="replace"`)
- `anomalies`
- `total_size`, `file_count`
- `root`
- `package_json` (npm only; ≤ 1 MB, email-free, or None plus an anomaly)

Guarantees:
- **No disk writes.** `extract`/`extractall` are never called; tests patch them to raise.
- **Decompression bombs:**
  - Total decompressed bytes are capped at `MAX_EXTRACTED_BYTES`.
  - The ratio is capped at 100×, enforced once more than 1 MB is out. Tiny archives with 10 KB of tar padding therefore pass.
  - Tar decompression is done incrementally by the reader. Tarfile's own `r:gz` layer cannot stop part-way through a bomb, so tarfile only parses the bounded stream in `r|` mode. This is a deliberate deviation from the brief's `tarfile.open(mode="r:gz")`.
  - Zip archives are checked against their declared sizes before reading, and against the bytes actually produced while reading; zip headers can lie.
- **Members:**
  - At most `MAX_ARCHIVE_FILES` members.
  - Regular files only. Symlinks, hardlinks, devices and FIFOs are anomalies and are skipped. Zip symlinks are detected via `(external_attr >> 16) & 0o170000 == 0o120000`.
- **Names:**
  - Absolute paths, drive letters, backslashes, `..` segments and NUL bytes are anomalies and are skipped.
  - For zips the name is checked as stored (`orig_filename`), because `zipfile` rewrites `\` on Windows.
- **Root folder:** a single top-level folder is detected (never assumed) and stripped.
  - npm archives without one are flagged `no_single_root`.
  - Sdist roots that don't match `<name>-<version>` are flagged `unexpected_root_name`.
  - Wheels are not stripped.
- **Kinds:** decided by extension **and** content. NUL bytes or ELF/PE/Mach-O/wasm magic make a file `binary`.
  - Kinds: `js, ts, json, shell, py, pyi, pth, toml, cfg, pyc, binary, other`.
- **Exceptions** describe the limit that was hit and never carry file contents.

---

## 9. Deep-scan selection

`select_deep_scan_targets(package_metadata, blast_results, impact_results, typosquat_findings, limit)` returns targets in a fixed priority order, deduplicated by (name, version):

1. typosquat-suspicious
2. `has_install_script`
3. direct dependencies
4. top reverse impact (> 0)
5. top forward reach (> 0)
6. the rest alphabetically

It reports `not_selected` (beyond the limit) and `unfetchable` (no concrete version) honestly. The per-scan `SUPPLYGUARD_DEEP_SCAN_LIMIT` is split between the ecosystems in a scan; npm gets any remainder.

---

## 10. Orchestrator stage and result

**Phase 4 split.** The work below now runs in two stages around the maintainer engine:
- `package_metadata` fetches metadata for all names, per-version detail (`enrich_versions`) for the installed and baseline version of every PyPI package, and weekly downloads for **all** names (15 s sub-budget).
- `maintainer` runs on that metadata.
- `package_acquisition` selects the targets (with a `maintainer_flagged` tier after typosquat) and fetches their sources, reusing the histories through `prime_histories`.

Both stages share the 40 s budget, and the coverage below keeps its shape: request statistics are added up and `downloads` now counts all names. See `MAINTAINER_ENGINE.md` §7.

The `package_acquisition` stage is optional. It runs after `typosquat` (so selection can use typosquat findings) and before `aggregate`.

What it does, under a 40-second wall-clock budget:
1. Fetch metadata for all unique names (capped at 500; the rest are counted in `names_capped`).
2. Select the deep-scan targets.
3. Fetch their downloads and their installed and baseline sources.

Results stay in the stage context for Phases 3–5. Anything unfinished when the budget runs out (or when the scan is cancelled) is reported as `budget_exceeded` / `cancelled`.

The result (`schema_version` `2.0-phase2`) gets:
- `engines.package_acquisition = {status, ecosystems, detail, coverage}`
  - `status` is `completed`, `offline` or `unavailable`.
  - `coverage` has `offline, budget_seconds, duration_seconds, metadata{…}, sources{…}, downloads{…}, unavailable_by_reason, bytes_downloaded, requests, cache{hits/misses}, integrity_findings, targets[…]`.
- `findings[]`: the integrity findings (`Finding.to_dict()`).

Nothing is added to the v1 response. `/api/v1/health` reports `package_acquisition` as `ready`, `offline` or `unavailable`. If the acquisition service cannot start, the stage is `unavailable` and the scan still completes.

---

## 11. Measured acquisition time (`dependency_test/package-lock.json`)

Measured on Windows 11 over a home connection, 2026-10-28, using a full v2 scan with `SUPPLYGUARD_OFFLINE=0` and a fresh cache directory:

| | Stage time | Requests | Bytes | Metadata | Sources (installed / baseline) | Cache hits |
|---|---|---|---|---|---|---|
| Cold cache | 4.3 s | 225 | 8.96 MB | 77/77 fetched | 50/50, 49/50 (one first release); 99 artifacts | 0 |
| Warm cache | 0.67 s | 0 | 0 | 77/77 cached | 50/50, 49/50 | 77 metadata, 99 artifacts |

The cache afterwards held 99 artifacts (2.8 MB) and 0.7 MB of metadata. 30 packages were beyond the deep-scan limit of 50 (`not_selected: 30`). An earlier cold run took 15 s; it was slowed by a cache concurrency bug that has since been fixed, and network variance also contributes.

---

## 12. Limitations

- **Registries:** private registries, authenticated registries and mirrors other than the one in `SUPPLYGUARD_REGISTRY_URL` are not supported, and no credentials are sent. A mandatory HTTP proxy is not supported either (`trust_env=False`).
- **Packument size:** full npm packuments can be large (several MB; very popular packages are tens of MB). `SUPPLYGUARD_MAX_PACKUMENT_BYTES` (64 MB) bounds them, and only the trimmed form is cached.
- **PyPI coverage gaps:**
  - The uploader of a release and the maintainer history are not available from PyPI.
  - `ownership` shows current roles only.
  - The project JSON `releases` key is deprecated by PyPI. When it disappears, the files are grouped by parsing their file names.
- **PyPI request volume:** for deep-scan targets, PyPI costs up to about 20 extra per-version requests per package. pypistats is rate-limited.
- **PyPI lockfile hashes:** the hash check assumes the lockfile lists the hashes of every file of the version (uv, poetry, pip-compile `--generate-hashes` and Pipfile.lock do). A hand-trimmed list could produce a false `lockfile_integrity_mismatch`.
- **npm baseline order:** the baseline is by publish time, as specified. For a package maintaining several major lines, the baseline can be a backport from another line.
- **Budget:** budgeted work that runs over finishes in the background (bounded by the HTTP timeouts) and its result is discarded.
- **npm lifecycle scripts:** `has_install_scripts` from npm metadata covers only explicit lifecycle scripts. The implicit `node-gyp rebuild` (a `binding.gyp` without scripts) appears only through the lockfile's `hasInstallScript`.

---

## 13. What Phase 3 consumes

- **Stage output:** `ctx.outputs["package_acquisition"]` holds:
  - `sources {key: SourcePair}` — a SourcePair has `installed` and `baseline` `SourceSide`s (`status`, `artifacts[AnalyzedArtifact(fetch, snapshot, status)]`), plus `selection: BaselineSelection` and `findings`. The `installed_snapshot` / `baseline_snapshot` shortcuts give the first readable `ArchiveSnapshot`.
  - `histories {ecosystem: {name: PackageHistory | Unavailable}}`
  - `downloads {ecosystem: {name: int | None}}`
  - `selections {ecosystem: DeepScanSelection}`
  - `findings`, `coverage`
- **`ArchiveSnapshot`:** `files[path].kind` and `text_contents[path]` for content analysis; `anomalies` for structural signals; `package_json["scripts"]` for npm lifecycle scripts.
- **Analysis cache:** `AcquisitionCache.analysis_key(artifact_integrity, analyzer, analyzer_version)` with `get_analysis` / `put_analysis`. The key is the artifact's sha512 SRI (`ArtifactResult.integrity`).
- **Adapter interface:** the `EcosystemAdapter` protocol is how a new registry is added.
