# Offline demo data

`offline_cache/` is a SupplyGuard acquisition cache (the format of `SUPPLYGUARD_CACHE_DIR`) holding everything a
scan of the two sample projects needs, so the full workflow runs **without internet access**:

- `dependency_test/package-lock.json` (npm, 82 lockfile entries, 77 distinct packages);
- `dependency_test_python/uv.lock` + `pyproject.toml` (PyPI, 13 packages; requests, flask, click and their
  dependencies).

`offline_cache/MANIFEST.json` lists every file with its SHA-256 and size, every package with its licence (npm: from
the lockfile; PyPI: from the pypi.org JSON API), the seed commands and the date. Total size: about 15 MB, under the
30 MB budget, so packuments **and** package archives (installed and baseline versions of the deep-scan targets)
are included. Licences: MIT, ISC, BSD-3-Clause, Apache-2.0 and MPL-2.0; the archives are the unmodified registry
files and carry their own licence texts.

## Use

```powershell
.\start_demo_offline.bat
```

It copies `offline_cache` to `.supplyguard\demo_cache` on first use (scans write analysis results into their
cache; the committed copy stays unchanged), sets `SUPPLYGUARD_OFFLINE=1`, starts both servers and opens the
browser. The typosquat model must already be downloaded once
(`python ml_engines\typosquat\build_embeddings.py --download-model`).

Check the cache: `python demo\build_manifest.py verify`.

Cached registry metadata never expires in offline mode, so the demo keeps working; it shows the registry as it was
on the seed date (see `created_at` in the manifest).

## Rebuild (needs internet)

```powershell
set SUPPLYGUARD_CACHE_DIR=demo\offline_cache
python evaluation\tools\seed_cache.py seed --lockfile dependency_test\package-lock.json --with-baselines
python evaluation\tools\seed_cache.py seed --lockfile dependency_test_python\uv.lock --ecosystem pypi --with-baselines
python demo\build_manifest.py write
```

## How the Python demo lockfile was made

`dependency_test_python/uv.lock` was generated on the developer machine with the official tool, outside the
SupplyGuard process, from a separate virtual environment:

```powershell
pip install uv==0.12.24
cd dependency_test_python
uv lock --no-build --exclude-newer 2026-10-14T00:00:00Z --python 3.12
```

**Resolving packages that ship only source distributions can execute their build code** (`setup.py`, build
backends). The demo deliberately uses well-known packages that publish wheels, and `--no-build` makes uv refuse to
build anything. SupplyGuard itself never resolves, installs or builds packages; it only reads lockfiles and archives.

Seeding notes from 2026-10-29: the npm download-count API answered 57 of 77 requests (the other 20 returned
errors), so popularity context is missing for those packages in the demo.
