# Performance (Phase 10)

All numbers below come from `evaluation/performance/benchmark_scan.py` runs; the raw data is in
`evaluation/performance/results/` (file names cited per table). Nothing here is estimated.

## Method

- **Machine:** Intel Core i5-8265U @ 1.60 GHz (4 cores, 8 logical CPUs), 15.8 GB RAM, Windows 11 (10.0.26300),
  Python 3.12.10, consumer broadband. Online workloads depend on network latency and registry rate limits.
- **Procedure:** each run starts a fresh `python -m uvicorn backend.main:app` child process (model loaded at
  startup, so "warm model"), submits the input over HTTP and polls `GET /api/v2/scans/{id}` until the job ends. Stage
  durations come from the job records (`stages[].duration_seconds`); wall time is from submission to the finished
  job. 3 runs per workload; median and maximum reported. Result size is measured with and without gzip.
- **Target:** a complete unified report (`completed`, not `completed_partial`) within 60 s.
- **Inputs:** `dependency_test` (npm, 82 lockfile entries); `dependency_test_python` (uv.lock, 13 packages);
  public lockfiles recorded in `evaluation/performance/inputs/SOURCES.md` (expressjs.com at
  `c936b631…`, 928 packages; pydantic at `e99ab582…`, 169 packages); a synthetic 5,000-package lockfile.

| Workload | Input | Mode |
|---|---|---|
| W1 | npm demo | online, cold acquisition cache (new empty cache per run) |
| W2 | npm demo | online, warm cache (one unmeasured warm-up scan) |
| W3 | npm demo | offline, copy of `demo/offline_cache` per run |
| W4 | expressjs.com (928 packages) | online, cold cache, default deep-scan limit 50 |
| W5 | synthetic 5,000 packages | offline, empty cache (structural engines + typosquat) |
| W6 | Python demo | online, cold cache |
| W7 | pydantic uv.lock (169 packages) | online, cold cache |
| W8 | npm demo + Python demo (mixed) | online, cold cache |

## Before optimization (`benchmark_20261029_210607`)

| Workload | Status | Wall median (s) | Wall max (s) | 60 s target | Result (gzip) |
|---|---|---|---|---|---|
| W1 npm demo, online cold | completed | 18.45 | 21.16 | met | 1432 KB (114 KB) |
| W2 npm demo, online warm | completed | 1.29 | 4.77 | met | 1432 KB (114 KB) |
| W3 npm demo, offline demo cache | completed | 3.47 | 3.80 | met | 1432 KB (114 KB) |
| W4 expressjs.com, online cold | completed_partial | 72.73 | 77.12 | **not met** | 10124 KB (559 KB) |
| W5 synthetic 5,000, offline | completed_partial | 427.47 | 431.05 | **not met** | 20510 KB (419 KB) |
| W6 Python demo, online cold | completed | 40.36 | 40.40 | met (see below) | 257 KB (24 KB) |
| W7 pydantic, online cold | completed | 42.92 | 43.33 | met (see below) | 2668 KB (182 KB) |
| W8 mixed, online cold | completed | 40.74 | 40.93 | met (see below) | 1548 KB (117 KB) |

Stage medians that explain the misses (same file):

| Stage | W4 | W5 | W6 |
|---|---|---|---|
| typosquat | 28.86 s | 425.81 s | 0.06 s |
| package_metadata | 40.30 s | 0.17 s | 40.03 s |
| behavioral | 0.00 s (skipped: budget) | 0.00 s (skipped: budget) | 0.003 s (0 analyzed) |

W6–W8 "met" the 60 s limit but were not genuinely complete: `package_metadata` took exactly the 40 s acquisition
budget, every deep-scan source ended `budget_exceeded` and **behavioral analysis covered 0 PyPI packages**.

## Profiling and changes

Profiles: `python -m evaluation.performance.benchmark_scan --profile W4`, and cProfile of `detect_batch` / single
scans (Phase 10 session).

1. **Typosquat candidate search** (W4, W5). cProfile of `detect_batch` on 300 names: 47.7 s, of which 44.8 s in the
   pure-Python `_levenshtein_distance`, called about 740 times per name by `_collect_candidate_indices` to test
   "edit distance ≤ 2" against every reference name of similar length (and re-lower-casing 5,000 reference names
   per query).
   *Change:* reference names grouped by length once per detector, and `within_edit_distance` — a banded
   Levenshtein check (width 2k+1) with early exit. Same candidate set: a Hypothesis test compares it with the full
   distance on 2,000 random pairs (`ml_engines/typosquat/test_detector_properties.py`), and the v1 golden files
   still match byte for byte (`backend/test_api_v2_typosquat.py`).
   *Measured:* 200 names 12.48 s → 2.64 s; 300 names (profiled) 47.7 s → 8.4 s.
2. **PyPI provenance requests** (W6–W8). A W6 scan made 598 HTTP requests for 13 packages: one PEP 740
   provenance document per file of the installed and baseline versions (charset-normalizer ships about 90 wheels
   per release).
   *Change:* at most 3 provenance documents per version (sdist, pure-Python wheel, then other wheels;
   `pypi_adapter.provenance_candidates`), the same rule for installed and baseline versions.
   *Measured (single W6 scan):* 40.4 s → 23.9 s, requests 598 → 384, behavioral 0 → 13 of 13 packages analyzed.
   *Trade-off:* a publisher change visible only on an unchecked platform wheel is not seen (`LIMITATIONS.md`).
3. **Acquisition budget split and fetch concurrency** (W4). Metadata for 500 names consumed the whole shared 40 s
   acquisition budget (306 of 500 packuments at 6 parallel requests), so no deep-scan source was fetched.
   *Changes:* `package_metadata` stops after `METADATA_BUDGET_SECONDS` = 25 s, leaving at least 15 s for sources;
   default `SUPPLYGUARD_FETCH_CONCURRENCY` 6 → 12 (npm's own client defaults to 15 sockets).
   *Measured (single W4 scans):* concurrency 12 alone fetched 485 of 500 packuments in the budget but still 0
   sources; with the split: 48.9 s, `completed`, sources 50 / 50 installed, 43 baselines, behavioral 43 analyzed;
   packuments 355 of 500, download counts 0 (they get no time left on large lockfiles).
4. **Response size.** GZip (`GZipMiddleware`, ≥ 1 KB) was added before the first benchmark: W4's 10.1 MB result
   is 559 KB on the wire. The full graph is serialized three times (`graph`, `ecosystems.<eco>.dependency_graph`,
   `legacy_scan.dependency_graph`, e.g. 879 KB + 597 KB + 512 KB offline for W4). Removing the copies or
   paginating would break the v1-equality of `legacy_scan` and the v2 contract, which this phase must preserve;
   left for a future schema version.

Candidates from the brief that were checked and not changed, because no measurement pointed at them:
- tree-sitter: grammars are loaded once per worker process (`js_parser.get_language`); a light `Parser` object is
  still created per file. The behavioral stage is not a bottleneck in any workload (stage tables below).
- analysis results are already cached by artifact integrities + analyzer version (W2, warm cache: 1.29 s median).
- typosquat results were not cached by name: the measured cost was the candidate search, fixed in change 1.

## After optimization (`benchmark_20261029_220713_after-optimizations`)

| Workload | Status | Wall median (s) | Wall max (s) | 60 s target | Before (median) |
|---|---|---|---|---|---|
| W1 npm demo, online cold | completed | 15.38 | 18.24 | met | 18.45 |
| W2 npm demo, online warm | completed | 2.14 | 2.35 | met | 1.29 |
| W3 npm demo, offline demo cache | completed | 5.19 | 5.36 | met | 3.47 |
| W4 expressjs.com, online cold | completed_partial | 71.46 | 72.50 | **not met** | 72.73 |
| W5 synthetic 5,000, offline | completed_partial | 136.14 | 149.87 | **not met** | 427.47 |
| W6 Python demo, online cold | completed | 28.90 | 31.63 | met (13/13 analyzed; before 0) | 40.36 |
| W7 pydantic, online cold | completed | 43.99 | 44.30 | met | 42.92 |
| W8 mixed, online cold | completed | 44.82 | 45.28 | met | 40.74 |

Per ecosystem: npm demo (W1–W3) and Python demo (W6) and mixed (W8) meet the 60 s target with complete reports;
the 169-package PyPI lockfile (W7) meets it. **The 928-package npm lockfile (W4) does not**: in the server,
typosquat took 19.8 s median (9.3 s in an in-process probe) and metadata 27.9 s, so the 55 s scan budget was spent
before behavioral analysis, which was skipped (`completed_partial`). W5 (5,000 packages) improved from 427 s to
136 s (typosquat 132 s) and is far from the target.

Health endpoint latency during W4 reached 699–1890 ms (CPU-bound typosquat work in the same process); the < 500 ms
requirement is met in the 3-concurrent-scan integration test on the demo input, not during large scans.

Not done / future work: run typosquat in a worker process or vectorize the remaining per-candidate scoring; let
behavioral start on early targets while metadata continues; de-duplicate the serialized graph in a new schema
version.
