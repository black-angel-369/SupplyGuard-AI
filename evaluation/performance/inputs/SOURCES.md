# Benchmark inputs (public open-source lockfiles)

Downloaded unchanged on 2026-10-30 for `evaluation/performance/benchmark_scan.py`.
They are dependency lists only (names, versions, hashes); no package code.

| File | Workload | Project | Commit | URL |
|---|---|---|---|---|
| `expressjs.com-package-lock.json` | W4 (npm, 928 packages, lockfileVersion 3) | expressjs/expressjs.com | `c936b6310349ca92cf59493d4038dd663704f1a1` | https://raw.githubusercontent.com/expressjs/expressjs.com/c936b6310349ca92cf59493d4038dd663704f1a1/package-lock.json |
| `pydantic-uv.lock` | W7 (PyPI, 169 packages) | pydantic/pydantic | `e99ab582081f37e45212783efc51a5278eb8c9a3` | https://raw.githubusercontent.com/pydantic/pydantic/e99ab582081f37e45212783efc51a5278eb8c9a3/uv.lock |

The commits are the latest on each default branch before 2026-10-01 (GitHub commits API, `until=2026-10-01`).
