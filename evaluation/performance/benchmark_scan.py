"""
SupplyGuard scan benchmark (Phase 10).

Starts the real backend (python -m uvicorn backend.main:app) in a child
process per workload, submits scans over HTTP and records the stage
durations from the job records (GET /api/v2/scans/{id}), the wall time
from submission to the finished job, and the result size (plain and
gzip-compressed). Nothing is estimated: every number comes from a run.

    python -m evaluation.performance.benchmark_scan                 # all workloads, 3 runs each
    python -m evaluation.performance.benchmark_scan --workloads W1 W3 --runs 3
    python -m evaluation.performance.benchmark_scan --profile W4    # cProfile the backend for one run

Workloads:
  W1  dependency_test (npm, 82 entries), online, cold acquisition cache (new empty cache per run)
  W2  dependency_test, online, warm cache (one unmeasured warm-up, then the measured runs)
  W3  dependency_test, offline, copy of the committed demo cache (demo/offline_cache) per run
  W4  expressjs.com package-lock.json (928 packages), online, cold cache, default deep-scan limit
  W5  synthetic 5,000-package lockfile, offline with an empty cache (structural engines + typosquat)
  W6  dependency_test_python (uv.lock + pyproject.toml), online, cold cache
  W7  pydantic uv.lock (169 packages), online, cold cache
  W8  mixed: dependency_test + dependency_test_python, online, cold cache

Online workloads download real registry metadata and archives (never
executed). Results: evaluation/performance/results/benchmark_<ts>.json/.md
"""

import argparse
import gzip
import json
import os
import platform
import shutil
import socket
import statistics
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

import requests

PROJECT_ROOT = Path(__file__).resolve().parents[2]

RESULTS_DIR = Path(__file__).resolve().parent / "results"

INPUTS = Path(__file__).resolve().parent / "inputs"

DEMO_CACHE = PROJECT_ROOT / "demo" / "offline_cache"

NPM_DEMO = PROJECT_ROOT / "dependency_test" / "package-lock.json"

PY_DEMO = PROJECT_ROOT / "dependency_test_python"

TARGET_SECONDS = 60.0

FINISHED = ("completed", "completed_partial", "failed", "cancelled")


def npm_demo():
    return [("package-lock.json", NPM_DEMO.read_bytes())]


def python_demo():
    return [("uv.lock", (PY_DEMO / "uv.lock").read_bytes()),
            ("pyproject.toml", (PY_DEMO / "pyproject.toml").read_bytes())]


def synthetic_lockfile(count=5000):
    """
    A lockfileVersion 3 lockfile with `count` packages: a random-looking
    but deterministic tree (each package depends on up to 3 earlier
    ones). Names are synthetic ("bench-pkg-0001"), so nothing resolves
    in a registry.
    """

    packages = {"": {"name": "bench-synthetic", "version": "1.0.0", "dependencies": {}}}

    for index in range(count):
        name = f"bench-pkg-{index:04d}"
        dependencies = {f"bench-pkg-{(index * 7 + step) % index:04d}": "1.0.0" for step in range(1, 4)} if index > 3 else {}
        packages[f"node_modules/{name}"] = {"version": "1.0.0", "license": "MIT", "dependencies": dependencies}

        if index % 50 == 0:
            packages[""]["dependencies"][name] = "1.0.0"

    return json.dumps({"name": "bench-synthetic", "lockfileVersion": 3, "requires": True, "packages": packages}).encode()


WORKLOADS = {
    "W1": {"label": "npm demo (82 entries), online, cold cache", "files": npm_demo, "online": True, "cache": "empty"},
    "W2": {"label": "npm demo, online, warm cache", "files": npm_demo, "online": True, "cache": "warm"},
    "W3": {"label": "npm demo, offline demo cache", "files": npm_demo, "online": False, "cache": "demo"},
    "W4": {"label": "expressjs.com (928 packages), online, cold cache, deep-scan limit 50",
           "files": lambda: [("package-lock.json", (INPUTS / "expressjs.com-package-lock.json").read_bytes())],
           "online": True, "cache": "empty"},
    "W5": {"label": "synthetic 5,000 packages, offline, empty cache", "files": lambda: [("package-lock.json", synthetic_lockfile())],
           "online": False, "cache": "empty"},
    "W6": {"label": "Python demo (uv.lock, 13 packages), online, cold cache", "files": python_demo, "online": True, "cache": "empty"},
    "W7": {"label": "pydantic uv.lock (169 packages), online, cold cache",
           "files": lambda: [("uv.lock", (INPUTS / "pydantic-uv.lock").read_bytes())], "online": True, "cache": "empty"},
    "W8": {"label": "mixed npm demo + Python demo, online, cold cache", "files": lambda: npm_demo() + python_demo(),
           "online": True, "cache": "empty"},
}


def free_port():
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


def machine():

    info = {
        "os": platform.platform(),
        "python": platform.python_version(),
        "processor": platform.processor(),
        "logical_cpus": os.cpu_count(),
    }

    if sys.platform == "win32":
        import ctypes

        class MemoryStatus(ctypes.Structure):
            _fields_ = [("length", ctypes.c_ulong), ("load", ctypes.c_ulong), ("total", ctypes.c_ulonglong),
                        ("available", ctypes.c_ulonglong), ("total_page", ctypes.c_ulonglong),
                        ("available_page", ctypes.c_ulonglong), ("total_virtual", ctypes.c_ulonglong),
                        ("available_virtual", ctypes.c_ulonglong), ("available_extended", ctypes.c_ulonglong)]

        status = MemoryStatus()
        status.length = ctypes.sizeof(MemoryStatus)
        ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(status))
        info["ram_gb"] = round(status.total / 1024 ** 3, 1)

        try:
            name = subprocess.run(
                ["powershell", "-NoProfile", "-Command", "(Get-CimInstance Win32_Processor).Name"],
                capture_output=True, text=True, timeout=30,
            ).stdout.strip()
            info["cpu"] = name or None
        except Exception:
            info["cpu"] = None

    return info


class Backend:
    """
    One uvicorn child process with its own data and cache directories.
    """

    def __init__(self, workdir, online, profile_path=None):

        self.port = free_port()
        self.base = f"http://127.0.0.1:{self.port}"
        env = {
            **os.environ,
            "SUPPLYGUARD_OFFLINE": "0" if online else "1",
            "SUPPLYGUARD_DATA_DIR": str(workdir / "data"),
            "SUPPLYGUARD_CACHE_DIR": str(workdir / "cache"),
            "SUPPLYGUARD_LOG_LEVEL": "WARNING",
            "SUPPLYGUARD_SCAN_RATE_LIMIT_PER_MINUTE": "1000",
        }
        command = [sys.executable]

        if profile_path:
            command += ["-m", "cProfile", "-o", str(profile_path)]

        command += ["-m", "uvicorn", "backend.main:app", "--host", "127.0.0.1", "--port", str(self.port)]
        self.log = open(workdir / "backend.log", "wb")
        self.process = subprocess.Popen(command, cwd=PROJECT_ROOT, env=env, stdout=self.log, stderr=subprocess.STDOUT)
        self.started = time.perf_counter()
        self.wait_ready()

    def wait_ready(self, timeout=240):

        deadline = time.monotonic() + timeout

        while time.monotonic() < deadline:
            if self.process.poll() is not None:
                raise RuntimeError("backend exited during startup; see backend.log")
            try:
                if requests.get(f"{self.base}/api/v1/health", timeout=2).status_code == 200:
                    self.startup_seconds = round(time.perf_counter() - self.started, 2)
                    return
            except requests.RequestException:
                pass
            time.sleep(0.5)

        raise RuntimeError("backend did not start in time")

    def scan(self, files):

        started = time.perf_counter()
        response = requests.post(
            f"{self.base}/api/v2/scans",
            files=[("files", (name, content, "application/octet-stream")) for name, content in files],
            timeout=120,
        )
        response.raise_for_status()
        scan_id = response.json()["scan_id"]
        health = []

        while True:
            job = requests.get(f"{self.base}/api/v2/scans/{scan_id}", timeout=30).json()

            if job["status"] in FINISHED:
                break

            probe = time.perf_counter()
            requests.get(f"{self.base}/api/v1/health", timeout=30)
            health.append(time.perf_counter() - probe)
            time.sleep(0.25)

        wall = time.perf_counter() - started
        fetched = time.perf_counter()
        plain = requests.get(f"{self.base}/api/v2/scans/{scan_id}/result", headers={"Accept-Encoding": "identity"}, timeout=120)
        result_seconds = time.perf_counter() - fetched
        compressed = requests.get(f"{self.base}/api/v2/scans/{scan_id}/result", headers={"Accept-Encoding": "gzip"},
                                  timeout=120, stream=True)
        compressed_bytes = len(compressed.raw.read(decode_content=False))
        result = plain.json() if plain.status_code == 200 else {}
        unified = result.get("unified") or {}
        coverage = (result.get("engines") or {}).get("behavioral", {}).get("coverage") or {}

        return {
            "scan_id": scan_id,
            "status": job["status"],
            "wall_seconds": round(wall, 3),
            "stages": {stage["name"]: stage.get("duration_seconds") for stage in job["stages"]},
            "stage_status": {stage["name"]: stage["status"] for stage in job["stages"]},
            "result_bytes": len(plain.content),
            "result_gzip_bytes": compressed_bytes,
            "result_fetch_seconds": round(result_seconds, 3),
            "packages": (unified.get("coverage") or {}).get("packages_total"),
            "behavioral_analyzed": coverage.get("analyzed"),
            "behavioral_targets": coverage.get("targets") or coverage.get("requested"),
            "partial_reasons": (result.get("scan") or {}).get("budget", {}).get("reasons"),
            "health_max_ms": round(max(health) * 1000, 1) if health else None,
        }

    def stop(self):

        try:
            self.process.terminate()
            self.process.wait(timeout=30)
        except Exception:
            self.process.kill()
        finally:
            self.log.close()


def prepare_cache(workdir, kind):

    cache = workdir / "cache"

    if cache.exists():
        shutil.rmtree(cache)

    if kind == "demo":
        shutil.copytree(DEMO_CACHE, cache, ignore=shutil.ignore_patterns("MANIFEST.json"))
    else:
        cache.mkdir(parents=True)


def run_workload(key, runs):

    spec = WORKLOADS[key]
    files = spec["files"]()
    records = []
    root = Path(tempfile.mkdtemp(prefix=f"sg-bench-{key}-"))

    try:
        if spec["cache"] == "warm":
            prepare_cache(root, "empty")
            backend = Backend(root, spec["online"])
            try:
                warmup = backend.scan(files)
                print(f"  {key} warm-up: {warmup['status']} {warmup['wall_seconds']} s")
                for index in range(runs):
                    record = backend.scan(files)
                    record["startup_seconds"] = backend.startup_seconds
                    records.append(record)
                    print(f"  {key} run {index + 1}: {record['status']} {record['wall_seconds']} s")
            finally:
                backend.stop()
        else:
            for index in range(runs):
                prepare_cache(root, spec["cache"])
                shutil.rmtree(root / "data", ignore_errors=True)
                backend = Backend(root, spec["online"])
                try:
                    record = backend.scan(files)
                    record["startup_seconds"] = backend.startup_seconds
                finally:
                    backend.stop()
                records.append(record)
                print(f"  {key} run {index + 1}: {record['status']} {record['wall_seconds']} s")
    finally:
        shutil.rmtree(root, ignore_errors=True)

    return summarize(key, spec, records)


def summarize(key, spec, records):

    stage_names = list(records[0]["stages"]) if records else []
    stages = {}

    for name in stage_names:
        values = [record["stages"].get(name) for record in records if record["stages"].get(name) is not None]
        if values:
            stages[name] = {"median": round(statistics.median(values), 3), "max": round(max(values), 3)}

    walls = [record["wall_seconds"] for record in records]
    statuses = [record["status"] for record in records]

    return {
        "workload": key,
        "label": spec["label"],
        "runs": len(records),
        "wall_seconds": {"median": round(statistics.median(walls), 2), "max": round(max(walls), 2)},
        "met_60s_target": all(wall <= TARGET_SECONDS for wall in walls) and all(s == "completed" for s in statuses),
        "statuses": statuses,
        "stages": stages,
        "records": records,
    }


def markdown(report):

    lines = [
        f"# SupplyGuard benchmark {report['timestamp']}",
        "",
        f"Machine: {report['machine'].get('cpu') or report['machine'].get('processor')}, "
        f"{report['machine'].get('logical_cpus')} logical CPUs, {report['machine'].get('ram_gb')} GB RAM, "
        f"{report['machine']['os']}, Python {report['machine']['python']}.",
        "",
        f"Target: a complete unified report within {TARGET_SECONDS:.0f} s (status `completed`, not `completed_partial`).",
        "",
        "| Workload | Runs | Status | Wall median (s) | Wall max (s) | 60 s target | Result size (gzip) |",
        "|---|---|---|---|---|---|---|",
    ]

    for item in report["workloads"]:
        record = item["records"][-1] if item["records"] else {}
        lines.append(
            f"| {item['workload']} {item['label']} | {item['runs']} | {', '.join(sorted(set(item['statuses'])))} | "
            f"{item['wall_seconds']['median']} | {item['wall_seconds']['max']} | "
            f"{'met' if item['met_60s_target'] else '**not met**'} | "
            f"{record.get('result_bytes', 0) / 1024:.0f} KB ({record.get('result_gzip_bytes', 0) / 1024:.0f} KB) |"
        )

    for item in report["workloads"]:
        lines += ["", f"## {item['workload']}: {item['label']}", "", "| Stage | Median (s) | Max (s) |", "|---|---|---|"]
        lines += [f"| {name} | {values['median']} | {values['max']} |" for name, values in item["stages"].items()]
        notes = {tuple(record.get("partial_reasons") or []) for record in item["records"] if record.get("partial_reasons")}
        for reasons in notes:
            lines.append(f"\nPartial: {'; '.join(reasons)}")
        lines.append("")
        lines.append("Behavioral analyzed per run: " + ", ".join(
            str(record.get("behavioral_analyzed")) for record in item["records"]))
        lines.append("Max health latency during the scan (ms): " + ", ".join(
            str(record.get("health_max_ms")) for record in item["records"]))

    return "\n".join(lines) + "\n"


def main(argv=None):

    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--workloads", nargs="+", default=list(WORKLOADS), choices=list(WORKLOADS))
    parser.add_argument("--runs", type=int, default=3)
    parser.add_argument("--label", default="", help="suffix for the output file names (e.g. 'after-gzip')")
    parser.add_argument("--profile", choices=list(WORKLOADS), help="run one scan of this workload under cProfile")
    arguments = parser.parse_args(argv)

    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")

    if arguments.profile:
        return profile(arguments.profile, stamp)

    report = {"timestamp": stamp, "machine": machine(), "target_seconds": TARGET_SECONDS, "workloads": []}

    for key in arguments.workloads:
        print(f"{key}: {WORKLOADS[key]['label']}")
        report["workloads"].append(run_workload(key, arguments.runs))

    suffix = f"_{arguments.label}" if arguments.label else ""
    json_path = RESULTS_DIR / f"benchmark_{stamp}{suffix}.json"
    md_path = RESULTS_DIR / f"benchmark_{stamp}{suffix}.md"
    json_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    md_path.write_text(markdown(report), encoding="utf-8")
    print(f"wrote {json_path.relative_to(PROJECT_ROOT)}")
    print(f"wrote {md_path.relative_to(PROJECT_ROOT)}")
    return 0


def profile(key, stamp):
    """
    One scan in-process (TestClient) with the orchestrator job under
    cProfile; prints the top functions by cumulative time and writes
    the .pstats file. The behavioral worker processes are not profiled
    (their time shows up as waiting in run_pool).
    """

    import cProfile
    import pstats

    os.environ["SUPPLYGUARD_LOG_LEVEL"] = "WARNING"
    spec = WORKLOADS[key]
    root = Path(tempfile.mkdtemp(prefix=f"sg-profile-{key}-"))
    prepare_cache(root, spec["cache"] if spec["cache"] != "warm" else "empty")
    os.environ.update({
        "SUPPLYGUARD_OFFLINE": "0" if spec["online"] else "1",
        "SUPPLYGUARD_DATA_DIR": str(root / "data"),
        "SUPPLYGUARD_CACHE_DIR": str(root / "cache"),
    })

    sys.path.insert(0, str(PROJECT_ROOT))

    from fastapi.testclient import TestClient

    import backend.main as main_module

    client = TestClient(main_module.app)
    files = spec["files"]()
    profiler = cProfile.Profile()
    output = RESULTS_DIR / f"profile_{key}_{stamp}.pstats"

    # The orchestrator runs in a job-runner thread; profile it there.
    original = main_module.api_v2.make_job

    def profiled_make_job(services, scan_id, scan_input):
        job = original(services, scan_id, scan_input)

        def run(cancel_event):
            return profiler.runcall(job, cancel_event)

        return run

    main_module.api_v2.make_job = profiled_make_job

    response = client.post("/api/v2/scans", files=[("files", (n, c, "application/octet-stream")) for n, c in files])
    scan_id = response.json()["scan_id"]

    while client.get(f"/api/v2/scans/{scan_id}").json()["status"] not in FINISHED:
        time.sleep(0.2)

    job = client.get(f"/api/v2/scans/{scan_id}").json()
    profiler.dump_stats(output)
    print(f"status {job['status']}; stages: " + ", ".join(f"{s['name']} {s.get('duration_seconds')}" for s in job["stages"]))
    pstats.Stats(str(output)).sort_stats("cumulative").print_stats(35)
    print(f"wrote {output.relative_to(PROJECT_ROOT)}")
    shutil.rmtree(root, ignore_errors=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
