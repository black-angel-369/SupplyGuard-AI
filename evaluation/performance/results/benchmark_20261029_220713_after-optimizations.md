# SupplyGuard benchmark 20261029_220713

Machine: Intel(R) Core(TM) i5-8265U CPU @ 1.60GHz, 8 logical CPUs, 15.8 GB RAM, Windows-11-10.0.26300-SP0, Python 3.12.10.

Target: a complete unified report within 60 s (status `completed`, not `completed_partial`).

| Workload | Runs | Status | Wall median (s) | Wall max (s) | 60 s target | Result size (gzip) |
|---|---|---|---|---|---|---|
| W1 npm demo (82 entries), online, cold cache | 3 | completed | 15.38 | 18.24 | met | 1432 KB (114 KB) |
| W2 npm demo, online, warm cache | 3 | completed | 2.14 | 2.35 | met | 1432 KB (114 KB) |
| W3 npm demo, offline demo cache | 3 | completed | 5.19 | 5.36 | met | 1432 KB (114 KB) |
| W4 expressjs.com (928 packages), online, cold cache, deep-scan limit 50 | 3 | completed_partial | 71.46 | 72.5 | **not met** | 8155 KB (428 KB) |
| W5 synthetic 5,000 packages, offline, empty cache | 3 | completed_partial | 136.14 | 149.87 | **not met** | 20510 KB (419 KB) |
| W6 Python demo (uv.lock, 13 packages), online, cold cache | 3 | completed | 28.9 | 31.63 | met | 466 KB (53 KB) |
| W7 pydantic uv.lock (169 packages), online, cold cache | 3 | completed | 43.99 | 44.3 | met | 1698 KB (111 KB) |
| W8 mixed npm demo + Python demo, online, cold cache | 3 | completed | 44.82 | 45.28 | met | 1831 KB (156 KB) |

## W1: npm demo (82 entries), online, cold cache

| Stage | Median (s) | Max (s) |
|---|---|---|
| validate | 0.001 | 0.001 |
| parse | 0.004 | 0.005 |
| graph | 0.002 | 0.002 |
| blast | 0.002 | 0.003 |
| typosquat | 0.262 | 0.296 |
| package_metadata | 8.043 | 9.678 |
| maintainer | 0.314 | 0.34 |
| package_acquisition | 4.008 | 4.264 |
| behavioral | 3.085 | 3.405 |
| exposure | 0.014 | 0.015 |
| aggregate | 0.0 | 0.0 |
| unified | 0.029 | 0.029 |
| serialize | 0.001 | 0.001 |

Behavioral analyzed per run: 50, 50, 50
Max health latency during the scan (ms): 95.8, 94.5, 89.6

## W2: npm demo, online, warm cache

| Stage | Median (s) | Max (s) |
|---|---|---|
| validate | 0.0 | 0.0 |
| parse | 0.004 | 0.004 |
| graph | 0.001 | 0.001 |
| blast | 0.002 | 0.002 |
| typosquat | 0.254 | 0.256 |
| package_metadata | 0.446 | 0.468 |
| maintainer | 0.147 | 0.157 |
| package_acquisition | 0.874 | 0.877 |
| behavioral | 0.022 | 0.023 |
| exposure | 0.01 | 0.199 |
| aggregate | 0.0 | 0.0 |
| unified | 0.022 | 0.029 |
| serialize | 0.001 | 0.001 |

Behavioral analyzed per run: 50, 50, 50
Max health latency during the scan (ms): 36.9, 43.0, 95.8

## W3: npm demo, offline demo cache

| Stage | Median (s) | Max (s) |
|---|---|---|
| validate | 0.0 | 0.0 |
| parse | 0.003 | 0.004 |
| graph | 0.001 | 0.001 |
| blast | 0.002 | 0.002 |
| typosquat | 0.261 | 0.289 |
| package_metadata | 0.412 | 0.445 |
| maintainer | 0.305 | 0.314 |
| package_acquisition | 0.909 | 0.914 |
| behavioral | 3.072 | 3.113 |
| exposure | 0.011 | 0.012 |
| aggregate | 0.0 | 0.0 |
| unified | 0.026 | 0.027 |
| serialize | 0.001 | 0.001 |

Behavioral analyzed per run: 50, 50, 50
Max health latency during the scan (ms): 49.8, 47.9, 74.6

## W4: expressjs.com (928 packages), online, cold cache, deep-scan limit 50

| Stage | Median (s) | Max (s) |
|---|---|---|
| validate | 0.003 | 0.003 |
| parse | 0.053 | 0.054 |
| graph | 0.015 | 0.015 |
| blast | 0.039 | 0.039 |
| typosquat | 19.835 | 19.84 |
| package_metadata | 27.879 | 28.268 |
| maintainer | 21.112 | 21.937 |
| package_acquisition | 0.053 | 0.053 |
| behavioral | 0.0 | 0.0 |
| exposure | 0.506 | 0.522 |
| aggregate | 0.02 | 0.026 |
| unified | 0.586 | 0.649 |
| serialize | 0.035 | 0.041 |

Partial: behavioral: skipped because the scan time budget was reached

Behavioral analyzed per run: None, None, None
Max health latency during the scan (ms): 699.1, 1890.0, 1132.7

## W5: synthetic 5,000 packages, offline, empty cache

| Stage | Median (s) | Max (s) |
|---|---|---|
| validate | 0.004 | 0.005 |
| parse | 0.153 | 0.163 |
| graph | 0.084 | 0.087 |
| blast | 0.102 | 0.109 |
| typosquat | 132.136 | 146.845 |
| package_metadata | 0.416 | 0.454 |
| maintainer | 0.049 | 0.098 |
| package_acquisition | 0.059 | 0.081 |
| behavioral | 0.0 | 0.0 |
| exposure | 0.532 | 0.745 |
| aggregate | 0.011 | 0.02 |
| unified | 0.935 | 1.162 |
| serialize | 0.079 | 0.082 |

Partial: behavioral: skipped because the scan time budget was reached

Behavioral analyzed per run: None, None, None
Max health latency during the scan (ms): 361.3, 367.1, 530.4

## W6: Python demo (uv.lock, 13 packages), online, cold cache

| Stage | Median (s) | Max (s) |
|---|---|---|
| validate | 0.001 | 0.001 |
| parse | 0.036 | 0.036 |
| graph | 0.001 | 0.001 |
| blast | 0.0 | 0.0 |
| typosquat | 0.072 | 0.103 |
| package_metadata | 12.199 | 13.062 |
| maintainer | 0.157 | 0.16 |
| package_acquisition | 11.481 | 12.614 |
| behavioral | 4.838 | 5.485 |
| exposure | 0.01 | 0.011 |
| aggregate | 0.0 | 0.0 |
| unified | 0.034 | 0.037 |
| serialize | 0.001 | 0.001 |

Behavioral analyzed per run: 13, 13, 13
Max health latency during the scan (ms): 185.2, 200.3, 165.0

## W7: pydantic uv.lock (169 packages), online, cold cache

| Stage | Median (s) | Max (s) |
|---|---|---|
| validate | 0.004 | 0.005 |
| parse | 0.291 | 0.3 |
| graph | 0.004 | 0.004 |
| blast | 0.004 | 0.004 |
| typosquat | 1.067 | 1.186 |
| package_metadata | 25.73 | 27.314 |
| maintainer | 7.623 | 8.236 |
| package_acquisition | 6.208 | 6.408 |
| behavioral | 1.925 | 2.309 |
| exposure | 0.079 | 0.105 |
| aggregate | 0.001 | 0.001 |
| unified | 0.111 | 0.114 |
| serialize | 0.005 | 0.006 |

Behavioral analyzed per run: 1, 1, 1
Max health latency during the scan (ms): 1239.1, 1123.2, 887.5

## W8: mixed npm demo + Python demo, online, cold cache

| Stage | Median (s) | Max (s) |
|---|---|---|
| validate | 0.001 | 0.002 |
| parse | 0.041 | 0.052 |
| graph | 0.002 | 0.004 |
| blast | 0.003 | 0.005 |
| typosquat | 0.373 | 0.388 |
| package_metadata | 22.141 | 23.823 |
| maintainer | 0.482 | 0.49 |
| package_acquisition | 13.664 | 13.99 |
| behavioral | 7.537 | 7.63 |
| exposure | 0.023 | 0.035 |
| aggregate | 0.001 | 0.001 |
| unified | 0.064 | 0.304 |
| serialize | 0.002 | 0.003 |

Behavioral analyzed per run: 38, 38, 38
Max health latency during the scan (ms): 168.8, 193.0, 130.7
