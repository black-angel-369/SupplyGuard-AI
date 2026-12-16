# Chapter 7 — Results and Discussion

## 7.1 Introduction

This chapter presents the final results obtained from the SupplyGuard demo
dataset and discusses the meaning of the generated dependency, Typosquat, and
risk-scoring outputs.

The purpose of this chapter is not only to list numerical results, but also to
interpret what those results represent within the tested project.

The evaluated demo project was:

dependency_test

The analyzed package-lock.json produced a dependency graph containing:

- 82 installed package instances
- 143 dependency relationships
- 77 unique package names for Typosquat analysis

The results presented in this chapter are based on the final verified scan and
evaluation evidence collected during testing.

---

## 7.2 Demo Dataset Summary

The final demonstration dataset produced the following main values:

| Metric | Result |
|---|---:|
| Installed Package Instances | 82 |
| Dependency Relationships | 143 |
| Unique Package Names Analyzed | 77 |
| Typosquat Detections | 0 |
| Maximum Blast Radius | 81.71% |
| Maximum Reverse Impact | 19.51% |
| Dependency Reach Score | 63.22 |
| Reverse Impact Score | 18.19 |
| Structural Exposure Score | 40.70 |
| Baseline V1 Score | 37.93 |
| Experimental V2 Score | 24.42 |
| Overall Risk Level | LOW |

These values summarize the structural and package-name analysis performed by
SupplyGuard.

---

## 7.3 Dependency Graph Results

The dependency graph contained:

82 nodes

and:

143 directed edges

Each node represents an installed package instance.

Each edge represents a package-to-dependency relationship.

The graph therefore provides a more detailed view than a simple package list,
because it preserves the relationships between direct and transitive
dependencies.

The exact API graph comparison showed:

- Missing nodes: 0
- Extra nodes: 0
- Missing edges: 0
- Extra edges: 0
- Unresolved dependencies: 0

This confirms that, for the evaluated dataset, the production API graph matched
the separately reconstructed comparison graph.

---

## 7.4 Blast Radius Results

Blast Radius measures how much of the dependency graph is reachable from a
selected package.

The maximum observed Blast Radius was:

81.71%

The package with the highest Blast Radius was:

express

This means that, within the evaluated dependency graph, Express could reach a
large portion of installed dependency nodes through direct and transitive
dependency relationships.

According to the SupplyGuard structural risk bands, this result is classified
as:

Critical

However, the term Critical in this context refers only to structural dependency
reach.

It does not mean that Express is vulnerable or malicious.

---

## 7.5 Blast Radius Risk Distribution

The final Blast Radius distribution was:

| Risk Band | Package Count |
|---|---:|
| Critical | 1 |
| High | 2 |
| Medium | 11 |
| Low | 68 |
| Total | 82 |

Most installed package instances were classified in the Low structural reach
band.

Only one package instance fell into the Critical structural category.

This distribution suggests that structural dependency reach is concentrated in
a relatively small subset of packages.

---

## 7.6 Interpretation of Blast Radius

Blast Radius can be useful for identifying packages that are structurally
influential within the local dependency graph.

For example, if a highly connected package requires investigation, its broad
dependency reach may justify greater attention.

However, Blast Radius should be interpreted together with other information.

A high Blast Radius does not establish:

- vulnerability
- exploitability
- malicious intent
- compromise

It only indicates broad graph reach.

---

## 7.7 Reverse Dependency Impact Results

Reverse Dependency Impact measures how many installed package instances depend
directly or transitively on a selected package.

The maximum observed Reverse Impact was:

19.51%

The highest reverse-impact package was:

es-errors

This indicates that a notable portion of the installed dependency structure
relied on this package through direct or transitive dependent relationships.

The result provides a different type of information from Blast Radius.

Blast Radius answers:

What can this package reach?

Reverse Impact answers:

What depends on this package?

---

## 7.8 Reverse Impact Interpretation

Reverse Impact can identify packages that may appear deep inside the dependency
tree but are still structurally important.

A package with a relatively small number of its own dependencies can still have
high reverse impact if many other components depend on it.

This is one reason SupplyGuard includes both forward and reverse graph analysis.

Using only Blast Radius would not provide the same view of dependency
importance.

---

## 7.9 Comparison of Structural Metrics

The project-level structural scores were:

| Structural Metric | Score |
|---|---:|
| Dependency Reach Score | 63.22 |
| Reverse Impact Score | 18.19 |
| Structural Exposure Score | 40.70 |

The Dependency Reach Score was significantly higher than the Reverse Impact
Score.

This indicates that the strongest downstream dependency reach in the evaluated
project was greater than the strongest aggregated reverse dependency impact.

The Experimental V2 model balances these two structural signals equally before
combining them with Typosquat risk.

---

## 7.10 Typosquat Detection Results

The dependency graph contained:

82 installed package instances

However, Typosquat Detection analyzed:

77 unique package names

The difference was caused by repeated installed instances of several package
names.

Examples included:

- content-type
- mime-db
- mime-types

SupplyGuard intentionally analyzes each package name once for Typosquat
Detection.

The final Typosquat result was:

| Metric | Result |
|---|---:|
| Unique Package Names Checked | 77 |
| Suspicious Packages | 0 |
| Total Detections | 0 |
| Clean Package Results | 77 |

No package names in the final demo scan crossed the configured detection
criteria.

---

## 7.11 Interpretation of Zero Typosquat Detections

The absence of Typosquat detections means that the current detector did not flag
the analyzed package names under its configured similarity and lexical rules.

This result should not be interpreted as proof that all installed packages are
safe.

Typosquat analysis is one signal.

It does not perform complete malicious-code analysis or vulnerability
assessment.

The unfamiliar legitimate-package false-positive evaluation also remains
incomplete.

Therefore, zero detections should be interpreted cautiously.

---

## 7.12 Baseline V1 Results

Baseline V1 combines:

60% Dependency Reach

and:

40% Typosquat Risk

The evaluated project produced:

Dependency Reach Score = 63.22

Typosquat Score = 0.00

The resulting calculation was:

(63.22 × 0.60) + (0 × 0.40)

= 37.93

Therefore:

Baseline V1 = 37.93

Using the project-level risk thresholds, this was classified as:

LOW

---

## 7.13 Experimental V2 Results

Experimental V2 introduces Reverse Impact into the structural component.

The Structural Exposure Score was:

40.70

This was calculated from:

63.22 Dependency Reach

and:

18.19 Reverse Impact

using equal weighting.

The final V2 calculation was:

(40.70 × 0.60) + (0 × 0.40)

= 24.42

Therefore:

Experimental V2 = 24.42

This also falls within the LOW project-level risk category.

---

## 7.14 V1 and V2 Comparison

The two final scores were:

| Model | Score | Risk Level |
|---|---:|---|
| Baseline V1 | 37.93 | LOW |
| Experimental V2 | 24.42 | LOW |

The Experimental V2 score was lower than Baseline V1.

The reason is that the Reverse Impact Score was considerably lower than the
Dependency Reach Score.

V1 uses the Dependency Reach Score directly as the structural component.

V2 first averages Dependency Reach and Reverse Impact into Structural Exposure.

Because Reverse Impact was lower, the structural exposure value was reduced.

This produced a lower final V2 score.

---

## 7.15 Discussion of V2

The lower V2 score does not mean that V2 is automatically a better or more
accurate model.

V2 is experimental.

Its purpose is to explore whether combining forward dependency reach and reverse
dependency impact provides a more balanced structural representation.

Further evaluation across multiple real projects would be required before
drawing stronger conclusions about the effectiveness of this scoring model.

---

## 7.16 Dashboard Results

The final dashboard was updated to display values from the latest backend scan.

The dashboard presented:

- Total Packages: 82
- High-Impact Packages: 3
- Critical Blast Packages: 1
- Overall Risk Score: 37.93
- Risk Level: LOW

Risk distribution:

- Critical: 1
- High: 2
- Medium: 11
- Low: 68

The values matched the backend API response.

---

## 7.17 Dashboard Persistence

The latest successful scan result was stored in browser localStorage.

After refreshing the browser, the dashboard continued to display the latest
scan values.

This improved the usability of the local application because the user did not
immediately lose the latest analysis after a page refresh.

However, this is local browser persistence only.

It should not be interpreted as a centralized scan-history system.

---

## 7.18 API Contract Results

The final API contract verification checked:

- required top-level fields
- dependency-graph fields
- risk-summary fields
- V2 scoring fields

The result was:

24 of 24 required checks passed.

This helped confirm that the frontend was receiving the response structure it
expected.

---

## 7.19 Invalid Input Result

An intentionally incomplete file named package-lock.json was uploaded.

The backend rejected the file because the expected lockfile structure was not
present.

Observed response:

400 Bad Request

The frontend displayed an understandable error message.

The backend health endpoint continued returning:

200 OK

after the rejected scan.

This indicates that the invalid input was handled without terminating the
backend service.

---

## 7.20 Testing Results Summary

The final verified testing results were:

| Test Area | Result |
|---|---:|
| Regression Tests | 78 passed |
| Ground-Truth Cases | 12/12 passed |
| Edge-Case Cases | 30/30 passed |
| Real Graph Cases | 164/164 passed |
| Structural Evaluation Total | 206/206 passed |
| API Contract Checks | 24/24 passed |
| Exact API Graph Mismatches | 0 |
| Invalid Input | 400 Bad Request |
| Backend Health After Error | 200 OK |

These results provide evidence of internal correctness and consistency within
the evaluated scope.

---

## 7.21 Strengths of the Implemented System

The final implementation demonstrated several strengths.

### Integrated Analysis

SupplyGuard combines multiple dependency-analysis capabilities in one workflow.

### Bidirectional Structural Visibility

Both downstream reach and reverse dependency impact are available.

### AI-Assisted Package Name Analysis

The platform integrates semantic and lexical package-name analysis.

### Independent Evaluation

Core graph calculations were evaluated using multiple approaches rather than
only relying on production output.

### Explainable Risk Components

The dashboard exposes component scores instead of showing only one unexplained
overall number.

### Controlled Error Handling

Invalid input does not terminate the service.

---

## 7.22 Current Limitations

The current results must be interpreted within several limitations.

The real graph evaluation used one selected npm project.

The current parser does not claim complete support for every npm dependency
resolution scenario.

The Typosquat unfamiliar legitimate-package manual review remains incomplete.

Only one of the 60 unfamiliar candidates has been manually approved so far.

The current system does not perform full vulnerability-database correlation.

The system does not perform complete package malware behavior analysis.

The V2 scoring model is experimental.

The current persistence mechanism is localStorage rather than a backend
database.

---

## 7.23 Practical Significance

SupplyGuard provides a practical way to transform raw package-lock data into
security-oriented structural information.

Instead of requiring users to manually inspect package relationships, the
platform provides:

- graph visualization
- structural reach
- reverse impact
- package-name similarity analysis
- project-level scores
- interactive reporting

These capabilities may support dependency investigation, FYP research, and
security awareness around software supply chains.

---

## 7.24 Discussion of Project Objectives

The main project objectives were substantially achieved within the implemented
scope.

The project successfully:

- parsed supported package-lock.json files
- constructed dependency graphs
- calculated Blast Radius
- calculated Reverse Impact
- analyzed unique package names
- integrated AI-assisted Typosquat Detection
- implemented V1 and V2 scoring
- created a FastAPI backend
- created a React dashboard
- implemented graph visualization
- validated core structural analysis
- implemented controlled input validation

The remaining Typosquat manual evaluation should be treated separately from the
functional completeness of the platform.

---

## 7.25 Chapter Summary

This chapter presented the final results and discussion of SupplyGuard.

The evaluated demo project contained 82 installed package instances and 143
dependency relationships.

The highest Blast Radius was 81.71%, while the highest Reverse Impact was
19.51%.

The Typosquat Engine analyzed 77 unique package names and produced zero
detections for the demo project.

The Baseline V1 score was 37.93 and the Experimental V2 score was 24.42, with
both classified as LOW under the current project-level thresholds.

The testing and integration results showed consistent behavior within the
evaluated scope.

The next chapter presents the final conclusion, achievements, limitations, and
future work for SupplyGuard.

---

## 7.x Results of the Upgraded System (Phases 7–10)

### Historical attack validation (Phase 9)

The harness ran the real engines offline on six documented incidents (event-stream, node-ipc ×2, XZ Utils, ctx,
ultralytics) and 28 benign upgrades (`evaluation/historical/results/historical_20261029_224535.json`). No malicious
artifacts were available, so all 31 behavioral, maintainer and adapter indicators are *unavailable*: detection on real
incidents remains **unmeasured**. The measurable result is the false-positive rate on benign upgrades:

| Ecosystem | Packages at level ≥ medium | Findings with severity ≥ medium |
|---|---|---|
| npm (16 upgrades) | 2 (axios 1.7.2, dotenv 16.3.1) | 9 |
| PyPI (12 upgrades) | 0 | 1 |

### Performance (Phase 10)

Target: a complete unified report within 60 s (`evaluation/performance/results/benchmark_20261029_220713_after-optimizations.md`,
3 runs each; before: `benchmark_20261029_210607.md`).

| Workload | Median before (s) | Median after (s) | Target |
|---|---|---|---|
| npm demo, online, cold cache | 18.45 | 15.38 | met |
| npm demo, online, warm cache | 1.29 | 2.14 | met |
| npm demo, offline demo cache | 3.47 | 5.19 | met |
| 928-package npm lockfile (expressjs.com) | 72.73 (partial) | 71.46 (partial) | **not met** |
| synthetic 5,000 packages | 427.47 (partial) | 136.14 (partial) | **not met** |
| Python demo | 40.36 (0 packages analyzed) | 28.90 (13/13 analyzed) | met |
| pydantic uv.lock (169 packages) | 42.92 | 43.99 | met |
| mixed npm + Python demo | 40.74 | 44.82 | met |

The optimizations fixed a real defect (online PyPI scans analyzed no package code) and made the typosquat search about
4.7 times faster with identical results. Large lockfiles still exceed the target: typosquat analysis and registry
metadata use most of the 55 s budget, so behavioral analysis is skipped and the report is marked partial.

### Discussion

The upgraded system detects suspicious changes with several independent engines, reports what it could not analyze,
and runs fully offline for demonstrations. Its scores are heuristic review priorities, not vulnerability ratings. The
main open questions are detection on real malicious artifacts (not available for this project) and scan time for very
large lockfiles. Consolidated limitations: `docs/upgrade/LIMITATIONS.md`.
