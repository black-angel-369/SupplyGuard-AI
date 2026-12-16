# SupplyGuard — Supervisor Demo and Viva Script

## 1. Opening Introduction

Assalam-o-Alaikum Sir.

Our Final Year Project is called **SupplyGuard — AI-Assisted Software
Supply-Chain Security Platform**.

The main purpose of SupplyGuard is to help developers and security analysts
understand the dependency structure of a software project and identify
structurally important or suspicious packages.

Modern applications depend heavily on third-party packages. A developer may
install only a few direct dependencies, but those packages can bring many
transitive dependencies into the project.

This creates a visibility problem.

SupplyGuard converts raw dependency information into a security-oriented
dependency graph and performs multiple analyses on top of it.

---

## 2. Problem Statement

The main problem we identified is that developers often know their direct
dependencies but do not clearly understand:

- how many transitive dependencies exist,
- which packages have broad downstream reach,
- which packages are depended upon by many other components,
- and whether any package name looks suspiciously similar to another package.

A normal package list does not clearly show these relationships.

Therefore, SupplyGuard combines dependency graph analysis, AI-assisted
Typosquat Detection, structural risk analysis, and visualization in one
platform.

---

## 3. Main Modules

SupplyGuard currently contains four major analysis areas.

### 1. Dependency Graph Analysis

The system parses package-lock.json and constructs a directed dependency graph.

The graph direction is:

Package -> Dependency

Each installed package instance is represented as a graph node.

---

### 2. Blast Radius Analysis

Blast Radius measures how many dependency nodes are reachable from a selected
package.

It helps identify packages with broad downstream dependency reach.

Important:

A high Blast Radius does not mean that the package is vulnerable.

It only means that the package is structurally connected to a large portion of
the dependency graph.

---

### 3. Reverse Dependency Impact

Reverse Impact analyzes the graph in the opposite direction.

Instead of asking:

"What does this package depend on?"

it asks:

"How many installed packages depend on this package?"

This helps identify deeply nested packages that may still be structurally
important.

---

### 4. AI-Assisted Typosquat Detection

SupplyGuard also includes an AI-assisted Typosquat Detection Engine.

The current model is:

all-MiniLM-L6-v2

The system combines semantic similarity with lexical package-name checks.

Its purpose is to identify suspicious package-name similarities.

A detection is treated as an investigation candidate.

It is not automatically considered malicious.

---

# 4. Architecture Explanation

The SupplyGuard workflow is:

User

↓

React / Vite Frontend

↓

FastAPI Backend

↓

package-lock.json Validation

↓

Dependency Parser

↓

Dependency Metadata

From here, the analysis branches into two major paths.

The first path constructs the NetworkX dependency graph and calculates:

- Blast Radius
- Reverse Dependency Impact

The second path prepares unique package names and sends them to the
AI-assisted Typosquat Detection Engine.

The results are then combined through the Risk Aggregation Engine.

Finally, the FastAPI backend returns structured JSON to the React frontend,
where the results are displayed through the dashboard and interactive
dependency graph.

---

# 5. Live Demo Sequence

## Demo Step 1 — Open Dashboard

Start from the main SupplyGuard dashboard.

Say:

"This is the main SupplyGuard security dashboard. It displays the latest
dependency scan and its structural risk information."

Show:

- Total Packages
- High-Impact Packages
- Critical Blast Packages
- Overall Risk Score
- Risk Distribution

---

## Demo Step 2 — Start New Scan

Go to Dependency Scan.

Select:

package-lock.json

Say:

"For the demonstration, I am using a real npm package-lock file from our
dependency_test project."

Then start the scan.

---

## Demo Step 3 — Scan Summary

After the scan completes, show the main result summary.

Final demo values:

Total Installed Package Instances: 82

Dependency Relationships: 143

Unique Package Names Checked: 77

Say:

"The graph contains 82 installed package instances and 143 dependency
relationships.

Typosquat Detection checks 77 unique package names because the same package
name can have multiple installed instances at different paths."

---

## Demo Step 4 — Blast Radius

Open the Blast Radius section.

Show:

Maximum Blast Radius:

81.71%

Package:

express

Say:

"Express has the highest Blast Radius in this project at 81.71 percent.

This means that a large portion of this dependency graph is reachable through
Express.

This is a structural measurement only. It does not mean Express is vulnerable."

---

## Demo Step 5 — Reverse Impact

Open Reverse Impact.

Show:

Maximum Reverse Impact:

19.51%

Package:

es-errors

Say:

"Here we analyze dependency importance from the opposite direction.

es-errors has the highest Reverse Dependency Impact at 19.51 percent.

This indicates that several installed package instances depend directly or
transitively on it."

---

## Demo Step 6 — Typosquat Detection

Open Typosquat Detection.

Show:

Unique Package Names Checked: 77

Suspicious Packages: 0

Total Detections: 0

Say:

"The AI-assisted detector analyzed 77 unique package names.

For this demo project, no package name crossed the current suspicious detection
criteria.

Zero detections do not mean that every package is guaranteed to be secure.
This module specifically analyzes package-name similarity."

---

## Demo Step 7 — Risk Scoring

Show Risk Scoring.

Final values:

Dependency Reach Score: 63.22

Reverse Impact Score: 18.19

Structural Exposure: 40.70

Baseline V1: 37.93

Experimental V2: 24.42

Say:

"SupplyGuard currently provides two project-level scoring approaches.

Baseline V1 combines Dependency Reach with Typosquat risk.

Experimental V2 also includes Reverse Dependency Impact in the structural
component.

For this project, Baseline V1 is 37.93 and Experimental V2 is 24.42."

---

## Demo Step 8 — Explain V1

Say:

"Baseline V1 gives 60 percent weight to Dependency Reach and 40 percent to
Typosquat risk."

Formula:

V1 =
(Dependency Reach × 0.60)
+
(Typosquat Score × 0.40)

For the demo:

Dependency Reach = 63.22

Typosquat Score = 0

Therefore:

V1 = 37.93

---

## Demo Step 9 — Explain V2

Say:

"Experimental V2 first combines Dependency Reach and Reverse Impact."

Structural Exposure:

(63.22 × 0.50)
+
(18.19 × 0.50)

= 40.70

Then:

V2 =
(Structural Exposure × 0.60)
+
(Typosquat × 0.40)

Final result:

24.42

Important statement:

"V2 is an experimental project-defined model and is not presented as an
industry-standard vulnerability score."

---

## Demo Step 10 — Dependency Graph

Open the interactive dependency graph.

Say:

"This is the visual dependency structure of the scanned application.

Each node represents an installed package instance, while each edge represents
a dependency relationship.

The graph helps the analyst understand dependency concentration and package
relationships without manually reading the package-lock file."

Show:

82 Packages

143 Relationships

1 Critical Blast Package

---

# 6. Testing and Evaluation Explanation

If the supervisor asks:

"How do you know your algorithms are correct?"

Answer:

"We did not validate the project only through the dashboard.

We created multiple independent testing layers."

Final verified results:

Regression Tests:
78 passed

Synthetic Ground Truth:
12 / 12 passed

Edge Cases:
30 / 30 passed

Real Dependency Graph:
164 / 164 passed

Total Structural Evaluation:
206 / 206 passed

API Contract:
24 / 24 passed

Exact API Graph Comparison:
0 mismatches

Invalid Input:
HTTP 400 controlled rejection

Backend Health After Error:
HTTP 200 OK

Then say:

"For real graph verification, our BFS and DFS results were compared with
independent NetworkX descendants and ancestors calculations."

---

# 7. Strong Viva Questions and Answers

## Q1. What is the main purpose of SupplyGuard?

SupplyGuard provides software dependency visibility by combining dependency
graph analysis, Blast Radius, Reverse Impact, AI-assisted package-name
similarity analysis, and project-level risk aggregation.

---

## Q2. Is SupplyGuard a vulnerability scanner?

No.

SupplyGuard currently focuses mainly on dependency structure and package-name
analysis.

A high structural score does not prove that a vulnerability exists.

Future versions can integrate CVE and vulnerability-intelligence sources.

---

## Q3. What is Blast Radius?

Blast Radius measures the percentage of dependency graph nodes reachable from a
selected package.

Formula:

Reachable Dependency Nodes / Total Graph Nodes × 100

---

## Q4. What is Reverse Impact?

Reverse Impact measures the percentage of installed graph nodes that depend
directly or transitively on a selected package.

It helps identify structurally important dependencies.

---

## Q5. Why do you need both Blast Radius and Reverse Impact?

Because they answer two different questions.

Blast Radius:

"What does this package reach?"

Reverse Impact:

"What depends on this package?"

Using both provides a more complete structural view.

---

## Q6. Why are there 82 packages but only 77 Typosquat checks?

The graph models installed package instances.

Some package names are installed at multiple different paths.

Typosquat Detection operates on unique package names.

Therefore:

82 installed instances

but:

77 unique names.

---

## Q7. Where is AI used in the project?

AI is used in the Typosquat Detection Engine.

SupplyGuard uses the all-MiniLM-L6-v2 Sentence Transformer model to generate
semantic representations for package-name comparison.

The AI signal is combined with lexical checks.

---

## Q8. Does AI decide whether a package is malicious?

No.

AI identifies suspicious similarity candidates.

A result requires further investigation.

SupplyGuard does not automatically label a package as malware.

---

## Q9. What technology did you use for the graph?

NetworkX in Python.

The dependency graph is directed:

Package -> Dependency

---

## Q10. Why did you use FastAPI?

FastAPI provides a clean Python REST API layer and integrates well with the
Python analysis engines.

It allows the React frontend to communicate with dependency analysis through a
structured JSON response.

---

## Q11. Why React and Vite?

React provides component-based frontend development and dynamic state
management.

Vite provides a fast development and build environment.

---

## Q12. What happens if the user uploads an invalid file?

The backend validates the lockfile structure.

During testing, an invalid package-lock file produced a controlled:

HTTP 400 Bad Request

The backend remained operational and continued returning HTTP 200 through its
health endpoint.

---

## Q13. What is the difference between V1 and V2?

V1 uses:

60% Dependency Reach
40% Typosquat

V2 first creates Structural Exposure from:

50% Dependency Reach
50% Reverse Impact

Then:

60% Structural Exposure
40% Typosquat

V2 is experimental.

---

## Q14. Why is V2 lower than V1 in your demo?

Because the Reverse Impact Score is 18.19, which is much lower than the
Dependency Reach Score of 63.22.

When V2 averages both structural signals, the resulting Structural Exposure
becomes 40.70.

Therefore, the final V2 score decreases to 24.42.

---

## Q15. Does LOW risk mean the project is secure?

No.

LOW only represents the current SupplyGuard project-level scoring model.

It is not a guarantee that the project contains no vulnerabilities or malicious
packages.

---

## Q16. What is your strongest technical evidence?

The structural analysis was independently evaluated through:

- manually defined ground-truth graphs,
- graph edge cases,
- real package-lock data,
- NetworkX comparison,
- production API graph comparison,
- and end-to-end testing.

Within the evaluated scope:

206 / 206 structural cases passed.

---

## Q17. What are the major limitations?

Current limitations include:

- primarily npm package-lock version 3 support,
- no complete vulnerability database integration,
- no full behavioral malware analysis,
- incomplete unfamiliar legitimate-package manual review,
- experimental V2 risk model,
- browser localStorage instead of centralized backend history.

---

## Q18. What will you add in the future?

Major future improvements include:

- PyPI and other package ecosystems
- CVE / advisory integration
- SBOM support
- CI/CD integration
- GitHub/GitLab repository scanning
- behavioral package analysis
- database-backed scan history
- authentication and role-based access
- continuous dependency monitoring

---

# 8. Important Viva Safety Statements

Never say:

"Express is critically vulnerable."

Say:

"Express has Critical Blast Radius in the analyzed dependency graph."

Never say:

"SupplyGuard proved all packages are safe."

Say:

"No package-name candidate crossed the configured Typosquat criteria in this
scan."

Never say:

"Our AI detects malware."

Say:

"Our AI-assisted module identifies suspicious package-name similarities."

Never say:

"V2 is an industry-standard risk score."

Say:

"V2 is an experimental scoring model developed for methodology comparison."

---

# 9. Final Closing Statement

To conclude, SupplyGuard transforms raw npm dependency metadata into an
interactive software supply-chain analysis workflow.

It combines dependency graph construction, forward Blast Radius, Reverse
Dependency Impact, AI-assisted Typosquat Detection, explainable risk scoring,
and visualization.

The system was validated using automated regression testing, synthetic
ground-truth graphs, edge cases, real dependency data, API verification, and
end-to-end testing.

The current project provides a strong foundation for future integration with
vulnerability intelligence, SBOM platforms, CI/CD pipelines, and additional
package ecosystems.

Thank you.

---

# 10. Upgraded System: 10-Minute Offline Demo (Phase 10)

Preparation (once, with internet): installation steps in `README.md`, including the model download. On demo day no
internet is needed.

| Time | Step | What to show and say |
|---|---|---|
| 0:00 | Run `start_demo_offline.bat` | Two servers start offline; the dashboard opens with engine health. "Everything runs locally; registry data comes from a committed demo cache." |
| 1:00 | New Security Scan → upload `dependency_test\package-lock.json` plus `dependency_test_python\uv.lock` and `pyproject.toml` | One chip per file shows npm / PyPI. Start the scan. |
| 1:30 | Progress page | Each stage with its duration: parse, graph, typosquat, metadata, maintainer, acquisition, behavioral, exposure, unified. |
| 2:30 | Results overview | Score gauge, coverage banner, disclaimer. "This is a review priority, not CVSS." |
| 3:30 | Behavioral page | A finding with code evidence and whether it was introduced in this version. |
| 4:30 | Maintainer page | Signals marked observed / not observed / unavailable; explain why unavailable is not "safe". |
| 5:30 | Typosquat page | Detections and dismissed candidates with reasons. |
| 6:30 | Graph page → pick `express` in the Package list | Impact panel: dependents, entry points, root paths. Switch to the PyPI graph. |
| 7:30 | Risk page → ecosystem filter | Per-package priority and actions. |
| 8:30 | Download PDF and JSON reports | Open the PDF: summary, evidence, limitations. |
| 9:15 | Close | Summarize engines, tests and limitations. |

# 11. Viva Questions on the Upgrade (honest answers)

**Q. Is the unified score a CVSS score?**
No. It is a heuristic suspicion and review-priority score. It is not a vulnerability rating and not proof of
malice. Every page and report says so.

**Q. Did you prove that SupplyGuard detects real attacks such as event-stream or XZ?**
No. The historical harness is built and runs offline with pre-registered indicators, but no malicious artifacts were
available, so detection on those incidents is unmeasured. We report every indicator as "unavailable" instead of
guessing.

**Q. How do you control false positives?**
Engines must corroborate each other before a package reaches high or critical, missing engines lower confidence
instead of producing "clean" results, and every flag is meant for human review. On 28 benign upgrades, 2 of 16 npm
packages (axios, dotenv) and 0 of 12 PyPI packages reached medium or higher. Rules were not tuned after seeing these
results.

**Q. Does it meet the 60-second target?**
For the demo projects and a 169-package PyPI lockfile, yes. For a 928-package npm lockfile, no: 71.5 s and a partial
report, because typosquat analysis and registry metadata use most of the budget. We measured it, fixed three
bottlenecks and report the remaining gap.

**Q. Can analyzing a malicious package infect the machine?**
SupplyGuard never installs, builds, imports or runs package code. Archives are read in memory with size, ratio and
path limits, and Python is parsed with `ast` only. Tests verify that no execution function is called.

**Q. What about Python packages?**
They are supported through the same engines. PyPI publishes less publisher history, so maintainer signals are often
unavailable and confidence is lower. Flat inputs (Pipfile.lock, requirements.txt without `# via`) have no dependency
graph.

**Q. How well is it tested?**
1,352 Python tests, 16 integration tests, 202 frontend tests and 10 browser end-to-end tests pass; line coverage is
94%. There is a security review with a test for each control, and audits are clean.
