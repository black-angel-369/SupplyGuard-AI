# Final References and Appendices

# References

[1] M. Souppaya, K. Scarfone, and D. Dodson,
"Secure Software Development Framework (SSDF) Version 1.1:
Recommendations for Mitigating the Risk of Software Vulnerabilities,"
NIST Special Publication 800-218, National Institute of Standards and
Technology, Feb. 2022.

[2] npm,
"package-lock.json Documentation,"
npm Documentation, accessed Sep. 27, 2026.

[3] M. Zimmermann, C.-A. Staicu, C. Tenny, and M. Pradel,
"Small World with High Risks: A Study of Security Threats in the npm
Ecosystem,"
in Proceedings of the 28th USENIX Security Symposium,
USENIX Association, 2019, pp. 995–1010.

[4] R. Duan, O. Alrawi, R. P. Kasturi, R. Elder,
B. Saltaformaggio, and W. Lee,
"Towards Measuring Supply Chain Attacks on Package Managers for
Interpreted Languages,"
in Proceedings of the Network and Distributed System Security Symposium
(NDSS), 2021.

[5] S. Neupane, G. Holmes, E. Wyss, D. Davidson, and L. De Carli,
"Beyond Typosquatting: An In-depth Look at Package Confusion,"
in Proceedings of the 32nd USENIX Security Symposium,
USENIX Association, 2023, pp. 3439–3456.

[6] I. Koishybayev and A. Kapravelos,
"Mininode: Reducing the Attack Surface of Node.js Applications,"
in Proceedings of the 23rd International Symposium on Research in
Attacks, Intrusions and Defenses (RAID 2020),
USENIX Association, 2020, pp. 121–134.

[7] Sentence Transformers,
"Semantic Textual Similarity,"
Sentence Transformers Documentation,
accessed Sep. 27, 2026.

[8] J. Latendresse, S. Mujahid, D. E. Costa, and E. Shihab,
"Not All Dependencies are Equal: An Empirical Study on Production
Dependencies in NPM,"
in Proceedings of the 37th IEEE/ACM International Conference on
Automated Software Engineering (ASE), 2022.

[9] Z. Wang,
"Defending the Core: A Centrality-Based Protection Strategy for
Supply Chain Security in npm Dependency Network,"
arXiv preprint arXiv:2606.14036, 2026.

[10] C. Huang, N. Wang, Z. Wang, S. Sun, L. Li, J. Chen,
Q. Zhao, J. Han, Z. Yang, and L. Shi,
"DONAPI: Malicious NPM Packages Detector using Behavior Sequence
Knowledge Mapping,"
in Proceedings of the 33rd USENIX Security Symposium,
USENIX Association, 2024, pp. 3765–3782.

[11] NetworkX Developers,
"NetworkX Documentation: Directed Graph Algorithms, Ancestors and
Descendants,"
NetworkX Documentation, accessed Sep. 27, 2026.

[12] FastAPI,
"FastAPI Documentation and User Guide,"
accessed Sep. 27, 2026.

[13] Meta Open Source,
"React Documentation,"
accessed Sep. 27, 2026.

[14] Vite,
"Vite Getting Started Guide,"
accessed Sep. 27, 2026.


# Appendices

# Appendix A — SupplyGuard API Response Structure

This appendix summarizes the major fields returned by the production
SupplyGuard scan API.

## A.1 Main Endpoint

POST /api/v1/scan

## A.2 Top-Level Response Fields

The verified response contains:

1. status
2. message
3. file
4. project
5. dependency_graph
6. dependency_statistics
7. blast_radius
8. impact_analysis
9. typosquat
10. risk_summary
11. scoring_v2
12. analysis_stage

## A.3 Dependency Graph Structure

The dependency_graph section includes:

- total_packages
- total_relationships
- nodes
- edges

For the final demonstration project:

Total Packages: 82

Total Relationships: 143

Each graph node contains package and analysis metadata.

Typical node fields include:

- id
- name
- version
- direct
- dependency_type
- dev
- optional
- blast_radius
- risk_band
- reachable_nodes
- total_nodes
- impact_radius
- impacted_nodes
- impact_band

Each edge contains:

- source
- target

## A.4 Risk Summary

The final demonstration response produced:

Overall Score: 37.93

Overall Risk Level: LOW

## A.5 Experimental Scoring

The experimental scoring response included:

Dependency Reach Score: 63.22

Reverse Impact Score: 18.19

Structural Exposure Score: 40.70

Baseline V1: 37.93

Experimental V2: 24.42


# Appendix B — Evaluation Evidence

This appendix records the major evaluation artifacts used during SupplyGuard
validation.

## B.1 Synthetic Ground-Truth Evaluation

Dataset:

evaluation/blast_radius_ground_truth.json

SHA-256:

ddf2603504c63b2abec23dc5f25da9a8585ce71d6ff2b23a89b926e5096f382d

Evaluation Result:

12 / 12 cases passed

Generated report SHA-256:

baeb174786cbad18bed4ff3e7f0adff8ef4c8c924fd977b35d7f1dc575488f29


## B.2 Edge-Case Evaluation

Tested graph conditions included:

- cycles
- shared dependencies
- disconnected nodes
- unknown nodes
- self-loops
- empty graphs

Evaluation Result:

30 / 30 cases passed


## B.3 Real Dependency Graph Evaluation

Input:

dependency_test/package-lock.json

Input SHA-256:

d4db12393e7dc9d58cdc3162eaa491022cfcba89d613c3e05fac42a4868f75fc

Graph:

82 nodes

143 edges

Evaluation Result:

164 / 164 cases passed

Evaluation report:

evaluation/real_graph_evaluation_20260922_111339_168380.json

Report SHA-256:

73a115ef7a810ec1bda55cc91edfdfa1116c89e82d5ec6bbf6451d8dec6c5791


## B.4 Production API Evidence

Saved API response:

evaluation/api_scan_step5125.json

SHA-256:

bc85b3ff1090d737c1d7c7e55c74eab8763b23ab4ee5768ec3850f97c3ca125c

The production API returned:

82 nodes

143 edges


## B.5 Exact API Graph Comparison

Comparison script:

evaluation/compare_api_graph.py

Generated report:

evaluation/api_graph_comparison_20260922_181042_581691.json

Report SHA-256:

180f0b70ee96443cc0eb905bd79abb924b429606eaac440d4b4b1fbf64daf7c8

Observed results:

Expected Nodes: 82

API Nodes: 82

Expected Edges: 143

API Edges: 143

Missing Nodes: 0

Extra Nodes: 0

Missing Edges: 0

Extra Edges: 0

Unresolved Dependencies: 0

Total Mismatches: 0

Status: PASS


## B.6 Structural Evaluation Total

Synthetic Ground Truth: 12 / 12

Edge Cases: 30 / 30

Real Graph Evaluation: 164 / 164

Total:

206 / 206 structural evaluation cases passed


## B.7 Typosquat Holdout Dataset

Dataset:

evaluation/typosquat_holdout.csv

Samples:

60

Legitimate Samples:

30

Synthetic Typos:

30

SHA-256:

3842dd1d71bbc7ddc994e8ea02f5cc1f1ae7c2f0f115324236dcb5360209136e

Observed development evaluation:

60 / 60 classified as expected

Important limitation:

The legitimate portion includes packages represented in the reference data,
while the typo portion is synthetic.

Therefore, the result should not be presented as unbiased real-world malicious
package detection performance.


## B.8 Unfamiliar Legitimate Package Review

Manual review status at the time of final documentation:

Approved: 1

Pending: 59

The approved reviewed package was:

vite-plugin-inspect

The remaining candidates require manual verification.

This evaluation is therefore incomplete and should not be presented as final
false-positive evidence.


# Appendix C — Screenshot Evidence

The final screenshots are stored under:

docs/final_fyp/screenshots/

## C.1 Screenshot Index

Figure C.1 — SupplyGuard Main Security Dashboard

File:

01_dashboard_before_scan.png

Purpose:

Shows the primary dashboard and scan entry interface.


Figure C.2 — Dependency File Upload

File:

02_file_upload.png

Purpose:

Shows package-lock.json selected for analysis.


Figure C.3 — Scan Summary

File:

03_scan_summary.png

Expected visible values:

Project: dependency_test

Packages: 82

Relationships: 143

Maximum Blast Radius: 81.71%


Figure C.4 — Risk Scoring

File:

04_risk_scoring.png

Expected visible values:

Baseline V1: 37.93

Experimental V2: 24.42

Dependency Reach: 63.22

Reverse Impact: 18.19

Structural Exposure: 40.70


Figure C.5 — Blast Radius Analysis

File:

05_blast_radius.png

Important result:

express — 81.71%


Figure C.6 — Reverse Dependency Impact

File:

06_reverse_impact.png

Important result:

es-errors — 19.51%


Figure C.7 — AI-Assisted Typosquat Detection

File:

07_typosquat_detection.png

Expected visible values:

Unique Package Names Checked: 77

Suspicious Packages: 0

Detections: 0


Figure C.8 — Dependency Graph

File:

08_dependency_graph.png

Expected visible values:

82 package instances

143 relationships

Critical Blast Packages: 1


# Appendix D — Test Results

## D.1 Regression Test Suite

Final result:

78 tests passed

This regression suite covers multiple SupplyGuard modules, including structural
analysis, parsing, graph utilities, Typosquat logic, and risk aggregation.


## D.2 Synthetic Graph Test

Result:

12 / 12 PASS


## D.3 Edge-Case Evaluation

Result:

30 / 30 PASS


## D.4 Real Graph Evaluation

Result:

164 / 164 PASS


## D.5 API Contract Verification

Required API contract checks:

24

Passed:

24

Failed:

0


## D.6 Exact Graph Verification

Total mismatches:

0

Status:

PASS


## D.7 Risk Scoring Verification

Independent calculations reproduced:

Dependency Reach: 63.22

Reverse Impact: 18.19

Structural Exposure: 40.70

Baseline V1: 37.93

Experimental V2: 24.42

All final values matched the production API output.


## D.8 Invalid Input Test

Test input:

Intentionally incomplete package-lock.json

Backend response:

HTTP 400 Bad Request

Backend after rejection:

Operational

Health response:

HTTP 200 OK

Result:

PASS


## D.9 Dashboard Persistence Test

Procedure:

1. Perform successful dependency scan.
2. Confirm dashboard values.
3. Refresh browser.
4. Re-open Dashboard.
5. Compare retained values.

Observed result:

Latest scan values remained available.

Status:

PASS


# Appendix E — Architecture Evidence

The final SupplyGuard architecture diagram is stored under:

docs/final_fyp/architecture/

The architecture represents the following major workflow:

User

↓

React / Vite Frontend

↓

FastAPI Backend

↓

package-lock.json Validation and Parsing

↓

Dependency Metadata

├── Dependency Graph
│   ├── Blast Radius
│   └── Reverse Impact
│
└── Unique Package Names
    └── AI-Assisted Typosquat Detection

↓

Risk Aggregation

├── Baseline V1
└── Experimental V2

↓

Structured API Response

↓

Interactive Results Dashboard

↓

Browser localStorage Persistence


# Appendix F — Final Demonstration Summary

Project:

dependency_test

Final demonstration values:

| Metric | Result |
|---|---:|
| Installed Package Instances | 82 |
| Dependency Relationships | 143 |
| Unique Package Names Checked | 77 |
| Typosquat Detections | 0 |
| Critical Blast Packages | 1 |
| High Blast Packages | 2 |
| Medium Blast Packages | 11 |
| Low Blast Packages | 68 |
| Maximum Blast Radius | 81.71% |
| Maximum Reverse Impact | 19.51% |
| Dependency Reach Score | 63.22 |
| Reverse Impact Score | 18.19 |
| Structural Exposure | 40.70 |
| Baseline V1 | 37.93 |
| Experimental V2 | 24.42 |
| Overall Risk Level | LOW |

These values represent the final tested SupplyGuard demonstration dataset.

They should not be interpreted as universal performance values for all npm
projects.