# SupplyGuard — Blast Radius Evaluation Summary

**Evaluation Date:** 22 September 2026  
**Module:** Blast Radius and Reverse Dependency Impact  
**Overall Status:** PASS within the tested scope

## 1. Objective

Evaluate the correctness and consistency of SupplyGuard's
dependency reach and reverse dependency impact calculations.

## 2. Evaluation Results

| Evaluation | Cases | Passed | Failed |
|---|---:|---:|---:|
| Synthetic ground truth | 12 | 12 | 0 |
| Edge-case scenarios | 30 | 30 | 0 |
| Real npm dependency graph | 164 | 164 | 0 |
| Total | 206 | 206 | 0 |

The existing regression suite also reported 78 passed tests.

## 3. Real Dependency Graph

Input: dependency_test/package-lock.json

- Installed package instances: 82
- Dependency relationships: 143
- Traversal evaluation cases: 164
- Passed: 164
- Failed: 0

SupplyGuard BFS and DFS results matched NetworkX descendants
and ancestors for every evaluated node.

## 4. Production API Verification

The saved FastAPI scan response was compared against a separately
reconstructed graph from the same lockfile.

Results:

- Expected and API nodes: 82
- Expected and API edges: 143
- Missing nodes: 0
- Extra nodes: 0
- Missing edges: 0
- Extra edges: 0
- Node metrics checked: 82
- Unresolved regular dependencies: 0
- Total mismatches: 0

Status: PASS

## 5. Evidence Integrity

Lockfile SHA-256:
d4db12393e7dc9d58cdc3162eaa491022cfcba89d613c3e05fac42a4868f75fc

Saved API response SHA-256:
bc85b3ff1090d737c1d7c7e55c74eab8763b23ab4ee5768ec3850f97c3ca125c

Final API comparison report SHA-256:
180f0b70ee96443cc0eb905bd79abb924b429606eaac440d4b4b1fbf64daf7c8

## 6. Limitations

The synthetic evaluation uses a small manually specified graph.

The real graph evaluation checks traversal consistency against
NetworkX on the same constructed graph.

The API comparison independently reconstructs regular dependency
relationships but does not validate every npm resolution rule,
workspace configuration, optional dependency, or peer dependency.

Blast radius and reverse impact measure structural relationships.
They do not establish that a package is vulnerable or malicious.

## 7. Conclusion

All 206 structural evaluation cases passed. The production API
also matched the separately reconstructed graph across all
82 package nodes and 143 dependency relationships, with zero
reported mismatches.

These results provide evidence for correctness and consistency
within the evaluated scenarios, subject to the stated limitations.