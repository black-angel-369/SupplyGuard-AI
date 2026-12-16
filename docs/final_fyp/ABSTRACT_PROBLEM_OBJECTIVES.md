# SupplyGuard — Abstract, Problem Statement and Objectives

## Abstract

Modern software applications depend heavily on third-party packages and
open-source dependencies. While this accelerates development, it also
introduces software supply-chain risks such as suspicious package names,
dependency concentration, transitive dependency exposure, and package
typosquatting.

SupplyGuard is an AI-powered software supply-chain security platform designed
to analyze project dependency files and provide structural risk visibility.
The system accepts a package-lock.json file, extracts installed package
instances and dependency relationships, and constructs a directed dependency
graph using NetworkX.

SupplyGuard performs Blast Radius analysis to measure how much of the
dependency graph is reachable from a selected package and Reverse Dependency
Impact analysis to identify how many installed packages depend directly or
transitively on a package.

The platform also integrates an AI-assisted Typosquat Detection Engine based
on the all-MiniLM-L6-v2 sentence-transformer model. The detector combines
semantic similarity with lexical analysis to identify package names that may
resemble legitimate packages.

To summarize project-level exposure, SupplyGuard includes two risk aggregation
models. Baseline V1 combines dependency reach and typosquat risk, while
Experimental V2 incorporates both dependency reach and reverse dependency
impact as a structural exposure component.

A React and Vite-based dashboard presents scan summaries, dependency graphs,
risk distributions, typosquat findings, scoring comparisons, and interactive
package analysis. The backend is implemented using FastAPI and Python.

Evaluation of the structural analysis components included synthetic
ground-truth graphs, edge-case scenarios, a real npm dependency graph, API
graph comparison, scoring validation, regression testing, and end-to-end error
handling. Within the evaluated scope, the structural evaluation completed
206 of 206 cases successfully, while the existing regression suite reported
78 passed tests.

SupplyGuard is intended to support dependency-security investigation and
software supply-chain visibility. Its structural scores represent dependency
relationships and exposure indicators and should not be interpreted as proof
that a package is vulnerable, malicious, or compromised.

## Problem Statement

Modern software projects frequently rely on a large number of third-party
packages and transitive dependencies. Developers may understand their direct
dependencies but often lack clear visibility into the complete dependency
structure and the potential impact of individual packages within that
structure.

A dependency located deep inside a project may still be structurally important
if many packages depend on it. Similarly, a package with broad downstream
reach may influence a significant portion of the dependency graph. Traditional
package listings alone do not clearly represent these relationships.

Another challenge is package typosquatting, where suspicious package names may
closely resemble legitimate packages. Manual identification becomes difficult
when a project contains many dependencies.

Existing dependency tools often focus on individual aspects such as package
listing, known vulnerability scanning, or dependency visualization. There is
a need for an integrated platform that combines dependency graph analysis,
structural impact measurement, AI-assisted package-name analysis, and project-
level risk aggregation in a single workflow.

SupplyGuard addresses this problem by analyzing project dependency metadata,
constructing a dependency graph, calculating Blast Radius and Reverse Impact,
performing AI-assisted Typosquat Detection, and presenting the results through
an interactive security dashboard.

## Project Objectives

The primary objective of SupplyGuard is to develop an AI-assisted software
supply-chain security platform capable of analyzing project dependencies and
providing clear structural risk visibility.

The specific objectives are:

1. To parse package-lock.json dependency files and extract installed package
   instances, versions, and dependency relationships.

2. To construct a directed dependency graph representing package-to-dependency
   relationships.

3. To calculate Blast Radius for individual packages in order to measure their
   downstream dependency reach.

4. To calculate Reverse Dependency Impact to identify packages with significant
   upstream dependent relationships.

5. To develop an AI-assisted Typosquat Detection Engine that combines semantic
   similarity and lexical package-name analysis.

6. To aggregate dependency and typosquat signals into project-level risk scores.

7. To compare a baseline risk scoring model with an experimental model that
   incorporates reverse dependency impact.

8. To provide an interactive web dashboard for dependency visualization,
   package analysis, risk summaries, and scan results.

9. To validate the system through automated tests, synthetic ground-truth
   evaluation, real dependency graph analysis, API verification, and
   end-to-end testing.

10. To clearly distinguish structural dependency exposure from confirmed
    vulnerability or malware evidence.