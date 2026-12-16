# Chapter 3 — Requirements and System Analysis

## 3.1 Introduction

This chapter describes the functional and non-functional requirements of
SupplyGuard and explains how the system is expected to behave from a user and
system perspective.

The analysis focuses on the major workflows implemented in SupplyGuard,
including dependency-file upload, dependency parsing, graph construction,
structural analysis, AI-assisted Typosquat Detection, risk aggregation, and
dashboard visualization.

---

## 3.2 System Overview

SupplyGuard is an AI-assisted software supply-chain security platform designed
to analyze npm dependency data and present structural security information in
an understandable format.

The system accepts a package-lock.json file as input.

After successful validation, the backend performs the following major stages:

1. Parse the dependency file
2. Extract installed package instances
3. Build the dependency graph
4. Calculate Blast Radius
5. Calculate Reverse Dependency Impact
6. Analyze unique package names using the Typosquat Detection Engine
7. Calculate risk scores
8. Return a structured API response
9. Display the results through the frontend dashboard

---

## 3.3 Primary User

The primary user of SupplyGuard is a software developer, student, security
analyst, or researcher who wants to inspect the dependency structure of a
Node.js project.

The user does not need to manually analyze raw package-lock.json content.

Instead, the user uploads the dependency file and receives a visual and
structured analysis.

---

## 3.4 Functional Requirements

### FR-01 — Upload Dependency File

The system shall allow the user to upload a file named:

package-lock.json

The system shall reject unsupported filenames before scanning.

---

### FR-02 — Validate Dependency File

The system shall validate that the uploaded dependency file contains a
supported package-lock structure.

The current implementation supports package-lock.json version 3.

Invalid or unsupported files shall be rejected with a controlled error
response.

---

### FR-03 — Parse Installed Packages

The system shall extract installed package instances from the package-lock
file.

The parser shall identify:

- package path
- package name
- package version
- declared dependencies

---

### FR-04 — Identify Direct and Transitive Dependencies

The system shall distinguish between direct and transitive dependencies where
the available package-lock metadata supports this classification.

---

### FR-05 — Construct Dependency Graph

The system shall construct a directed dependency graph.

Graph direction:

Package -> Dependency

Each installed package instance shall be represented as a graph node.

Dependency relationships shall be represented as directed edges.

---

### FR-06 — Calculate Blast Radius

The system shall calculate downstream dependency reach for each selected
package.

The calculation shall identify direct and transitive reachable dependency
nodes.

The selected package itself shall not be counted as a reachable node.

---

### FR-07 — Classify Blast Radius

The system shall classify Blast Radius using structural risk bands:

- Critical: greater than 50%
- High: 30% to 50%
- Medium: 10% to below 30%
- Low: below 10%

These bands represent structural graph exposure only.

---

### FR-08 — Calculate Reverse Dependency Impact

The system shall calculate how many installed package instances directly or
transitively depend on a selected package.

The selected package itself shall not be counted.

---

### FR-09 — Support BFS and DFS Traversal

The dependency-analysis engine shall support both Breadth-First Search and
Depth-First Search traversal for structural verification.

Both traversal methods should identify the same reachable node sets for the
same graph.

---

### FR-10 — Analyze Unique Package Names

The system shall prepare unique package names for Typosquat Detection.

Multiple installed instances of the same package name shall not require
duplicate name analysis.

---

### FR-11 — Perform AI-Assisted Typosquat Detection

The system shall analyze package names using the configured Typosquat Detection
Engine.

The detector shall use:

- semantic similarity
- lexical comparison
- package-name rules

The system shall return suspicious package-name candidates when detection
criteria are met.

---

### FR-12 — Calculate Baseline Risk Score

The system shall calculate Baseline V1 risk using:

- Dependency Reach Score
- Typosquat Score

Current weighting:

- Dependency Reach: 60%
- Typosquat: 40%

---

### FR-13 — Calculate Experimental V2 Score

The system shall calculate an experimental structural exposure score using:

- Dependency Reach: 50%
- Reverse Impact: 50%

The final V2 score shall combine:

- Structural Exposure: 60%
- Typosquat: 40%

---

### FR-14 — Classify Overall Risk

The system shall classify overall risk scores using the following thresholds:

- Critical: 90 to 100
- High: 70 to below 90
- Medium: 40 to below 70
- Low: below 40

---

### FR-15 — Display Scan Summary

The frontend shall display a scan summary including:

- total packages
- total relationships
- risk level
- dependency statistics
- Typosquat summary
- structural analysis results

---

### FR-16 — Display Dependency Graph

The frontend shall provide an interactive dependency graph.

The graph shall allow the user to visually inspect package relationships.

---

### FR-17 — Display Blast Radius Results

The frontend shall display package Blast Radius values and corresponding
structural risk bands.

---

### FR-18 — Display Reverse Impact Results

The frontend shall display Reverse Dependency Impact values and corresponding
impact bands.

---

### FR-19 — Display Typosquat Results

The frontend shall display:

- unique package names checked
- suspicious packages
- total detections
- findings, when available

---

### FR-20 — Display Risk Scoring Comparison

The frontend shall display:

- Baseline V1
- Experimental V2
- Dependency Reach Score
- Reverse Impact Score
- Structural Exposure Score
- Typosquat Score

---

### FR-21 — Maintain Latest Scan Summary

The frontend shall retain the latest successful scan summary using browser
localStorage.

The latest dashboard values shall remain available after a browser refresh.

---

### FR-22 — Handle Invalid Input

The system shall reject invalid dependency files without crashing the backend
or frontend.

The backend shall return a controlled client-error response where appropriate.

---

### FR-23 — Provide Health Endpoint

The backend shall expose a health endpoint so the frontend can determine
whether the API service is available.

---

## 3.5 Non-Functional Requirements

### NFR-01 — Usability

The interface should be understandable to users without requiring manual
inspection of package-lock.json.

Important security metrics should be clearly labeled.

---

### NFR-02 — Performance

The system should complete analysis of moderate dependency graphs within a
reasonable interactive response time.

Graph traversal should avoid unnecessary duplicate processing.

---

### NFR-03 — Reliability

The system should handle invalid files and unsupported inputs without causing
the backend process to terminate.

---

### NFR-04 — Maintainability

The project should use a modular architecture separating:

- parsing
- graph utilities
- structural analysis
- Typosquat Detection
- risk aggregation
- backend API
- frontend presentation

---

### NFR-05 — Testability

Core analysis components should be independently testable using automated test
cases and evaluation scripts.

---

### NFR-06 — Data Integrity

Evaluation evidence should preserve original inputs and generated reports
without silently overwriting previous results.

---

### NFR-07 — Explainability

The system should clearly distinguish between:

- structural dependency exposure
- suspicious package-name similarity
- confirmed vulnerability evidence

SupplyGuard shall not present structural metrics as proof of malware or
vulnerability.

---

### NFR-08 — Security of Input Handling

Uploaded dependency files should be validated before analysis.

Malformed or unsupported files should be rejected with controlled error
messages.

---

### NFR-09 — Consistency

The frontend should display values that match the structured backend API
response.

---

### NFR-10 — Portability

The application should be runnable in a standard development environment with
the required Python and Node.js dependencies installed.

---

## 3.6 Input Requirements

The primary input to SupplyGuard is:

package-lock.json

For the current implementation, the file should:

- use the supported package-lock version
- contain a packages object
- include installed package metadata
- contain dependency declarations where applicable

The system does not require the user to manually enter individual package
names.

---

## 3.7 Output Requirements

The SupplyGuard API shall return structured analysis data including:

- scan status
- project information
- dependency graph
- dependency statistics
- Blast Radius analysis
- Reverse Impact analysis
- Typosquat summary
- risk summary
- V2 scoring comparison
- analysis-stage status

The frontend shall transform this structured response into visual dashboard
elements.

---

## 3.8 Main Use Case

### Use Case: Analyze Software Dependencies

**Actor:** User

**Preconditions:**

- SupplyGuard frontend is running
- SupplyGuard backend is available
- User has a supported package-lock.json file

**Main Flow:**

1. User opens SupplyGuard.
2. User selects Dependency Scan.
3. User uploads package-lock.json.
4. Frontend validates the filename.
5. File is submitted to the backend.
6. Backend validates the package-lock format.
7. Parser extracts package instances and relationships.
8. Dependency graph is constructed.
9. Blast Radius analysis is performed.
10. Reverse Dependency Impact analysis is performed.
11. Unique package names are prepared.
12. Typosquat Detection is executed.
13. Risk aggregation is performed.
14. Backend returns structured JSON.
15. Frontend displays Scan Results.
16. User views graph, structural metrics, Typosquat results, and risk scores.
17. Latest scan summary is reflected on the Dashboard.

**Postconditions:**

- Scan results are available to the user.
- Latest successful summary can persist in browser storage.

---

## 3.9 Alternative Flow — Invalid File

1. User selects an unsupported file.
2. Frontend rejects the filename before submission.

Or:

1. User uploads a file named package-lock.json.
2. Backend inspects its structure.
3. Backend detects an unsupported or invalid lockfile.
4. Backend returns a controlled client error.
5. Frontend displays an understandable error message.
6. Backend remains operational.

---

## 3.10 System Actors and Components

SupplyGuard has one main human actor:

### User

The user uploads dependency files and reviews analysis results.

The main internal system components are:

- React Frontend
- FastAPI Backend
- Package-Lock Parser
- Dependency Graph Engine
- Blast Radius Engine
- Reverse Impact Engine
- Typosquat Detection Engine
- Risk Aggregation Engine
- Browser localStorage

---

## 3.11 Data Flow Summary

The high-level flow is:

User

↓

React Frontend

↓

FastAPI Backend

↓

Package-Lock Validation

↓

Dependency Parser

↓

Dependency Graph

↓

Blast Radius + Reverse Impact

↓

Typosquat Detection

↓

Risk Aggregation

↓

Structured JSON Response

↓

Results Dashboard

---

## 3.12 Security Analysis Boundaries

SupplyGuard currently provides structural dependency analysis and AI-assisted
package-name similarity analysis.

The system does not currently claim to provide:

- confirmed vulnerability detection
- exploitability validation
- malware code analysis
- complete Software Composition Analysis replacement
- complete npm ecosystem trust verification

These boundaries are important for correct interpretation of the results.

---

## 3.13 Chapter Summary

This chapter defined the major functional and non-functional requirements of
SupplyGuard.

The system requirements cover dependency-file validation, dependency parsing,
graph construction, Blast Radius, Reverse Impact, Typosquat Detection, risk
aggregation, visualization, persistence, and controlled error handling.

The next chapter presents the detailed system architecture and design of
SupplyGuard.