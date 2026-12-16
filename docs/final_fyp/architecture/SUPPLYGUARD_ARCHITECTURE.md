# SupplyGuard — System Architecture

## 1. User Layer

User interacts with the SupplyGuard web dashboard.

Main user actions:

- Upload package-lock.json
- Start dependency scan
- View dependency graph
- View Blast Radius analysis
- View Reverse Impact analysis
- View Typosquat Detection results
- View Risk Scores
- Review scan summary

---

## 2. Frontend Layer

Technology:

- React
- Vite
- JavaScript
- CSS

Main Components:

- Dashboard
- Dependency Scan
- Scan Progress
- Scan Results
- Dependency Graph Visualization
- Risk Summary
- Typosquat Detection View

The frontend communicates with the backend through REST API requests.

---

## 3. Backend API Layer

Technology:

- Python
- FastAPI
- Uvicorn

Main Endpoint:

POST /api/v1/scan

Responsibilities:

- Validate uploaded file
- Parse package-lock.json
- Run dependency analysis
- Run Typosquat Detection
- Run Risk Aggregation
- Return structured JSON response

---

## 4. Dependency Analysis Layer

### Package-Lock Parser

Input:

package-lock.json

Output:

- Installed package instances
- Package names
- Versions
- Dependency relationships
- Direct dependencies
- Transitive dependencies

### Dependency Graph Engine

Technology:

NetworkX

Graph direction:

Package -> Dependency

Example:

Application -> Express -> Body-Parser

---

## 5. Blast Radius Engine

Purpose:

Measures how much of the dependency graph can be reached from
a selected package.

Formula:

Blast Radius (%) =
Reachable Dependency Nodes / Total Nodes × 100

Risk bands:

- Critical: > 50%
- High: 30% - 50%
- Medium: 10% - 30%
- Low: < 10%

---

## 6. Reverse Impact Engine

Purpose:

Measures how many packages directly or transitively depend on
a selected package.

Traversal direction:

Dependency -> Dependents

This metric represents structural dependency impact.

It does not prove that a package is vulnerable.

---

## 7. AI Typosquat Detection Engine

Model:

all-MiniLM-L6-v2

Main Process:

1. Extract unique package names
2. Generate semantic embeddings
3. Compare package names with reference package dataset
4. Apply similarity and lexical checks
5. Return suspicious package candidates

Current demo scan:

- Installed package instances: 82
- Unique names analyzed: 77
- Suspicious detections: 0

---

## 8. Risk Aggregation Engine

### Baseline V1

Inputs:

- Dependency Reach Score
- Typosquat Score

Formula:

Overall Risk =
60% Dependency Reach +
40% Typosquat Risk

---

### Experimental V2

Structural Exposure:

50% Dependency Reach +
50% Reverse Impact

Final V2:

60% Structural Exposure +
40% Typosquat Risk

V2 is experimental and is used for methodology comparison.

---

## 9. Output Layer

SupplyGuard returns:

- Dependency statistics
- Dependency graph
- Blast Radius results
- Reverse Impact results
- Typosquat findings
- Risk Summary
- Baseline V1 score
- Experimental V2 score
- Risk Level

---

## 10. Dashboard Persistence

Latest successful scan results are stored locally in the browser
using localStorage.

This allows the dashboard to retain the latest scan summary after
a browser refresh.

---

## 11. High-Level Data Flow

User

↓

React Dashboard

↓

FastAPI Scan API

↓

package-lock.json Parser

↓

Dependency Graph

↓

Blast Radius + Reverse Impact

↓

AI Typosquat Detector

↓

Risk Aggregation Engine

↓

Structured API Response

↓

React Results Dashboards