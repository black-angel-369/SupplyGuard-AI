# Chapter 4 — System Design and Architecture

## 4.1 Introduction

This chapter presents the system design and architecture of SupplyGuard.

SupplyGuard follows a modular architecture in which dependency parsing,
graph analysis, AI-assisted package-name analysis, risk aggregation,
backend API services, and frontend visualization are implemented as
separate but connected components.

The design was selected to improve maintainability, testing,
explainability, and future extensibility.

The major architectural layers are:

- User Interface Layer
- Frontend Application Layer
- Backend API Layer
- Dependency Processing Layer
- Structural Analysis Layer
- AI Typosquat Detection Layer
- Risk Aggregation Layer
- Visualization and Persistence Layer

---

## 4.2 Overall System Architecture

SupplyGuard follows a client-server architecture.

The React frontend acts as the user-facing client, while the FastAPI
backend performs dependency analysis and security-related calculations.

The high-level data flow is:

User

↓

React / Vite Frontend

↓

FastAPI REST API

↓

package-lock.json Validation

↓

Dependency Parser

↓

Dependency Graph Construction

↓

Blast Radius + Reverse Impact Analysis

↓

AI-Assisted Typosquat Detection

↓

Risk Aggregation V1 / V2

↓

Structured JSON Response

↓

Interactive Results Dashboard

The architecture separates presentation logic from analysis logic.

The frontend is responsible for file selection, scan workflow,
visualization, dashboard state, and user interaction.

The backend is responsible for validation, parsing, graph analysis,
AI-assisted detection, scoring, and generation of the structured
analysis response.

---

## 4.3 Architecture Diagram

The final SupplyGuard architecture diagram should be inserted in this
section.

**Figure 4.1: SupplyGuard System Architecture**

The diagram illustrates the complete workflow from the user interface
through the analysis engines and back to the results dashboard.

Suggested architecture image location:

docs/final_fyp/architecture/

The diagram should visually represent:

User
→ Frontend
→ Backend API
→ Parser
→ Dependency Graph
→ Structural Analysis
→ Typosquat Analysis
→ Risk Aggregation
→ API Response
→ Results Dashboard

---

## 4.4 Frontend Architecture

SupplyGuard uses React with Vite for the frontend application.

The frontend is responsible for presenting the analysis workflow and
displaying results returned by the backend.

Major frontend components include:

### Dashboard

The Dashboard presents the latest scan summary.

It displays information such as:

- total package instances
- high-impact packages
- critical Blast Radius packages
- overall risk score
- structural risk distribution
- recent scan information

The Dashboard values are derived from the latest successful backend
scan rather than static demonstration values.

---

### Dependency Scan Page

The Dependency Scan page allows the user to select a package-lock.json
file.

Basic filename validation is performed before the file is sent to the
backend.

---

### Scan Progress

The scan workflow provides a transition between file submission and
result presentation.

The progress interface improves user experience while the analysis is
being processed.

---

### Scan Results

The Scan Results interface displays the main analysis results returned
by the backend.

These include:

- project information
- dependency statistics
- Blast Radius
- Reverse Impact
- Typosquat Detection
- risk scoring
- dependency graph

---

### Dependency Graph Visualization

The graph interface provides a visual representation of installed
package relationships.

Each package instance is represented as a node.

Each dependency relationship is represented as a directed connection.

Additional metadata such as structural risk bands can be associated
with graph nodes.

---

## 4.5 Backend Architecture

The SupplyGuard backend is implemented using Python and FastAPI.

FastAPI provides the REST API through which the frontend communicates
with the analysis engines.

The main scan endpoint is:

POST /api/v1/scan

The scan endpoint coordinates the complete analysis workflow.

Its responsibilities include:

1. Validate the uploaded file.
2. Parse package-lock.json.
3. Build dependency data structures.
4. Construct the dependency graph.
5. Run Blast Radius analysis.
6. Run Reverse Impact analysis.
7. Prepare unique package names.
8. Run Typosquat Detection.
9. Perform risk aggregation.
10. Serialize graph and analysis results.
11. Return a structured JSON response.

The backend also provides health information that allows the frontend
to determine whether the API is available.

---

## 4.6 Package-Lock Parser

The package-lock parser converts raw dependency metadata into an
internal structure that can be used by the graph engine.

The current implementation focuses on supported package-lock.json
version 3 input.

For each installed package instance, the parser extracts information
such as:

- package path
- package name
- package version
- dependency declarations
- direct/transitive classification where available

Package paths are important because multiple installed instances of the
same package name may exist at different locations in the dependency
tree.

For this reason, SupplyGuard preserves installed package paths as graph
node identities.

Example:

node_modules/content-type

and

node_modules/body-parser/node_modules/content-type

represent separate installed package instances.

---

## 4.7 Dependency Graph Construction

SupplyGuard uses NetworkX to represent the dependency structure as a
directed graph.

The edge direction is:

Package -> Dependency

For example:

Application -> Express

means that the application depends on Express.

Similarly:

Express -> Body-Parser

means that Express depends on Body-Parser.

Each installed package instance becomes a graph node.

Each resolved dependency relationship becomes a directed edge.

---

## 4.8 Dependency Resolution

The graph utility layer resolves package dependencies using npm-style
upward lookup.

When a dependency is referenced by a package, SupplyGuard attempts to
identify the correct installed package path.

The search begins with the package's own nested node_modules directory
and moves upward until an appropriate installed dependency instance is
found.

This approach allows SupplyGuard to preserve nested package instances
and different installed versions where applicable.

The implemented resolution logic was validated against the selected
real package-lock evaluation dataset.

---

## 4.9 Blast Radius Engine

The Blast Radius Engine measures downstream dependency reach.

Starting from a selected package, the engine traverses dependency edges
in the forward direction.

The starting package itself is excluded from the reachable-node count.

The formula is:

Blast Radius (%) =

Reachable Dependency Nodes
---------------------------
Total Graph Nodes

× 100

SupplyGuard supports both Breadth-First Search and Depth-First Search
for traversal verification.

The current structural risk bands are:

Critical: greater than 50%

High: 30% to 50%

Medium: 10% to below 30%

Low: below 10%

These classifications represent structural reach only.

They do not prove vulnerability or malicious behavior.

---

## 4.10 Reverse Dependency Impact Engine

The Reverse Impact Engine evaluates the graph in the opposite
direction.

Instead of identifying what a package depends on, it identifies which
installed packages depend directly or transitively on the selected
package.

The engine follows predecessor relationships in the dependency graph.

The formula is:

Reverse Impact (%) =

Impacted Dependent Nodes
------------------------
Total Graph Nodes

× 100

The selected package is excluded from its own impacted-node count.

Reverse Impact provides additional structural information because a
package with limited downstream dependencies may still be important if
many other packages depend on it.

---

## 4.11 BFS and DFS Traversal

SupplyGuard implements both BFS and DFS traversal methods.

BFS uses a queue-based traversal strategy.

DFS uses a stack-based traversal strategy.

Although the traversal order differs, both approaches should identify
the same reachable node set for a given graph.

This design provides an additional mechanism for structural
verification during evaluation.

---

## 4.12 AI-Assisted Typosquat Detection Architecture

SupplyGuard includes an AI-assisted Typosquat Detection Engine.

The current model is:

all-MiniLM-L6-v2

The engine combines semantic similarity with lexical package-name
analysis.

The general workflow is:

Package Name

↓

Normalization / Lexical Checks

↓

Semantic Representation

↓

Reference Package Comparison

↓

Similarity Evaluation

↓

Candidate Filtering

↓

Suspicious / Clean Result

The semantic model provides embedding-based similarity information,
while lexical checks help detect package-name modifications that may
not be sufficiently represented by semantic similarity alone.

---

## 4.13 Unique Package Name Processing

The dependency graph represents installed package instances.

However, Typosquat Detection operates primarily on package names.

Multiple graph nodes can therefore share the same package name.

Before Typosquat Detection, the backend creates a unique list of
package names.

For example, if multiple installed paths contain:

content-type

the package name is analyzed once by the Typosquat Engine.

This explains why the evaluated demo graph contained:

82 installed package instances

but:

77 unique package names analyzed.

---

## 4.14 Reference Package Data

The Typosquat Detection Engine compares analyzed package names against a
reference package dataset.

The reference package collection is used to identify package names that
may be unusually similar to known legitimate package names.

Exact reference matches are handled differently from suspicious
similarity candidates.

A similarity result is treated as an investigation signal and should not
be interpreted as proof of malicious intent.

---

## 4.15 Baseline Risk Aggregation V1

The Baseline V1 risk model combines structural dependency reach and
Typosquat Detection.

The two major components are:

Dependency Reach Score

and

Typosquat Score

The overall weighting is:

60% Dependency Reach

40% Typosquat

The formula is:

V1 Overall Risk =
(Dependency Reach Score × 0.60)
+
(Typosquat Score × 0.40)

---

## 4.16 Dependency Reach Risk Score

SupplyGuard does not simply average every Blast Radius value equally.

Instead, the score emphasizes the most structurally influential
packages.

The weighting is:

Top 1 package = 50%

Top 3 average = 30%

Top 10 average = 20%

The formula is:

Reach Score =
(Top 1 × 0.50)
+
(Top 3 Average × 0.30)
+
(Top 10 Average × 0.20)

This approach reduces the possibility that a highly influential
dependency is hidden by a large number of low-reach packages.

---

## 4.17 Typosquat Risk Score

When suspicious package-name findings exist, the Typosquat score uses
the confidence values associated with detections.

The scoring method considers:

- strongest detection confidence
- average detection confidence

The current weighting is:

Strongest confidence = 70%

Average confidence = 30%

When no suspicious findings are present, the Typosquat score is zero.

---

## 4.18 Experimental Risk Scoring V2

SupplyGuard also includes an experimental second scoring model.

V2 introduces Reverse Dependency Impact into structural scoring.

The first step calculates Structural Exposure:

Structural Exposure =
(Dependency Reach × 0.50)
+
(Reverse Impact × 0.50)

The final V2 score is:

Experimental V2 =
(Structural Exposure × 0.60)
+
(Typosquat Score × 0.40)

The V2 model is explicitly experimental.

It is intended for methodology comparison and has not been established
as an industry-standard risk formula.

---

## 4.19 Overall Risk Classification

Overall project-level scores are classified using the following
thresholds:

CRITICAL: 90–100

HIGH: 70–below 90

MEDIUM: 40–below 70

LOW: below 40

These thresholds are applied to SupplyGuard's project-level aggregated
risk scores.

They should not be confused with Blast Radius structural risk bands,
which use a different threshold scheme.

---

## 4.20 API Response Design

After analysis, the FastAPI backend returns a structured JSON response.

Major top-level response sections include:

- status
- message
- file
- project
- dependency_graph
- dependency_statistics
- blast_radius
- impact_analysis
- typosquat
- risk_summary
- scoring_v2
- analysis_stage

This contract allows the frontend to display analysis results without
recalculating backend security metrics.

---

## 4.21 Dependency Graph Response

The dependency_graph section includes:

- total_packages
- total_relationships
- nodes
- edges

Each node may include information such as:

- node ID
- package name
- version
- dependency type
- Blast Radius
- structural risk band
- Reverse Impact
- impact band

Edges contain:

source

and

target

representing package-to-dependency relationships.

---

## 4.22 Frontend–Backend Integration

The frontend submits package-lock.json to the FastAPI backend.

The backend processes the file and returns structured JSON.

The frontend then uses the response to populate:

- dashboard cards
- risk distribution
- scan summary
- Blast Radius tables
- Reverse Impact tables
- Typosquat results
- scoring comparison
- dependency graph

This design keeps security-analysis calculations centralized in the
backend.

---

## 4.23 Dashboard Synchronization

The main dashboard uses the latest successful scan response.

Values such as:

- total packages
- high-impact packages
- critical Blast Radius packages
- overall risk score
- risk distribution
- latest scan activity

are calculated or displayed from the current scan data.

This prevents the dashboard from relying on static demonstration
values.

---

## 4.24 Dashboard Persistence

The latest successful scan response is stored in browser localStorage.

This allows the Dashboard to retain the latest scan summary after a
browser refresh.

The current persistence mechanism is client-side and is intended for
local application use.

It is not a centralized multi-user scan-history database.

---

## 4.25 Error Handling Architecture

SupplyGuard performs validation at multiple stages.

Frontend validation can reject an incorrect filename before the request
is sent.

Backend validation inspects the actual package-lock structure.

For example, an unsupported or missing lockfileVersion is rejected
through a controlled client error.

During end-to-end evaluation, an intentionally invalid package-lock
resulted in:

HTTP 400 Bad Request

The backend remained operational after the error.

This behavior prevents malformed user input from terminating the
analysis service.

---

## 4.26 Health Monitoring

The backend exposes a health endpoint.

The frontend can use this endpoint to determine whether the backend
service is reachable.

A successful response indicates that the API service is online.

This helps distinguish backend-availability problems from frontend
processing issues.

---

## 4.27 Modular Project Structure

SupplyGuard follows a modular directory structure.

A simplified representation is:

SupplyGuard/

backend/

frontend/

ml_engines/

    blast_radius/

    typosquat/

    risk_aggregation/

evaluation/

docs/

The modular organization allows individual components to be developed,
tested, and evaluated independently.

---

## 4.28 Security Design Principles

Several design principles are used throughout SupplyGuard.

### Separation of Concerns

Parsing, graph analysis, AI analysis, scoring, API logic, and frontend
presentation are implemented as separate responsibilities.

### Controlled Input Validation

Unsupported input is rejected before analysis proceeds.

### Explainable Metrics

Structural scores are presented with clear interpretation boundaries.

### No Automatic Malware Claim

Typosquat similarity is treated as an investigation signal rather than
proof of malicious behavior.

### Evidence Preservation

Evaluation reports use separate output files and hashes where
appropriate to preserve evidence integrity.

---

## 4.29 End-to-End Sequence

The complete analysis sequence is:

1. User opens SupplyGuard.
2. User selects package-lock.json.
3. Frontend validates the filename.
4. File is submitted to FastAPI.
5. Backend validates the lockfile.
6. Parser extracts installed package instances.
7. Dependency graph is constructed.
8. Blast Radius analysis is performed.
9. Reverse Impact analysis is performed.
10. Unique package names are generated.
11. Typosquat Detection is executed.
12. Risk scores are calculated.
13. Backend serializes graph and analysis data.
14. JSON response is returned.
15. Frontend renders scan results.
16. Dashboard updates using latest scan data.
17. Latest scan summary is stored locally.

---

## 4.30 Design Limitations

The current architecture has several limitations.

The platform primarily targets supported npm package-lock.json data.

The graph-resolution implementation does not claim complete support for
every possible npm workspace, peer dependency, or optional dependency
configuration.

Browser localStorage provides local persistence but is not equivalent
to a server-side historical database.

The Typosquat Engine focuses on package-name analysis and does not
perform complete malicious-code behavioral analysis.

The risk formulas are project-defined analytical models and should not
be treated as standardized vulnerability severity scores.

---

## 4.31 Chapter Summary

This chapter presented the architecture and system design of
SupplyGuard.

The platform uses a modular client-server architecture combining React,
FastAPI, NetworkX, AI-assisted package-name similarity analysis, and
risk aggregation.

The backend processes package-lock.json data, constructs a directed
dependency graph, calculates Blast Radius and Reverse Dependency
Impact, analyzes unique package names for Typosquat candidates, and
generates project-level risk scores.

The frontend converts the structured response into an interactive
security dashboard and dependency graph.

The next chapter describes the implementation of these components in
greater technical detail.