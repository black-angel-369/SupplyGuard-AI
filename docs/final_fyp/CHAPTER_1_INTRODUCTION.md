# Chapter 1 — Introduction

## 1.1 Introduction

Modern software development relies heavily on third-party libraries,
frameworks, and open-source packages. These dependencies allow developers to
build applications quickly without implementing every feature from scratch.
However, the growing use of external packages also increases the complexity of
software supply chains.

A modern application may depend on a small number of direct packages while
those packages introduce many additional transitive dependencies. As a result,
developers may not have complete visibility into the actual dependency
structure of their applications.

Software supply-chain security focuses on understanding and reducing risks that
may arise from third-party components, package ecosystems, dependency
relationships, and software distribution processes.

SupplyGuard is an AI-assisted software supply-chain security platform designed
to improve dependency visibility. It analyzes project dependency metadata,
constructs a dependency graph, evaluates structural dependency exposure,
performs AI-assisted package-name analysis, and presents the results through an
interactive web dashboard.

The platform combines dependency analysis, Blast Radius measurement, Reverse
Dependency Impact analysis, Typosquat Detection, and project-level risk
aggregation within a single workflow.

---

## 1.2 Background

Node.js projects commonly use npm packages to provide functionality such as web
frameworks, HTTP communication, validation, logging, authentication, and data
processing.

Dependencies are normally declared in files such as package.json, while
package-lock.json records the resolved dependency structure and installed
package versions.

A package-lock file may contain both direct dependencies and dependencies
introduced indirectly by other packages. These transitive dependencies can
create complex relationships that are difficult to understand through a simple
package list.

Dependency graph analysis provides a more useful representation of these
relationships. In SupplyGuard, package relationships are represented as a
directed graph where an edge follows the direction:

Package -> Dependency

Using this graph, the system can analyze two important structural properties.

The first is Blast Radius, which measures how many dependency nodes can be
reached from a selected package.

The second is Reverse Dependency Impact, which measures how many installed
package instances directly or transitively depend on a selected package.

SupplyGuard also addresses package-name similarity through an AI-assisted
Typosquat Detection Engine. The engine uses the all-MiniLM-L6-v2 model together
with lexical checks and package-name similarity analysis.

These capabilities are combined with risk aggregation and visualization to
provide a broader view of the project's dependency structure.

---

## 1.3 Problem Statement

Modern software projects can contain large and complex dependency trees.
Developers may know which packages they install directly, but they may not
clearly understand the complete set of transitive dependencies or the
structural importance of individual packages.

A package may have a large downstream dependency reach, while another package
may be heavily depended upon by many other installed packages. Traditional
package lists do not clearly communicate these structural relationships.

Package typosquatting introduces an additional challenge because suspicious
package names may closely resemble legitimate packages. Manual inspection can
be difficult when a project contains many package names.

There is therefore a need for an integrated platform capable of combining:

- Dependency parsing
- Dependency graph construction
- Structural reach analysis
- Reverse dependency analysis
- AI-assisted package-name analysis
- Risk aggregation
- Interactive visualization

SupplyGuard is designed to address this need by providing these capabilities
within a unified software supply-chain analysis workflow.

---

## 1.4 Motivation

The motivation behind SupplyGuard is to make software dependency relationships
easier to understand and investigate.

Many dependency-security tools focus primarily on known vulnerabilities or
package inventories. While these approaches are valuable, dependency structure
itself can also provide useful context during security analysis.

For example, two packages may both be installed in the same application, but
their structural importance can be very different.

A package with broad dependency reach may influence a large portion of the
dependency graph, while a deeply nested package may have a high reverse impact
if many other installed components depend on it.

SupplyGuard was therefore designed to provide both forward and reverse
dependency visibility.

Another motivation is to explore how AI-assisted similarity analysis can be
combined with dependency analysis to identify potentially suspicious package
names.

The project also aims to present these results through an interface that is
understandable to developers, students, and security analysts rather than
requiring users to manually inspect raw dependency files.

---

## 1.5 Project Aim

The main aim of SupplyGuard is to develop an AI-assisted software supply-chain
security platform that analyzes project dependencies and provides clear
structural dependency visibility through automated analysis and visualization.

---

## 1.6 Project Objectives

The main objectives of SupplyGuard are:

1. Parse package-lock.json files and extract installed package instances,
   versions, and dependency relationships.

2. Construct a directed dependency graph representing package-to-dependency
   relationships.

3. Calculate Blast Radius to measure downstream dependency reach.

4. Calculate Reverse Dependency Impact to identify packages with significant
   dependent relationships.

5. Perform AI-assisted Typosquat Detection using semantic and lexical
   package-name analysis.

6. Aggregate structural dependency and typosquat signals into project-level
   risk scores.

7. Compare a baseline scoring model with an experimental model that also
   includes reverse dependency impact.

8. Provide interactive visualization of dependency relationships and analysis
   results.

9. Validate the system through automated testing, synthetic graphs, real
   package-lock data, API comparison, and end-to-end testing.

10. Clearly distinguish structural exposure indicators from confirmed
    vulnerability or malware evidence.

---

## 1.7 Scope of the Project

The implemented SupplyGuard system currently focuses primarily on npm
package-lock.json dependency analysis.

The project scope includes:

- package-lock.json file upload and validation
- npm dependency parsing
- installed package instance extraction
- direct and transitive dependency analysis
- NetworkX-based dependency graph construction
- Blast Radius calculation
- Reverse Dependency Impact calculation
- AI-assisted package-name similarity analysis
- Typosquat candidate detection
- Baseline V1 risk aggregation
- Experimental V2 structural exposure scoring
- FastAPI backend services
- React and Vite frontend
- Interactive dependency visualization
- Dynamic dashboard reporting
- Latest-scan persistence using browser localStorage
- Controlled handling of invalid input files

The current platform is primarily designed for dependency analysis and research
within the implemented npm workflow.

---

## 1.8 Project Limitations

Although SupplyGuard provides several software supply-chain analysis
capabilities, the current implementation has important limitations.

First, Blast Radius and Reverse Impact are structural graph metrics. A high
score does not prove that a package contains a vulnerability, malware, or
malicious code.

Second, the Experimental V2 scoring model is a project-defined heuristic. It is
used for methodology comparison and has not been established as an industry
risk-scoring standard.

Third, the current evaluation focuses primarily on npm package-lock.json data.
The implemented graph reconstruction and evaluation do not claim complete
coverage of every npm resolution rule, workspace configuration, peer
dependency behavior, or optional dependency scenario.

Fourth, AI-assisted Typosquat Detection identifies suspicious package-name
similarities. A detection should be treated as an investigation candidate
rather than proof that a package is malicious.

The unfamiliar legitimate-package manual evaluation is also not yet complete.
At the current stage, one example has been manually approved while the
remaining examples are pending review.

Finally, SupplyGuard currently focuses on dependency structure and package-name
analysis rather than replacing dedicated vulnerability databases, malware
analysis systems, or full software composition analysis platforms.

---

## 1.9 Significance of the Project

SupplyGuard demonstrates how several dependency-security concepts can be
integrated into one platform.

The project provides:

- visual understanding of dependency relationships
- identification of structurally influential packages
- forward dependency reach analysis
- reverse dependency impact analysis
- AI-assisted package-name similarity analysis
- comparative risk-scoring models
- an interactive security dashboard

The project is also useful from an academic perspective because its structural
analysis components have been evaluated using manually specified ground-truth
graphs, edge-case scenarios, real dependency data, API verification, and
end-to-end testing.

---

## 1.10 Development Technologies

SupplyGuard uses the following major technologies:

### Frontend

- React
- Vite
- JavaScript
- CSS

### Backend

- Python
- FastAPI
- Uvicorn

### Graph Analysis

- NetworkX

### AI / Machine Learning

- Sentence Transformers
- all-MiniLM-L6-v2

### Testing

- Pytest
- Synthetic graph evaluation
- Real dependency graph evaluation
- API response validation
- End-to-end testing

---

## 1.11 Report Organization

The remainder of this report is organized as follows.

Chapter 2 presents the literature review and discusses software supply-chain
security, dependency analysis, package typosquatting, graph-based analysis, and
related concepts.

Chapter 3 describes the functional and non-functional requirements of
SupplyGuard together with system analysis and use cases.

Chapter 4 explains the system architecture and design, including the frontend,
backend, dependency graph, Blast Radius Engine, Reverse Impact Engine,
Typosquat Detection Engine, and Risk Aggregation Engine.

Chapter 5 describes the implementation of the major SupplyGuard components.

Chapter 6 presents the testing and evaluation methodology, including automated
tests, synthetic ground-truth evaluation, edge-case evaluation, real dependency
graph analysis, API verification, and error-handling tests.

Chapter 7 discusses the obtained results, structural dependency findings,
Typosquat results, and risk-scoring comparison.

Chapter 8 presents the conclusion, current limitations, and possible future
enhancements.