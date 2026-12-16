# Chapter 2 — Literature Review

## 2.1 Introduction

Modern software development relies extensively on third-party libraries,
open-source packages, package managers, and reusable software components.
This development model improves productivity and reduces implementation time,
but it also creates dependency relationships between applications and external
software components.

These relationships form part of the software supply chain. Security problems
can therefore originate not only from application source code, but also from
external packages, package-maintainer accounts, package repositories, build
processes, and transitive dependencies.

The purpose of this chapter is to review research and technologies related to
software supply-chain security, npm dependency management, dependency graph
analysis, package typosquatting, semantic similarity, and software dependency
risk analysis.

The literature reviewed in this chapter provides the theoretical basis for
SupplyGuard.

---

## 2.2 Software Supply-Chain Security

Software supply-chain security focuses on risks introduced through external
software components, development tools, suppliers, package repositories,
build systems, and third-party dependencies.

The National Institute of Standards and Technology (NIST) Secure Software
Development Framework emphasizes the integration of security practices
throughout the software development lifecycle. The framework is intended to
help software producers reduce vulnerabilities, reduce the impact of
undetected vulnerabilities, and address security weaknesses throughout the
development process [1].

Modern applications rarely operate as completely independent code bases.
Instead, developers frequently reuse external packages. As dependency chains
grow, trust is extended indirectly to package maintainers and other
dependencies included by those packages.

This creates an important software supply-chain concern: compromising or
weakening one dependency may potentially affect multiple downstream software
projects.

SupplyGuard approaches this problem from a dependency-visibility perspective.
Rather than claiming that structural relationships prove vulnerability, it
uses dependency structure as contextual information for security analysis.

---

## 2.3 npm and Dependency Management

npm is a widely used package ecosystem for JavaScript and Node.js development.
Applications commonly use package.json to declare dependencies and
package-lock.json to preserve resolved dependency information.

According to npm documentation, package-lock.json describes the exact
dependency tree produced during installation. It is designed to support
repeatable dependency installation by recording resolved package information
and dependency structure [2].

Modern package-lock files contain a packages object in which installed package
locations are mapped to metadata such as version information and dependency
details.

This structure is useful for software dependency analysis because it provides
information about both direct and transitive package instances.

SupplyGuard uses package-lock.json as its primary analysis input. The parser
extracts installed package instances, package names, versions, and dependency
relationships before constructing a graph representation.

---

## 2.4 Security Risks in the npm Ecosystem

The npm ecosystem has received significant attention in security research due
to its size, openness, and extensive dependency reuse.

Zimmermann et al. studied dependency relationships, maintainers, and security
issues within the npm ecosystem. Their research demonstrated that individual
packages and maintainers can have influence over large portions of the
ecosystem because of extensive dependency relationships [3].

Their study also highlighted the importance of transitive dependencies.
A developer may explicitly install one package while indirectly trusting many
additional packages included by that dependency.

Duan et al. investigated supply-chain attacks involving package managers for
interpreted languages. Their research showed that malicious packages can abuse
package repositories and demonstrated the use of metadata, static analysis,
and dynamic analysis for identifying suspicious packages [4].

These studies support the idea that dependency security should not be limited
to direct dependencies alone. The full dependency structure can provide
important security context.

SupplyGuard therefore analyzes installed package instances and dependency
relationships rather than examining only the packages directly listed by the
developer.

---

## 2.5 Dependency Graph Analysis

A dependency graph provides a structured representation of relationships
between software packages.

In a directed dependency graph, packages are represented as nodes and
dependency relationships are represented as directed edges.

For SupplyGuard, the graph direction is defined as:

Package -> Dependency

For example:

Application -> Express -> Body-Parser

Graph-based analysis makes it possible to answer questions that are difficult
to understand from a flat dependency list.

Examples include:

- How many dependencies can be reached from one package?
- Which packages depend on a specific package?
- Which nodes have broad structural influence?
- Which dependency relationships are direct or transitive?

Research into npm security has previously used dependency networks to study
systemic ecosystem risks. Zimmermann et al. analyzed package dependency
relationships and demonstrated that dependency concentration can create
important points of influence in the npm ecosystem [3].

A more recent study by Wang also modeled the npm ecosystem as a dependency
network and explored graph-centrality-based protection strategies for
high-influence packages [9].

SupplyGuard uses NetworkX to construct and traverse dependency graphs. Its
Blast Radius and Reverse Impact features use graph reachability rather than
claiming to detect vulnerabilities directly.

---

## 2.6 Blast Radius and Structural Dependency Reach

The term blast radius is commonly used in security and reliability contexts to
describe the potential extent of impact associated with a component or event.

In SupplyGuard, Blast Radius is specifically defined as a structural graph
metric.

It calculates the percentage of graph nodes that can be reached from a
selected package by following package-to-dependency edges.

SupplyGuard uses the formula:

Blast Radius (%) =
Reachable Dependency Nodes / Total Graph Nodes × 100

This metric helps identify packages that have broad downstream dependency
reach.

A package with a large Blast Radius is structurally connected to a larger
portion of the dependency graph. However, this does not mean that the package
is malicious or vulnerable.

The metric only describes graph structure.

This distinction is important because structural influence and confirmed
security vulnerability are separate concepts.

---

## 2.7 Reverse Dependency Impact

Forward dependency traversal shows what a package depends on.

Reverse dependency traversal answers the opposite question:

Which installed packages depend on this package?

SupplyGuard calls this measurement Reverse Dependency Impact.

The graph traversal follows predecessor relationships to identify direct and
transitive dependents.

The formula used by SupplyGuard is:

Reverse Impact (%) =
Impacted Dependent Nodes / Total Graph Nodes × 100

This analysis is useful because packages deep inside the dependency tree may
still have significant structural importance if many other packages depend on
them.

Research into dependency ecosystems has shown that dependencies do not all
have equal importance. Latendresse et al. examined npm dependencies and argued
that dependency characteristics and actual software usage influence their
security relevance [8].

SupplyGuard extends dependency visibility by presenting both forward reach and
reverse dependency impact as separate structural indicators.

---

## 2.8 Package Typosquatting and Package Confusion

Package typosquatting is a software supply-chain technique in which a package
name is designed to resemble another legitimate package name.

A developer may accidentally install the wrong package because of spelling,
visual similarity, naming confusion, or other package-name manipulation.

Neupane et al. studied package confusion mechanisms and identified multiple
ways in which developers can be misled into selecting an unintended package.
Their research demonstrated that package confusion extends beyond simple
typing mistakes and can also involve semantic naming similarities [5].

This observation is important because purely character-based comparison may
not identify every confusing package relationship.

SupplyGuard therefore combines lexical package-name checks with AI-assisted
similarity analysis.

A flagged package is treated as an investigation candidate.

The detection does not prove that the package is malicious.

---

## 2.9 AI-Assisted Semantic Similarity

Semantic similarity methods represent text as numerical vectors known as
embeddings.

Texts with similar meanings or characteristics can then be compared in the
embedding space.

The Sentence Transformers framework supports the creation of embeddings and
similarity comparisons between text inputs [7].

SupplyGuard uses the:

all-MiniLM-L6-v2

Sentence Transformer model as part of its Typosquat Detection Engine.

The model can convert text into dense vector representations that can be
compared using similarity measurements.

In SupplyGuard, semantic similarity is not used alone.

The detector combines embedding-based similarity with lexical analysis and
package-name rules.

This hybrid design is intended to provide more context than a single string
similarity method.

However, semantic similarity itself cannot establish malicious intent.
Therefore, suspicious results must be interpreted as candidates for further
review.

---

## 2.10 Attack Surface and Dependency Reduction

Another important area of related research concerns the attack surface
introduced by third-party dependencies.

Koishybayev and Kapravelos developed Mininode to analyze Node.js applications
and reduce unused code and dependencies. Their work demonstrated that large
dependency sets can contribute substantially to application attack surface and
that many applications contain dependencies associated with known security
issues [6].

This research supports the broader principle that understanding dependency
structure is useful during software security analysis.

SupplyGuard does not attempt to automatically remove dependencies. Instead,
it provides structural information that may help developers and analysts
prioritize investigation.

---

## 2.11 Existing Approaches to Malicious Package Detection

Research has also explored malicious package detection using package behavior.

Duan et al. combined metadata, static analysis, and dynamic analysis when
studying malicious packages in package managers [4].

More recently, Huang et al. proposed DONAPI, a malicious npm package detection
approach based on behavioral sequence knowledge mapping [10].

These approaches analyze package behavior or code characteristics.

SupplyGuard addresses a different but complementary problem.

Its current Typosquat Engine primarily analyzes package-name similarity rather
than attempting to determine whether package code contains malicious behavior.

Therefore, SupplyGuard should not be presented as a replacement for behavioral
malware detection systems.

---

## 2.12 Comparison with Existing Research

The reviewed literature demonstrates several major approaches to software
supply-chain security:

1. Secure software development practices.
2. Package ecosystem security studies.
3. Dependency network analysis.
4. Vulnerability and attack-surface analysis.
5. Malicious package detection.
6. Package confusion and typosquat detection.
7. Semantic similarity techniques.

SupplyGuard combines selected concepts from these areas into one analysis
workflow.

Its main integrated capabilities are:

- package-lock parsing
- dependency graph construction
- downstream dependency reach
- reverse dependency impact
- AI-assisted package-name similarity
- risk aggregation
- interactive visualization

SupplyGuard does not attempt to replace dedicated vulnerability databases,
malware-analysis tools, or full Software Composition Analysis systems.

Its main contribution is the integration of structural dependency analysis and
AI-assisted package-name analysis into a single interactive platform.

---

## 2.13 Identified Research Gap

Existing research provides strong evidence that software package ecosystems
contain complex dependency relationships and that malicious or confusing
packages can create software supply-chain risks.

However, these research areas are often treated separately.

Dependency ecosystem research may focus on graph structure.

Malicious package research may focus on program behavior.

Typosquat research may focus on package-name confusion.

SupplyGuard explores the integration of multiple signals within a single
workflow.

The project specifically investigates whether combining:

- dependency reach,
- reverse dependency impact,
- package-name similarity,
- and project-level risk aggregation

can provide understandable structural security context to users through one
dashboard.

The proposed platform therefore focuses on visibility and investigation rather
than claiming definitive vulnerability or malware detection.

---

## 2.14 Chapter Summary

This chapter reviewed the main concepts and research areas that support the
development of SupplyGuard.

The literature demonstrates that modern software systems rely heavily on
third-party dependencies and that package ecosystems introduce both security
and dependency-management challenges.

Dependency graph research highlights the importance of structural package
relationships, while package-confusion research demonstrates the difficulty of
identifying suspicious package names using simple manual inspection.

Semantic embedding techniques provide an additional mechanism for comparing
package names, while secure-development frameworks emphasize the need to
consider external software components as part of overall software security.

Based on these findings, SupplyGuard combines dependency graph analysis,
Blast Radius, Reverse Dependency Impact, AI-assisted Typosquat Detection, and
risk aggregation into a unified software supply-chain analysis platform.

---

# References

[1] K. Scarfone, M. Souppaya, and D. Dodson,
"Secure Software Development Framework (SSDF) Version 1.1:
Recommendations for Mitigating the Risk of Software Vulnerabilities,"
NIST Special Publication 800-218, 2022.

[2] npm,
"package-lock.json Documentation,"
npm Documentation.

[3] M. Zimmermann, C.-A. Staicu, C. Tenny, and M. Pradel,
"Small World with High Risks: A Study of Security Threats in the npm
Ecosystem,"
28th USENIX Security Symposium, 2019, pp. 995-1010.

[4] R. Duan, O. Alrawi, R. P. Kasturi, R. Elder,
B. Saltaformaggio, and W. Lee,
"Towards Measuring Supply Chain Attacks on Package Managers for
Interpreted Languages,"
2020.

[5] S. Neupane, G. Holmes, E. Wyss, D. Davidson, and L. De Carli,
"Beyond Typosquatting: An In-depth Look at Package Confusion,"
32nd USENIX Security Symposium, 2023, pp. 3439-3456.

[6] I. Koishybayev and A. Kapravelos,
"Mininode: Reducing the Attack Surface of Node.js Applications,"
23rd International Symposium on Research in Attacks, Intrusions and
Defenses (RAID), 2020, pp. 121-134.

[7] Sentence Transformers,
"Semantic Textual Similarity and all-MiniLM-L6-v2 Documentation."

[8] J. Latendresse, S. Mujahid, D. E. Costa, and E. Shihab,
"Not All Dependencies are Equal: An Empirical Study on Production
Dependencies in NPM,"
2022.

[9] Z. Wang,
"Defending the Core: A Centrality-Based Protection Strategy for
Supply Chain Security in npm Dependency Network,"
2026.

[10] C. Huang et al.,
"DONAPI: Malicious NPM Packages Detector using Behavior Sequence
Knowledge Mapping,"
33rd USENIX Security Symposium, 2024.