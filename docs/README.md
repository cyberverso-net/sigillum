# sigillum documentation

The documentation is organised in three parts: what the project aims to do, how it is designed, and how it is developed. A glossary explains the terms they use.

## Project

| Document | Content |
| --- | --- |
| [Charter](project/charter.md) | Mission, goals with acceptance criteria, guiding principles |
| [Scope](project/scope.md) | What is in scope, deferred and excluded |
| [Roadmap](project/roadmap.md) | Phases, deliverables and exit criteria |
| [Measurements](project/measurements.md) | Protocol and results of the measurements for goal G4 |

## Design

| Document | Content |
| --- | --- |
| [Architecture](design/architecture.md) | Workspace layout, structure and dependency diagrams, design overview |
| [Architecture decision records](design/adr/README.md) | One record per significant decision |
| [Conformance strategy](design/conformance.md) | How equivalence with DSS and the ETSI standards is demonstrated |
| [Post-quantum algorithms and the DSS oracle](design/post-quantum-oracle.md) | What DSS 6.5.1 does with ML-DSA and SLH-DSA, and whether it can serve as oracle for each post-quantum stage |
| [Recorded divergences](design/divergences.md) | Intentional differences from DSS behaviour |
| [Threat model](design/threat-model.md) | Security objectives, trust boundaries, attackers, threats and mitigations |

## Development

| Document | Content |
| --- | --- |
| [Process](development/process.md) | Issue types, workflow, Definition of Ready and Done, labels, releases |
| [Quality gates](development/quality-gates.md) | Automated and author gates, thresholds, review checklist |
| [Style guide](development/style-guide.md) | How to write documentation, comments, issues and commits |

## Reference

| Document | Content |
| --- | --- |
| [Glossary](glossary.md) | Terms used in the documentation, each with its normative source |

Contribution rules, the code of conduct, the security policy and governance are in the repository root: [CONTRIBUTING.md](../CONTRIBUTING.md), [CODE_OF_CONDUCT.md](../CODE_OF_CONDUCT.md), [SECURITY.md](../SECURITY.md) and [GOVERNANCE.md](../GOVERNANCE.md).
