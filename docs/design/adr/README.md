# Architecture decision records

An architecture decision record (ADR) captures one significant decision: the context, the decision itself, and its consequences. ADRs explain *why* the project is the way it is, so that later contributors can understand a choice before proposing to change it.

## When to write an ADR

Write an ADR for any decision that:

- affects the public API or the crate structure;
- adds, replaces or removes a significant dependency (cryptographic backend, ASN.1, PDF or XML library, binding generator);
- changes what the project supports or how it reports results;
- changes licensing, provenance rules or the conformance strategy;
- would be costly to reverse.

Routine implementation choices do not need an ADR.

## Process

1. Copy [template.md](template.md) to `NNNN-short-title.md`, using the next free number.
2. Set the status to *Proposed* and open a pull request. Link the issue that prompted the decision.
3. Discussion happens on the pull request. When the maintainer approves, set the status to *Accepted* and merge.
4. An accepted ADR is not edited in substance. To change a decision, write a new ADR that supersedes it, and set the old one's status to *Superseded by ADR-NNNN*.
5. An accepted ADR may be corrected for factual accuracy without a superseding ADR, provided the decision itself does not change. Examples are a version number, a reference or a statement about a third-party project. The pull request states what was corrected and why.
6. A later ADR that changes part of an earlier one adds a dated note to the earlier ADR, under a `## Notes` heading, without editing the record. When the later ADR supersedes part of the record, the status line of the earlier ADR and its index row name that part, for example *Accepted; choice of generation and of `x509-ocsp` and `x509-tsp` superseded by ADR-0025*.

When the lead maintainer accepts an ADR directly, without a *Proposed* stage, the pull request states this and why. When the ADR also changes the charter, scope or roadmap, the comment period in GOVERNANCE.md applies, and it may be shortened only under the provision there.

## Statuses

| Status | Meaning |
| --- | --- |
| Proposed | Under discussion |
| Accepted | In force |
| Rejected | Considered and not adopted; kept for the record |
| Superseded | Replaced by a later ADR, named in the status |
| Accepted; *part* superseded by ADR-NNNN | In force, except for the named part of the record, which a later ADR replaces; a dated note in the record says how |

## Index

| ADR | Title | Status |
| --- | --- | --- |
| [0001](0001-record-architecture-decisions.md) | Record architecture decisions | Accepted |
| [0002](0002-implement-in-rust.md) | Implement in Rust | Accepted |
| [0003](0003-licence-and-contribution-terms.md) | Licence under Apache-2.0 OR MIT with a Developer Certificate of Origin | Accepted |
| [0004](0004-dss-as-test-oracle.md) | Use DSS as a test oracle | Accepted |
| [0005](0005-two-step-signing.md) | Two-step signing with an external signer | Accepted; retrieval by `assemble` and binding of the inputs by the state superseded by [ADR-0026](0026-public-api-conventions.md) |
| [0006](0006-no-network-access-in-core.md) | No network access in the core | Accepted; retrieval through a `Fetcher` during signature creation superseded by [ADR-0026](0026-public-api-conventions.md) |
| [0007](0007-asymmetric-scope.md) | Asymmetric scope and explicit unsupported results | Accepted |
| [0008](0008-include-jades-baseline.md) | Include JAdES baseline in scope | Accepted; order of delivery superseded by [ADR-0027](0027-jades-alongside-cades.md) |
| [0009](0009-keep-xades-deferred.md) | Keep XAdES deferred | Accepted |
| [0010](0010-cryptographic-backend.md) | Use RustCrypto as the cryptographic backend | Accepted |
| [0011](0011-asn1-x509-cms-foundations.md) | Build ASN.1, X.509 and CMS on the RustCrypto formats crates | Accepted; choice of generation and of `x509-ocsp` and `x509-tsp` superseded by [ADR-0025](0025-build-phase-1-on-der-0-8.md); encoding and decoding of the CMS structures superseded by [ADR-0034](0034-own-cms-encoding-and-decoding.md) |
| [0012](0012-certificate-path-validation.md) | Implement certificate path validation in sigillum | Accepted; retrieval through the caller's fetcher during signature creation superseded by [ADR-0026](0026-public-api-conventions.md) |
| [0013](0013-dss-oracle-command-line-tool.md) | Run DSS through a purpose-built command-line tool | Accepted |
| [0014](0014-test-pki-and-corpus.md) | Generate the test PKI and corpus, and verify them independently | Accepted |
| [0015](0015-pdf-reader-and-incremental-writer.md) | Implement a minimal PDF reader and an incremental-update writer | Accepted |
| [0016](0016-jades-implementation-basis.md) | Implement JAdES on sigillum's own foundations | Accepted |
| [0017](0017-defensive-api-rules.md) | Apply defensive rules to the signing and verification API | Accepted; fetcher interface of rules 3 and 8 and the state check of rule 2 superseded by [ADR-0026](0026-public-api-conventions.md) |
| [0018](0018-restrict-jades-payloads-and-detached-mechanisms.md) | Exclude unencoded JAdES payloads and restrict detached mechanisms | Accepted |
| [0019](0019-divergence-classes-and-intentional-restrictions.md) | Divergence classes and intentional restrictions | Accepted |
| [0020](0020-accepted-advisories-der-0-7.md) | Accepted advisories on the der 0.7 generation | Accepted; rule 4 superseded by [ADR-0025](0025-build-phase-1-on-der-0-8.md) |
| [0021](0021-x509-cert-builder-for-test-certificates.md) | Assemble test certificates with the x509-cert builder only | Accepted |
| [0022](0022-x509-cert-structures-for-test-crls.md) | Build test CRLs from x509-cert structures only | Accepted |
| [0023](0023-validation-policy-of-the-dss-oracle.md) | Validation policy of the DSS oracle | Accepted; list of deltas and version of the aligned policy superseded by [ADR-0033](0033-fail-name-constraint-violations-in-the-aligned-policy.md) |
| [0024](0024-bounded-decoding-of-untrusted-input.md) | Bounded decoding of untrusted input | Accepted; move of `check_der` to `sigillum-pki` superseded by [ADR-0025](0025-build-phase-1-on-der-0-8.md) |
| [0025](0025-build-phase-1-on-der-0-8.md) | Build phase 1 on the der 0.8 generation | Accepted; use of `cms` in the library crates (rule 2, and rule 4 and the Consequences where they concern `cms`) superseded by [ADR-0034](0034-own-cms-encoding-and-decoding.md) |
| [0026](0026-public-api-conventions.md) | Set the conventions of the public signing API | Accepted |
| [0027](0027-jades-alongside-cades.md) | Develop JAdES alongside CAdES and PAdES | Accepted |
| [0028](0028-classify-refused-certificate-encodings.md) | Classify refused certificate encodings as malformed or not supported | Accepted |
| [0029](0029-adopt-a-staged-post-quantum-strategy.md) | Adopt a staged post-quantum strategy with named cryptographic profiles | Accepted |
| [0030](0030-openssl-as-post-quantum-oracle.md) | Use OpenSSL and known-answer vectors as the oracle for the post-quantum stages | Accepted |
| [0031](0031-post-quantum-backend-crates.md) | Use the RustCrypto crates for ML-DSA and ML-KEM, and choose the SLH-DSA crate before stage C | Proposed |
| [0032](0032-ascii-case-of-name-comparison.md) | Compare distinguished names by the ASCII case of RFC 5280, section 7.1 | Accepted |
| [0033](0033-fail-name-constraint-violations-in-the-aligned-policy.md) | Fail name constraint violations in the aligned policy of the DSS oracle | Accepted |
| [0034](0034-own-cms-encoding-and-decoding.md) | Encode and decode CMS structures with sigillum's own code | Accepted |

