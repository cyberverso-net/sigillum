# ADR-0033: Fail name constraint violations in the aligned policy of the DSS oracle

- **Status:** Proposed
- **Date:** 2026-12-23
- **Issue:** #311

## Context

[ADR-0023](0023-validation-policy-of-the-dss-oracle.md) defines the aligned policy with which `tools/dss-oracle` runs DSS: the default policy that DSS 6.5.1 ships in `dss-policy-jaxb`, with four deltas applied in code by `AlignedPolicy`, in version 1. It states that a change to the deltas takes the next version.

#311 adds to the corpus a CA with a critical name constraints extension, `pki/ca-name-constraints`, and two end entities: `pki/signer-within-name-constraints`, whose names are within the constraints, and `pki/signer-outside-name-constraints`, whose subject and subject alternative names violate them. [RFC 5280](https://www.rfc-editor.org/rfc/rfc5280), section 6.1.4, step (g), takes the permitted and excluded subtrees from the extension of the CA, and section 6.1.3, steps (b) and (c), then fail the path on the names of the end entity. [ETSI EN 319 102-1 V1.4.1](https://www.etsi.org/deliver/etsi_en/319100_319199/31910201/01.04.01_60/en_31910201v010401p.pdf), clause 5.2.6.4, step 4, runs that path validation, and step 4 e) gives INDETERMINATE with CERTIFICATE_CHAIN_GENERAL_FAILURE. The manifest predicts that result for `pki/signer-outside-name-constraints` and for `ocsp/signer-outside-name-constraints`, whose result is that of the certificate it covers.

DSS 6.5.1 lists the nameConstraints extension, 2.5.29.30, among its `SupportedCriticalExtensions`, so delta 3 of ADR-0023 does not fail the CA for its critical extension. It decides on the names through the constraint `NameConstraints` of its policy. All four default policies of `dss-policy-jaxb` 6.5.1, `policy/certificate-constraint.xml`, `policy/constraint.xml`, `policy/eaa-constraint.xml` and `policy/qwac-constraint.xml`, have that constraint at level `WARN` in every set of certificate constraints, and version 1 of the aligned policy keeps it. A violation is then a warning, and the certificate passes. Run 51444539275 of the fixture verification with DSS, on the pull request of #311, confirmed it: DSS 6.5.1 gave PASSED, with a warning, for both outside artefacts. That pull request first recorded the difference as a predicted divergence, DIV-21.

On 2026-12-23 the maintainer decided that, once DSS confirmed that it passes the violation, the aligned policy would set `NameConstraints` to `FAIL`. Deltas 1, 2 and 4 of ADR-0023 set parameters that ETSI EN 319 102-1 V1.4.1 leaves to the validation policy. Delta 3, like the change decided here, sets to `FAIL` a check that the standard requires, through RFC 5280, section 6.1, and that DSS exposes as a policy level: the unknown critical extensions for delta 3, the name constraints here.

ADR-0023 already speaks of a "fifth delta", in its paragraph on the differences that remain under the aligned policy. That delta would have required `id-kp-OCSPSigning` in the certificate of a delegated responder ([RFC 6960](https://www.rfc-editor.org/rfc/rfc6960), section 4.2.2.2). The policy schema of DSS cannot express it, it was never added, and the property is recorded as the divergence DIV-3. It is not the delta that this record adds.

## Decision

1. **Delta 5: fail on a name constraints violation.** In every `CertificateConstraints` of the aligned policy, for signing certificates and CA certificates alike, `NameConstraints` is at level `FAIL`, wherever the default policy of DSS has the constraint. In `policy/certificate-constraint.xml` of `dss-policy-jaxb` 6.5.1 these are the four sets of certificate constraints of the signature and of the revocation data; in `policy/constraint.xml`, the eight of signatures, counter-signatures, timestamps and revocation data. The delta adds the constraint nowhere it is absent, and changes nothing else.
2. **Version 2.** As ADR-0023 requires of a change to the deltas, the aligned policy takes version 2. `summary.json` names it `aligned-2`, and the simple report of DSS names it "sigillum aligned policy 2, from" followed by the name of the policy of DSS. `sigillum-testpki verify --dss` and `sigillum-oracle` require summaries of version 2.
3. **Supersession.** This record supersedes, in ADR-0023, the list of deltas, which gains delta 5, and the version of the aligned policy, which becomes 2. The rest of ADR-0023 stays in force. The "fifth delta" that ADR-0023 mentions is the `id-kp-OCSPSigning` requirement described in the Context, which was never added; the numbering here is that of the deltas that `AlignedPolicy` applies.

On acceptance, the status line of ADR-0023 and its row in the index become *Accepted; list of deltas and version of the aligned policy superseded by ADR-0033*, and ADR-0023 receives a dated note that names this record, as rule 6 of the [ADR process](README.md) describes. Until then, ADR-0023 is unchanged.

## Alternatives considered

| Option | Advantages | Disadvantages |
| --- | --- | --- |
| Keep `NameConstraints` at `WARN` and record DIV-21 | The aligned policy stays at version 1 | DSS accepts what RFC 5280, section 6.1.3, forbids, and the corpus records as a divergence a choice of the DSS policy rather than a difference of behaviour, which is what ADR-0023 set out to avoid |
| Set `NameConstraints` to `FAIL` only for signing certificates | Smaller change | A CA below a name-constrained CA would still pass with a violation; RFC 5280, section 6.1.3, applies to every certificate in the path |
| Set `NameConstraints` to `FAIL` in every set of certificate constraints | DSS gives the result of the standard for the corpus; the change is one constraint, in the way of delta 3 | One more delta to check at each DSS upgrade |

## Consequences

- Under version 2, DSS 6.5.1 gives INDETERMINATE with CERTIFICATE_CHAIN_GENERAL_FAILURE for `pki/signer-outside-name-constraints` and `ocsp/signer-outside-name-constraints`, the result that the manifest predicts. By the sources of DSS 6.5.1, a failed name constraints check gives that indication and sub-indication. `ValidateCertificateTest` of `tools/dss-oracle` checks the result and that the name constraints check is the one that fails. `pki/signer-within-name-constraints` and its CRL and OCSP response still give PASSED. Under the default policy of DSS, both outside artefacts still give PASSED, with a warning, and the corpus test lists them among the cases that depend on the aligned policy.
- No divergence remains for these artefacts. DIV-21 was recorded only on the pull request of #311 and never reached `main`.
- The summaries of earlier runs name `aligned-1`. They remain valid records of version 1, as in [post-quantum-oracle.md](../post-quantum-oracle.md), and are not compared with the corpus again.
- DSS compares names in its own way: it checks each certificate, under the set of certificate constraints that applies to it, against the subtrees of the CAs above it, and matches directory names by attribute, without regard to their order. The outside end entity violates every name form at once, so its result does not depend on these details. Fixtures per name form are left to #137, which implements name constraints in sigillum.
