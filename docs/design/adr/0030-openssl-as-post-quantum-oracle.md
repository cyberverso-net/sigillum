# ADR-0030: Use OpenSSL and known-answer vectors as the oracle for the post-quantum stages

- **Status:** Proposed
- **Date:** 2026-12-06
- **Issue:** #251

## Context

[ADR-0004](0004-dss-as-test-oracle.md) makes DSS the test oracle, and goal G1 of the [charter](../../project/charter.md) measures interoperability as validation in the latest DSS release. [ADR-0014](0014-test-pki-and-corpus.md) adds OpenSSL as an independent checker of every PKI artefact and of the CAdES fixtures, through `openssl cms -verify`; continuous integration builds the OpenSSL release named by `openssl-version` in `testdata/manifest.toml` from source, with a second release beside it. [ADR-0029](0029-adopt-a-staged-post-quantum-strategy.md) adds post-quantum algorithms in three stages: verification of pure ML-DSA and encryption with ML-KEM through `KEMRecipientInfo` (stage A), creation with ML-DSA (stage B), and verification of SLH-DSA and Composite ML-DSA (stage C). Its decision 8 asks for a second oracle, chosen in a separate ADR, for any stage that DSS cannot serve, and leaves G1 unchanged: a post-quantum stage is outside G1 until a DSS release validates its signatures, and [conformance.md](../conformance.md) states the narrower claim for that stage.

The investigation of #246 found that DSS 6.5.1, the release that `tools/dss-oracle` pins and the latest at this date, cannot serve any of the three stages. It does not load a certificate signed with or carrying an ML-DSA or SLH-DSA key. Given a trust anchor it can load, it reads CAdES and PAdES signatures and timestamp tokens made with ML-DSA-87 or SLH-DSA, but reports the signature algorithm as unknown and ends with INDETERMINATE. Its algorithm model and its default policy list neither ML-DSA nor SLH-DSA.

The needs of the stages are certificates, CRLs, OCSP responses and timestamp tokens signed with ML-DSA or SLH-DSA, CMS `SignedData` with ML-DSA under RFC 9882 and with SLH-DSA under RFC 9814, Composite ML-DSA under RFC 10082, and CMS `AuthEnvelopedData` and `EnvelopedData` with `KEMRecipientInfo` under RFC 9629 and RFC 9936. PAdES adds the PDF signature dictionary and the byte range around the CMS structure. Most AdES semantics, such as the other required signed attributes and the baseline levels of ETSI EN 319 122-1 V1.3.1 and ETSI EN 319 142-1 V1.2.1, are a further layer that no candidate below checks; OpenSSL checks the ESS signing certificate attribute when it verifies with `-cades`.

Candidates:

- **OpenSSL.** Release 3.5.0 (8 April 2025) added ML-DSA (FIPS 204), ML-KEM (FIPS 203) and SLH-DSA (FIPS 205), and supports in CMS the signature schemes that have no explicit signing digest, ML-DSA among them ([CHANGES.md of the 3.5 branch](https://github.com/openssl/openssl/blob/openssl-3.5/CHANGES.md)). Release 3.5 is supported until 8 April 2030; the latest release is 4.1.1, of 1 December 2026 ([release strategy](https://openssl-library.org/policies/releasestrat/), [downloads](https://openssl-library.org/source/)). It is licensed under Apache-2.0. For #246, OpenSSL 4.1.1 made and verified ML-DSA-65 and ML-DSA-87 certificate chains, and CRLs, OCSP responses and CAdES signatures signed with ML-DSA-87. Its `ts` command did not sign a timestamp response with an ML-DSA key; timestamp tokens signed with ML-DSA-87 and with SLH-DSA-SHA2-128s were built and verified as CMS `SignedData` over `TSTInfo` through `cms`. OpenSSL 4.1.1 also encrypts to and decrypts for an ML-KEM-1024 recipient in `AuthEnvelopedData`, with a recipient of type `id-smime-ori-kem`. Whether release 3.5 supports `KEMRecipientInfo`, and whether any release supports Composite ML-DSA, has not been established.
- **Bouncy Castle used directly.** The release that DSS 6.5.1 ships parses ML-DSA certificates where DSS does not. Using it as an oracle needs a Java harness of its own, and DSS depends on it, so it is not independent of DSS.
- **A later DSS release.** Annex A of ETSI TS 119 312 V2.1.1 requires users of CAdES and PAdES signatures to support ML-DSA and SLH-DSA, so a release that validates them is likely, but none is announced.
- **Known-answer vectors.** They check the primitives rather than the formats. Wycheproof ([C2SP/wycheproof](https://github.com/C2SP/wycheproof), Apache-2.0) has vectors for ML-DSA and ML-KEM. The NIST ACVP server ([usnistgov/ACVP-Server](https://github.com/usnistgov/ACVP-Server)) publishes test vectors as NIST-developed software, which its README describes as not subject to copyright protection in the United States.

## Decision

1. **OpenSSL as the cryptographic and structural oracle for stages A to C.** The pinned OpenSSL release of ADR-0014 checks what sigillum produces and what it accepts: ML-DSA and SLH-DSA signatures in certificates, CRLs, OCSP responses, timestamp tokens and CMS `SignedData`, and ML-KEM in `KEMRecipientInfo`. For PAdES it checks the CMS signature extracted from the document. The release is 3.5 or later, upgraded deliberately and recorded with every result, and comparisons keep the fixed validation time and the offline sources of [conformance.md](../conformance.md). The pinned release must support every structure of the stage it serves; the first harness of a stage shows that it does, and raises the pin if it does not. Where no release supports a structure, such as Composite ML-DSA today, this ADR gives that structure no oracle, and its stage is not planned until one is chosen.
2. **Known-answer vectors for the primitives.** The tests of ML-DSA and ML-KEM run the Wycheproof vectors, which are committed with their licence and source recorded, and the NIST ACVP vectors for FIPS 204 and FIPS 203. The NIST vectors are committed only if their terms grant redistribution; otherwise they are downloaded at test time and checked against a recorded digest, as ADR-0014 requires for NIST PKITS.
3. **Bouncy Castle only to arbitrate.** When sigillum and OpenSSL disagree on an input, Bouncy Castle, used directly, is consulted to decide which one departs from the specification. No harness is built for it until a disagreement needs one. Where the disagreement and its arbitration are recorded, and whether it is reported to OpenSSL, is decided by the first story that meets one.
4. **AdES semantics in sigillum's own tests.** The required signed attributes beyond the ESS signing certificate, the levels and the PDF structures of PAdES are covered by sigillum's tests written from ETSI EN 319 122-1 V1.3.1, ETSI EN 319 142-1 V1.2.1 and ETSI EN 319 102-1 V1.4.1, since OpenSSL does not check them.
5. **G1, and back to DSS when it can.** G1 is unchanged, and the stages that OpenSSL serves are outside it (ADR-0029, decision 8). When a DSS release validates ML-DSA signatures, the stages it can serve return to DSS and to G1, and OpenSSL stays only where DSS still cannot serve. Whether a DSS release does so is checked each month and on every upgrade of the DSS release that `tools/dss-oracle` pins.

## Alternatives considered

| Option | Advantages | Disadvantages |
| --- | --- | --- |
| OpenSSL, known-answer vectors, Bouncy Castle to arbitrate (chosen) | Independent of DSS and of sigillum; already pinned and built in CI under ADR-0014; command line already used for #246; long-term support for 3.5; vectors check the primitives | No AdES semantics beyond the ESS signing certificate and no PDF; the pin may need raising for `KEMRecipientInfo`; no Composite ML-DSA support established |
| Bouncy Castle as the main oracle | Parses ML-DSA certificates; Java, beside the DSS harness | A harness to write and maintain; DSS depends on it, so it is not independent of DSS; no AdES semantics either |
| Wait for a DSS release with ML-DSA | Keeps G1 for every stage; one oracle | No release announced; stage A could not be planned |
| Known-answer vectors only | No external tool | Checks primitives, not certificates, CMS or revocation data |

## Consequences

- Stages A and B, and SLH-DSA in stage C, can be planned without waiting for DSS. Their claim in [conformance.md](../conformance.md) is the narrower one of ADR-0029, decision 8. When this ADR is accepted, conformance.md links it as the oracle of those stages, and its corpus table gains a row for the known-answer vectors.
- The OpenSSL check of ADR-0014 extends to the post-quantum artefacts. The harness that drives it for a stage is written with that stage and is not part of release 0.1.
- AdES semantics of post-quantum signatures rest on sigillum's own tests until DSS can serve, which the independent security review named in [conformance.md](../conformance.md) takes into account.
- For the post-quantum stages, the residual risk of ADR-0014, a defect shared by the generator, OpenSSL and DSS, narrows to a defect shared by sigillum and OpenSSL, which the known-answer vectors reduce for the primitives.
- [divergences.md](../divergences.md) stays reserved for differences from DSS.
- The procedure for upgrading the DSS release in [tools/dss-oracle/README.md](../../../tools/dss-oracle/README.md) gains a check of ML-DSA validation when stage A starts.
