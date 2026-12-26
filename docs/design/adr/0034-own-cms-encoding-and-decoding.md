# ADR-0034: Encode and decode CMS structures with sigillum's own code

- **Status:** Accepted
- **Date:** 2026-12-26
- **Issue:** #146

## Context

[ADR-0025](0025-build-phase-1-on-der-0-8.md), rule 2, has the library create `SignedData` with the structures of the `cms` crate, pinned at a release candidate, and rule 4 has the maintainer accept or postpone that release candidate before release 0.1. #143 and #144, as written, would also make `cms` a dependency of `sigillum-pki`, on which every library crate that decodes DER depends.

The first library code of `sigillum-cms` (#146) was written with an encoder of its own instead. Four facts led there.

- [ADR-0028](0028-classify-refused-certificate-encodings.md) keeps certificates and names as the octets received. The issuer name in `issuerAndSerialNumber` and the certificates of the `CertificateSet` must be copied, not decoded and encoded again. Typed structures that own decoded values work against this.
- In `cms` 0.3.0-rc.2 the order of SET OF components of CHOICE types, or of types ordered by a CHOICE field such as `SignerInfo` by `sid`, does not follow [ITU-T X.690 (02/2021)](https://www.itu.int/rec/T-REC-X.690-202102-I/en), clause 11.6, when the headers are equal (RustCrypto/formats#2538, open). This affects `CertificateSet`, `RevocationInfoChoices`, `SignerInfos` and `RecipientInfos`.
- The same release decodes leniently: it accepts an `eContent` that is not an OCTET STRING, an empty set of signed attributes and duplicate `message-digest` attributes (RustCrypto/formats#2566, open). Under [ADR-0024](0024-bounded-decoding-of-untrusted-input.md) sigillum controls how untrusted DER reaches the decoder, and the dated note of 2026-11-29 on [ADR-0011](0011-asn1-x509-cms-foundations.md) requires the structural checks of the RFCs on what is decoded; re-encoding the decoded value would not reveal these three cases.
- `OtherRevocationInfoFormat` is typed with an algorithm identifier where RFC 5652, section 10.2.1, has an object identifier (RustCrypto/formats#2543, open), so the OCSP entry of RFC 5940 that CAdES B-LT needs cannot be encoded or decoded correctly.

Measured on 2026-12-23, `cms` is the only release candidate in the library graph and the only source of the `ber` feature of `der`, which Cargo then compiles into `der` for every build that includes `sigillum-cms`, downstream users included. Without features it adds no other crate. The structures that the signing stories need up to CAdES B-LT are either already written by the encoder of #146 or not offered correctly by `cms`. The builders of `cms` do not fit the two-step signing of [ADR-0005](0005-two-step-signing.md), offer only RSA PKCS#1 v1.5 for key transport, with no RSAES-OAEP, and no builder for `AuthEnvelopedData`, so CMS encryption would write most of its structures in sigillum in any case.

## Decision

1. **No `cms` in the library graph.** The library crates do not depend on the `cms` crate. `ContentInfo`, `SignedData`, `SignerInfo`, the signed and unsigned attributes, `CertificateSet` and `RevocationInfoChoices` are encoded by sigillum's own code, written from RFC 5652, RFC 5035, RFC 5940 and [ETSI EN 319 122-1 V1.3.1](https://www.etsi.org/deliver/etsi_en/319100_319199/31912201/01.03.01_60/en_31912201v010301p.pdf). Values that come from a certificate are copied as the octets received.
2. **One encoder.** The CMS structures and the RFC 3161 timestamp requests use one DER encoder: tag, length and value, SET OF sorted by octets as ITU-T X.690 (02/2021), clause 11.6, requires, object identifiers and times. It is the encoder of #146. Before the first story that needs it outside `sigillum-cms` (#143), it moves to `sigillum-pki`, beside the length walk, so that timestamp requests and CMS share it.
3. **Decoding by own code, under ADR-0024.** Every CMS structure read from untrusted input is read by sigillum's own decoder, after the length walk and within `Limits`, strictly: what the specification does not allow is refused. Certificates and other structures embedded in it keep the rules of their own records, such as [ADR-0028](0028-classify-refused-certificate-encodings.md), and refusals take the error kinds of [ADR-0026](0026-public-api-conventions.md). This covers the signed attributes (#146), the `SignedData` of a timestamp token (#143, #144) and, in phase 2, signatures received from third parties. #143 and #144 are amended accordingly, and `sigillum-pki` does not depend on `cms`.
4. **CMS encryption.** `EnvelopedData` and `AuthEnvelopedData` are written with the same encoder. The planning of the encryption epic may propose otherwise in a new ADR if a stable `cms` release then offers correct structures and a reason to use them.
5. **`cms` as an independent reader in the tests.** `cms` 0.3 becomes a development dependency of `sigillum-cms`; the Task that moves it decides whether it stays pinned exactly and outside the Dependabot group. The tests decode sigillum's output with it, beside `openssl cms` and DSS, so that the output is checked by code that sigillum did not write. A test that needs the `ber` feature of `der` enables it as a development dependency.
6. **Assurance of the own code.** The encoder and each decoder have a fuzz target, known-answer tests, and the mutation threshold of the critical modules. Every structure that sigillum writes is read back in the tests by at least one independent reader.
7. **Earlier records.** This replaces rule 2 of ADR-0025 for `cms`, and rule 4 and the Consequences of ADR-0025 where they concern `cms`. The rules on `rsa` are unchanged. The rule of [ADR-0011](0011-asn1-x509-cms-foundations.md) that the public API exposes no type of these crates stands; its rule that sigillum encodes and decodes with the RustCrypto formats crates, and defines missing structures with the `der` derive conventions, no longer applies to the CMS structures, and ADR-0011 gains a dated note. `sigillum-testpki` keeps `cms` 0.2.3 for issuing test timestamp tokens ([ADR-0014](0014-test-pki-and-corpus.md)).

## Alternatives considered

| Option | Advantages | Disadvantages |
| --- | --- | --- |
| Structures of `cms` 0.3 (ADR-0025 as written) | Less own code; maintained upstream | A release candidate in the library; three open defects that affect encoding order, strict decoding and the OCSP revocation entry; decoded values where ADR-0028 needs the octets received; `ber` compiled into `der` for every user; `cms` would enter `sigillum-pki` |
| `cms` for decoding only, own encoder for encoding | Less decoding code | The lenient decoding is the defect that matters most for untrusted input; the dependency and the `ber` feature stay |
| Wait for a stable `cms` 0.3 with the defects fixed | No own code for these structures | No date; blocks the first CAdES signature |
| Own encoder and decoders, `cms` as a test reader (chosen) | Octets kept as received; DER order and strict decoding under sigillum's control; no release candidate and no `ber` in the library graph; `cms` still checks the output | More own code to test, fuzz and review: about 1,900 lines in #146, more with tokens, revocation data and encryption; defects in it are sigillum's own |

## Consequences

- #327 may merge once this ADR is merged. Until the Task below, `cms` stays a normal dependency of `sigillum-cms` that no library source uses. A Task then moves `cms` to the development dependencies of `sigillum-cms` and updates the Dependabot lists and their check, `quality-gates.md`, `process.md`, `architecture.md`, the comment in `crates/sigillum-cms/Cargo.toml` and the item of the release checklist (#55), which then concerns no release candidate.
- ADR-0025 and ADR-0011 gain a dated note that points here. #143 and #144 are amended before they are Ready.
- The open defects of `cms` are followed in the upstream watch. They no longer block sigillum, but they bear on its use as a test reader: a test that depends on the SET OF order of `cms` compares structures, not octets.
- The independent security review named in [conformance.md](../conformance.md) covers the own CMS encoder and decoders.
