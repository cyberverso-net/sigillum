# ADR-0011: Build ASN.1, X.509 and CMS on the RustCrypto formats crates

- **Status:** Accepted; choice of generation and of `x509-ocsp` and `x509-tsp` superseded by [ADR-0025](0025-build-phase-1-on-der-0-8.md); encoding and decoding of the CMS structures superseded by [ADR-0034](0034-own-cms-encoding-and-decoding.md)
- **Date:** 2026-10-23
- **Issue:** #19

## Context

Every signature format in scope rests on DER-encoded structures: X.509 certificates and CRLs (RFC 5280), OCSP responses (RFC 6960), timestamp tokens (RFC 3161) and CMS (RFC 5652). Writing an ASN.1 layer from scratch is costly and error-prone. The RustCrypto formats project maintains `der`, `spki`, `x509-cert`, `x509-ocsp` and `cms`, which are pure Rust and widely used.

The RustCrypto crates are moving between two generations. The stable releases of `x509-ocsp` (0.2.1) and `cms` (0.2.3) belong to the generation built on `der` 0.7 and `x509-cert` 0.2. The newer generation is built on `der` 0.8, `x509-cert` 0.3 and `signature` 3. It has stable primitives such as `p256` 0.14 and `ed25519-dalek` 3, but no `x509-ocsp` release and only a release candidate of `cms`. The types and traits of the two generations do not interoperate, so one generation must be chosen for the whole set.

## Decision

sigillum uses the RustCrypto formats crates for encoding and decoding, pinned to the **stable `der` 0.7 generation**. The set is `der` 0.7, `spki` 0.7, `x509-cert` 0.2, `x509-ocsp` 0.2, `cms` 0.2, with the matching primitives (`signature` 2, `rsa` 0.9, `p256` 0.13, `p384` 0.13, `p521` 0.13, `ed25519-dalek` 2, `sha2` 0.10, `sha3` 0.10). Every dependency is then a stable release, and the set is consistent.

Structures missing upstream are defined in sigillum with the same `der` derive conventions, and offered upstream when they are of general use. Examples are the CAdES signed and unsigned attributes of ETSI EN 319 122-1 V1.3.1. The RFC 3161 structures come from `x509-tsp` 0.1, which belongs to this generation.

The public API of sigillum never exposes types from these crates. Moving to the `der` 0.8 generation is therefore an internal change. It is tracked as an issue and planned once stable `cms`, `x509-ocsp` and `rsa` 0.10 releases exist for that generation, preferably before the first sigillum release.

## Alternatives considered

| Option | Advantages | Disadvantages |
| --- | --- | --- |
| Stable `der` 0.7 generation | All stable; consistent; OCSP available | A migration ahead; older primitive releases |
| `der` 0.8 generation with release candidates | No later migration | Release candidates in a security library; no `x509-ocsp`, so OCSP structures must be written in sigillum |
| `rasn` | Broad ASN.1 coverage | Smaller X.509 and CMS ecosystem |
| In-house ASN.1 layer | Full control | Large effort; high defect risk |

## Consequences

An internal adapter layer converts between RustCrypto types and sigillum's own types. Dependabot groups the RustCrypto updates so that the set moves together, and major-version updates of this set are handled by the migration issue, not by individual Dependabot pull requests.

The rules for decoding untrusted input with these crates are set by [ADR-0024](0024-bounded-decoding-of-untrusted-input.md).

## Notes

- **2026-10-27.** [ADR-0025](0025-build-phase-1-on-der-0-8.md) supersedes the choice of the `der` 0.7 generation for the library crates. Phase 1 library code is written on the `der` 0.8 generation, with `cms` and `rsa` at pinned release candidates. sigillum defines the OCSP and RFC 3161 structures itself, instead of using `x509-ocsp` and `x509-tsp`. `sigillum-testpki` stays on the 0.7 generation. The other rules of this record stay in force: the public API exposes no type of these crates, and missing structures are defined in sigillum with the same conventions. This note does not change the record above.
- **2026-11-29.** `x509-cert` 0.3 and `der` 0.8 decode the structures, but they are not strict enough to be the checking layer on their own. They accept forms that DER forbids, such as `cA` or `critical` FALSE written out, non-zero unused bits and an unsorted SET OF ([ITU-T X.690 (02/2021)](https://www.itu.int/rec/T-REC-X.690-202102-I/en), clause 11), and structures that RFC 5280 forbids, such as a `DistributionPoint` with no field (section 4.2.1.13). Every structure that sigillum decodes from untrusted input therefore encodes again to the octets it was read from, and sigillum adds the structural checks of the RFCs on top. Where these crates refuse a valid encoding, such as a UTCTime of 1950 to 1969 or a `DirectoryString` of UniversalString, the input is not supported, as an intentional restriction under [ADR-0019](0019-divergence-classes-and-intentional-restrictions.md). Found in #134. This note does not change the record above.
- **2026-11-29.** On the note of the same date above: [ADR-0028](0028-classify-refused-certificate-encodings.md), decision 3, decides when a certificate that holds such encodings is not supported. A certificate with encodings of two or more kinds, with two or more of a kind off its closed list, with such an encoding together with any other refusal as not supported, or with one such encoding inside the parameters of a signature algorithm whose stand-in causes a refusal of the lookup of the algorithm, is malformed, although each would be not supported alone. This note does not change the record above.
- **2026-12-26.** [ADR-0034](0034-own-cms-encoding-and-decoding.md) has sigillum encode and decode the CMS structures with its own code, written from the RFCs and ETSI EN 319 122-1 V1.3.1, instead of through the `cms` crate or the `der` derive conventions. `cms` stays in the tests as an independent reader of the output. For the other structures, the rules of this record stay in force, and the public API still exposes no type of these crates. This note does not change the record above.
