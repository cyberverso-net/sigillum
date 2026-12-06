# ADR-0029: Adopt a staged post-quantum strategy with named cryptographic profiles

- **Status:** Accepted
- **Date:** 2026-12-05
- **Issue:** #244

## Context

sigillum creates and verifies signatures with RSA, ECDSA and Ed25519, and encrypts to recipients with RSA and ECDH ([scope.md](../../project/scope.md)). A cryptographically relevant quantum computer breaks all of them. The question is what sigillum must change, in which order, and what it may state about itself.

**Standards now available.**

- [RFC 9882](https://www.rfc-editor.org/rfc/rfc9882) specifies ML-DSA ([FIPS 204](https://doi.org/10.6028/NIST.FIPS.204)) in CMS SignedData, and [RFC 9881](https://www.rfc-editor.org/rfc/rfc9881) in X.509 certificates and CRLs. Only pure ML-DSA is used, with an empty context string (sections 3.1 and 3.2). The parameters of the `AlgorithmIdentifier` are absent (section 2). With signed attributes, the signature covers the DER encoding of the `SignedAttrs` (section 3.2). SHA-512 must be supported as the digest algorithm, and Table 1 of section 3.3 lists SHA-512, SHA3-512 and SHAKE256 as the digests suited to ML-DSA-87.
- [RFC 9629](https://www.rfc-editor.org/rfc/rfc9629) defines `KEMRecipientInfo`, and [RFC 9936](https://www.rfc-editor.org/rfc/rfc9936) specifies ML-KEM ([FIPS 203](https://doi.org/10.6028/NIST.FIPS.203)) with it, for the enveloped-data, authenticated-data and authenticated-enveloped-data content types. HKDF with SHA-256 must be supported, and AES-Wrap-256 for ML-KEM-768 and ML-KEM-1024 (section 2.1).
- [RFC 10082](https://www.rfc-editor.org/rfc/rfc10082) specifies Composite ML-DSA in CMS. [RFC 9814](https://www.rfc-editor.org/rfc/rfc9814) specifies SLH-DSA ([FIPS 205](https://doi.org/10.6028/NIST.FIPS.205)) in CMS.
- [ETSI TS 119 312 V2.1.1](https://www.etsi.org/deliver/etsi_ts/119300_119399/119312/02.01.01_60/ts_119312v020101p.pdf), which the scope follows, recommends ML-DSA in its pure form only, excludes HashML-DSA, prefers ML-DSA-65 and ML-DSA-87, and states that, for signing with a hardware module or a remote service, the message representative of FIPS 204 computed in a separate cryptographic module is still pure ML-DSA (clause 6.2.2.5, NOTE 2). It recommends hybrid use of ML-DSA (clause 6.2.2.5) and accepts hybrids at the level of the algorithm or of the protocol (clause 6.4.2). For hybrid signatures and for archiving beyond 20 years it recommends SHA-384, SHA-512, SHA3-384 or SHA3-512 (clause 5.2.2). Annex A, Table A.1, requires users of CAdES and PAdES signatures to support ML-DSA and SLH-DSA, a difference that threat K6 of the [threat model](../threat-model.md) already records. Clause 8.5 leaves the migration schedule to a separate document.
- [A Coordinated Implementation Roadmap for the Transition to Post-Quantum Cryptography](https://digital-strategy.ec.europa.eu/en/library/coordinated-implementation-roadmap-transition-post-quantum-cryptography), part 1, version 1.1, of the NIS Cooperation Group (11 June 2025), asks Member States to start the transition by the end of 2026 and to complete it for high-risk use cases by the end of 2030.
- [NSA Cybersecurity Advisory PP-26-4956](https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF), version 1.0 (December 2026), reproduces the algorithm set of CNSS Policy 15 in its Appendix, Table I: AES with 256-bit keys, ML-KEM-1024, ML-DSA-87, and SHA-384 or SHA-512. LMS and XMSS are allowed for firmware and software signing only, and SHA-3 for internal hardware functions only. Action 1 lists EdDSA and elliptic curves other than P-384 and P-521 among the algorithms approved in neither CNSA 2.0 nor CNSA 1.0. Action 5 asks that a product, once upgraded, be configured to use the approved cryptography profile exclusively, with no non-post-quantum default left in place. Table II gives the earlier set, which action 6 allows as an interim solution: AES with 256-bit keys, ECDSA and ECDH on P-384, RSA and Diffie-Hellman with a modulus of at least 3072 bits, and SHA-384. The advisory addresses United States national security systems and is not a normative reference of this project. It is used here as a second, stricter algorithm set that some users must meet.

**State of sigillum.**

- `SignatureAlgorithm` in `sigillum-pki` is non-exhaustive and already decodes the identifiers of ML-DSA and SLH-DSA, as `ExcludedSignature::MlDsa` and `ExcludedSignature::SlhDsa`, refused as not supported.
- Every cryptographic call goes through the internal provider of [ADR-0010](0010-cryptographic-backend.md). The library performs public-key operations, apart from the ephemeral key of ECDH that encryption to a recipient generates. ML-DSA verification and ML-KEM encapsulation are public-key operations.
- Decision 5 of [ADR-0026](0026-public-api-conventions.md) gives the key holder the data to be signed in full, and its digest when the signature algorithm uses one. For Ed25519 only the full data is offered.
- The default size limit of `InputKind::SignatureValue` is 4 KiB ([ADR-0024](0024-bounded-decoding-of-untrusted-input.md)). The limit applies to the value that the key holder returns. An ML-DSA-87 signature takes 4627 octets (FIPS 204, Table 2), above that default. The largest SLH-DSA signature takes 49856 octets (FIPS 205, Table 2), within the maximum of 64 KiB.
- The scope defers ML-DSA, SLH-DSA, LMS and XMSS on verification. Configurable validation policy is deferred. Counter-signatures are deferred.
- [ADR-0004](0004-dss-as-test-oracle.md) makes DSS the test oracle. Whether the DSS release pinned by the oracle, 6.5.1, the latest at this date, validates ML-DSA signatures has not been established.

**What a library can state.** The resistance of a signature to a quantum adversary depends on the signer's certificate, the issuing CA, the timestamping authority and the revocation responders, which sigillum does not choose. Goal G5 of the [charter](../../project/charter.md) forbids claiming more than is checked. Encryption differs: the originator chooses the algorithms, and ciphertext recorded today can be decrypted later, so the risk exists now.

## Decision

sigillum adds post-quantum algorithms in three stages, sized on the highest parameter sets, and offers three fixed cryptographic profiles. No post-quantum algorithm enters release 0.1. The profile parameter of the context, the input limits and the size that `sigillum-pades` reserves for the signature contents are decided before release 0.1. The changes to the scope and the roadmap are made in a separate pull request under [GOVERNANCE.md](../../../GOVERNANCE.md).

### 1. Statements about the project

Project documents state which algorithms, parameter sets and profiles sigillum supports, with their specifications. They do not describe sigillum, or a signature it creates, as quantum safe or quantum proof. The post-quantum profile of decision 5 is described by its algorithms, with CNSS Policy 15 as their source, and is not presented as endorsed by any authority.

### 2. Sizing on ML-DSA-87 and ML-KEM-1024

ML-DSA-87 and ML-KEM-1024 are the reference for limits, reserved sizes and measurements. ML-DSA-87 is the only ML-DSA parameter set common to TS 119 312 V2.1.1 and to CNSS Policy 15. TS 119 312 V2.1.1 does not address key encapsulation; ML-KEM-1024 is the only ML-KEM parameter set of CNSS Policy 15 and the largest of FIPS 203.

- The default limit of `InputKind::SignatureValue` rises so that an ML-DSA-87 value is accepted by default. The story that changes it reviews the defaults of `Certificate`, `OcspResponse` and `TimestampToken` against chains and tokens signed with ML-DSA-87 and with SLH-DSA.
- The space that `sigillum-pades` reserves for the signature contents is computed from the signature algorithm, the signer chain and the expected timestamp token, and never from a constant sized for classical algorithms.
- The measurements for goal G4 include one ML-DSA-87 case once stage B exists.

### 3. Stages

| Stage | Content | Earliest release |
| --- | --- | --- |
| A | Verification of pure ML-DSA signatures, all three parameter sets, in CAdES, PAdES, certificates, CRLs, OCSP responses and timestamp tokens, with the digests of RFC 9882, Table 1, in each `SignerInfo`. Encryption to recipients with ML-KEM through `KEMRecipientInfo`, in `AuthEnvelopedData` and `EnvelopedData` | 0.2 |
| B | Creation of CAdES and PAdES signatures with pure ML-DSA and an external key holder | After stage A |
| C | Verification of SLH-DSA. Composite ML-DSA (RFC 10082), verification first | After stage B, on demand |

LMS and XMSS stay deferred. JAdES follows each stage once the JOSE identifiers it needs are registered and TS 119 182-1 refers to them; their status is not assessed here.

### 4. What the key holder signs

ML-DSA is offered to the key holder as the data to be signed in full, as Ed25519 is today. sigillum also offers the message representative of FIPS 204, computed from the signer's public key and the data, for key holders that accept it (RFC 9882, section 5; TS 119 312 V2.1.1, clause 6.2.2.5, NOTE 2). HashML-DSA is never created and is refused on verification as not supported.

When sigillum creates a signature with ML-DSA, the digest algorithm of the `SignerInfo` is SHA-512. On verification, sigillum accepts as the digest algorithm of an ML-DSA `SignerInfo` those that RFC 9882, Table 1, lists for its parameter set, and, when signed attributes are present, refuses any other as not supported. Of these, SHAKE128 and SHAKE256 are not among the digests of the scope today, and Table 1 of TS 119 312 V2.1.1, the hash functions of clause 5.1, does not list them. Stage A adds them on verification for this use only. Threat K6 records the difference from TS 119 312 V2.1.1 when stage A is delivered.

### 5. Three fixed profiles

A profile is a closed set of algorithms chosen by the caller in the context. The profiles are fixed. Configurable policy stays deferred.

| Profile | Signatures | Digests | Encryption |
| --- | --- | --- | --- |
| Default | As [scope.md](../../project/scope.md), extended by each stage | As scope.md | As scope.md, with ML-KEM from stage A |
| Transitional | ECDSA on P-384; RSA with a modulus of at least 3072 bits | SHA-384 | ECDH on P-384; RSA-OAEP with a modulus of at least 3072 bits; AES-256 |
| Post-quantum | ML-DSA-87 | SHA-512 in the `SignerInfo`; SHA-384 or SHA-512 elsewhere | ML-KEM-1024; AES-256 |

The transitional profile needs no new algorithm and can be delivered before stage A.

On creation and encryption, the profile applies only to what sigillum chooses: the signature algorithm, with the key of the signing certificate that it is used with, the digest algorithms, and the encryption algorithms, with the keys of the recipients. A request outside the chosen profile is refused before anything is signed or encrypted, with an error kind that the story implementing the profile chooses under decision 8 of ADR-0026. The issuing certificates of the signer chain, timestamp tokens and revocation data are chosen by third parties and are not refused for the profile. A digest that serves only as a lookup identifier, such as the hash algorithm of an OCSP `CertID`, is outside the profile, as it is outside the cryptographic policy of the scope. The creation result carries the algorithm inventory of decision 6 and states whether every algorithm met the profile, naming each one that did not, as on verification.

On verification, the profile never changes the indication, which follows the cryptographic policy of the scope; the result states separately whether every algorithm met the profile, and names each one that did not.

### 6. Algorithm inventory in results

A verification result lists every algorithm it met, with its parameter set or key size and where it was used: the signature, each certificate of each chain, each revocation token and each timestamp token. A creation result lists the same for the signature it creates and for what that signature embeds. This serves the conformance statement of decision 5 and the cryptographic inventories that migration plans require.

### 7. Hybrid signatures

Algorithm-level hybrids enter with Composite ML-DSA in stage C and are never the only way to create a post-quantum signature. Protocol-level hybrids, which need several signatures over the same data (TS 119 312 V2.1.1, clauses 6.4.1 and 6.4.2 b)), are not decided here.

### 8. Backend and oracle

The crates that implement ML-DSA, ML-KEM and SLH-DSA are chosen in a separate ADR that amends ADR-0010. The criteria are those of ADR-0010: pure Rust, every target including `wasm32-unknown-unknown`, public-key operations only, and no unaccepted advisory.

Before stage A is planned, a time-boxed task establishes what the pinned DSS release validates with ML-DSA. If DSS cannot serve as oracle for a stage, a second oracle is chosen in a separate ADR.

Goal G1 of the [charter](../../project/charter.md) is unchanged. A post-quantum stage is outside G1 until a DSS release validates its signatures. Until then, the signatures of that stage form a separate post-quantum corpus, outside the test corpus that G1 measures, and [conformance.md](../conformance.md) states the narrower claim for that stage: checked by OpenSSL, where OpenSSL supports the format, and by known-answer vectors.

## Alternatives considered

| Option | Advantages | Disadvantages |
| --- | --- | --- |
| Keep post-quantum algorithms deferred until the migration document of TS 119 312, clause 8.5 | No work now | The API, the limits and the PAdES writer are fixed for release 0.1 on classical sizes; Table A.1 already requires users to support ML-DSA and SLH-DSA |
| Add everything to release 0.1 | One release covers both | Delays 0.1; no qualified certificates with ML-DSA to test against; oracle not established |
| Stages, sized on the highest parameter sets, with fixed profiles (chosen) | Design choices made before 0.1, code after; each stage has a statement that can be checked | Three profiles to test; a scope change |
| Composite ML-DSA first | Follows the hybrid recommendation of TS 119 312 | Outside CNSS Policy 15; RFC 10082 is recent; depends on pure ML-DSA in any case |
| Configurable policy instead of fixed profiles | Flexible | Deferred in the scope for want of a user; a larger surface to test and to get wrong |
| Profile changes the verification indication | A caller needs no second check | Indications would differ from DSS for a reason outside EN 319 102-1; a divergence of [ADR-0019](0019-divergence-classes-and-intentional-restrictions.md) for every classical signature |
| One name such as "CNSA 2.0" for the post-quantum profile | Recognised | Suggests an endorsement; ties the name to a document that will be revised |

## Consequences

- Statements about post-quantum support become specific and testable, in line with goal G5.
- `scope.md` changes: the deferred rows for ML-DSA, SLH-DSA and ML-KEM, SHAKE128 and SHAKE256 on verification from stage A, and a new section on profiles. `roadmap.md` gains the stages. Threat K6 of the threat model is updated when stage A is delivered.
- The limits of ADR-0024, the reserved size in `sigillum-pades` and the profile parameter of the context are decided before release 0.1, so that later stages do not change the public API. For the same reason, the result of creation can be extended from release 0.1, so that the algorithm inventory of decision 6 is added in phase 2 without a breaking change.
- The test PKI needs ML-DSA and ML-KEM keys, certificates and a timestamping authority. `sigillum-testpki` is built on an earlier generation of the formats crates, which the backend ADR must take into account.
- Signatures and chains grow by an order of magnitude. Mobile targets for G4 are set with that in mind.
- Timestamp tokens: in TS 119 312 V2.1.1, clause A.9, Table A.8, requesters have no post-quantum requirement, issuers should support SLH-DSA, XMSS or LMS, and verifiers shall support SLH-DSA, XMSS and LMS; ML-DSA is not listed for the signature of timestamp tokens, while Table A.9 requires users of TSU certificates to support ML-DSA and SLH-DSA for the keys of the issuing CA, and SLH-DSA, XMSS and LMS for the TSU key. sigillum requests timestamp tokens and verifies them, so it has no post-quantum requirement as a requester. As a verifier it differs from these tables until stage A delivers ML-DSA and stage C delivers SLH-DSA, and for as long as LMS and XMSS stay deferred, a difference of the same kind as the one from Table A.1 that threat K6 records. The post-quantum profile restricts what sigillum creates and does not change this.
- The key derivation function used with ML-KEM-1024 under the post-quantum profile is decided in the story: RFC 9936 requires implementations to support HKDF with SHA-256 and allows other key derivation functions, while the profile's digests are SHA-384 and SHA-512.
- [conformance.md](../conformance.md) gains a section on the post-quantum stages, with the claim of decision 8.
- Follow-up ADRs: the backend crates; a second oracle, if needed; protocol-level hybrids, if a user needs them.

## Notes

- **2026-12-06.** On creation and encryption, the profile of decision 5 covers what sigillum chooses: the signature algorithm with the signer's key, the digest algorithms, and the encryption algorithms with the recipients' keys. The keys and algorithms of the issuing certificates of the signer's chain, including the algorithm with which the signing certificate itself is signed, the key and signature algorithm of the timestamping authority, and those of the OCSP responders and CRL issuers are not chosen by sigillum: they are reported in the algorithm inventory of decision 6 and never cause a refusal for the profile. This note does not change the other checks made on creation, such as those of [ADR-0017](0017-defensive-api-rules.md), rule 6, on timestamp tokens and revocation data. This note states the reading confirmed by the maintainer (#261) and does not change the record above.
