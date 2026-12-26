//! Public-key infrastructure building blocks for sigillum.
//!
//! This crate will provide, in phase 1 of the roadmap:
//!
//! - the cryptographic policy for digests and signatures;
//! - X.509 path building to a caller-supplied trust anchor (RFC 5280);
//! - OCSP (RFC 6960) and CRL (RFC 5280) processing for embedding revocation data;
//! - RFC 3161 timestamp requests and responses.
//!
//! The crate performs no network access of its own. See `docs/design/architecture.md`.
//!
//! It also provides the types that every format crate shares
//! (ADR-0026, decisions 3, 4 and 8):
//!
//! - [`Context`], with the signing and validation times as [`UnixTime`],
//!   the trust anchors, the material the caller already has, the
//!   [`Limits`] and the choices that relax a defensive rule;
//! - [`Limits`], [`InputKind`] and [`EncodingKind`], with a documented
//!   default and maximum for each limit (ADR-0024, rule 1; threat P2);
//! - [`Error`], with its [`ErrorKind`] and [`Location`], which never
//!   carries input content (threat R3).
//!
//! It provides the bounded decoding of untrusted DER that every library
//! crate runs before it decodes (ADR-0024, rules 2 and 4):
//!
//! - [`der_walk`], the allocation-free length walk, with its checks of
//!   object identifier contents;
//! - [`ObjectIdentifier`], an object identifier from DER contents octets
//!   or dotted text, checked as ADR-0024, rule 4.1, requires: the
//!   canonical syntax of dotted text, sigillum's own encoder, parsing by
//!   `const-oid` of DER only, and the round trip. It is kept as its
//!   contents octets, at most 39 of them held inline, and compared by
//!   them. Known identifiers are constants checked at compile time.
//!
//! It provides the closed lists of algorithms that every format crate
//! names and checks the same way (ADR-0026, decision 5), and the digests
//! of the internal cryptographic provider (ADR-0010):
//!
//! - [`DigestAlgorithm`] and [`SignatureAlgorithm`], each mapped to and
//!   from its DER `AlgorithmIdentifier`, decoded through [`der_walk`] and
//!   [`ObjectIdentifier`], and a signature algorithm to its JOSE `alg`
//!   name, with [`EllipticCurve`] for ECDSA. A recognised but excluded
//!   algorithm, [`ExcludedDigest`] or [`ExcludedSignature`], decodes to
//!   a value that every operation refuses as not supported;
//! - digests in one call, or incrementally with a [`Hasher`]. SHA-1 is
//!   computed only for lookup identifiers, by
//!   [`DigestAlgorithm::lookup_digest`].
//!
//! It decodes certificates from untrusted DER (RFC 5280, sections 4.1 and
//! 4.2):
//!
//! - [`Certificate`], decoded by `x509-cert` under the size limit of
//!   [`InputKind::Certificate`] and the length walk, encoded again to the
//!   octets it was read from, and checked by the structural rules of
//!   RFC 5280, with its names as [`Name`], its validity as [`Validity`] of
//!   [`X509Time`], which covers 1950 to 9999, its public key as the DER of
//!   its `SubjectPublicKeyInfo`, and the extensions that path validation
//!   and revocation need. The critical extensions it does not recognise
//!   are recorded for path validation (threat K8);
//! - [`Name::compare`] and [`Name::compare_within_subtree`], which compare
//!   distinguished names by the rules of RFC 5280, section 7.1, as
//!   ADR-0032 applies them, with a [`NameComparison`] of three results:
//!   equal, different, or undetermined, which is never a match.
//!   PrintableString and UTF8String values made only of the characters
//!   U+0020 to U+007E are compared in full, with the string type ignored,
//!   the letters A to Z folded to lower case and the spaces handled as
//!   RFC 4518, section 2.6.1, sets. Any other pair of values is equal only
//!   when the encodings are identical and hold no code point that RFC
//!   4518, section 2.4, prohibits, and undetermined otherwise (DIV-19).
//!
//! It builds certification paths to the trust anchors of the context
//! (RFC 5280, section 6.1; ADR-0012), before their validation:
//!
//! - [`CertificationPaths`], which finds the paths of a certificate
//!   through the certificates of the context and those embedded in the
//!   signed object, one [`CertificationPath`] at a time, depth first in a
//!   documented order. A candidate is an issuer only when its subject
//!   compares equal with the issuer name and its key verifies the
//!   signature, and key identifiers only order the candidates (ADR-0032,
//!   decision 5). The search is bounded by [`Limits::path_length`],
//!   [`Limits::path_candidates`] and [`Limits::path_certificates`], never
//!   repeats a certificate on a path, and records the certificates for
//!   which no issuer was found, those of them for which the verification
//!   refused the key of a candidate or the signature value, those for
//!   which an undetermined name comparison excluded one (ADR-0032,
//!   decision 7), those that a second link whose verification is not
//!   supported keeps from a trust anchor, those whose issuer is not a CA
//!   (RFC 5280, section 6.1.4 (k)), whether the search through embedded
//!   certificates ended at the work bound after a path of the context,
//!   and the
//!   trust anchors, certificates of the context and embedded
//!   certificates that do not decode.
//!
//! It provides what `prepare`, `assemble` and `resume` share across the
//! format crates (ADR-0026, decisions 5 and 6):
//!
//! - [`SignatureValue`], the value returned by the key holder in the
//!   [`SignatureEncoding`] that the caller states, never inferred from the
//!   bytes, with the exact conversion between the DER and raw forms of
//!   ECDSA on each [`EllipticCurve`];
//! - [`StateLayout`], with [`StateStep`], [`StateField`] and
//!   [`StateValue`], which encodes the prepared and assembly states in DER
//!   with a format identifier, a version number, the step and the fields
//!   of the format crate, and decodes them as untrusted input, only in
//!   canonical DER.
//!
//! It provides the signing flow that every format crate implements, and
//! its driver (ADR-0026, decisions 1, 2 and 5; ADR-0005):
//!
//! - [`Prepared`], what `prepare` gives the caller for the key holder: the
//!   data to be signed, its digest where the signature algorithm uses one,
//!   the algorithm and the prepared state, in the [`SigningInput`] form of
//!   a [`SigningInputForm`];
//! - [`Assembly`], what `assemble` and `resume` return: an
//!   [`EvidenceNeeded`] round of [`EvidenceRequest`]s, of an
//!   [`EvidenceKind`] with its [`RequestId`] and [`SourceExtension`], with
//!   the assembly state, or the [`SignedObject`] with its
//!   [`SignatureLevel`]. The result types are non-exhaustive and are read
//!   through methods, so that they can be extended (ADR-0029, decisions 5
//!   and 6);
//! - [`EvidenceResponse`], the bytes received or a failure for one
//!   request;
//! - [`Signer`], through which private-key operations are delegated to a
//!   platform keystore, a smart card or a remote signing service, and
//!   [`Fetcher`], with its [`FetchFailure`], for Rust callers that perform
//!   the requests with blocking network access;
//! - [`SigningFlow`], which each format crate implements over its
//!   `prepare`, `assemble` and `resume`, and [`sign_with`], the one driver
//!   that runs them with a signer and a fetcher, within the round and
//!   request limits of the context.
//!
//! It checks the signing certificate before anything is signed (ADR-0026,
//! decisions 1 and 8; threats G3 and G4):
//!
//! - [`check_signing_certificate`], which `prepare`, `assemble` and
//!   `resume` are to run on the first certificate of the signer chain
//!   (wired into CAdES by #147 and into JAdES by #152): its key
//!   matches the signature algorithm and is in the scope of creation, an
//!   RSA key of fewer than 3000 bits is not used after 2028-12-31, the
//!   signing time falls within its validity period, its key usage is
//!   type A, B or F of Table 1 of ETSI EN 319 412-2 V2.4.1, with
//!   `nonRepudiation`, as requirements NAT-4.3.2-1 and NAT-4.3.2-2
//!   require, and its extended key usage, when present, allows signing
//!   documents (RFC 5280, section 4.2.1.12);
//! - [`ConformanceFinding`], with its [`FindingKind`], which records a
//!   requirement that a certificate accepted by a choice of the caller
//!   does not meet, such as a key usage of `digitalSignature` alone, or no
//!   key usage extension, that
//!   [`Context::allow_signing_without_non_repudiation`] accepts
//!   (ADR-0017, decision 4).
//!
//! It verifies signature values through the provider, the one way in which
//! every format crate checks them (ADR-0010; threat K9):
//!
//! - [`PublicKey`], decoded from a DER `SubjectPublicKeyInfo` with the size
//!   limit of [`InputKind::SubjectPublicKeyInfo`], the walk and checked
//!   object identifiers: RSA, ECDSA on P-256, P-384 and P-521 with the point
//!   validated, and Ed25519, of a [`PublicKeyType`];
//! - [`SignatureAlgorithm::verify`], which verifies a value over the data
//!   for any supported algorithm, given the key as a DER
//!   `SubjectPublicKeyInfo`. Ed25519 is verified strictly, and a key of
//!   small order is not supported (ADR-0019). An RSA modulus of fewer than
//!   2048 bits is not supported.

#![forbid(unsafe_code)]

mod algorithm;
mod certificate;
mod context;
pub mod der_walk;
mod error;
mod evidence;
mod flow;
mod key;
mod limits;
mod oid;
mod path;
mod provider;
mod signature_value;
mod signing_certificate;
mod state;
mod time;

pub use algorithm::{
    DigestAlgorithm, EllipticCurve, ExcludedDigest, ExcludedSignature, Hasher, SignatureAlgorithm,
};
pub use certificate::{
    AccessDescription, AttributeTypeAndValue, AuthorityKeyIdentifier, BasicConstraints,
    Certificate, CertificateVersion, Deviation, DeviationKind, DistributionPoint,
    DistributionPointName, GeneralName, KeyUsage, KeyUsageBit, Name, NameComparison, ReasonFlag,
    ReasonFlags, RelativeDistinguishedName, Validity,
};
pub use context::Context;
pub use error::{Error, ErrorKind, JsonPointer, JsonPointerToken, Location};
pub use evidence::{
    EvidenceKind, EvidenceRequest, EvidenceResponse, FetchFailure, Fetcher, RequestId,
    SourceExtension,
};
pub use flow::{
    Assembly, EvidenceNeeded, Prepared, SignatureLevel, SignedObject, Signer, SigningFlow,
    SigningInput, SigningInputForm, sign_with,
};
pub use key::{PublicKey, PublicKeyType};
pub use limits::{EncodingKind, InputKind, Limits};
pub use oid::ObjectIdentifier;
pub use path::{CertificationPath, CertificationPaths};
pub use signature_value::{SignatureEncoding, SignatureValue};
pub use signing_certificate::{ConformanceFinding, FindingKind, check_signing_certificate};
pub use state::{StateField, StateLayout, StateStep, StateValue};
pub use time::{UnixTime, X509Time};
