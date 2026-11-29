//! Public-key infrastructure building blocks for sigillum.
//!
//! This crate will provide, in phase 1 of the roadmap:
//!
//! - the cryptographic policy for digests and signatures;
//! - X.509 certificate parsing and path building to a caller-supplied trust anchor
//!   (RFC 5280);
//! - OCSP (RFC 6960) and CRL (RFC 5280) processing for embedding revocation data;
//! - RFC 3161 timestamp requests and responses;
//! - the `Signer` interface, through which private-key operations are delegated to a
//!   platform keystore, a smart card or a remote signing service;
//! - the evidence requests and responses through which the format crates ask the
//!   caller for timestamps, revocation data and certificates, and the `Fetcher`
//!   interface, a convenience for Rust callers that perform these requests with
//!   blocking network access (ADR-0026, decision 2).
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

#![forbid(unsafe_code)]

mod algorithm;
mod context;
pub mod der_walk;
mod error;
mod limits;
mod oid;
mod provider;
mod signature_value;
mod state;
mod time;

pub use algorithm::{
    DigestAlgorithm, EllipticCurve, ExcludedDigest, ExcludedSignature, Hasher, SignatureAlgorithm,
};
pub use context::Context;
pub use error::{Error, ErrorKind, JsonPointer, JsonPointerToken, Location};
pub use limits::{EncodingKind, InputKind, Limits};
pub use oid::ObjectIdentifier;
pub use signature_value::{SignatureEncoding, SignatureValue};
pub use state::{StateField, StateLayout, StateStep, StateValue};
pub use time::UnixTime;
