//! Public-key infrastructure building blocks for sigillum.
//!
//! This crate will provide, in phase 1 of the roadmap:
//!
//! - algorithm identifiers and policies for digests and signatures;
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

#![forbid(unsafe_code)]

mod context;
pub mod der_walk;
mod error;
mod limits;
mod oid;
mod time;

pub use context::Context;
pub use error::{Error, ErrorKind, JsonPointer, JsonPointerToken, Location};
pub use limits::{EncodingKind, InputKind, Limits};
pub use oid::ObjectIdentifier;
pub use time::UnixTime;
