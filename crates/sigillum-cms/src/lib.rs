//! Cryptographic Message Syntax for sigillum.
//!
//! This crate will provide, in phase 1 of the roadmap, construction and parsing of
//! CMS `SignedData` and `EnvelopedData` (RFC 5652, RFC 5753), together with the
//! CAdES signed and unsigned attributes defined in ETSI EN 319 122-1.
//!
//! It builds the parts of a CMS `SignedData` that the format crates share
//! (RFC 5652, section 5; ETSI EN 319 122-1 V1.3.1, clauses 4 and 5):
//!
//! - [`SignedAttributes`], the signed attributes of one signer:
//!   content type, message digest, signing time when it is given (CAdES
//!   requires it, PAdES forbids it), and ESS `signing-certificate-v2` by
//!   the digest of the certificate ([`CertificateReference`]), and the
//!   [`OptionalAttributes`] that the caller asks for, commitment type,
//!   [`ContentHints`] and [`SignerLocation`]. They are written in DER as a
//!   SET with its components in order, the bytes over which the signature
//!   is computed (RFC 5652, section 5.4). A content-time-stamp attribute
//!   is not supported yet. [`SignedAttributes::from_der`] reads a set of
//!   [`Attribute`]s back and checks that it encodes again to the same
//!   bytes (threat P3);
//! - [`SignerInfo`], the `SignerInfo` of one signer, identified by the
//!   issuer and serial number of its certificate, with the digest
//!   algorithm of its signed attributes, which must be that of its
//!   signature algorithm;
//! - [`signed_data`], the `ContentInfo` of a `SignedData` with any number
//!   of signers (ADR-0029, decision 7), their certificates, and the
//!   content carried for an enveloping signature or kept apart for a
//!   detached one ([`EncapsulatedContent`]).
//!
//! The public API takes and returns bytes and sigillum types only
//! (ADR-0026, decision 7). Certificates and names are copied from the
//! octets they were decoded from and never encoded again, as the decoder
//! keeps them (ADR-0028, decision 1, condition (c) of the deviations
//! accepted with a record). The crate verifies no signature value: the
//! format crates do, before they build a `SignerInfo` (ADR-0017, rule 1).

#![forbid(unsafe_code)]

mod attributes;
mod encoding;
mod signed_data;

pub use attributes::{
    Attribute, CertificateReference, ContentHints, OptionalAttributes, SignedAttributes,
    SignerLocation,
};
pub use signed_data::{EncapsulatedContent, SignerInfo, signed_data};
