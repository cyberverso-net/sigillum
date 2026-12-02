//! The closed lists of digest and signature algorithms, with their
//! identifiers and digest functions (ADR-0026, decision 5; ADR-0010).
//!
//! [`DigestAlgorithm`] and [`SignatureAlgorithm`] are the one way in which
//! every format crate names and checks an algorithm. The supported
//! algorithms are those of `docs/project/scope.md`, which follows ETSI TS
//! 119 312 V2.1.1:
//!
//! | Kind | Supported | Recognised and excluded |
//! | --- | --- | --- |
//! | Digests | SHA-256, SHA-384, SHA-512 (FIPS 180-4); SHA3-256, SHA3-384, SHA3-512 (FIPS 202) | MD2, MD5, SHA-224, SHA-512/224, SHA-512/256, SHA3-224, SHAKE128, SHAKE256, RIPEMD-160 |
//! | Lookup identifiers only | SHA-1 (FIPS 180-4) | |
//! | Signatures | RSA PKCS#1 v1.5 and RSASSA-PSS with each supported digest; ECDSA with each supported digest, on P-256, P-384 and P-521; Ed25519 | Any of these with SHA-1 or an excluded digest, where an identifier exists; DSA; Ed448; ML-DSA; SLH-DSA |
//!
//! A recognised but excluded algorithm decodes to a distinct value, such
//! as [`DigestAlgorithm::Excluded`] or [`SignatureAlgorithm::RsaPkcs1v15`]
//! with [`DigestAlgorithm::Sha1`], so that a verification result can name
//! it. Every operation refuses such a value with
//! [`ErrorKind::NotSupported`] (ADR-0007). The list of recognised and
//! excluded algorithms is not exhaustive: it holds the algorithms whose
//! identifiers the cited texts define. Any other identifier, such as one
//! of Whirlpool, is also `NotSupported`, as unrecognised.
//!
//! # Identifiers
//!
//! `from_der` and `to_der` map each value to and from its DER
//! `AlgorithmIdentifier` (RFC 5280, section 4.1.1.2). Decoding runs the
//! length walk of [`der_walk`](crate::der_walk) on the bytes first, and
//! makes the object identifier with [`ObjectIdentifier::from_contents`],
//! so every identifier passes the checks of ADR-0024, rules 2 and 4. The
//! parameters follow the rules of each algorithm's specification:
//!
//! | Algorithm | Parameters accepted | Parameters written | Source |
//! | --- | --- | --- | --- |
//! | SHA-1, SHA-256, SHA-384, SHA-512 | Absent or NULL | Absent, and NULL in RSASSA-PSS parameters | RFC 4055, section 2.1; RFC 5754, section 2; RFC 8017, Appendix A.2.1 |
//! | SHA3-256, SHA3-384, SHA3-512 | Absent, and absent or NULL in RSASSA-PSS parameters | Absent, and NULL in RSASSA-PSS parameters | RFC 9688, section 2; see below for RSASSA-PSS |
//! | RSA PKCS#1 v1.5 with SHA-2 | NULL or absent | NULL | RFC 5754, section 3.2; RFC 8017, Appendix A.2.4 |
//! | RSA PKCS#1 v1.5 with SHA-3 | NULL | NULL | RFC 9688, section 3.1 |
//! | RSASSA-PSS | `RSASSA-PSS-params`, present | `RSASSA-PSS-params` | RFC 4055, section 3.1; RFC 8017, Appendix A.2.3 |
//! | ECDSA | Absent | Absent | RFC 5758, section 3.2; RFC 9688, section 3.2 |
//! | Ed25519 | Absent | Absent | RFC 8410, section 3 |
//! | Recognised and excluded | Not interpreted | Never written | |
//!
//! Any other form of the parameters of a supported algorithm is
//! [`ErrorKind::Malformed`].
//!
//! No IETF text defines SHA-3 inside `RSASSA-PSS-params`: RFC 4055,
//! section 2.1, and RFC 8017, Appendix A.2.1, list SHA-1 and SHA-2 only.
//! There, in the hash field and in the parameter of MGF1, the SHA-3
//! identifiers take the rule of the SHA-2 identifiers, absent or NULL,
//! and are written with NULL, as Bouncy Castle, which DSS uses, writes
//! them. On their own they stay absent only.
//!
//! [`SignatureAlgorithm::RsaPss`] stands for RSASSA-PSS with MGF1 over the
//! same digest, a salt as long as the digest output, and the trailer field
//! 1, the parameters that RFC 7518, section 3.5, fixes for JOSE and that
//! RFC 4055, section 3.1, recommends. Parameters with another mask
//! generation function, another digest for MGF1 or another salt length
//! are valid, but outside the closed list, and are `NotSupported`. A
//! trailer field other than 1 is `Malformed`: RFC 4055, section 3.1, says
//! "The value MUST be 1".
//!
//! The signature algorithm of a certificate is decoded with two
//! differences, through [`Certificate::from_der`](crate::Certificate::from_der)
//! only (ADR-0028, decision 1). RSASSA-PSS with a supported digest and
//! valid parameters outside the closed list decodes to
//! [`ExcludedSignature::RsaPssParameters`], refused where it is used, so
//! that a certificate whose signature is never checked can be read: MGF1
//! over any other digest that sigillum recognises, excluded ones such as
//! SHA-1 or MD5 included, or a salt length other than the digest output
//! length, absent (20) included. A mask generation function other than
//! MGF1, or a digest that sigillum does not recognise, stays
//! `NotSupported`, and a digest of the hash field that is excluded gives
//! [`SignatureAlgorithm::RsaPss`] with it, as for every caller. ECDSA
//! with SHA-256, SHA-384 or SHA-512 and NULL parameters decodes to its
//! value, and the certificate records the deviation
//! ([`DeviationKind::AlgorithmNullParameters`](crate::DeviationKind::AlgorithmNullParameters)).
//!
//! Decoding is an entry point for untrusted input, so it takes the
//! [`Limits`] and refuses an identifier longer than the size limit of
//! [`InputKind::AlgorithmIdentifier`] with [`ErrorKind::LimitExceeded`]
//! before it reads it (ADR-0024, rule 1). It then allocates nothing and
//! reads each byte a fixed number of times. The walk runs at the DER depth
//! of the limits given. For an identifier inside a larger structure, the
//! count starts again at the identifier, so it never refuses for its
//! depth a value that the walk of the enclosing structure accepted.
//!
//! # Digests
//!
//! Digests are computed by the internal provider of ADR-0010, in one call
//! with [`DigestAlgorithm::digest`] or incrementally with a [`Hasher`].
//! SHA-1 is computed only by [`DigestAlgorithm::lookup_digest`], for
//! lookup identifiers such as the `CertID` of OCSP (RFC 6960,
//! section 4.1.1), as `docs/project/scope.md` allows.

use crate::error::{Error, ErrorKind};
use crate::limits::{InputKind, Limits};
use crate::provider::{self, HashState};

pub(crate) mod identifier;

const EXCLUDED_DIGEST: &str = "the digest algorithm is recognised and excluded";
const LOOKUP_ONLY: &str = "SHA-1 is computed for lookup identifiers only";
const EXCLUDED_SIGNATURE: &str = "the signature algorithm is recognised and excluded";
const NO_JOSE_NAME: &str = "the signature algorithm has no JOSE name";
const CURVE_REQUIRED: &str = "the JOSE name of ECDSA needs the curve of the key";
const CURVE_UNEXPECTED: &str = "only ECDSA takes a curve for its JOSE name";

/// Names a digest algorithm, from the closed list of sigillum.
///
/// The six digests of `docs/project/scope.md` are supported. SHA-1 is
/// usable only for lookup identifiers ([`is_lookup_only`]). Every other
/// value names an algorithm that sigillum recognises and excludes, which
/// every operation refuses with [`ErrorKind::NotSupported`].
///
/// [`is_lookup_only`]: Self::is_lookup_only
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DigestAlgorithm {
    /// SHA-256 (FIPS 180-4), `id-sha256`, 2.16.840.1.101.3.4.2.1
    /// (RFC 5754, section 2.2).
    Sha256,
    /// SHA-384 (FIPS 180-4), `id-sha384`, 2.16.840.1.101.3.4.2.2
    /// (RFC 5754, section 2.3).
    Sha384,
    /// SHA-512 (FIPS 180-4), `id-sha512`, 2.16.840.1.101.3.4.2.3
    /// (RFC 5754, section 2.4).
    Sha512,
    /// SHA3-256 (FIPS 202), `id-sha3-256`, 2.16.840.1.101.3.4.2.8
    /// (RFC 9688, section 2).
    Sha3_256,
    /// SHA3-384 (FIPS 202), `id-sha3-384`, 2.16.840.1.101.3.4.2.9
    /// (RFC 9688, section 2).
    Sha3_384,
    /// SHA3-512 (FIPS 202), `id-sha3-512`, 2.16.840.1.101.3.4.2.10
    /// (RFC 9688, section 2).
    Sha3_512,
    /// SHA-1 (FIPS 180-4), `id-sha1`, 1.3.14.3.2.26 (RFC 4055,
    /// section 2.1), usable only for lookup identifiers: it is computed
    /// only by [`lookup_digest`](Self::lookup_digest), and never for
    /// integrity or signatures (threat K10 of the threat model).
    Sha1,
    /// A digest algorithm that sigillum recognises and excludes.
    Excluded(ExcludedDigest),
}

/// Names a digest algorithm that sigillum recognises and excludes, among
/// those that `docs/project/scope.md` excludes or defers.
///
/// The list is not exhaustive; any other identifier is not supported as
/// unrecognised. The value lets a result name the algorithm. Every
/// operation refuses it with [`ErrorKind::NotSupported`].
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ExcludedDigest {
    /// MD2, 1.2.840.113549.2.2 (RFC 3279, section 2.2.1).
    Md2,
    /// MD5, 1.2.840.113549.2.5 (RFC 3279, section 2.2.1).
    Md5,
    /// SHA-224, 2.16.840.1.101.3.4.2.4 (RFC 5754, section 2.1), deferred
    /// on verification.
    Sha224,
    /// SHA-512/224, 2.16.840.1.101.3.4.2.5 (NIST Computer Security Objects
    /// Register).
    Sha512_224,
    /// SHA-512/256, 2.16.840.1.101.3.4.2.6 (NIST Computer Security Objects
    /// Register).
    Sha512_256,
    /// SHA3-224, 2.16.840.1.101.3.4.2.7 (NIST Computer Security Objects
    /// Register).
    Sha3_224,
    /// SHAKE128, 2.16.840.1.101.3.4.2.11 (NIST Computer Security Objects
    /// Register).
    Shake128,
    /// SHAKE256, 2.16.840.1.101.3.4.2.12 (NIST Computer Security Objects
    /// Register).
    Shake256,
    /// RIPEMD-160, `ripemd160` of TeleTrusT, 1.3.36.3.2.1, and of ISO/IEC
    /// 10118-3, 1.0.10118.3.0.49, as its designers give them.
    Ripemd160,
}

impl DigestAlgorithm {
    /// Decodes a DER `AlgorithmIdentifier` of a digest algorithm (RFC 5280,
    /// section 4.1.1.2), such as the `digestAlgorithm` of a CMS
    /// `SignerInfo` (RFC 5652, section 5.3) or the `hashAlgorithm` of an
    /// OCSP `CertID` (RFC 6960, section 4.1.1).
    ///
    /// `der` holds the whole `AlgorithmIdentifier`, identifier and length
    /// octets included, and nothing after it. Its length is checked first
    /// against the size limit of [`InputKind::AlgorithmIdentifier`] in
    /// `limits` (ADR-0024, rule 1). The module documentation
    /// gives the parameters accepted. A recognised but excluded algorithm,
    /// and SHA-1, decode to their values; the operations on them decide
    /// what they may be used for.
    ///
    /// # Errors
    ///
    /// - [`ErrorKind::Malformed`] for bytes that the length walk refuses as
    ///   malformed, a value that is not a SEQUENCE of an object identifier
    ///   and optional parameters, bytes after it, and parameters of a
    ///   supported algorithm in a form that its specification does not
    ///   allow.
    /// - [`ErrorKind::NotSupported`] for an object identifier that
    ///   [`ObjectIdentifier::from_contents`](crate::ObjectIdentifier::from_contents)
    ///   refuses as not supported, and for an algorithm that sigillum does
    ///   not recognise.
    /// - [`ErrorKind::LimitExceeded`] for more octets than the size limit
    ///   of [`InputKind::AlgorithmIdentifier`] in `limits`, 4 KiB by
    ///   default, refused before any decoding, and for values nested
    ///   deeper than the DER depth of the limits.
    ///
    /// The error has no location. The caller adds the offset of the value
    /// with [`Error::at`].
    pub fn from_der(der: &[u8], limits: &Limits) -> Result<Self, Error> {
        limits.check_input_size(InputKind::AlgorithmIdentifier, der.len())?;
        identifier::decode_digest(der, limits)
    }

    /// Encodes the DER `AlgorithmIdentifier` of the digest algorithm, with
    /// the parameters absent, as RFC 5754, section 2, requires of SHA-2
    /// and RFC 9688, section 2, for SHA-3. SHA-1 is written in the
    /// same form, the correct encoding of RFC 4055, section 2.1, for a
    /// lookup identifier such as an OCSP `CertID`.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::NotSupported`] for an excluded algorithm.
    pub fn to_der(self) -> Result<Vec<u8>, Error> {
        identifier::encode_digest(self)
    }

    /// Returns whether the algorithm is one of the six digests that
    /// sigillum computes for integrity and signatures. SHA-1 and the
    /// excluded algorithms are not.
    #[must_use]
    pub const fn is_supported(self) -> bool {
        matches!(
            self,
            Self::Sha256
                | Self::Sha384
                | Self::Sha512
                | Self::Sha3_256
                | Self::Sha3_384
                | Self::Sha3_512
        )
    }

    /// Returns whether the algorithm is usable only for lookup
    /// identifiers. Only SHA-1 is.
    #[must_use]
    pub const fn is_lookup_only(self) -> bool {
        matches!(self, Self::Sha1)
    }

    /// Returns the length of the digest in bytes: 32, 48 or 64 (FIPS
    /// 180-4, section 1; FIPS 202, section 6.1), or 20 for SHA-1.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::NotSupported`] for an excluded algorithm.
    pub const fn output_len(self) -> Result<usize, Error> {
        match self {
            Self::Sha1 => Ok(20),
            Self::Sha256 | Self::Sha3_256 => Ok(32),
            Self::Sha384 | Self::Sha3_384 => Ok(48),
            Self::Sha512 | Self::Sha3_512 => Ok(64),
            Self::Excluded(_) => Err(Error::new(ErrorKind::NotSupported, EXCLUDED_DIGEST)),
        }
    }

    /// Computes the digest of `data` in one call, through the provider of
    /// ADR-0010.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::NotSupported`] for SHA-1, which is computed only by
    /// [`lookup_digest`](Self::lookup_digest), and for an excluded
    /// algorithm.
    pub fn digest(self, data: &[u8]) -> Result<Vec<u8>, Error> {
        let mut hasher = self.hasher()?;
        hasher.update(data);
        Ok(hasher.finalize())
    }

    /// Starts an incremental digest, through the provider of ADR-0010.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::NotSupported`] for SHA-1, which is computed only by
    /// [`lookup_digest`](Self::lookup_digest), and for an excluded
    /// algorithm.
    pub fn hasher(self) -> Result<Hasher, Error> {
        match HashState::start(self) {
            Some(state) => Ok(Hasher {
                algorithm: self,
                state,
            }),
            None => Err(self.refusal()),
        }
    }

    /// Computes the digest of `data` for a lookup identifier, through the
    /// provider of ADR-0010.
    ///
    /// A lookup identifier finds an object; it protects nothing. The cases
    /// that `docs/project/scope.md` lists are the hash algorithm of an
    /// OCSP `CertID` (RFC 6960, section 4.1.1), the `byKey` responder
    /// identifier (RFC 6960, sections 4.2.1 and 4.2.2.3), and key
    /// identifiers computed with method 1 of RFC 5280, section 4.2.1.2.
    /// This is the only function that computes SHA-1. It computes the six
    /// supported digests too, for lookup identifiers that use them.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::NotSupported`] for an excluded algorithm.
    pub fn lookup_digest(self, data: &[u8]) -> Result<Vec<u8>, Error> {
        match self {
            Self::Sha1 => Ok(provider::sha1_for_lookup(data)),
            _ => self.digest(data),
        }
    }

    /// The refusal of a digest for integrity: SHA-1 or excluded.
    const fn refusal(self) -> Error {
        match self {
            Self::Sha1 => Error::new(ErrorKind::NotSupported, LOOKUP_ONLY),
            _ => Error::new(ErrorKind::NotSupported, EXCLUDED_DIGEST),
        }
    }
}

/// Computes a digest incrementally, through the provider of ADR-0010.
///
/// A hasher is made by [`DigestAlgorithm::hasher`], for one of the six
/// supported digests only. The data given to [`update`](Self::update), in
/// any number of pieces, gives the same digest as
/// [`DigestAlgorithm::digest`] over all of it at once.
#[derive(Clone)]
pub struct Hasher {
    algorithm: DigestAlgorithm,
    state: HashState,
}

impl Hasher {
    /// Returns the digest algorithm.
    #[must_use]
    pub const fn algorithm(&self) -> DigestAlgorithm {
        self.algorithm
    }

    /// Adds `data` to the digest.
    pub fn update(&mut self, data: &[u8]) {
        self.state.update(data);
    }

    /// Returns the digest of all the data added, of
    /// [`output_len`](DigestAlgorithm::output_len) bytes.
    #[must_use]
    pub fn finalize(self) -> Vec<u8> {
        self.state.finalize()
    }
}

/// Writes the algorithm only, never the state.
impl std::fmt::Debug for Hasher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Hasher")
            .field("algorithm", &self.algorithm)
            .finish_non_exhaustive()
    }
}

/// Names a signature algorithm, from the closed list of sigillum
/// (ADR-0026, decision 5).
///
/// A value names what an `AlgorithmIdentifier` names, so the curve of
/// ECDSA is not part of it: it comes from the public key (RFC 3279,
/// section 2.2.3; RFC 5758, section 3.2). The supported values are RSA
/// PKCS#1 v1.5, RSASSA-PSS and ECDSA, each with one of the six supported
/// digests, and Ed25519. ECDSA is supported on P-256, P-384 and P-521,
/// which the public key names ([`EllipticCurve`]). Every other value names
/// an algorithm that sigillum recognises and excludes, such as one of
/// these with SHA-1 or MD5, and every operation refuses it with
/// [`ErrorKind::NotSupported`].
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SignatureAlgorithm {
    /// RSASSA-PKCS1-v1_5 (RFC 8017, section 8.2) with the digest:
    /// `sha256WithRSAEncryption`, `sha384WithRSAEncryption` and
    /// `sha512WithRSAEncryption` (RFC 5754, section 3.2), and
    /// `id-rsassa-pkcs1-v1-5-with-sha3-256`, `-384` and `-512` (RFC 9688,
    /// section 3.1).
    RsaPkcs1v15(DigestAlgorithm),
    /// RSASSA-PSS (RFC 8017, section 8.1), `id-RSASSA-PSS` (RFC 4055,
    /// section 3.1), with the digest, MGF1 over the same digest, a salt as
    /// long as the digest output and the trailer field 1.
    RsaPss(DigestAlgorithm),
    /// ECDSA with the digest: `ecdsa-with-SHA256`, `-SHA384` and
    /// `-SHA512` (RFC 5758, section 3.2), and `id-ecdsa-with-sha3-256`,
    /// `-384` and `-512` (RFC 9688, section 3.2).
    Ecdsa(DigestAlgorithm),
    /// Ed25519 (RFC 8032, section 5.1), `id-Ed25519`, 1.3.101.112
    /// (RFC 8410, section 3).
    Ed25519,
    /// A signature algorithm that sigillum recognises and excludes, other
    /// than the forms above with SHA-1 or an excluded digest.
    Excluded(ExcludedSignature),
}

/// Names a signature algorithm that sigillum recognises and excludes, among
/// those that `docs/project/scope.md` excludes or defers.
///
/// The list is not exhaustive; any other identifier is not supported as
/// unrecognised. The value lets a result name the algorithm. Every
/// operation refuses it with [`ErrorKind::NotSupported`].
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ExcludedSignature {
    /// DSA with any digest: `id-dsa-with-sha1` (RFC 3279,
    /// section 2.2.2), and the DSA identifiers of the NIST Computer
    /// Security Objects Register, 2.16.840.1.101.3.4.3.1 to .8.
    Dsa,
    /// Ed448, `id-Ed448`, 1.3.101.113 (RFC 8410, section 3).
    Ed448,
    /// ML-DSA and HashML-DSA, 2.16.840.1.101.3.4.3.17 to .19 and .32 to
    /// .34 (NIST Computer Security Objects Register).
    MlDsa,
    /// SLH-DSA and HashSLH-DSA, 2.16.840.1.101.3.4.3.20 to .31 and .35 to
    /// .46 (NIST Computer Security Objects Register).
    SlhDsa,
    /// RSASSA-PSS (RFC 4055, section 3.1) with a supported digest and valid
    /// parameters outside the closed list of
    /// [`SignatureAlgorithm::RsaPss`]: MGF1 over any other digest that
    /// sigillum recognises, excluded ones such as SHA-1 or MD5 included, or
    /// a salt length other than the digest output length, such as SHA-256
    /// with a salt of 222 octets, or with the salt length absent, 20 by
    /// default.
    ///
    /// Only the signature algorithm of a certificate decodes to it, through
    /// [`Certificate::from_der`](crate::Certificate::from_der), so that a
    /// certificate whose signature is never checked, such as a trust
    /// anchor, can be read. [`SignatureAlgorithm::from_der`] refuses these
    /// parameters as not supported.
    RsaPssParameters,
}

/// Names an elliptic curve on which sigillum supports ECDSA, as the public
/// key gives it (RFC 5480, section 2.1.1.1).
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EllipticCurve {
    /// P-256 (FIPS 186-5), `secp256r1` in RFC 5480.
    P256,
    /// P-384 (FIPS 186-5), `secp384r1` in RFC 5480.
    P384,
    /// P-521 (FIPS 186-5), `secp521r1` in RFC 5480.
    P521,
}

impl SignatureAlgorithm {
    /// Decodes a DER `AlgorithmIdentifier` of a signature algorithm (RFC
    /// 5280, section 4.1.1.2), such as the `signatureAlgorithm` of a
    /// certificate or of a CMS `SignerInfo` (RFC 5652, section 5.3).
    ///
    /// `der` holds the whole `AlgorithmIdentifier`, identifier and length
    /// octets included, and nothing after it. Its length is checked first
    /// against the size limit of [`InputKind::AlgorithmIdentifier`] in
    /// `limits` (ADR-0024, rule 1). The module documentation
    /// gives the parameters accepted. A recognised but excluded algorithm
    /// decodes to its value.
    ///
    /// # Errors
    ///
    /// - [`ErrorKind::Malformed`] as for
    ///   [`DigestAlgorithm::from_der`], and for RSASSA-PSS parameters that
    ///   are absent, NULL or not a valid `RSASSA-PSS-params` (RFC 4055,
    ///   section 3.1), including the digest identifiers inside them and a
    ///   trailer field other than 1.
    /// - [`ErrorKind::NotSupported`] as for
    ///   [`DigestAlgorithm::from_der`], and for RSASSA-PSS parameters
    ///   outside the closed list: a digest that sigillum does not
    ///   recognise, a mask generation function other than MGF1 over the
    ///   same digest, or a salt length other than the digest output
    ///   length.
    /// - [`ErrorKind::LimitExceeded`] as for
    ///   [`DigestAlgorithm::from_der`].
    ///
    /// The error has no location. The caller adds the offset of the value
    /// with [`Error::at`].
    pub fn from_der(der: &[u8], limits: &Limits) -> Result<Self, Error> {
        limits.check_input_size(InputKind::AlgorithmIdentifier, der.len())?;
        identifier::decode_signature(der, limits)
    }

    /// Decodes the signature `AlgorithmIdentifier` of a certificate, as
    /// [`Self::from_der`] does, with two differences that hold for
    /// certificates only (ADR-0028, decision 1):
    ///
    /// - `ecdsa-with-SHA256`, `-SHA384` and `-SHA512` with NULL parameters,
    ///   where RFC 5758, section 3.2, says "the encoding MUST omit the
    ///   parameters field", decode to
    ///   their value, and the second value returned is `true`, for the
    ///   record of the deviation;
    /// - RSASSA-PSS with parameters outside the closed list decodes to
    ///   [`ExcludedSignature::RsaPssParameters`], which every operation
    ///   refuses as not supported.
    ///
    /// With `substituted`, the size limit is not checked: the value holds
    /// stand-ins in place of encodings that cannot be decoded, which can
    /// make it longer than the original, whose size the caller has checked
    /// against the limit.
    pub(crate) fn from_certificate_der(
        der: &[u8],
        limits: &Limits,
        substituted: bool,
    ) -> Result<(Self, bool), Error> {
        if !substituted {
            limits.check_input_size(InputKind::AlgorithmIdentifier, der.len())?;
        }
        identifier::decode_certificate_signature(der, limits)
    }

    /// Encodes the DER `AlgorithmIdentifier` of the signature algorithm,
    /// with the parameters of the module documentation. For RSASSA-PSS,
    /// fields with their default values are left out, as DER requires
    /// (ITU-T X.690 (02/2021), clause 11.5).
    ///
    /// # Errors
    ///
    /// [`ErrorKind::NotSupported`] for an excluded algorithm.
    pub fn to_der(self) -> Result<Vec<u8>, Error> {
        identifier::encode_signature(self)
    }

    /// Returns whether the algorithm is in the closed list that sigillum
    /// supports.
    #[must_use]
    pub const fn is_supported(self) -> bool {
        match self {
            Self::RsaPkcs1v15(digest) | Self::RsaPss(digest) | Self::Ecdsa(digest) => {
                digest.is_supported()
            }
            Self::Ed25519 => true,
            Self::Excluded(_) => false,
        }
    }

    /// Returns the digest algorithm that the signature algorithm applies
    /// to the data, or `None` for Ed25519, which signs the data itself
    /// (ADR-0026, decision 5).
    ///
    /// # Errors
    ///
    /// [`ErrorKind::NotSupported`] for an excluded algorithm.
    pub const fn digest_algorithm(self) -> Result<Option<DigestAlgorithm>, Error> {
        match self {
            Self::RsaPkcs1v15(digest) | Self::RsaPss(digest) | Self::Ecdsa(digest)
                if digest.is_supported() =>
            {
                Ok(Some(digest))
            }
            Self::Ed25519 => Ok(None),
            _ => Err(Error::new(ErrorKind::NotSupported, EXCLUDED_SIGNATURE)),
        }
    }

    /// Verifies the signature value `signature` over `data` with the
    /// public key given as a DER `SubjectPublicKeyInfo`, through the
    /// provider of ADR-0010.
    ///
    /// `data` is the data that was signed, never its digest: the
    /// algorithm computes the digest where it uses one. `public_key` is
    /// decoded as [`PublicKey::from_der`](crate::PublicKey::from_der)
    /// decodes it, with `limits`. The forms of the signature value, and
    /// the keys accepted for each algorithm, are given in the
    /// documentation of [`PublicKey`](crate::PublicKey): for ECDSA, the
    /// DER of `Ecdsa-Sig-Value` (RFC 3279, section 2.2.3).
    ///
    /// # Errors
    ///
    /// The checks run in this order:
    ///
    /// 1. [`ErrorKind::NotSupported`] for an excluded algorithm.
    /// 2. The errors of [`PublicKey::from_der`](crate::PublicKey::from_der)
    ///    for the key.
    /// 3. [`ErrorKind::InvalidInput`] for a key whose type does not match
    ///    the algorithm, such as an elliptic-curve key with RSASSA-PSS.
    /// 4. [`ErrorKind::NotSupported`] for an RSA key whose modulus is
    ///    shorter than
    ///    [`PublicKey::MINIMUM_RSA_MODULUS_BITS`](crate::PublicKey::MINIMUM_RSA_MODULUS_BITS),
    ///    an RSA key of 8n + 1 bits with RSASSA-PSS, and an Ed25519 key
    ///    of small order (ADR-0019).
    /// 5. [`ErrorKind::Malformed`] for an ECDSA value that is not the DER
    ///    of an `Ecdsa-Sig-Value`, as ADR-0026, decision 5, sets for a
    ///    value stated as `Der`, including one longer than any
    ///    `Ecdsa-Sig-Value` of the curve, and [`ErrorKind::LimitExceeded`] for one
    ///    nested deeper than the DER depth of `limits`.
    /// 6. [`ErrorKind::SignatureMismatch`] for a value that does not
    ///    verify, including a value of the wrong length and integers
    ///    out of their range.
    ///
    /// The error has no location.
    pub fn verify(
        self,
        public_key: &[u8],
        data: &[u8],
        signature: &[u8],
        limits: &Limits,
    ) -> Result<(), Error> {
        if !self.is_supported() {
            return Err(Error::new(ErrorKind::NotSupported, EXCLUDED_SIGNATURE));
        }
        let key = crate::key::PublicKey::from_der(public_key, limits)?;
        crate::key::verify(&key, self, data, signature, limits)
    }

    /// Returns the JOSE `alg` name of the signature algorithm, used with a
    /// key on `curve`, where one exists (RFC 7518, section 3.1; RFC 8037,
    /// section 3.1).
    ///
    /// `curve` is the curve of the public key for ECDSA, because an ECDSA
    /// name fixes the curve as well as the digest, and `None` for the
    /// other algorithms. The names are:
    ///
    /// | Algorithm | Name |
    /// | --- | --- |
    /// | RSA PKCS#1 v1.5 with SHA-256, SHA-384, SHA-512 | `RS256`, `RS384`, `RS512` |
    /// | RSASSA-PSS with SHA-256, SHA-384, SHA-512 | `PS256`, `PS384`, `PS512` |
    /// | ECDSA with SHA-256 on P-256, SHA-384 on P-384, SHA-512 on P-521 | `ES256`, `ES384`, `ES512` |
    /// | Ed25519 | `EdDSA`, whose variant the key gives (RFC 8037, section 3.1) |
    ///
    /// RFC 7518, section 3.5, fixes for `PS256`, `PS384` and `PS512` the
    /// parameters that [`RsaPss`](Self::RsaPss) stands for.
    ///
    /// # Errors
    ///
    /// - [`ErrorKind::NotSupported`] for a supported algorithm that has no
    ///   JOSE name with this curve, such as RSA PKCS#1 v1.5 with SHA3-256
    ///   or ECDSA with SHA-256 on P-384, and for an excluded algorithm.
    /// - [`ErrorKind::InvalidInput`] for ECDSA without a curve, or another
    ///   algorithm with one.
    pub const fn jose_alg(self, curve: Option<EllipticCurve>) -> Result<&'static str, Error> {
        if !self.is_supported() {
            return Err(Error::new(ErrorKind::NotSupported, EXCLUDED_SIGNATURE));
        }
        let name = match (self, curve) {
            (Self::Ecdsa(_), None) => {
                return Err(Error::new(ErrorKind::InvalidInput, CURVE_REQUIRED));
            }
            (Self::RsaPkcs1v15(_) | Self::RsaPss(_) | Self::Ed25519, Some(_)) => {
                return Err(Error::new(ErrorKind::InvalidInput, CURVE_UNEXPECTED));
            }
            (Self::RsaPkcs1v15(DigestAlgorithm::Sha256), None) => Some("RS256"),
            (Self::RsaPkcs1v15(DigestAlgorithm::Sha384), None) => Some("RS384"),
            (Self::RsaPkcs1v15(DigestAlgorithm::Sha512), None) => Some("RS512"),
            (Self::RsaPss(DigestAlgorithm::Sha256), None) => Some("PS256"),
            (Self::RsaPss(DigestAlgorithm::Sha384), None) => Some("PS384"),
            (Self::RsaPss(DigestAlgorithm::Sha512), None) => Some("PS512"),
            (Self::Ecdsa(DigestAlgorithm::Sha256), Some(EllipticCurve::P256)) => Some("ES256"),
            (Self::Ecdsa(DigestAlgorithm::Sha384), Some(EllipticCurve::P384)) => Some("ES384"),
            (Self::Ecdsa(DigestAlgorithm::Sha512), Some(EllipticCurve::P521)) => Some("ES512"),
            (Self::Ed25519, None) => Some("EdDSA"),
            _ => None,
        };
        match name {
            Some(name) => Ok(name),
            None => Err(Error::new(ErrorKind::NotSupported, NO_JOSE_NAME)),
        }
    }
}

#[cfg(test)]
mod tests;
