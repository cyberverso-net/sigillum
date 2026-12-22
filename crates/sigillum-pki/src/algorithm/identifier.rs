//! The DER `AlgorithmIdentifier` of each algorithm (RFC 5280,
//! section 4.1.1.2), decoded through the length walk and
//! [`ObjectIdentifier`] (ADR-0024, rules 2 and 4).
//!
//! ```text
//! AlgorithmIdentifier ::= SEQUENCE {
//!     algorithm   OBJECT IDENTIFIER,
//!     parameters  ANY DEFINED BY algorithm OPTIONAL }
//! ```
//!
//! The object identifiers are written as dotted text in the tables below
//! and made with [`ObjectIdentifier::known`] when they are compared or
//! written. The tests check that every one of them is a known identifier.

use der::asn1::{AnyRef, UintRef};
use der::{Reader as _, SliceReader, Tag, TagNumber, Tagged as _};

use super::{DigestAlgorithm, ExcludedDigest, ExcludedSignature, SignatureAlgorithm};
use crate::der_walk;
use crate::error::{Error, ErrorKind};
use crate::limits::Limits;
use crate::oid::ObjectIdentifier;

use DigestAlgorithm as D;
use SignatureAlgorithm as S;

const NOT_DER: &str = "an algorithm identifier does not decode as DER";
const NOT_IDENTIFIER: &str =
    "an algorithm identifier is not a SEQUENCE of an object identifier and optional parameters";
const MUST_BE_ABSENT: &str = "the parameters of the algorithm must be absent";
const ABSENT_OR_NULL: &str = "the parameters of the algorithm must be absent or NULL";
const MUST_BE_NULL: &str = "the parameters of the algorithm must be NULL";
const TRAILER: &str = "the trailer field of RSASSA-PSS is not 1";
const PSS_PARAMETERS: &str = "the RSASSA-PSS parameters are not a valid RSASSA-PSS-params";
const MGF1_PARAMETERS: &str = "the MGF1 parameters are absent";
const UNKNOWN_DIGEST: &str = "the digest algorithm is not recognised";
const UNKNOWN_SIGNATURE: &str = "the signature algorithm is not recognised";
const UNKNOWN_MGF: &str = "the mask generation function is not recognised";
const OUTSIDE_LIST: &str = "the RSASSA-PSS parameters are outside the closed list";
const EXCLUDED_DIGEST: &str = "the digest algorithm is recognised and excluded";
const EXCLUDED_SIGNATURE: &str = "the signature algorithm is recognised and excluded";
const NOT_KNOWN: &str = "an object identifier of the tables is not a known identifier";
const SALT_TOO_LONG: &str = "the salt length of RSASSA-PSS does not fit in one octet";

/// The tag of OBJECT IDENTIFIER, NULL and SEQUENCE in the identifier
/// octets (ITU-T X.690 (02/2021), clause 8.1.2).
const OID_TAG: u8 = 0x06;
const SEQUENCE_TAG: u8 = 0x30;
const NULL: [u8; 2] = [0x05, 0x00];

/// The form of the parameters that an algorithm takes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Parameters {
    /// Absent only.
    Absent,
    /// Absent or NULL. Written absent.
    AbsentOrNull,
    /// NULL or absent. Written NULL.
    NullOrAbsent,
    /// NULL only.
    Null,
    /// `RSASSA-PSS-params`, present.
    Pss,
    /// Not interpreted, for an excluded algorithm.
    Any,
}

/// The digest algorithms, with their object identifiers: RFC 4055,
/// section 2.1, for SHA-1; RFC 5754, section 2, for SHA-224 to SHA-512;
/// RFC 9688, section 2, for SHA3-224 to SHA3-512; RFC 3279,
/// section 2.2.1, for MD2 and MD5; the page of its designers for
/// RIPEMD-160; the hash algorithm arc of the NIST Computer Security
/// Objects Register for the others. SHA-1 and SHA-2 take absent or NULL
/// parameters (RFC 4055, section 2.1; RFC 5754, section 2). SHA-3 takes
/// absent parameters, "not NULL but absent" (RFC 9688, section 2), except
/// inside RSASSA-PSS parameters ([`read_digest`]).
pub(super) const DIGESTS: &[(&str, DigestAlgorithm)] = &[
    ("2.16.840.1.101.3.4.2.1", D::Sha256),
    ("2.16.840.1.101.3.4.2.2", D::Sha384),
    ("2.16.840.1.101.3.4.2.3", D::Sha512),
    ("2.16.840.1.101.3.4.2.8", D::Sha3_256),
    ("2.16.840.1.101.3.4.2.9", D::Sha3_384),
    ("2.16.840.1.101.3.4.2.10", D::Sha3_512),
    ("1.3.14.3.2.26", D::Sha1),
    ("1.2.840.113549.2.2", D::Excluded(ExcludedDigest::Md2)),
    ("1.2.840.113549.2.5", D::Excluded(ExcludedDigest::Md5)),
    (
        "2.16.840.1.101.3.4.2.4",
        D::Excluded(ExcludedDigest::Sha224),
    ),
    (
        "2.16.840.1.101.3.4.2.5",
        D::Excluded(ExcludedDigest::Sha512_224),
    ),
    (
        "2.16.840.1.101.3.4.2.6",
        D::Excluded(ExcludedDigest::Sha512_256),
    ),
    (
        "2.16.840.1.101.3.4.2.7",
        D::Excluded(ExcludedDigest::Sha3_224),
    ),
    (
        "2.16.840.1.101.3.4.2.11",
        D::Excluded(ExcludedDigest::Shake128),
    ),
    (
        "2.16.840.1.101.3.4.2.12",
        D::Excluded(ExcludedDigest::Shake256),
    ),
    ("1.3.36.3.2.1", D::Excluded(ExcludedDigest::Ripemd160)),
    ("1.0.10118.3.0.49", D::Excluded(ExcludedDigest::Ripemd160)),
];

/// `id-mgf1` (RFC 4055, section 2.2; RFC 8017, Appendix A.2.1).
pub(super) const MGF1: &str = "1.2.840.113549.1.1.8";

/// `id-RSASSA-PSS` (RFC 4055, section 3.1; RFC 8017, Appendix A.2.3).
const PSS: &str = "1.2.840.113549.1.1.10";

/// The signature algorithms, with their object identifiers and the form
/// of their parameters: RFC 5754, section 3.2, RFC 8017, Appendix A.2.4,
/// and RFC 3279, section 2.2.1, for RSA PKCS#1 v1.5 with SHA-2 and the
/// excluded digests; RFC 9688, section 3.1, for RSA PKCS#1 v1.5 with
/// SHA-3, whose parameters "MUST contain NULL"; RFC 4055, section 3.1, for
/// RSASSA-PSS; RFC 5758, section 3.2, and RFC 3279, section 2.2.3, for
/// ECDSA with SHA-2 and SHA-1; RFC 9688, section 3.2, for ECDSA with
/// SHA-3, absent; RFC 8410, section 3, for Ed25519 and Ed448; RFC 3279,
/// section 2.2.2, and RFC 5758, section 3.1, for DSA; RFC 8692,
/// section 3, for RSASSA-PSS and ECDSA with SHAKE; the page of the
/// designers of RIPEMD-160 for `rsaSignatureWithripemd160`; the signature
/// algorithm arc of the NIST Computer Security Objects Register for the
/// other DSA identifiers, ML-DSA and SLH-DSA.
pub(super) const SIGNATURES: &[(&str, SignatureAlgorithm, Parameters)] = &[
    (
        "1.2.840.113549.1.1.11",
        S::RsaPkcs1v15(D::Sha256),
        Parameters::NullOrAbsent,
    ),
    (
        "1.2.840.113549.1.1.12",
        S::RsaPkcs1v15(D::Sha384),
        Parameters::NullOrAbsent,
    ),
    (
        "1.2.840.113549.1.1.13",
        S::RsaPkcs1v15(D::Sha512),
        Parameters::NullOrAbsent,
    ),
    (
        "2.16.840.1.101.3.4.3.14",
        S::RsaPkcs1v15(D::Sha3_256),
        Parameters::Null,
    ),
    (
        "2.16.840.1.101.3.4.3.15",
        S::RsaPkcs1v15(D::Sha3_384),
        Parameters::Null,
    ),
    (
        "2.16.840.1.101.3.4.3.16",
        S::RsaPkcs1v15(D::Sha3_512),
        Parameters::Null,
    ),
    // The digest of RSASSA-PSS comes from its parameters.
    (PSS, S::RsaPss(D::Sha1), Parameters::Pss),
    (
        "1.2.840.10045.4.3.2",
        S::Ecdsa(D::Sha256),
        Parameters::Absent,
    ),
    (
        "1.2.840.10045.4.3.3",
        S::Ecdsa(D::Sha384),
        Parameters::Absent,
    ),
    (
        "1.2.840.10045.4.3.4",
        S::Ecdsa(D::Sha512),
        Parameters::Absent,
    ),
    (
        "2.16.840.1.101.3.4.3.10",
        S::Ecdsa(D::Sha3_256),
        Parameters::Absent,
    ),
    (
        "2.16.840.1.101.3.4.3.11",
        S::Ecdsa(D::Sha3_384),
        Parameters::Absent,
    ),
    (
        "2.16.840.1.101.3.4.3.12",
        S::Ecdsa(D::Sha3_512),
        Parameters::Absent,
    ),
    ("1.3.101.112", S::Ed25519, Parameters::Absent),
    // Recognised and excluded.
    (
        "1.2.840.113549.1.1.2",
        S::RsaPkcs1v15(D::Excluded(ExcludedDigest::Md2)),
        Parameters::Any,
    ),
    (
        "1.2.840.113549.1.1.4",
        S::RsaPkcs1v15(D::Excluded(ExcludedDigest::Md5)),
        Parameters::Any,
    ),
    (
        "1.2.840.113549.1.1.5",
        S::RsaPkcs1v15(D::Sha1),
        Parameters::Any,
    ),
    (
        "1.2.840.113549.1.1.14",
        S::RsaPkcs1v15(D::Excluded(ExcludedDigest::Sha224)),
        Parameters::Any,
    ),
    (
        "1.2.840.113549.1.1.15",
        S::RsaPkcs1v15(D::Excluded(ExcludedDigest::Sha512_224)),
        Parameters::Any,
    ),
    (
        "1.2.840.113549.1.1.16",
        S::RsaPkcs1v15(D::Excluded(ExcludedDigest::Sha512_256)),
        Parameters::Any,
    ),
    (
        "2.16.840.1.101.3.4.3.13",
        S::RsaPkcs1v15(D::Excluded(ExcludedDigest::Sha3_224)),
        Parameters::Any,
    ),
    ("1.2.840.10045.4.1", S::Ecdsa(D::Sha1), Parameters::Any),
    (
        "1.2.840.10045.4.3.1",
        S::Ecdsa(D::Excluded(ExcludedDigest::Sha224)),
        Parameters::Any,
    ),
    (
        "2.16.840.1.101.3.4.3.9",
        S::Ecdsa(D::Excluded(ExcludedDigest::Sha3_224)),
        Parameters::Any,
    ),
    (
        "1.2.840.10040.4.3",
        S::Excluded(ExcludedSignature::Dsa),
        Parameters::Any,
    ),
    (
        "2.16.840.1.101.3.4.3.1",
        S::Excluded(ExcludedSignature::Dsa),
        Parameters::Any,
    ),
    (
        "2.16.840.1.101.3.4.3.2",
        S::Excluded(ExcludedSignature::Dsa),
        Parameters::Any,
    ),
    (
        "2.16.840.1.101.3.4.3.3",
        S::Excluded(ExcludedSignature::Dsa),
        Parameters::Any,
    ),
    (
        "2.16.840.1.101.3.4.3.4",
        S::Excluded(ExcludedSignature::Dsa),
        Parameters::Any,
    ),
    (
        "2.16.840.1.101.3.4.3.5",
        S::Excluded(ExcludedSignature::Dsa),
        Parameters::Any,
    ),
    (
        "2.16.840.1.101.3.4.3.6",
        S::Excluded(ExcludedSignature::Dsa),
        Parameters::Any,
    ),
    (
        "2.16.840.1.101.3.4.3.7",
        S::Excluded(ExcludedSignature::Dsa),
        Parameters::Any,
    ),
    (
        "2.16.840.1.101.3.4.3.8",
        S::Excluded(ExcludedSignature::Dsa),
        Parameters::Any,
    ),
    (
        "1.3.101.113",
        S::Excluded(ExcludedSignature::Ed448),
        Parameters::Any,
    ),
    (
        "2.16.840.1.101.3.4.3.17",
        S::Excluded(ExcludedSignature::MlDsa),
        Parameters::Any,
    ),
    (
        "2.16.840.1.101.3.4.3.18",
        S::Excluded(ExcludedSignature::MlDsa),
        Parameters::Any,
    ),
    (
        "2.16.840.1.101.3.4.3.19",
        S::Excluded(ExcludedSignature::MlDsa),
        Parameters::Any,
    ),
    (
        "2.16.840.1.101.3.4.3.32",
        S::Excluded(ExcludedSignature::MlDsa),
        Parameters::Any,
    ),
    (
        "2.16.840.1.101.3.4.3.33",
        S::Excluded(ExcludedSignature::MlDsa),
        Parameters::Any,
    ),
    (
        "2.16.840.1.101.3.4.3.34",
        S::Excluded(ExcludedSignature::MlDsa),
        Parameters::Any,
    ),
    (
        "2.16.840.1.101.3.4.3.20",
        S::Excluded(ExcludedSignature::SlhDsa),
        Parameters::Any,
    ),
    (
        "2.16.840.1.101.3.4.3.21",
        S::Excluded(ExcludedSignature::SlhDsa),
        Parameters::Any,
    ),
    (
        "2.16.840.1.101.3.4.3.22",
        S::Excluded(ExcludedSignature::SlhDsa),
        Parameters::Any,
    ),
    (
        "2.16.840.1.101.3.4.3.23",
        S::Excluded(ExcludedSignature::SlhDsa),
        Parameters::Any,
    ),
    (
        "2.16.840.1.101.3.4.3.24",
        S::Excluded(ExcludedSignature::SlhDsa),
        Parameters::Any,
    ),
    (
        "2.16.840.1.101.3.4.3.25",
        S::Excluded(ExcludedSignature::SlhDsa),
        Parameters::Any,
    ),
    (
        "2.16.840.1.101.3.4.3.26",
        S::Excluded(ExcludedSignature::SlhDsa),
        Parameters::Any,
    ),
    (
        "2.16.840.1.101.3.4.3.27",
        S::Excluded(ExcludedSignature::SlhDsa),
        Parameters::Any,
    ),
    (
        "2.16.840.1.101.3.4.3.28",
        S::Excluded(ExcludedSignature::SlhDsa),
        Parameters::Any,
    ),
    (
        "2.16.840.1.101.3.4.3.29",
        S::Excluded(ExcludedSignature::SlhDsa),
        Parameters::Any,
    ),
    (
        "2.16.840.1.101.3.4.3.30",
        S::Excluded(ExcludedSignature::SlhDsa),
        Parameters::Any,
    ),
    (
        "2.16.840.1.101.3.4.3.31",
        S::Excluded(ExcludedSignature::SlhDsa),
        Parameters::Any,
    ),
    (
        "2.16.840.1.101.3.4.3.35",
        S::Excluded(ExcludedSignature::SlhDsa),
        Parameters::Any,
    ),
    (
        "2.16.840.1.101.3.4.3.36",
        S::Excluded(ExcludedSignature::SlhDsa),
        Parameters::Any,
    ),
    (
        "2.16.840.1.101.3.4.3.37",
        S::Excluded(ExcludedSignature::SlhDsa),
        Parameters::Any,
    ),
    (
        "2.16.840.1.101.3.4.3.38",
        S::Excluded(ExcludedSignature::SlhDsa),
        Parameters::Any,
    ),
    (
        "2.16.840.1.101.3.4.3.39",
        S::Excluded(ExcludedSignature::SlhDsa),
        Parameters::Any,
    ),
    (
        "2.16.840.1.101.3.4.3.40",
        S::Excluded(ExcludedSignature::SlhDsa),
        Parameters::Any,
    ),
    (
        "2.16.840.1.101.3.4.3.41",
        S::Excluded(ExcludedSignature::SlhDsa),
        Parameters::Any,
    ),
    (
        "2.16.840.1.101.3.4.3.42",
        S::Excluded(ExcludedSignature::SlhDsa),
        Parameters::Any,
    ),
    (
        "2.16.840.1.101.3.4.3.43",
        S::Excluded(ExcludedSignature::SlhDsa),
        Parameters::Any,
    ),
    (
        "2.16.840.1.101.3.4.3.44",
        S::Excluded(ExcludedSignature::SlhDsa),
        Parameters::Any,
    ),
    (
        "2.16.840.1.101.3.4.3.45",
        S::Excluded(ExcludedSignature::SlhDsa),
        Parameters::Any,
    ),
    (
        "2.16.840.1.101.3.4.3.46",
        S::Excluded(ExcludedSignature::SlhDsa),
        Parameters::Any,
    ),
    (
        "1.3.36.3.3.1.2",
        S::RsaPkcs1v15(D::Excluded(ExcludedDigest::Ripemd160)),
        Parameters::Any,
    ),
    (
        "1.3.6.1.5.5.7.6.30",
        S::RsaPss(D::Excluded(ExcludedDigest::Shake128)),
        Parameters::Any,
    ),
    (
        "1.3.6.1.5.5.7.6.31",
        S::RsaPss(D::Excluded(ExcludedDigest::Shake256)),
        Parameters::Any,
    ),
    (
        "1.3.6.1.5.5.7.6.32",
        S::Ecdsa(D::Excluded(ExcludedDigest::Shake128)),
        Parameters::Any,
    ),
    (
        "1.3.6.1.5.5.7.6.33",
        S::Ecdsa(D::Excluded(ExcludedDigest::Shake256)),
        Parameters::Any,
    ),
];

/// Every digest algorithm that the tables name, on its own or inside a
/// signature algorithm, once each, so that a test can go through them
/// all and cover a digest added later without being changed.
#[cfg(test)]
pub(crate) fn recognised_digests() -> Vec<DigestAlgorithm> {
    let inside = SIGNATURES
        .iter()
        .filter_map(|(_, algorithm, _)| match algorithm {
            S::RsaPkcs1v15(digest) | S::RsaPss(digest) | S::Ecdsa(digest) => Some(*digest),
            S::Ed25519 | S::Excluded(_) => None,
        });
    let mut all: Vec<DigestAlgorithm> = Vec::new();
    for digest in DIGESTS.iter().map(|(_, digest)| *digest).chain(inside) {
        if !all.contains(&digest) {
            all.push(digest);
        }
    }
    all
}

/// An `AlgorithmIdentifier` read from DER, borrowing its input.
pub(crate) struct Identifier<'a> {
    /// The object identifier of the algorithm.
    pub(crate) algorithm: ObjectIdentifier,
    /// The parameters, a whole DER value, if present.
    pub(crate) parameters: Option<AnyRef<'a>>,
}

/// Decodes the `AlgorithmIdentifier` of a digest algorithm.
pub(super) fn decode_digest(der: &[u8], limits: &Limits) -> Result<DigestAlgorithm, Error> {
    walk(der, limits)?;
    let identifier = read_identifier(der)?;
    let (algorithm, form) = find_digest(&identifier.algorithm)?;
    check_parameters(identifier.parameters, form)?;
    Ok(algorithm)
}

/// Decodes the `AlgorithmIdentifier` of a signature algorithm.
pub(super) fn decode_signature(der: &[u8], limits: &Limits) -> Result<SignatureAlgorithm, Error> {
    walk(der, limits)?;
    let identifier = read_identifier(der)?;
    let (algorithm, form) = SIGNATURES
        .iter()
        .find(|(text, _, _)| is(&identifier.algorithm, text))
        .map(|&(_, algorithm, form)| (algorithm, form))
        .ok_or_else(|| not_supported(UNKNOWN_SIGNATURE))?;
    if form == Parameters::Pss {
        return decode_pss(identifier.parameters);
    }
    check_parameters(identifier.parameters, form)?;
    Ok(algorithm)
}

/// Decodes the signature `AlgorithmIdentifier` of a certificate, as
/// [`decode_signature`] does, and also, with `true`, ECDSA with SHA-2 and
/// NULL parameters, and RSASSA-PSS with parameters outside the closed list
/// as [`ExcludedSignature::RsaPssParameters`]. See
/// [`SignatureAlgorithm::from_certificate_der`].
pub(super) fn decode_certificate_signature(
    der: &[u8],
    limits: &Limits,
) -> Result<(SignatureAlgorithm, bool), Error> {
    walk(der, limits)?;
    let identifier = read_identifier(der)?;
    let (algorithm, form) = SIGNATURES
        .iter()
        .find(|(text, _, _)| is(&identifier.algorithm, text))
        .map(|&(_, algorithm, form)| (algorithm, form))
        .ok_or_else(|| not_supported(UNKNOWN_SIGNATURE))?;
    match (algorithm, form, identifier.parameters) {
        (S::RsaPss(_), Parameters::Pss, parameters) => match decode_pss(parameters) {
            Err(error) if error.message() == OUTSIDE_LIST => {
                Ok((S::Excluded(ExcludedSignature::RsaPssParameters), false))
            }
            result => result.map(|algorithm| (algorithm, false)),
        },
        // RFC 5758, section 3.2: "the encoding MUST omit the parameters
        // field". NULL is the one other form that certificates in use carry.
        (S::Ecdsa(D::Sha256 | D::Sha384 | D::Sha512), Parameters::Absent, Some(value))
            if is_null(value) =>
        {
            Ok((algorithm, true))
        }
        (_, _, parameters) => {
            check_parameters(parameters, form)?;
            Ok((algorithm, false))
        }
    }
}

/// Encodes the `AlgorithmIdentifier` of a digest algorithm, with absent
/// parameters.
pub(super) fn encode_digest(algorithm: DigestAlgorithm) -> Result<Vec<u8>, Error> {
    if matches!(algorithm, D::Excluded(_)) {
        return Err(not_supported(EXCLUDED_DIGEST));
    }
    encode_identifier(digest_text(algorithm)?, None)
}

/// Encodes the `AlgorithmIdentifier` of a supported signature algorithm.
pub(super) fn encode_signature(algorithm: SignatureAlgorithm) -> Result<Vec<u8>, Error> {
    if !algorithm.is_supported() {
        return Err(not_supported(EXCLUDED_SIGNATURE));
    }
    if let S::RsaPss(digest) = algorithm {
        return encode_pss(digest);
    }
    let &(text, _, form) = SIGNATURES
        .iter()
        .find(|(_, candidate, _)| *candidate == algorithm)
        .ok_or_else(|| not_supported(EXCLUDED_SIGNATURE))?;
    let null = matches!(form, Parameters::NullOrAbsent | Parameters::Null);
    encode_identifier(text, null.then_some(&NULL[..]))
}

/// Runs the length walk over the whole input, at the DER depth of the
/// limits of the caller.
fn walk(der: &[u8], limits: &Limits) -> Result<(), Error> {
    // The walk locates its errors in `der`, but the caller locates the
    // value in its own input (Error::at), so the location is dropped.
    der_walk::check(der, limits).map_err(|error| Error::new(error.kind(), error.message()))
}

/// Reads an `AlgorithmIdentifier` that the walk accepted: a SEQUENCE of
/// an object identifier and at most one value of parameters, with nothing
/// after it.
fn read_identifier(der: &[u8]) -> Result<Identifier<'_>, Error> {
    let sequence = AnyRef::try_from(der).map_err(|_| malformed(NOT_DER))?;
    read_identifier_value(sequence)
}

/// Reads an `AlgorithmIdentifier` from its decoded value.
pub(crate) fn read_identifier_value(sequence: AnyRef<'_>) -> Result<Identifier<'_>, Error> {
    if sequence.tag() != Tag::Sequence {
        return Err(malformed(NOT_IDENTIFIER));
    }
    let mut reader = SliceReader::new(sequence.value()).map_err(|_| malformed(NOT_DER))?;
    let oid: AnyRef<'_> = reader.decode().map_err(|_| malformed(NOT_IDENTIFIER))?;
    if oid.tag() != Tag::ObjectIdentifier {
        return Err(malformed(NOT_IDENTIFIER));
    }
    let algorithm = ObjectIdentifier::from_contents(oid.value())?;
    let parameters = if reader.is_finished() {
        None
    } else {
        Some(
            reader
                .decode::<AnyRef<'_>>()
                .map_err(|_| malformed(NOT_IDENTIFIER))?,
        )
    };
    reader.finish().map_err(|_| malformed(NOT_IDENTIFIER))?;
    Ok(Identifier {
        algorithm,
        parameters,
    })
}

/// Whether `oid` is the known identifier of `text`.
pub(crate) fn is(oid: &ObjectIdentifier, text: &str) -> bool {
    ObjectIdentifier::known(text).as_ref() == Some(oid)
}

/// The digest algorithm of an object identifier, with the form of its
/// parameters.
fn find_digest(oid: &ObjectIdentifier) -> Result<(DigestAlgorithm, Parameters), Error> {
    let &(_, algorithm) = DIGESTS
        .iter()
        .find(|(text, _)| is(oid, text))
        .ok_or_else(|| not_supported(UNKNOWN_DIGEST))?;
    let form = match algorithm {
        D::Sha1 | D::Sha256 | D::Sha384 | D::Sha512 => Parameters::AbsentOrNull,
        D::Sha3_256 | D::Sha3_384 | D::Sha3_512 => Parameters::Absent,
        D::Excluded(_) => Parameters::Any,
    };
    Ok((algorithm, form))
}

/// The dotted text of the object identifier of a digest algorithm.
fn digest_text(algorithm: DigestAlgorithm) -> Result<&'static str, Error> {
    DIGESTS
        .iter()
        .find(|(_, candidate)| *candidate == algorithm)
        .map(|(text, _)| *text)
        .ok_or_else(|| not_supported(EXCLUDED_DIGEST))
}

/// Checks the parameters against the form that the algorithm takes, other
/// than RSASSA-PSS.
fn check_parameters(parameters: Option<AnyRef<'_>>, form: Parameters) -> Result<(), Error> {
    match (form, parameters) {
        (Parameters::Any, _) => Ok(()),
        (Parameters::Null, None) => Err(malformed(MUST_BE_NULL)),
        (_, None) => Ok(()),
        (Parameters::AbsentOrNull | Parameters::NullOrAbsent, Some(value)) if is_null(value) => {
            Ok(())
        }
        (Parameters::AbsentOrNull | Parameters::NullOrAbsent, Some(_)) => {
            Err(malformed(ABSENT_OR_NULL))
        }
        (Parameters::Null, Some(value)) if is_null(value) => Ok(()),
        (Parameters::Null, _) => Err(malformed(MUST_BE_NULL)),
        (Parameters::Absent | Parameters::Pss, Some(_)) => Err(malformed(MUST_BE_ABSENT)),
    }
}

/// Whether a value is NULL, with no contents octets (ITU-T X.690 (02/2021),
/// clause 8.8).
pub(crate) fn is_null(value: AnyRef<'_>) -> bool {
    value.tag() == Tag::Null && value.value().is_empty()
}

/// The fields of `RSASSA-PSS-params` (RFC 4055, section 3.1; RFC 8017,
/// Appendix A.2.3), with their defaults applied.
struct PssParameters {
    hash: DigestAlgorithm,
    mask: DigestAlgorithm,
    /// The salt length, or `None` if it does not fit in 32 bits.
    salt: Option<u32>,
}

/// Decodes `RSASSA-PSS-params` and maps them to the closed list.
///
/// The parameters must be present with a signature value (RFC 4055,
/// section 3.1). The fields are read in their order, each under its
/// explicit tag, as the modules of RFC 4055 and RFC 8017 define them with
/// explicit tags. A field with its default value written out is accepted,
/// as RFC 4055, section 3.1, requires of a verifier.
fn decode_pss(parameters: Option<AnyRef<'_>>) -> Result<SignatureAlgorithm, Error> {
    let params = read_pss(parameters)?;
    // SHA-1 or an excluded digest makes an excluded value, whatever the
    // other fields.
    if !params.hash.is_supported() {
        return Ok(S::RsaPss(params.hash));
    }
    let salt = params
        .hash
        .output_len()
        .ok()
        .and_then(|len| u32::try_from(len).ok());
    if params.mask == params.hash && params.salt == salt {
        Ok(S::RsaPss(params.hash))
    } else {
        Err(not_supported(OUTSIDE_LIST))
    }
}

/// Reads the fields of `RSASSA-PSS-params`.
fn read_pss(parameters: Option<AnyRef<'_>>) -> Result<PssParameters, Error> {
    let sequence = parameters.ok_or_else(|| malformed(PSS_PARAMETERS))?;
    if sequence.tag() != Tag::Sequence {
        return Err(malformed(PSS_PARAMETERS));
    }
    let mut reader = SliceReader::new(sequence.value()).map_err(|_| malformed(NOT_DER))?;
    // Each field is optional, under its explicit tag [0] to [3], in this
    // order. Anything left after the four is out of order, repeated or
    // unknown.
    let mut fields: [Option<AnyRef<'_>>; 4] = [None; 4];
    for (number, slot) in (0..).zip(fields.iter_mut()) {
        let tag = Tag::ContextSpecific {
            constructed: true,
            number: TagNumber(number),
        };
        if !reader.is_finished() && Tag::peek(&reader).ok() == Some(tag) {
            let field: AnyRef<'_> = reader.decode().map_err(|_| malformed(PSS_PARAMETERS))?;
            *slot = Some(explicit_inner(field)?);
        }
    }
    reader.finish().map_err(|_| malformed(PSS_PARAMETERS))?;
    let [hash, mask, salt, trailer] = fields;
    let hash = match hash {
        Some(value) => read_digest(value)?,
        None => D::Sha1,
    };
    let mask = match mask {
        Some(value) => read_mgf1(value)?,
        None => D::Sha1,
    };
    let salt = match salt {
        Some(value) => read_small_integer(value)?,
        None => Some(20),
    };
    // RFC 4055, section 3.1: "The value MUST be 1"; RFC 8017, Appendix
    // A.2.3, defines only trailerFieldBC(1).
    if let Some(value) = trailer
        && read_small_integer(value)? != Some(1)
    {
        return Err(malformed(TRAILER));
    }
    Ok(PssParameters { hash, mask, salt })
}

/// The one value inside an explicit tag.
fn explicit_inner(field: AnyRef<'_>) -> Result<AnyRef<'_>, Error> {
    let mut reader = SliceReader::new(field.value()).map_err(|_| malformed(NOT_DER))?;
    let inner: AnyRef<'_> = reader.decode().map_err(|_| malformed(PSS_PARAMETERS))?;
    reader.finish().map_err(|_| malformed(PSS_PARAMETERS))?;
    Ok(inner)
}

/// Reads a digest `AlgorithmIdentifier` inside RSASSA-PSS parameters.
///
/// No IETF text defines SHA-3 here: RFC 4055, section 2.1, and RFC 8017,
/// Appendix A.2.1, list SHA-1 and SHA-2 only. SHA-3 takes their rule,
/// absent or NULL, as Bouncy Castle, which DSS uses, writes it, rather
/// than the "absent, not NULL" of a SHA-3 identifier on its own (RFC 9688,
/// section 2).
fn read_digest(value: AnyRef<'_>) -> Result<DigestAlgorithm, Error> {
    let identifier = read_identifier_value(value)?;
    let (algorithm, form) = find_digest(&identifier.algorithm)?;
    let form = match form {
        Parameters::Absent => Parameters::AbsentOrNull,
        other => other,
    };
    check_parameters(identifier.parameters, form)?;
    Ok(algorithm)
}

/// Reads the mask generation function, which must be MGF1 with a digest
/// `AlgorithmIdentifier` as its parameters (RFC 4055, section 2.2).
fn read_mgf1(value: AnyRef<'_>) -> Result<DigestAlgorithm, Error> {
    let identifier = read_identifier_value(value)?;
    if !is(&identifier.algorithm, MGF1) {
        return Err(not_supported(UNKNOWN_MGF));
    }
    let parameters = identifier
        .parameters
        .ok_or_else(|| malformed(MGF1_PARAMETERS))?;
    read_digest(parameters)
}

/// Reads a non-negative INTEGER in the fewest octets (ITU-T X.690
/// (02/2021), clause 8.3.2), or `None` if it does not fit in 32 bits.
fn read_small_integer(value: AnyRef<'_>) -> Result<Option<u32>, Error> {
    if value.tag() != Tag::Integer {
        return Err(malformed(PSS_PARAMETERS));
    }
    let integer: UintRef<'_> = value.decode_as().map_err(|_| malformed(PSS_PARAMETERS))?;
    let mut number: u32 = 0;
    for &octet in integer.as_bytes() {
        let Some(shifted) = number.checked_mul(0x100) else {
            return Ok(None);
        };
        // The low octet of `shifted` is zero, so this adds without carry.
        number = shifted + u32::from(octet);
    }
    Ok(Some(number))
}

/// Encodes the `AlgorithmIdentifier` of RSASSA-PSS with `digest`: the
/// digest, MGF1 over it, and a salt as long as its output. The trailer
/// field 1 is the default and is left out (ITU-T X.690 (02/2021),
/// clause 11.5).
fn encode_pss(digest: DigestAlgorithm) -> Result<Vec<u8>, Error> {
    // RFC 4055, section 2.1, and RFC 8017, Appendix A.2.1, write the SHA-2
    // identifiers with NULL parameters here, and SHA-3 is written in the
    // same form, as Bouncy Castle, which DSS uses, writes it (see
    // read_digest).
    let hash = encode_identifier(digest_text(digest)?, Some(&NULL))?;
    let mgf = encode_identifier(MGF1, Some(&hash))?;
    // The INTEGER of the salt length, 32, 48 or 64, in one contents octet
    // whose bit 8 is zero (ITU-T X.690 (02/2021), clause 8.3).
    let salt = u8::try_from(digest.output_len()?).map_err(|_| not_supported(SALT_TOO_LONG))?;
    let mut fields = tlv(0xa0, &hash);
    fields.extend(tlv(0xa1, &mgf));
    fields.extend(tlv(0xa2, &tlv(0x02, &[salt])));
    encode_identifier(PSS, Some(&tlv(SEQUENCE_TAG, &fields)))
}

/// Encodes an `AlgorithmIdentifier` from the dotted text of its object
/// identifier and its parameters, if any.
fn encode_identifier(text: &str, parameters: Option<&[u8]>) -> Result<Vec<u8>, Error> {
    let oid = ObjectIdentifier::known(text).ok_or_else(|| not_supported(NOT_KNOWN))?;
    let mut contents = tlv(OID_TAG, oid.as_contents());
    if let Some(parameters) = parameters {
        contents.extend_from_slice(parameters);
    }
    Ok(tlv(SEQUENCE_TAG, &contents))
}

/// A value with its length in the short form (ITU-T X.690 (02/2021),
/// clause 8.1.3.4), the fewest octets for fewer than 128 contents octets.
/// Every value written here is that short: the longest, the identifier of
/// RSASSA-PSS with SHA-512, has 65 contents octets, and the tests decode
/// every encoding again.
fn tlv(tag: u8, contents: &[u8]) -> Vec<u8> {
    let mut value = Vec::with_capacity(contents.len() + 2);
    value.push(tag);
    value.push(contents.len() as u8);
    value.extend_from_slice(contents);
    value
}

fn malformed(message: &'static str) -> Error {
    Error::new(ErrorKind::Malformed, message)
}

fn not_supported(message: &'static str) -> Error {
    Error::new(ErrorKind::NotSupported, message)
}
