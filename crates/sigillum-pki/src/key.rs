//! Public keys and the verification of signature values (ADR-0010;
//! ADR-0026, decision 5; threat K9 of the threat model).
//!
//! [`PublicKey::from_der`] decodes a DER `SubjectPublicKeyInfo` (RFC 5280,
//! section 4.1.2.7). [`SignatureAlgorithm::verify`] decodes one and
//! verifies a signature value with it, through the internal provider of
//! ADR-0010. They are the one way in which every format crate checks a
//! signature value: the output of the key holder in `assemble`
//! (ADR-0017, rule 1), and later the signatures of certificates, CRLs,
//! OCSP responses and timestamp tokens.
//!
//! # Keys
//!
//! | Key | Algorithm identifier | Parameters | Public key | Source |
//! | --- | --- | --- | --- | --- |
//! | RSA | `rsaEncryption`, 1.2.840.113549.1.1.1 | NULL | The DER of `RSAPublicKey`, a modulus of at most [`PublicKey::MAXIMUM_RSA_MODULUS_BITS`] bits | RFC 3279, section 2.3.1; RFC 8017, Appendix A.1.1 |
//! | Elliptic curve | `id-ecPublicKey`, 1.2.840.10045.2.1 | `namedCurve`: `secp256r1`, `secp384r1` or `secp521r1` | The point, uncompressed or compressed | RFC 5480, sections 2.1.1, 2.1.1.1 and 2.2 |
//! | Ed25519 | `id-Ed25519`, 1.3.101.112 | Absent | The 32 octets of the point | RFC 8410, sections 3 and 4; RFC 8032, section 5.1.3 |
//!
//! The public key, the `subjectPublicKey` BIT STRING, holds a whole
//! number of octets. Any other form of a key of this table is
//! [`ErrorKind::Malformed`], and so is a point that is not on its curve,
//! or the encoding of an Ed25519 point that RFC 8032, section 5.1.3, does
//! not decode, such as a y-coordinate of p or more. Other keys are
//! [`ErrorKind::NotSupported`]: other algorithms, such as DSA, Ed448 or
//! a key restricted to RSASSA-PSS by `id-RSASSA-PSS`, other curves, the
//! `implicitCurve` and `specifiedCurve` forms that RFC 5480,
//! section 2.1.1, forbids in PKIX, and an RSA modulus of more than
//! [`PublicKey::MAXIMUM_RSA_MODULUS_BITS`] bits or a public exponent of
//! more than 2^33 - 1.
//!
//! # Verification
//!
//! | Algorithm | Key | Signature value | Source |
//! | --- | --- | --- | --- |
//! | RSA PKCS#1 v1.5 | RSA | k octets, k the length of the modulus in octets | RFC 8017, section 8.2.2 |
//! | RSASSA-PSS | RSA | k octets, with MGF1 over the digest and a salt as long as its output | RFC 8017, section 8.1.2 |
//! | ECDSA | Elliptic curve | The DER of `Ecdsa-Sig-Value`, as X.509 and CMS carry it | FIPS 186-5, section 6.4.2; RFC 3279, section 2.2.3 |
//! | Ed25519 | Ed25519 | 64 octets, R and S | RFC 8032, section 5.1.7 |
//!
//! ECDSA takes any of the six digests on any of the three curves, as FIPS
//! 186-5, section 6.4, allows. A digest longer than the order of the curve
//! is cut to its leftmost bits (FIPS 186-5, section 6.4.2, step 3).
//!
//! Ed25519 is verified strictly. S must be below L, and R and the public
//! key must be canonical encodings (RFC 8032, sections 5.1.3 and 5.1.7).
//! The group equation is checked without the cofactor, which RFC 8032,
//! section 5.1.7, allows, and a signature whose R is a point of small
//! order is refused. Such signatures are [`ErrorKind::SignatureMismatch`].
//! A public key of small order is [`ErrorKind::NotSupported`], detected
//! before verification: RFC 8032 allows such keys, but a signature under
//! one can verify for many or all messages (ADR-0019; threat K9).
//!
//! RSASSA-PSS is not supported with a modulus of 8n + 1 bits, such as
//! 2049: its encoded message is one octet shorter than the modulus (RFC
//! 8017, section 8.1.2, step 2c), and the octet left over must be zero.
//! An earlier release of the RSA implementation of the provider did not
//! check it, so these keys stay refused whatever the release. PKCS#1 v1.5
//! is not affected. Keys in use have a multiple of 8 bits.
//!
//! An ECDSA value longer than any `Ecdsa-Sig-Value` of its curve, 72, 104
//! and 141 octets on P-256, P-384 and P-521, is [`ErrorKind::Malformed`]
//! before it is read.
//!
//! An RSA key with a modulus of fewer than
//! [`PublicKey::MINIMUM_RSA_MODULUS_BITS`] bits is
//! [`ErrorKind::NotSupported`]. Every caller of this function in phase 1
//! checks the output of a key holder, or the evidence embedded in a new
//! signature, and creation accepts no shorter RSA key
//! (`docs/project/scope.md`). The cryptographic policy of verification is
//! set in phase 2.
//!
//! # Decoding
//!
//! Decoding is an entry point for untrusted input. It takes the
//! [`Limits`] and refuses a `SubjectPublicKeyInfo` longer than the size
//! limit of [`InputKind::SubjectPublicKeyInfo`] with
//! [`ErrorKind::LimitExceeded`] before it reads it (ADR-0024, rule 1). It
//! then runs the length walk at the DER depth of the limits, over the
//! whole value and over the `RSAPublicKey` that the BIT STRING of an RSA
//! key holds (ADR-0024, rule 2), and makes every object identifier with
//! [`ObjectIdentifier::from_contents`](crate::ObjectIdentifier::from_contents)
//! (ADR-0024, rule 4).

use der::asn1::AnyRef;
use der::{Reader as _, SliceReader, Tag, Tagged as _};

use crate::algorithm::identifier::{self, is, is_null};
use crate::algorithm::{EllipticCurve, SignatureAlgorithm};
use crate::der_walk;
use crate::error::{Error, ErrorKind};
use crate::limits::{InputKind, Limits};
use crate::oid::ObjectIdentifier;
use crate::provider::{self, ProviderKey};

const NOT_DER: &str = "a public key does not decode as DER";
const NOT_SPKI: &str = "a public key is not a SEQUENCE of an algorithm identifier and a BIT STRING";
const UNUSED_BITS: &str = "the BIT STRING of a public key has unused bits";
const UNKNOWN_KEY: &str = "the public key algorithm is not supported";
const RSA_PARAMETERS: &str = "the parameters of rsaEncryption must be NULL";
const NOT_RSA_KEY: &str = "an RSA public key is not a SEQUENCE of two INTEGERs";
const NOT_POSITIVE: &str = "an integer of an RSA public key is not positive";
const NOT_MINIMAL: &str = "an INTEGER is not in the fewest octets";
const EC_PARAMETERS: &str = "the parameters of id-ecPublicKey are absent";
const OTHER_CURVE: &str = "the elliptic curve is not supported";
const CURVE_FORM: &str = "only named curves are supported";
const ED25519_PARAMETERS: &str = "the parameters of id-Ed25519 must be absent";
const WRONG_KEY_TYPE: &str = "the public key does not match the signature algorithm";
const SHORT_RSA_KEY: &str = "the RSA modulus is shorter than 2048 bits";
const PSS_MODULUS: &str = "RSASSA-PSS is not supported with a modulus of 8n + 1 bits";
const LONG_ECDSA_VALUE: &str = "an ECDSA value is longer than any Ecdsa-Sig-Value of its curve";
const SMALL_ORDER: &str = "the Ed25519 public key is of small order";
const NOT_ECDSA_VALUE: &str = "an ECDSA value is not the DER of an Ecdsa-Sig-Value";
const MISMATCH: &str = "the signature value does not verify";

/// `rsaEncryption` (RFC 3279, section 2.3.1).
const RSA_ENCRYPTION: &str = "1.2.840.113549.1.1.1";
/// `id-ecPublicKey` (RFC 5480, section 2.1.1).
const EC_PUBLIC_KEY: &str = "1.2.840.10045.2.1";
/// `id-Ed25519` (RFC 8410, section 3).
const ED25519: &str = "1.3.101.112";
/// The named curves of RFC 5480, section 2.1.1.1, that sigillum supports.
const CURVES: [(&str, EllipticCurve); 3] = [
    ("1.2.840.10045.3.1.7", EllipticCurve::P256),
    ("1.3.132.0.34", EllipticCurve::P384),
    ("1.3.132.0.35", EllipticCurve::P521),
];

/// A public key, decoded from a DER `SubjectPublicKeyInfo`, with which a
/// signature value can be verified.
///
/// A key is made by [`from_der`](Self::from_der). Its `Debug` form shows
/// its [type](PublicKeyType) only.
#[derive(Clone)]
pub struct PublicKey {
    key: ProviderKey,
}

/// Names the type of a [`PublicKey`].
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PublicKeyType {
    /// An RSA key (RFC 8017, section 3.1).
    Rsa {
        /// The length of the modulus in bits, from its most significant
        /// bit set.
        modulus_bits: u32,
    },
    /// An elliptic-curve key for ECDSA (RFC 5480), on its curve.
    Ec(EllipticCurve),
    /// An Ed25519 key (RFC 8410; RFC 8032, section 5.1.5).
    Ed25519,
}

impl PublicKey {
    /// The shortest RSA modulus with which a signature value is verified,
    /// in bits: 2048, the shortest key that `docs/project/scope.md`
    /// accepts for creation. ETSI TS 119 312 V2.1.1, Table 6, lists keys
    /// of at least 1 900 and fewer than 3 000 bits as legacy until
    /// 2026-12-31; sigillum does not accept those below 2048 bits.
    pub const MINIMUM_RSA_MODULUS_BITS: u32 = 2048;

    /// The longest RSA modulus that sigillum decodes, in bits: 8192, the
    /// largest that the RSA implementation of the provider accepts. It
    /// bounds the work of one verification.
    pub const MAXIMUM_RSA_MODULUS_BITS: u32 = 8192;

    /// Decodes a DER `SubjectPublicKeyInfo` (RFC 5280, section 4.1.2.7),
    /// such as the `subjectPublicKeyInfo` of a certificate.
    ///
    /// `der` holds the whole `SubjectPublicKeyInfo`, identifier and length
    /// octets included, and nothing after it. Its length is checked first
    /// against the size limit of [`InputKind::SubjectPublicKeyInfo`] in
    /// `limits` (ADR-0024, rule 1). The module documentation gives the
    /// keys accepted. A key of small order is decoded: it is refused when
    /// a signature value is verified with it.
    ///
    /// # Errors
    ///
    /// - [`ErrorKind::Malformed`] for bytes that the length walk refuses
    ///   as malformed, a value that is not a `SubjectPublicKeyInfo`, bytes
    ///   after it, and a key of the module documentation in another form,
    ///   including an invalid point.
    /// - [`ErrorKind::NotSupported`] for any other key, and for an object
    ///   identifier that
    ///   [`ObjectIdentifier::from_contents`](crate::ObjectIdentifier::from_contents)
    ///   refuses as not supported.
    /// - [`ErrorKind::LimitExceeded`] for more octets than the size limit
    ///   of [`InputKind::SubjectPublicKeyInfo`] in `limits`, 16 KiB by
    ///   default, refused before any decoding, and for values nested
    ///   deeper than the DER depth of the limits.
    ///
    /// The error has no location. The caller adds the offset of the value
    /// with [`Error::at`].
    pub fn from_der(der: &[u8], limits: &Limits) -> Result<Self, Error> {
        limits.check_input_size(InputKind::SubjectPublicKeyInfo, der.len())?;
        walk(der, limits)?;
        let value = AnyRef::try_from(der).map_err(|_| malformed(NOT_DER))?;
        if value.tag() != Tag::Sequence {
            return Err(malformed(NOT_SPKI));
        }
        let mut reader = SliceReader::new(value.value()).map_err(|_| malformed(NOT_DER))?;
        let algorithm: AnyRef<'_> = reader.decode().map_err(|_| malformed(NOT_SPKI))?;
        let bits: AnyRef<'_> = reader.decode().map_err(|_| malformed(NOT_SPKI))?;
        reader.finish().map_err(|_| malformed(NOT_SPKI))?;
        if bits.tag() != Tag::BitString {
            return Err(malformed(NOT_SPKI));
        }
        let identifier = identifier::read_identifier_value(algorithm)?;
        // Every key of the table is a whole number of octets: the first
        // contents octet of the BIT STRING gives the unused bits (ITU-T
        // X.690 (02/2021), clause 8.6.2.2).
        let key = match bits.value() {
            [0, key @ ..] => key,
            _ => return Err(malformed(UNUSED_BITS)),
        };
        let oid = &identifier.algorithm;
        let key = if is(oid, RSA_ENCRYPTION) {
            match identifier.parameters {
                Some(parameters) if is_null(parameters) => decode_rsa(key, limits)?,
                _ => return Err(malformed(RSA_PARAMETERS)),
            }
        } else if is(oid, EC_PUBLIC_KEY) {
            let curve = read_curve(identifier.parameters)?;
            provider::ec_key(curve, key)?
        } else if is(oid, ED25519) {
            if identifier.parameters.is_some() {
                return Err(malformed(ED25519_PARAMETERS));
            }
            provider::ed25519_key(key)?
        } else {
            return Err(not_supported(UNKNOWN_KEY));
        };
        Ok(Self { key })
    }

    /// Returns the type of the key.
    #[must_use]
    pub fn key_type(&self) -> PublicKeyType {
        self.key.key_type()
    }

    /// Whether the key is an Ed25519 key of small order, which no
    /// operation supports (ADR-0019).
    pub(crate) fn is_small_order(&self) -> bool {
        self.key.is_small_order()
    }
}

/// Writes the type of the key only, never the key.
impl std::fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PublicKey")
            .field("key_type", &self.key_type())
            .finish_non_exhaustive()
    }
}

/// The type of a key that a `SubjectPublicKeyInfo` names by the object
/// identifier of its algorithm, decoded by sigillum or not.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum KeyFamily {
    /// `rsaEncryption`, for any RSA algorithm (RFC 3279, section 2.3.1;
    /// RFC 4055, section 1.2).
    Rsa,
    /// `id-RSASSA-PSS`, 1.2.840.113549.1.1.10, for RSASSA-PSS only (RFC
    /// 4055, sections 1.2 and 3.1).
    RsaPss,
    /// `id-ecPublicKey`, on any curve (RFC 5480, section 2.1.1).
    Ec,
    /// `id-Ed25519`, 1.3.101.112 (RFC 8410, section 3).
    Ed25519,
    /// `id-Ed448`, 1.3.101.113 (RFC 8410, section 3).
    Ed448,
    /// Keys restricted to key agreement or key transport, which serve no
    /// signature: `id-X25519` and `id-X448`, 1.3.101.110 and 1.3.101.111
    /// (RFC 8410, section 3), `id-ecDH` and `id-ecMQV`, 1.3.132.1.12 and
    /// 1.3.132.1.13 (RFC 5480, section 2.1.2), and `id-RSAES-OAEP`,
    /// 1.2.840.113549.1.1.7 (RFC 4055, sections 1.2 and 4).
    NoSignature,
    /// `id-dsa`, 1.2.840.10040.4.1 (RFC 3279, section 2.3.2).
    Dsa,
}

/// The key identifiers of the families, as dotted text.
const KEY_FAMILIES: [(&str, KeyFamily); 11] = [
    (RSA_ENCRYPTION, KeyFamily::Rsa),
    ("1.2.840.113549.1.1.10", KeyFamily::RsaPss),
    (EC_PUBLIC_KEY, KeyFamily::Ec),
    (ED25519, KeyFamily::Ed25519),
    ("1.3.101.113", KeyFamily::Ed448),
    ("1.3.101.110", KeyFamily::NoSignature),
    ("1.3.101.111", KeyFamily::NoSignature),
    ("1.3.132.1.12", KeyFamily::NoSignature),
    ("1.3.132.1.13", KeyFamily::NoSignature),
    ("1.2.840.113549.1.1.7", KeyFamily::NoSignature),
    ("1.2.840.10040.4.1", KeyFamily::Dsa),
];

/// Whether the key that the DER `SubjectPublicKeyInfo` `spki` names by
/// the object identifier of its algorithm can serve `algorithm`, read
/// without decoding the key or its parameters.
///
/// It is `Some(false)` when the key provably cannot: a key of one of the
/// families of [`KeyFamily`] and an algorithm of another family, such as
/// an elliptic-curve key on any curve with Ed25519, or an
/// `id-RSASSA-PSS` key with RSA PKCS#1 v1.5. It is `Some(true)` when the
/// families match, and `None` when nothing is known: a key of another
/// identifier, such as an ML-DSA or SLH-DSA key, or bytes that do not
/// decode as far as the key identifier. Excluded algorithms of a family named here,
/// such as RSA PKCS#1 v1.5 with SHA-1, RSASSA-PSS outside the closed
/// list, Ed448 and DSA, take the keys of their family. ML-DSA and
/// SLH-DSA, whose keys belong to none of these families, take none of
/// them.
///
/// Path building uses it so that a key of the wrong type is never kept as
/// an issuer when the decoding of the key itself is not supported, such
/// as an elliptic-curve key on another curve.
pub(crate) fn key_can_serve(spki: &[u8], algorithm: SignatureAlgorithm) -> Option<bool> {
    use crate::algorithm::ExcludedSignature as X;
    let value = AnyRef::try_from(spki).ok()?;
    if value.tag() != Tag::Sequence {
        return None;
    }
    let mut reader = SliceReader::new(value.value()).ok()?;
    let identifier: AnyRef<'_> = reader.decode().ok()?;
    let identifier = identifier::read_identifier_value(identifier).ok()?;
    let &(_, family) = KEY_FAMILIES
        .iter()
        .find(|(text, _)| is(&identifier.algorithm, text))?;
    let served: &[KeyFamily] = match algorithm {
        SignatureAlgorithm::RsaPkcs1v15(_) => &[KeyFamily::Rsa],
        SignatureAlgorithm::RsaPss(_) | SignatureAlgorithm::Excluded(X::RsaPssParameters) => {
            &[KeyFamily::Rsa, KeyFamily::RsaPss]
        }
        SignatureAlgorithm::Ecdsa(_) => &[KeyFamily::Ec],
        SignatureAlgorithm::Ed25519 => &[KeyFamily::Ed25519],
        SignatureAlgorithm::Excluded(X::Ed448) => &[KeyFamily::Ed448],
        SignatureAlgorithm::Excluded(X::Dsa) => &[KeyFamily::Dsa],
        // The match is exhaustive within the crate, so an excluded
        // algorithm added later must be placed here.
        SignatureAlgorithm::Excluded(X::MlDsa | X::SlhDsa) => &[],
    };
    Some(served.contains(&family))
}

/// Verifies `signature` over `data` with `key`, for
/// [`SignatureAlgorithm::verify`].
pub(crate) fn verify(
    key: &PublicKey,
    algorithm: SignatureAlgorithm,
    data: &[u8],
    signature: &[u8],
    limits: &Limits,
) -> Result<(), Error> {
    let key = &key.key;
    let matches = matches!(
        (algorithm, key),
        (
            SignatureAlgorithm::RsaPkcs1v15(_) | SignatureAlgorithm::RsaPss(_),
            ProviderKey::Rsa(..)
        ) | (
            SignatureAlgorithm::Ecdsa(_),
            ProviderKey::P256(_) | ProviderKey::P384(_) | ProviderKey::P521(_)
        ) | (SignatureAlgorithm::Ed25519, ProviderKey::Ed25519(_))
    );
    if !matches {
        return Err(Error::new(ErrorKind::InvalidInput, WRONG_KEY_TYPE));
    }
    match key {
        ProviderKey::Rsa(_, bits) if *bits < PublicKey::MINIMUM_RSA_MODULUS_BITS => {
            return Err(not_supported(SHORT_RSA_KEY));
        }
        // RFC 8017, section 8.1.2, step 2c: with a modulus of 8n + 1 bits,
        // emLen is one octet shorter than k, and the octet left over must
        // be zero. `rsa` 0.10.0-rc.19 dropped it unchecked, so these keys
        // fail closed for RSASSA-PSS, whatever the release of `rsa` (see
        // the module documentation).
        ProviderKey::Rsa(_, bits)
            if bits % 8 == 1 && matches!(algorithm, SignatureAlgorithm::RsaPss(_)) =>
        {
            return Err(not_supported(PSS_MODULUS));
        }
        // ADR-0019: detected before verification.
        ProviderKey::Ed25519(_) if key.is_small_order() => return Err(not_supported(SMALL_ORDER)),
        _ => {}
    }
    let verified = match algorithm {
        SignatureAlgorithm::Ecdsa(digest) => {
            // No valid value is longer, so a longer one is refused before
            // the walk reads it (ADR-0024, rule 1).
            if let PublicKeyType::Ec(curve) = key.key_type()
                && signature.len() > longest_ecdsa_value(curve)
            {
                return Err(malformed(LONG_ECDSA_VALUE));
            }
            let (r, s) = read_ecdsa_value(signature, limits)?;
            provider::verify_ecdsa(key, digest, data, r, s)?
        }
        _ => provider::verify(key, algorithm, data, signature)?,
    };
    if verified {
        Ok(())
    } else {
        Err(Error::new(ErrorKind::SignatureMismatch, MISMATCH))
    }
}

/// The length of the longest `Ecdsa-Sig-Value` (RFC 3279, section 2.2.3)
/// on `curve` whose integers fit the raw form of the curve, 32, 48 or 66
/// octets (RFC 7518, section 3.4): two INTEGERs of that many octets and a
/// sign octet (ITU-T X.690 (02/2021), clause 8.3), each with a header of
/// two octets, in a SEQUENCE whose header has two octets, or three from
/// 128 contents octets (clause 8.1.3): 72, 104 and 141 octets on P-256,
/// P-384 and P-521. It is the longest value that
/// [`SignatureValue::to_ecdsa_der`](crate::SignatureValue::to_ecdsa_der)
/// writes, so that a value it writes reaches the range check of the
/// integers and is a mismatch, never malformed.
const fn longest_ecdsa_value(curve: EllipticCurve) -> usize {
    let scalar = match curve {
        EllipticCurve::P256 => 32,
        EllipticCurve::P384 => 48,
        EllipticCurve::P521 => 66,
    };
    let contents = 2 * (2 + scalar + 1);
    if contents < 0x80 {
        contents + 2
    } else {
        contents + 3
    }
}

/// Runs the length walk over `der`, at the DER depth of the limits of the
/// caller. The caller locates the value in its own input, so the location
/// is dropped.
fn walk(der: &[u8], limits: &Limits) -> Result<(), Error> {
    der_walk::check(der, limits).map_err(|error| Error::new(error.kind(), error.message()))
}

/// Decodes the DER of `RSAPublicKey` (RFC 3279, section 2.3.1; RFC 8017,
/// Appendix A.1.1), after the walk that ADR-0024, rule 2, requires of the
/// contents of a BIT STRING.
fn decode_rsa(der: &[u8], limits: &Limits) -> Result<ProviderKey, Error> {
    walk(der, limits)?;
    let value = AnyRef::try_from(der).map_err(|_| malformed(NOT_RSA_KEY))?;
    if value.tag() != Tag::Sequence {
        return Err(malformed(NOT_RSA_KEY));
    }
    let mut reader = SliceReader::new(value.value()).map_err(|_| malformed(NOT_DER))?;
    let modulus: AnyRef<'_> = reader.decode().map_err(|_| malformed(NOT_RSA_KEY))?;
    let exponent: AnyRef<'_> = reader.decode().map_err(|_| malformed(NOT_RSA_KEY))?;
    reader.finish().map_err(|_| malformed(NOT_RSA_KEY))?;
    let modulus = positive_integer(modulus)?;
    let exponent = positive_integer(exponent)?;
    provider::rsa_key(modulus, exponent)
}

/// The magnitude of a positive INTEGER, without the leading zero octet
/// that its sign may need (ITU-T X.690 (02/2021), clause 8.3).
fn positive_integer(value: AnyRef<'_>) -> Result<&[u8], Error> {
    if value.tag() != Tag::Integer {
        return Err(malformed(NOT_RSA_KEY));
    }
    match integer(value.value())? {
        Integer::Positive(magnitude) => Ok(magnitude),
        Integer::Negative | Integer::Zero => Err(malformed(NOT_POSITIVE)),
    }
}

/// The sign of an INTEGER and, if positive, its magnitude.
enum Integer<'a> {
    /// Below zero.
    Negative,
    /// Zero.
    Zero,
    /// Above zero, with its octets from the first that is not zero.
    Positive(&'a [u8]),
}

/// Reads the contents octets of an INTEGER, which must be one octet at
/// least and the fewest (ITU-T X.690 (02/2021), clauses 8.3.1 and 8.3.2).
fn integer(contents: &[u8]) -> Result<Integer<'_>, Error> {
    match contents {
        [] => Err(malformed(NOT_MINIMAL)),
        [0x00, next, ..] if next & 0x80 == 0 => Err(malformed(NOT_MINIMAL)),
        [0xff, next, ..] if next & 0x80 != 0 => Err(malformed(NOT_MINIMAL)),
        [first, ..] if first & 0x80 != 0 => Ok(Integer::Negative),
        [0x00] => Ok(Integer::Zero),
        [0x00, magnitude @ ..] | magnitude => Ok(Integer::Positive(magnitude)),
    }
}

/// The curve of `id-ecPublicKey`, from its `ECParameters` (RFC 5480,
/// section 2.1.1).
fn read_curve(parameters: Option<AnyRef<'_>>) -> Result<EllipticCurve, Error> {
    let parameters = parameters.ok_or_else(|| malformed(EC_PARAMETERS))?;
    // implicitCurve (NULL) and specifiedCurve (a SEQUENCE) "MUST NOT be
    // used in PKIX".
    if parameters.tag() != Tag::ObjectIdentifier {
        return Err(not_supported(CURVE_FORM));
    }
    let oid = ObjectIdentifier::from_contents(parameters.value())?;
    CURVES
        .iter()
        .find(|(text, _)| is(&oid, text))
        .map(|&(_, curve)| curve)
        .ok_or_else(|| not_supported(OTHER_CURVE))
}

/// Reads the DER of `Ecdsa-Sig-Value` (RFC 3279, section 2.2.3), after the
/// walk at the DER depth of the caller's limits (ADR-0024, rule 2), and returns r and s as their octets without the leading zero of
/// their sign. An integer below one is returned empty, which the provider
/// refuses as out of range (FIPS 186-5, section 6.4.2, step 1).
fn read_ecdsa_value<'a>(der: &'a [u8], limits: &Limits) -> Result<(&'a [u8], &'a [u8]), Error> {
    // A value nested too deep is refused as the limits refuse it. Any
    // other refusal of the walk, such as an object identifier that it does
    // not support, means that the value is not an Ecdsa-Sig-Value.
    walk(der, limits).map_err(|error| match error.kind() {
        ErrorKind::LimitExceeded => error,
        _ => malformed(NOT_ECDSA_VALUE),
    })?;
    let value = AnyRef::try_from(der).map_err(|_| malformed(NOT_ECDSA_VALUE))?;
    if value.tag() != Tag::Sequence {
        return Err(malformed(NOT_ECDSA_VALUE));
    }
    let mut reader = SliceReader::new(value.value()).map_err(|_| malformed(NOT_ECDSA_VALUE))?;
    let r: AnyRef<'_> = reader.decode().map_err(|_| malformed(NOT_ECDSA_VALUE))?;
    let s: AnyRef<'_> = reader.decode().map_err(|_| malformed(NOT_ECDSA_VALUE))?;
    reader.finish().map_err(|_| malformed(NOT_ECDSA_VALUE))?;
    let read = |value: AnyRef<'a>| -> Result<&'a [u8], Error> {
        if value.tag() != Tag::Integer {
            return Err(malformed(NOT_ECDSA_VALUE));
        }
        Ok(match integer(value.value())? {
            Integer::Positive(magnitude) => magnitude,
            Integer::Negative | Integer::Zero => &[],
        })
    };
    Ok((read(r)?, read(s)?))
}

fn malformed(message: &'static str) -> Error {
    Error::new(ErrorKind::Malformed, message)
}

fn not_supported(message: &'static str) -> Error {
    Error::new(ErrorKind::NotSupported, message)
}

#[cfg(test)]
mod tests;
