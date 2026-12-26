//! The check of the signing certificate before signing (ADR-0026,
//! decisions 1 and 8; threats G3 and G4 of the threat model), and the
//! conformance findings it reports (ADR-0017, decision 4).
//!
//! `prepare`, `assemble` and `resume` of every format crate are to run
//! [`check_signing_certificate`] on the first certificate of the
//! `signer_chain`, so that a certificate that cannot serve the requested
//! signature is refused before the key holder is involved. #147 wires it
//! into CAdES and #152 into JAdES. The check
//! reads the certificate alone. The validation of its path to a trust
//! anchor, and its revocation status, are separate steps.

use crate::algorithm::SignatureAlgorithm;
use crate::certificate::{Certificate, KeyUsage, KeyUsageBit};
use crate::context::Context;
use crate::error::{Error, ErrorKind};
use crate::key::{self, PublicKey, PublicKeyType};
use crate::oid::ObjectIdentifier;
use crate::time::UnixTime;

const ALGORITHM: &str = "the signature algorithm is not supported";
const WRONG_KEY_TYPE: &str =
    "the key of the signing certificate does not match the signature algorithm";
const SHORT_RSA_KEY: &str = "the RSA modulus of the signing certificate is shorter than 2048 bits";
const PSS_MODULUS: &str = "RSASSA-PSS is not supported with a modulus of 8n + 1 bits";
const SMALL_ORDER: &str = "the Ed25519 key of the signing certificate is of small order";
const LEGACY_RSA_KEY: &str = "an RSA key of fewer than 3000 bits does not sign after 2028-12-31";
const VALIDITY: &str = "the signing certificate is not valid at the signing time";
const NO_KEY_USAGE: &str = "the signing certificate has no key usage extension";
const KEY_USAGE: &str =
    "the key usage of the signing certificate is not type A, B or F of ETSI EN 319 412-2";
const NO_NON_REPUDIATION: &str = "the key usage of the signing certificate lacks nonRepudiation";
const EXTENDED_KEY_USAGE: &str =
    "the extended key usage of the signing certificate allows no document signing purpose";

/// The key purposes of the extended key usage extension that allow a
/// signing certificate to sign documents. A certificate whose extension
/// holds none of them is refused, whether the extension is critical or
/// not: RFC 5280, section 4.2.1.12, binds both ("If the extension is
/// present, then the certificate MUST only be used for one of the purposes
/// indicated"). The list was decided by the maintainer on 2026-12-23.
const SIGNING_PURPOSES: [&str; 5] = [
    // anyExtendedKeyUsage, { id-ce-extKeyUsage 0 } (RFC 5280, section
    // 4.2.1.12).
    "2.5.29.37.0",
    // id-kp-documentSigning, { id-kp 36 } (RFC 9336, section 3).
    "1.3.6.1.5.5.7.3.36",
    // id-kp-emailProtection, { id-kp 4 } (RFC 5280, section 4.2.1.12),
    // which RFC 5280 lists as consistent with nonRepudiation.
    "1.3.6.1.5.5.7.3.4",
    // Document Signing of Microsoft, XCN_OID_KP_DOCUMENT_SIGNING
    // (certenroll, ObjectIdGroupId,
    // https://learn.microsoft.com/en-us/windows/win32/api/certenroll/ne-certenroll-objectidgroupid):
    // "Document Signing EKU=1.3.6.1.4.1.311.10.3.12" (Microsoft Trusted
    // Root Program, Program Requirements, section 3.E,
    // https://learn.microsoft.com/en-us/security/trusted-root/program-requirements).
    "1.3.6.1.4.1.311.10.3.12",
    // authenticdocumentstrust of Adobe, Security.5, "Used in
    // ExtendedKeyUsage X509 extension" (Adobe, Digital Signatures Guide,
    // OIDs and Certificates,
    // https://www.adobe.com/devnet-docs/acrobatetk/tools/DigSigDC/oids.html).
    // The page gives the arcs, not the dotted identifier, which is derived
    // from them: adobe-arc 1.2.840.113583, acrobat 1, security 1, then
    // Security.5.
    "1.2.840.113583.1.1.5",
];

/// The last second at which an RSA key of fewer than
/// [`LEGACY_RSA_MODULUS_BITS`] bits signs: 2028-12-31T23:59:59Z, in
/// seconds since 1970-01-01T00:00:00Z (ETSI TS 119 312 V2.1.1, Table 6
/// and clause 8.4).
const LEGACY_RSA_LAST_SECOND: u64 = 1_861_919_999;

/// The shortest RSA modulus, in bits, that ETSI TS 119 312 V2.1.1,
/// Table 6, recommends without an end date.
const LEGACY_RSA_MODULUS_BITS: u32 = 3000;

/// The bits of the key usage extension that no type of Table 1 of ETSI EN
/// 319 412-2 V2.4.1 asserts.
const OUTSIDE_TABLE_1: [KeyUsageBit; 5] = [
    KeyUsageBit::DataEncipherment,
    KeyUsageBit::KeyCertSign,
    KeyUsageBit::CrlSign,
    KeyUsageBit::EncipherOnly,
    KeyUsageBit::DecipherOnly,
];

/// Names the requirement that a [`ConformanceFinding`] records as not met.
///
/// More kinds can be added without a breaking change.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FindingKind {
    /// The key usage of the signing certificate asserts `digitalSignature`
    /// alone, type C of Table 1 of ETSI EN 319 412-2 V2.4.1, where
    /// requirement NAT-4.3.2-2 of that standard limits certificates used
    /// to validate commitment to signed content to types A, B and F, with
    /// `nonRepudiation`. It is reported only when the caller accepts such
    /// a certificate through
    /// [`Context::allow_signing_without_non_repudiation`].
    KeyUsageWithoutNonRepudiation,
    /// The signing certificate has no key usage extension, where
    /// requirement NAT-4.3.2-1 of ETSI EN 319 412-2 V2.4.1, clause 4.3.2,
    /// requires the extension, with one of the key usage settings of
    /// Table 1. It is reported only when the caller accepts such a
    /// certificate through
    /// [`Context::allow_signing_without_non_repudiation`].
    KeyUsageAbsent,
}

/// Records a requirement outside ETSI EN 319 102-1 that a certificate does
/// not meet, and names the certificate (ADR-0017, decision 4).
///
/// A finding never changes whether an operation succeeds: it is reported
/// beside the result, for a choice of the caller that accepted the
/// certificate.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConformanceFinding {
    kind: FindingKind,
    certificate: Certificate,
}

impl ConformanceFinding {
    /// Returns the requirement not met.
    #[must_use]
    pub const fn kind(&self) -> FindingKind {
        self.kind
    }

    /// Returns the certificate that does not meet it.
    #[must_use]
    pub const fn certificate(&self) -> &Certificate {
        &self.certificate
    }
}

/// Checks that `certificate` can serve as the signing certificate of a
/// signature with `algorithm` at the signing time of `context`, before
/// anything is signed (ADR-0026, decisions 1 and 8; threats G3 and G4).
///
/// The checks use the signing time that the caller claims in `context`.
/// They guard against mistakes, such as signing with an expired
/// certificate or a key that is no longer in scope, and are not a
/// security boundary: a caller who claims a false time can pass the
/// checks of validity and of the rule on legacy RSA keys of ETSI TS 119
/// 312 V2.1.1. When the signature is timestamped, the time that binds it
/// is the generation time of its timestamp. At level B-T, the rule on
/// legacy RSA keys is to be applied again at that time (#150). The
/// validity period of the certificate is not checked again when the
/// signature is created.
///
/// The checks run in this order, and the first that fails gives the
/// error:
///
/// | Step | Check | Refusal |
/// | --- | --- | --- |
/// | 1 | The context has a signing time (ADR-0026, decision 3) | [`InvalidInput`](ErrorKind::InvalidInput) |
/// | 2 | `algorithm` is in the closed list of [`SignatureAlgorithm`] | [`NotSupported`](ErrorKind::NotSupported) |
/// | 3 | The `subjectPublicKeyInfo` decodes through [`PublicKey::from_der`], under the limits of the context | As it refuses, except a key that is not supported and provably of another type than `algorithm`, such as an Ed448 or X25519 key, which is [`InvalidInput`](ErrorKind::InvalidInput) |
/// | 4 | The key is of the type of `algorithm`: RSA for RSA PKCS#1 v1.5 and RSASSA-PSS, an elliptic-curve key for ECDSA, an Ed25519 key for Ed25519 | [`InvalidInput`](ErrorKind::InvalidInput) |
/// | 5 | The key is in the scope of creation: an RSA modulus of at least [`PublicKey::MINIMUM_RSA_MODULUS_BITS`] bits, not of 8n + 1 bits with RSASSA-PSS, and an Ed25519 key not of small order (ADR-0019) | [`NotSupported`](ErrorKind::NotSupported) |
/// | 6 | An RSA modulus of fewer than 3000 bits is used no later than 2028-12-31T23:59:59Z, whatever the validity period of the certificate (ETSI TS 119 312 V2.1.1, Table 6 and clause 8.4; `docs/project/scope.md`) | [`NotSupported`](ErrorKind::NotSupported) |
/// | 7 | The signing time falls within the validity period, `notBefore` and `notAfter` included (RFC 5280, section 4.1.2.5) | [`InvalidInput`](ErrorKind::InvalidInput) |
/// | 8 | The key usage extension is present, as requirement NAT-4.3.2-1 of ETSI EN 319 412-2 V2.4.1 requires, and its type in Table 1 of that standard is A, B or F, as requirement NAT-4.3.2-2 requires; or, when the context [allows it](Context::allow_signing_without_non_repudiation), the extension is absent or of type C | [`InvalidInput`](ErrorKind::InvalidInput) |
/// | 9 | The extended key usage extension, when present, critical or not, holds `anyExtendedKeyUsage`, `id-kp-documentSigning`, `id-kp-emailProtection`, or the document signing purpose of Microsoft or of Adobe (RFC 5280, section 4.2.1.12; RFC 9336) | [`InvalidInput`](ErrorKind::InvalidInput) |
///
/// The scope of step 5 is that of `docs/project/scope.md`, which
/// [`SignatureAlgorithm::verify`] applies to the value that `assemble`
/// receives: a key refused here would also be refused there, after the key
/// holder has signed. ECDSA takes any of the supported digests on any of
/// the three curves, as FIPS 186-5, section 6.4, allows. A format that
/// restricts the pairs, such as JAdES through
/// [`SignatureAlgorithm::jose_alg`], checks them itself.
///
/// For step 8, a key usage is of a type of Table 1 when it asserts the
/// bits of that type and no other bit. The column "Key Encipherment or Key
/// Agreement" of types D, E and F is met by `keyEncipherment`, by
/// `keyAgreement`, or by both. `dataEncipherment`, `keyCertSign`,
/// `cRLSign`, `encipherOnly` and `decipherOnly` belong to no type, so a
/// key usage that asserts any of them is refused. Types A, B and F all
/// assert `nonRepudiation` and allow a signature under RFC 5280, section
/// 4.2.1.3. NAT-4.3.2-2 is applied to every signing certificate, whether
/// or not it is issued to a natural person, so the check does not depend
/// on how the subject is recognised. The EXAMPLE of clause 4.3.2 of that
/// standard counts advanced electronic signatures as signalling commitment
/// to signed content.
///
/// A certificate without the key usage extension is refused by default:
/// RFC 5280, section 4.2.1.3, does not require the extension, but
/// requirement NAT-4.3.2-1 does, and a certificate without it is of no
/// type of Table 1. The same choice of the context that accepts type C
/// accepts it, with a finding of its own kind.
///
/// For step 9, a certificate without the extended key usage extension has
/// no restriction of purpose. A certificate whose extension holds other
/// purposes beside an accepted one is accepted, since RFC 5280, section
/// 4.2.1.12, requires only that the intended purpose be present. The
/// extension is decoded by [`Certificate::from_der`], which refuses a
/// malformed one. A certificate whose key usage is accepted with a finding
/// is still refused when its extended key usage fails step 9, so a
/// time-stamping certificate with `digitalSignature` alone and the
/// purpose `id-kp-timeStamping` never signs.
///
/// On success, it returns the conformance findings of the certificate:
/// none, or one of kind [`FindingKind::KeyUsageWithoutNonRepudiation`]
/// for a certificate of type C, or of kind [`FindingKind::KeyUsageAbsent`]
/// for a certificate without the key usage extension, accepted through the
/// context. The findings follow ADR-0017, decision 4.
///
/// # Errors
///
/// - [`ErrorKind::InvalidInput`] for a context without a signing time, a
///   key of another type than `algorithm`, a signing time outside the
///   validity period, a key usage that step 8 refuses, and an extended key
///   usage that step 9 refuses.
/// - [`ErrorKind::NotSupported`] for an algorithm or a key outside the
///   scope, and for an RSA modulus of fewer than 3000 bits after
///   2028-12-31.
/// - [`ErrorKind::Malformed`] and [`ErrorKind::LimitExceeded`] as
///   [`PublicKey::from_der`] gives them.
pub fn check_signing_certificate(
    certificate: &Certificate,
    algorithm: SignatureAlgorithm,
    context: &Context,
) -> Result<Vec<ConformanceFinding>, Error> {
    let signing_time = context.require_signing_time()?;
    if !algorithm.is_supported() {
        return Err(Error::new(ErrorKind::NotSupported, ALGORITHM));
    }
    let key = signing_key(certificate, algorithm, context)?;
    check_key_scope(&key, algorithm, signing_time)?;
    if !certificate.validity().contains(signing_time) {
        return Err(invalid(VALIDITY));
    }
    let finding = key_usage_finding(certificate, context)?;
    check_extended_key_usage(certificate)?;
    Ok(finding
        .map(|kind| ConformanceFinding {
            kind,
            certificate: certificate.clone(),
        })
        .into_iter()
        .collect())
}

/// Checks the key usage of `certificate` (step 8), and returns the kind of
/// the finding of a certificate that the context accepts outside
/// NAT-4.3.2-1 or NAT-4.3.2-2.
fn key_usage_finding(
    certificate: &Certificate,
    context: &Context,
) -> Result<Option<FindingKind>, Error> {
    let relaxed = context.allows_signing_without_non_repudiation();
    let Some(key_usage) = certificate.key_usage() else {
        return if relaxed {
            Ok(Some(FindingKind::KeyUsageAbsent))
        } else {
            Err(invalid(NO_KEY_USAGE))
        };
    };
    match table_1_type(key_usage) {
        Some(Table1Type::A | Table1Type::B | Table1Type::F) => Ok(None),
        Some(Table1Type::C) if relaxed => Ok(Some(FindingKind::KeyUsageWithoutNonRepudiation)),
        Some(Table1Type::C) => Err(invalid(NO_NON_REPUDIATION)),
        Some(Table1Type::D | Table1Type::E) | None => Err(invalid(KEY_USAGE)),
    }
}

/// Whether `purpose` is one of [`SIGNING_PURPOSES`].
fn is_signing_purpose(purpose: &ObjectIdentifier) -> bool {
    SIGNING_PURPOSES
        .iter()
        .any(|text| ObjectIdentifier::known(text).as_ref() == Some(purpose))
}

/// Checks that the extended key usage of `certificate`, when present,
/// holds one of [`SIGNING_PURPOSES`] (step 9).
fn check_extended_key_usage(certificate: &Certificate) -> Result<(), Error> {
    match certificate.extended_key_usage() {
        Some(purposes) if !purposes.iter().any(is_signing_purpose) => {
            Err(invalid(EXTENDED_KEY_USAGE))
        }
        _ => Ok(()),
    }
}

/// Decodes the key of `certificate` and checks that it is of the type of
/// `algorithm` (steps 3 and 4).
fn signing_key(
    certificate: &Certificate,
    algorithm: SignatureAlgorithm,
    context: &Context,
) -> Result<PublicKey, Error> {
    let spki = certificate.subject_public_key_info();
    let key = match PublicKey::from_der(spki, context.limits()) {
        Ok(key) => key,
        // A key that sigillum does not decode, but whose type provably
        // cannot serve the algorithm, is an inconsistent argument first.
        Err(error)
            if error.kind() == ErrorKind::NotSupported
                && key::key_can_serve(spki, algorithm) == Some(false) =>
        {
            return Err(invalid(WRONG_KEY_TYPE));
        }
        Err(error) => return Err(error),
    };
    let matches = matches!(
        (algorithm, key.key_type()),
        (
            SignatureAlgorithm::RsaPkcs1v15(_) | SignatureAlgorithm::RsaPss(_),
            PublicKeyType::Rsa { .. }
        ) | (SignatureAlgorithm::Ecdsa(_), PublicKeyType::Ec(_))
            | (SignatureAlgorithm::Ed25519, PublicKeyType::Ed25519)
    );
    if matches {
        Ok(key)
    } else {
        Err(invalid(WRONG_KEY_TYPE))
    }
}

/// Checks that `key` is in the scope of creation at `signing_time` (steps
/// 5 and 6).
fn check_key_scope(
    key: &PublicKey,
    algorithm: SignatureAlgorithm,
    signing_time: UnixTime,
) -> Result<(), Error> {
    match key.key_type() {
        PublicKeyType::Rsa { modulus_bits } => {
            if modulus_bits < PublicKey::MINIMUM_RSA_MODULUS_BITS {
                return Err(not_supported(SHORT_RSA_KEY));
            }
            // As SignatureAlgorithm::verify refuses it (RFC 8017, section
            // 8.1.2, step 2c).
            if modulus_bits % 8 == 1 && matches!(algorithm, SignatureAlgorithm::RsaPss(_)) {
                return Err(not_supported(PSS_MODULUS));
            }
            if legacy_rsa_refused(modulus_bits, signing_time) {
                return Err(not_supported(LEGACY_RSA_KEY));
            }
            Ok(())
        }
        PublicKeyType::Ed25519 if key.is_small_order() => Err(not_supported(SMALL_ORDER)),
        _ => Ok(()),
    }
}

/// Whether an RSA key of `modulus_bits` bits is refused at `signing_time`:
/// a key of fewer than 3000 bits after 2028-12-31T23:59:59Z (ETSI TS 119
/// 312 V2.1.1, Table 6 and clause 8.4).
fn legacy_rsa_refused(modulus_bits: u32, signing_time: UnixTime) -> bool {
    modulus_bits < LEGACY_RSA_MODULUS_BITS && signing_time.seconds() > LEGACY_RSA_LAST_SECOND
}

/// The key usage settings of Table 1 of ETSI EN 319 412-2 V2.4.1.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Table1Type {
    /// `nonRepudiation`.
    A,
    /// `nonRepudiation` and `digitalSignature`.
    B,
    /// `digitalSignature`.
    C,
    /// `digitalSignature`, with `keyEncipherment` or `keyAgreement`.
    D,
    /// `keyEncipherment` or `keyAgreement`.
    E,
    /// `nonRepudiation` and `digitalSignature`, with `keyEncipherment` or
    /// `keyAgreement`.
    F,
}

/// The type of Table 1 of ETSI EN 319 412-2 V2.4.1 that `key_usage` is,
/// or `None` when it is of none.
fn table_1_type(key_usage: KeyUsage) -> Option<Table1Type> {
    if OUTSIDE_TABLE_1.iter().any(|&bit| key_usage.contains(bit)) {
        return None;
    }
    let non_repudiation = key_usage.contains(KeyUsageBit::NonRepudiation);
    let digital_signature = key_usage.contains(KeyUsageBit::DigitalSignature);
    let encipherment = key_usage.contains(KeyUsageBit::KeyEncipherment)
        || key_usage.contains(KeyUsageBit::KeyAgreement);
    match (non_repudiation, digital_signature, encipherment) {
        (true, false, false) => Some(Table1Type::A),
        (true, true, false) => Some(Table1Type::B),
        (false, true, false) => Some(Table1Type::C),
        (false, true, true) => Some(Table1Type::D),
        (false, false, true) => Some(Table1Type::E),
        (true, true, true) => Some(Table1Type::F),
        // nonRepudiation with keyEncipherment or keyAgreement and without
        // digitalSignature; no bit cannot occur, since the extension
        // asserts at least one.
        (true, false, true) | (false, false, false) => None,
    }
}

fn invalid(message: &'static str) -> Error {
    Error::new(ErrorKind::InvalidInput, message)
}

fn not_supported(message: &'static str) -> Error {
    Error::new(ErrorKind::NotSupported, message)
}

#[cfg(test)]
mod tests;
