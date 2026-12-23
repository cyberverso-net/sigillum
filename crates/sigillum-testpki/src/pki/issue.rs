//! Issuance of one certificate from its specification.
//!
//! ADR-0021: every certificate is assembled by the `x509-cert` certificate
//! builder and signed through the [`CertSigner`] wrapper, which supplies
//! the algorithm identifiers that the primitive crates do not, as for
//! SHA3-256 with RSA PKCS#1 v1.5 and for ECDSA with P-521.

use std::marker::PhantomData;

use const_oid::AssociatedOid;
use const_oid::db::{rfc5280, rfc6960};
use der::asn1::{
    Ia5String, ObjectIdentifier, OctetString, PrintableStringRef, SetOfVec, Utf8StringRef,
};
use der::{Decode, Encode, Length, Writer};
use sha2::{Digest, Sha256};
use spki::SubjectPublicKeyInfoOwned;
use time::OffsetDateTime;
use x509_cert::attr::AttributeTypeAndValue;
use x509_cert::builder::{Builder, CertificateBuilder, Profile};
use x509_cert::ext::pkix::constraints::name::GeneralSubtree;
use x509_cert::ext::pkix::crl::dp::DistributionPoint;
use x509_cert::ext::pkix::name::{DistributionPointName, GeneralName};
use x509_cert::ext::pkix::{
    AccessDescription, AuthorityInfoAccessSyntax, AuthorityKeyIdentifier, BasicConstraints,
    CertificatePolicies, CrlDistributionPoints, ExtendedKeyUsage, KeyUsage, KeyUsages,
    NameConstraints, SubjectAltName, SubjectKeyIdentifier,
};
use x509_cert::ext::{AsExtension, Extension};
use x509_cert::name::{Name, RdnSequence, RelativeDistinguishedName};
use x509_cert::serial_number::SerialNumber;
use x509_cert::time::{Time, Validity};

use super::PkiError;
use super::hierarchy::{CertSpec, CommonNameType, Role};
use super::keys::{CertSigner, KeyPair, SignatureBytes, to_der};

/// The organisation named in every subject of the test PKI.
pub const ORGANISATION: &str = "sigillum test PKI";

/// The base of every URI the certificates carry. The `.invalid` top-level
/// domain is reserved by RFC 2606, section 2, so the URIs never resolve.
pub const URI_BASE: &str = "http://example.invalid";

/// The sigillum test arc, under the enterprise number that RFC 5612,
/// section 2, reserves for documentation. Every allocation under it is
/// listed in `testdata/README.md`.
pub const TEST_ARC: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.4.1.32473.1");

/// An extension that no implementation recognises, under [`TEST_ARC`]. It is
/// critical, so path validation must reject the certificate (RFC 5280,
/// section 4.2, and section 6.1.4, step (o)). Its value is a DER NULL.
pub const UNKNOWN_CRITICAL_EXTENSION: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.3.6.1.4.1.32473.1.1");

/// The value of the certificatePolicies extension of the DIV-2 fixture of
/// `docs/design/divergences.md`, `pki/signer-large-policy-arc`: one
/// policy, `1.3.6.1.4.1.32473.1.3.268435456`, under the arc
/// `1.3.6.1.4.1.32473.1.3` of [`TEST_ARC`], with no qualifiers (RFC 5280,
/// section 4.2.1.4).
///
/// The bytes are written by hand. `const-oid` 0.9.6, which this crate
/// uses, encodes the arc 2^28 from text as 0 and panics on displaying
/// some such arcs (ADR-0024), so the identifier never passes through it.
/// Each subidentifier follows ITU-T X.690 (02/2021), clause 8.19: base 128,
/// most significant group first, bit 8 set on every octet but the last.
///
/// - `30 13`: certificatePolicies, a SEQUENCE of 19 octets.
/// - `30 11`: one PolicyInformation, a SEQUENCE of 17 octets, with the
///   policyIdentifier only.
/// - `06 0f`: the policyIdentifier, an OBJECT IDENTIFIER of 15 contents
///   octets:
///   - `2b`: the first subidentifier, 40 * 1 + 3 = 43 (clause 8.19.4);
///   - `06 01 04 01`: the arcs 6, 1, 4 and 1;
///   - `81 fd 59`: 32473 = 1 * 128^2 + 125 * 128 + 89;
///   - `01 03`: the arcs 1 and 3;
///   - `81 80 80 80 00`: 268435456 = 2^28 = 1 * 128^4, the shortest
///     subidentifier of five octets.
pub const LARGE_ARC_POLICIES: [u8; 21] = [
    0x30, 0x13, 0x30, 0x11, 0x06, 0x0f, 0x2b, 0x06, 0x01, 0x04, 0x01, 0x81, 0xfd, 0x59, 0x01, 0x03,
    0x81, 0x80, 0x80, 0x80, 0x00,
];

/// The value of the extended key usage extension of
/// `pki/signer-largest-purpose-arc`, the boundary of DIV-2 in
/// `docs/design/divergences.md`: one key purpose,
/// `1.3.6.1.4.1.32473.1.4.4294967295`, under the arc
/// `1.3.6.1.4.1.32473.1.4` of [`TEST_ARC`] (RFC 5280, section 4.2.1.12).
///
/// The bytes are written by hand, as for [`LARGE_ARC_POLICIES`]:
/// `const-oid` 0.9.6, which this crate uses, refuses the arc 2^32 - 1 in
/// DER and mishandles it in dotted text (ADR-0024).
///
/// - `30 11`: ExtKeyUsageSyntax, a SEQUENCE of 17 octets.
/// - `06 0f`: the KeyPurposeId, an OBJECT IDENTIFIER of 15 contents
///   octets:
///   - `2b 06 01 04 01 81 fd 59 01`: 1.3.6.1.4.1.32473.1, as in
///     [`LARGE_ARC_POLICIES`];
///   - `04`: the arc 4;
///   - `8f ff ff ff 7f`: 4294967295 = 2^32 - 1, that is 15 * 128^4 plus
///     127 * (128^3 + 128^2 + 128 + 1), the largest subidentifier of five
///     octets that is below 2^32.
pub const LARGEST_ARC_PURPOSES: [u8; 19] = [
    0x30, 0x11, 0x06, 0x0f, 0x2b, 0x06, 0x01, 0x04, 0x01, 0x81, 0xfd, 0x59, 0x01, 0x04, 0x8f, 0xff,
    0xff, 0xff, 0x7f,
];

/// The value of the extended key usage extension of the DIV-2 fixture of
/// `docs/design/divergences.md`, `pki/signer-too-large-purpose-arc`: one
/// key purpose, `1.3.6.1.4.1.32473.1.4.4294967296`, encoded as
/// [`LARGEST_ARC_PURPOSES`] but for its last subidentifier, `90 80 80 80
/// 00`: 4294967296 = 2^32 = 16 * 128^4, the smallest subidentifier of
/// five octets that is not below 2^32.
pub const TOO_LARGE_ARC_PURPOSES: [u8; 19] = [
    0x30, 0x11, 0x06, 0x0f, 0x2b, 0x06, 0x01, 0x04, 0x01, 0x81, 0xfd, 0x59, 0x01, 0x04, 0x90, 0x80,
    0x80, 0x80, 0x00,
];

/// The host and domain that the name constraints of
/// `pki/ca-name-constraints` permit, under the `.invalid` top-level domain
/// that RFC 2606, section 2, reserves: every mailbox at this host, this
/// host and the names below it, and, for URIs, every host in this domain.
pub const PERMITTED_DOMAIN: &str = "names.example.invalid";

/// The DNS name that the name constraints of `pki/ca-name-constraints`
/// exclude, below [`PERMITTED_DOMAIN`].
pub const EXCLUDED_DNS_NAME: &str = "excluded.names.example.invalid";

/// The common name that, after [`ORGANISATION`], makes the directory name
/// that the name constraints of `pki/ca-name-constraints` exclude: the
/// common name of `pki/signer-outside-name-constraints`.
pub const EXCLUDED_COMMON_NAME: &str = "sigillum test signer outside name constraints";

/// The subject alternative names of an end entity of
/// `pki/ca-name-constraints` (RFC 5280, section 4.2.1.6): one of each form
/// that its name constraints restrict, besides directory names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AltNames {
    /// The RFC 822 name, a mailbox.
    pub rfc822_name: &'static str,
    /// The DNS name.
    pub dns_name: &'static str,
    /// The URI, with a host.
    pub uri: &'static str,
}

/// The subject alternative names of `pki/signer-within-name-constraints`,
/// each within the permitted subtree of its form and outside the excluded
/// ones.
pub const WITHIN_NAME_CONSTRAINTS: AltNames = AltNames {
    rfc822_name: "signer@names.example.invalid",
    dns_name: "signer.names.example.invalid",
    uri: "http://signer.names.example.invalid/",
};

/// The subject alternative names of `pki/signer-outside-name-constraints`:
/// the RFC 822 name and the URI are outside the permitted subtrees of
/// their forms, and the DNS name is within the permitted subtree and
/// within the excluded one.
pub const OUTSIDE_NAME_CONSTRAINTS: AltNames = AltNames {
    rfc822_name: "signer@other.example.invalid",
    dns_name: "signer.excluded.names.example.invalid",
    uri: "http://signer.other.example.invalid/",
};

/// The name constraints of `pki/ca-name-constraints` (RFC 5280, section
/// 4.2.1.10). The permitted subtrees are the directory name of
/// [`ORGANISATION`] alone, the RFC 822 name and the DNS name
/// [`PERMITTED_DOMAIN`], and the URI [`PERMITTED_DOMAIN`] with a leading
/// period. The excluded subtrees are the directory name of
/// [`ORGANISATION`] and [`EXCLUDED_COMMON_NAME`], and the DNS name
/// [`EXCLUDED_DNS_NAME`]. Every subtree has the minimum 0, which DER
/// omits, and no maximum, as the profile requires.
///
/// # Errors
///
/// Returns [`PkiError::Encoding`] if a name cannot be encoded.
pub fn name_constraints() -> Result<NameConstraints, PkiError> {
    let subtree = |base| GeneralSubtree {
        base,
        minimum: 0,
        maximum: None,
    };
    let mut organisation = name(EXCLUDED_COMMON_NAME)?;
    organisation.0.truncate(1);
    Ok(NameConstraints {
        permitted_subtrees: Some(vec![
            subtree(GeneralName::DirectoryName(organisation)),
            subtree(ia5(GeneralName::Rfc822Name, PERMITTED_DOMAIN)?),
            subtree(ia5(GeneralName::DnsName, PERMITTED_DOMAIN)?),
            subtree(ia5(
                GeneralName::UniformResourceIdentifier,
                &format!(".{PERMITTED_DOMAIN}"),
            )?),
        ]),
        excluded_subtrees: Some(vec![
            subtree(GeneralName::DirectoryName(name(EXCLUDED_COMMON_NAME)?)),
            subtree(ia5(GeneralName::DnsName, EXCLUDED_DNS_NAME)?),
        ]),
    })
}

/// The subject alternative name extension value of `names`, in the order
/// RFC 822 name, DNS name, URI.
fn subject_alt_name(names: &AltNames) -> Result<SubjectAltName, PkiError> {
    Ok(SubjectAltName(vec![
        ia5(GeneralName::Rfc822Name, names.rfc822_name)?,
        ia5(GeneralName::DnsName, names.dns_name)?,
        ia5(GeneralName::UniformResourceIdentifier, names.uri)?,
    ]))
}

/// The issuer of a certificate: its specification, key and certificate.
pub struct Issuer<'a> {
    /// The specification of the issuer's certificate.
    pub spec: &'a CertSpec,
    /// The issuer's key pair.
    pub key: &'a KeyPair,
    /// The issuer's certificate, DER-encoded.
    pub certificate: &'a [u8],
}

/// Issues the certificate of `spec` for `key`, signed by `issuer`, or
/// self-signed when `issuer` is `None`.
///
/// # Errors
///
/// Returns a [`PkiError`] if a time is out of range, a value cannot be
/// encoded, or the signing key cannot sign with the algorithm of `spec`.
pub fn issue(
    spec: &CertSpec,
    key: &KeyPair,
    issuer: Option<&Issuer<'_>>,
    validation_time: OffsetDateTime,
) -> Result<Vec<u8>, PkiError> {
    // A fixed public key replaces the derived one; no private key matches
    // it, so it never signs.
    let subject_spki = match &spec.fixed_public_key {
        Some(octets) => {
            SubjectPublicKeyInfoOwned::from_der(&super::keys::ed25519_spki_der(octets)?)
                .map_err(|_| PkiError::Encoding)?
        }
        None => spki_of(key)?,
    };
    let (signing_key, signing_spki) = match issuer {
        Some(issuer) => (issuer.key, spki_of(issuer.key)?),
        None => (key, subject_spki.clone()),
    };
    let extensions = extensions(
        spec,
        issuer.map(|i| i.spec.name),
        &subject_spki,
        &signing_spki,
    )?;
    let validity = (
        spec.not_before.from(validation_time)?,
        spec.not_after.from(validation_time)?,
    );
    with_x509_cert(
        spec,
        &extensions,
        validity,
        subject_spki,
        issuer,
        &CertSigner::new(signing_key, spec.algorithm)?,
    )
}

pub(super) fn spki_of(key: &KeyPair) -> Result<SubjectPublicKeyInfoOwned, PkiError> {
    SubjectPublicKeyInfoOwned::from_der(&key.spki_der()?).map_err(|_| PkiError::Encoding)
}

/// The extensions of a certificate, in the order they are written.
///
/// - Subject key identifier (RFC 5280, section 4.2.1.2), computed with
///   method 1 of RFC 7093, section 2: the leftmost 160 bits of the SHA-256
///   hash of the subjectPublicKey bit string.
/// - Authority key identifier (RFC 5280, section 4.2.1.1), the subject key
///   identifier of the issuer, except in the self-signed root.
/// - Key usage, critical (RFC 5280, section 4.2.1.3).
/// - Basic constraints, critical, in CA certificates (RFC 5280,
///   section 4.2.1.9).
/// - Extended key usage (RFC 5280, section 4.2.1.12): `id-kp-timeStamping`,
///   critical, for the timestamping authority (RFC 3161, section 2.3),
///   `id-kp-OCSPSigning` for the OCSP responder (RFC 6960, section 4.2.2.2),
///   and, non-critical, [`LARGEST_ARC_PURPOSES`] and
///   [`TOO_LARGE_ARC_PURPOSES`] for the cases of DIV-2.
/// - CRL distribution points (RFC 5280, section 4.2.1.13) and authority
///   information access (RFC 5280, section 4.2.2.1), both non-critical,
///   except in the root.
/// - `id-pkix-ocsp-nocheck` for the OCSP responder (RFC 6960,
///   section 4.2.2.2.1), non-critical, with a NULL value.
/// - The unknown critical extension, for the case of that name.
/// - Certificate policies (RFC 5280, section 4.2.1.4), non-critical, with
///   [`LARGE_ARC_POLICIES`], for the DIV-2 fixture.
/// - Name constraints (RFC 5280, section 4.2.1.10), critical, with
///   [`name_constraints`], for the name-constrained CA.
/// - Subject alternative name (RFC 5280, section 4.2.1.6), non-critical,
///   with [`WITHIN_NAME_CONSTRAINTS`] or [`OUTSIDE_NAME_CONSTRAINTS`], for
///   the end entities of the name-constrained CA.
fn extensions(
    spec: &CertSpec,
    issuer: Option<&str>,
    subject: &SubjectPublicKeyInfoOwned,
    signer: &SubjectPublicKeyInfoOwned,
) -> Result<Vec<Extension>, PkiError> {
    let mut extensions = vec![extension(
        rfc5280::ID_CE_SUBJECT_KEY_IDENTIFIER,
        false,
        &SubjectKeyIdentifier(key_identifier(subject)?),
    )?];
    if issuer.is_some() {
        extensions.push(extension(
            rfc5280::ID_CE_AUTHORITY_KEY_IDENTIFIER,
            false,
            &AuthorityKeyIdentifier {
                key_identifier: Some(key_identifier(signer)?),
                authority_cert_issuer: None,
                authority_cert_serial_number: None,
            },
        )?);
    }
    let usage = match spec.role {
        Role::Root
        | Role::IssuingCa
        | Role::CaWithoutCaFlag
        | Role::CaWithoutBasicConstraints
        | Role::NameConstrainedCa => KeyUsages::KeyCertSign | KeyUsages::CRLSign,
        Role::Signer
        | Role::SignerWithUnknownCriticalExtension
        | Role::SignerWithLargePolicyArc
        | Role::SignerWithLargestPurposeArc
        | Role::SignerWithTooLargePurposeArc
        | Role::SignerWithinNameConstraints
        | Role::SignerOutsideNameConstraints => {
            KeyUsages::DigitalSignature | KeyUsages::NonRepudiation
        }
        Role::SignerWithoutNonRepudiation | Role::TimeStamping | Role::OcspSigning => {
            KeyUsages::DigitalSignature.into()
        }
    };
    extensions.push(extension(rfc5280::ID_CE_KEY_USAGE, true, &KeyUsage(usage))?);
    let constraints = match spec.role {
        Role::Root => Some((true, None)),
        Role::IssuingCa | Role::NameConstrainedCa => Some((true, Some(0))),
        // A CA certificate whose basic constraints leave cA at its default,
        // FALSE, so that it may not issue certificates (RFC 5280,
        // sections 4.2.1.9 and 6.1.4, step (k)).
        Role::CaWithoutCaFlag => Some((false, None)),
        _ => None,
    };
    if let Some((ca, path_len_constraint)) = constraints {
        extensions.push(extension(
            rfc5280::ID_CE_BASIC_CONSTRAINTS,
            true,
            &BasicConstraints {
                ca,
                path_len_constraint,
            },
        )?);
    }
    let purpose = match spec.role {
        Role::TimeStamping => Some((rfc5280::ID_KP_TIME_STAMPING, true)),
        Role::OcspSigning => Some((rfc5280::ID_KP_OCSP_SIGNING, false)),
        _ => None,
    };
    if let Some((purpose, critical)) = purpose {
        extensions.push(extension(
            rfc5280::ID_CE_EXT_KEY_USAGE,
            critical,
            &ExtendedKeyUsage(vec![purpose]),
        )?);
    }
    let large_purposes = match spec.role {
        Role::SignerWithLargestPurposeArc => Some(&LARGEST_ARC_PURPOSES),
        Role::SignerWithTooLargePurposeArc => Some(&TOO_LARGE_ARC_PURPOSES),
        _ => None,
    };
    if let Some(value) = large_purposes {
        // Non-critical, so that the certificate is valid for a verifier
        // that does not process the key purpose (RFC 5280,
        // section 4.2.1.12).
        extensions.push(Extension {
            extn_id: rfc5280::ID_CE_EXT_KEY_USAGE,
            critical: false,
            extn_value: OctetString::new(value.to_vec()).map_err(|_| PkiError::Encoding)?,
        });
    }
    if let Some(issuer) = issuer {
        let crl = DistributionPoint {
            distribution_point: Some(DistributionPointName::FullName(vec![uri(&format!(
                "{URI_BASE}/crl/{issuer}.crl"
            ))?])),
            reasons: None,
            crl_issuer: None,
        };
        extensions.push(extension(
            rfc5280::ID_CE_CRL_DISTRIBUTION_POINTS,
            false,
            &CrlDistributionPoints(vec![crl]),
        )?);
        let mut access = vec![AccessDescription {
            access_method: rfc5280::ID_AD_CA_ISSUERS,
            access_location: uri(&format!("{URI_BASE}/ca/{issuer}.cer"))?,
        }];
        if !matches!(
            spec.role,
            Role::IssuingCa
                | Role::CaWithoutCaFlag
                | Role::CaWithoutBasicConstraints
                | Role::NameConstrainedCa
                | Role::OcspSigning
        ) {
            access.push(AccessDescription {
                access_method: rfc5280::ID_AD_OCSP,
                access_location: uri(&format!("{URI_BASE}/ocsp/{issuer}"))?,
            });
        }
        extensions.push(extension(
            rfc5280::ID_PE_AUTHORITY_INFO_ACCESS,
            false,
            &AuthorityInfoAccessSyntax(access),
        )?);
    }
    if spec.role == Role::OcspSigning {
        extensions.push(extension(
            rfc6960::ID_PKIX_OCSP_NOCHECK,
            false,
            &der::asn1::Null,
        )?);
    }
    if spec.role == Role::SignerWithUnknownCriticalExtension {
        extensions.push(extension(
            UNKNOWN_CRITICAL_EXTENSION,
            true,
            &der::asn1::Null,
        )?);
    }
    if spec.role == Role::SignerWithLargePolicyArc {
        // Non-critical, so that the certificate is valid for a verifier
        // that does not process the policy (RFC 5280, section 4.2.1.4).
        extensions.push(Extension {
            extn_id: rfc5280::ID_CE_CERTIFICATE_POLICIES,
            critical: false,
            extn_value: OctetString::new(LARGE_ARC_POLICIES.to_vec())
                .map_err(|_| PkiError::Encoding)?,
        });
    }
    if spec.role == Role::NameConstrainedCa {
        // Critical, as RFC 5280, section 4.2.1.10, requires of a
        // conforming CA.
        extensions.push(extension(
            rfc5280::ID_CE_NAME_CONSTRAINTS,
            true,
            &name_constraints()?,
        )?);
    }
    let alt_names = match spec.role {
        Role::SignerWithinNameConstraints => Some(&WITHIN_NAME_CONSTRAINTS),
        Role::SignerOutsideNameConstraints => Some(&OUTSIDE_NAME_CONSTRAINTS),
        _ => None,
    };
    if let Some(names) = alt_names {
        // Non-critical, since the subject is not empty (RFC 5280, section
        // 4.2.1.6).
        extensions.push(extension(
            rfc5280::ID_CE_SUBJECT_ALT_NAME,
            false,
            &subject_alt_name(names)?,
        )?);
    }
    Ok(extensions)
}

pub(super) fn extension(
    extn_id: ObjectIdentifier,
    critical: bool,
    value: &impl Encode,
) -> Result<Extension, PkiError> {
    Ok(Extension {
        extn_id,
        critical,
        extn_value: OctetString::new(to_der(value)?).map_err(|_| PkiError::Encoding)?,
    })
}

fn uri(value: &str) -> Result<GeneralName, PkiError> {
    ia5(GeneralName::UniformResourceIdentifier, value)
}

/// A general name of an IA5String form: an RFC 822 name, a DNS name or a
/// URI.
fn ia5(form: fn(Ia5String) -> GeneralName, value: &str) -> Result<GeneralName, PkiError> {
    Ia5String::new(value)
        .map(form)
        .map_err(|_| PkiError::Encoding)
}

/// The key identifier of RFC 7093, section 2, method 1.
pub(super) fn key_identifier(spki: &SubjectPublicKeyInfoOwned) -> Result<OctetString, PkiError> {
    let hash = Sha256::digest(spki.subject_public_key.raw_bytes());
    OctetString::new(hash.get(..20).unwrap_or_default()).map_err(|_| PkiError::Encoding)
}

/// The subject or issuer name: the organisation, then the common name,
/// each a UTF8String in its own relative distinguished name.
pub(super) fn name(common_name: &str) -> Result<Name, PkiError> {
    name_with(common_name, CommonNameType::Utf8String)
}

/// The subject name of the certificate of `spec`: [`name`], with the
/// common name in the string type that `spec` gives.
pub(super) fn subject_name(spec: &CertSpec) -> Result<Name, PkiError> {
    name_with(spec.common_name, spec.common_name_type)
}

/// The organisation, a UTF8String, then the common name, in the string
/// type `common_name_type`, each in its own relative distinguished name.
fn name_with(common_name: &str, common_name_type: CommonNameType) -> Result<Name, PkiError> {
    let rdn = |oid, value: der::asn1::Any| -> Result<RelativeDistinguishedName, PkiError> {
        SetOfVec::try_from(vec![AttributeTypeAndValue { oid, value }])
            .map(RelativeDistinguishedName)
            .map_err(|_| PkiError::Encoding)
    };
    let utf8 = |value: &str| -> Result<der::asn1::Any, PkiError> {
        der::asn1::Any::encode_from(&Utf8StringRef::new(value).map_err(|_| PkiError::Encoding)?)
            .map_err(|_| PkiError::Encoding)
    };
    let common_name = match common_name_type {
        CommonNameType::Utf8String => utf8(common_name)?,
        // PrintableString takes only the characters of ITU-T X.680
        // (02/2021), clause 41.4, table 10; any other is refused.
        CommonNameType::PrintableString => der::asn1::Any::encode_from(
            &PrintableStringRef::new(common_name).map_err(|_| PkiError::Encoding)?,
        )
        .map_err(|_| PkiError::Encoding)?,
    };
    Ok(RdnSequence(vec![
        rdn(const_oid::db::rfc4519::O, utf8(ORGANISATION)?)?,
        rdn(const_oid::db::rfc4519::CN, common_name)?,
    ]))
}

/// A positive serial number of at most two octets (RFC 5280, section 4.1.2.2).
pub(super) fn serial_bytes(serial: u16) -> Vec<u8> {
    let bytes = serial.to_be_bytes();
    let start = usize::from(bytes[0] == 0);
    bytes.get(start..).unwrap_or_default().to_vec()
}

/// A certificate time. The builder writes it as UTCTime before 2050 and as
/// GeneralizedTime from 2050 (RFC 5280, section 4.1.2.5).
fn time(at: OffsetDateTime) -> Result<Time, PkiError> {
    let seconds = u64::try_from(at.unix_timestamp()).map_err(|_| PkiError::Time)?;
    der::DateTime::from_unix_duration(std::time::Duration::from_secs(seconds))
        .map(|date_time| Time::GeneralTime(der::asn1::GeneralizedTime::from_date_time(date_time)))
        .map_err(|_| PkiError::Time)
}

fn with_x509_cert(
    spec: &CertSpec,
    extensions: &[Extension],
    (not_before, not_after): (OffsetDateTime, OffsetDateTime),
    subject: SubjectPublicKeyInfoOwned,
    issuer: Option<&Issuer<'_>>,
    signer: &CertSigner<'_>,
) -> Result<Vec<u8>, PkiError> {
    let issuer_name = match (issuer, spec.issuer_common_name) {
        // A name given in the specification replaces the copy, for a
        // certificate whose issuer name differs from the subject of its
        // issuer on purpose.
        (Some(_), Some(common_name)) => name(common_name)?,
        // The issuer name is copied from the issuer's certificate, so that
        // it matches the subject there octet for octet.
        (Some(issuer), None) => {
            x509_cert::Certificate::from_der(issuer.certificate)
                .map_err(|_| PkiError::Encoding)?
                .tbs_certificate
                .subject
        }
        (None, _) => subject_name(spec)?,
    };
    let mut builder = CertificateBuilder::new(
        Profile::Manual {
            issuer: Some(issuer_name),
        },
        SerialNumber::new(&serial_bytes(spec.serial)).map_err(|_| PkiError::Encoding)?,
        Validity {
            not_before: time(not_before)?,
            not_after: time(not_after)?,
        },
        subject_name(spec)?,
        subject,
        signer,
    )
    .map_err(|_| PkiError::Encoding)?;
    for extension in extensions {
        add_extension(&mut builder, extension)?;
    }
    let certificate = builder
        .build::<SignatureBytes>()
        .map_err(|_| PkiError::Signing)?;
    to_der(&certificate)
}

/// Adds an extension already encoded, keeping its criticality. The builder
/// takes typed extensions only, so the value is wrapped in a type that
/// carries the extension's object identifier.
fn add_extension(
    builder: &mut CertificateBuilder<'_, CertSigner<'_>>,
    extension: &Extension,
) -> Result<(), PkiError> {
    fn add<O: AssociatedOid>(
        builder: &mut CertificateBuilder<'_, CertSigner<'_>>,
        extension: &Extension,
    ) -> Result<(), PkiError> {
        builder
            .add_extension(&Encoded::<O> {
                extension,
                oid: PhantomData,
            })
            .map_err(|_| PkiError::Encoding)
    }
    match extension.extn_id {
        SubjectKeyIdentifier::OID => add::<SubjectKeyIdentifier>(builder, extension),
        AuthorityKeyIdentifier::OID => add::<AuthorityKeyIdentifier>(builder, extension),
        KeyUsage::OID => add::<KeyUsage>(builder, extension),
        BasicConstraints::OID => add::<BasicConstraints>(builder, extension),
        ExtendedKeyUsage::OID => add::<ExtendedKeyUsage>(builder, extension),
        CrlDistributionPoints::OID => add::<CrlDistributionPoints>(builder, extension),
        AuthorityInfoAccessSyntax::OID => add::<AuthorityInfoAccessSyntax>(builder, extension),
        OcspNoCheck::OID => add::<OcspNoCheck>(builder, extension),
        UnknownCriticalExtension::OID => add::<UnknownCriticalExtension>(builder, extension),
        CertificatePolicies::OID => add::<CertificatePolicies>(builder, extension),
        NameConstraints::OID => add::<NameConstraints>(builder, extension),
        SubjectAltName::OID => add::<SubjectAltName>(builder, extension),
        _ => Err(PkiError::Encoding),
    }
}

/// The object identifier of `id-pkix-ocsp-nocheck` (RFC 6960, section 4.2.2.2.1).
struct OcspNoCheck;

impl AssociatedOid for OcspNoCheck {
    const OID: ObjectIdentifier = rfc6960::ID_PKIX_OCSP_NOCHECK;
}

/// The object identifier of [`UNKNOWN_CRITICAL_EXTENSION`].
struct UnknownCriticalExtension;

impl AssociatedOid for UnknownCriticalExtension {
    const OID: ObjectIdentifier = UNKNOWN_CRITICAL_EXTENSION;
}

/// An encoded extension value, typed by the object identifier of `O`.
struct Encoded<'a, O> {
    extension: &'a Extension,
    oid: PhantomData<O>,
}

impl<O: AssociatedOid> AssociatedOid for Encoded<'_, O> {
    const OID: ObjectIdentifier = O::OID;
}

impl<O> Encode for Encoded<'_, O> {
    fn encoded_len(&self) -> der::Result<Length> {
        Length::try_from(self.extension.extn_value.as_bytes().len())
    }

    fn encode(&self, writer: &mut impl Writer) -> der::Result<()> {
        writer.write(self.extension.extn_value.as_bytes())
    }
}

impl<O: AssociatedOid> AsExtension for Encoded<'_, O> {
    fn critical(&self, _subject: &Name, _extensions: &[Extension]) -> bool {
        self.extension.critical
    }
}
