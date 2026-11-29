//! The certificate extensions that sigillum decodes (RFC 5280,
//! section 4.2), and the record of those it does not recognise.

use std::collections::HashSet;

use der::asn1::UintRef;
use der::{Decode, Encode, Sequence};
use x509_cert::ext::pkix::crl::CrlDistributionPoints;
use x509_cert::ext::pkix::name::DistributionPointName as X509DistributionPointName;
use x509_cert::ext::pkix::{
    AuthorityInfoAccessSyntax, AuthorityKeyIdentifier as X509AuthorityKeyIdentifier,
    BasicConstraints as X509BasicConstraints, ExtendedKeyUsage, KeyUsage as X509KeyUsage,
    SubjectKeyIdentifier,
};

use super::name::{self, GeneralName, RelativeDistinguishedName};
use super::reader::{Gap, Value, Values, check_contents, classify, count, gaps, named_bits};
use crate::der_walk;
use crate::error::{Error, ErrorKind};
use crate::limits::Limits;
use crate::oid::ObjectIdentifier;

const DUPLICATE: &str = "a certificate extension appears more than once";
const NOT_DECODED: &str = "x509-cert does not decode a certificate extension";
const ROUND_TRIP: &str = "a certificate extension does not encode again to the same octets";
const TOO_MANY_VALUES: &str = "the certificate holds more DER values than sigillum decodes";
const PATH_LEN_TOO_LARGE: &str = "a pathLenConstraint above 255 is not supported";
const PATH_LEN_WITHOUT_CA: &str = "a pathLenConstraint without cA is not supported";
const NO_KEY_USAGE: &str = "a key usage extension sets no bit";
const EMPTY_LIST: &str = "a certificate extension holds an empty SEQUENCE OF";
const ISSUER_WITHOUT_SERIAL: &str =
    "an authority key identifier has only one of authorityCertIssuer and authorityCertSerialNumber";
const EMPTY_DISTRIBUTION_POINT: &str =
    "a distribution point has neither distributionPoint nor cRLIssuer";
const NO_CHECK_NOT_NULL: &str = "the value of id-pkix-ocsp-nocheck is not NULL";
const UNNAMED_REASON: &str = "a BIT STRING of named bits sets a bit that is not named";

/// The number of named bits of `KeyUsage`, `digitalSignature` (0) to
/// `decipherOnly` (8) (RFC 5280, section 4.2.1.3).
const KEY_USAGE_BITS: u32 = 9;

/// The number of named bits of `ReasonFlags`, `unused` (0) to
/// `aACompromise` (8) (RFC 5280, section 4.2.1.13).
const REASON_BITS: u32 = 9;

/// The extensions that sigillum recognises, by object identifier in dotted
/// text (RFC 5280, sections 4.2.1 and 4.2.2; RFC 6960,
/// section 4.2.2.2.1). The identifiers are made with
/// [`ObjectIdentifier::known`] when they are compared.
const RECOGNISED: [(&str, Kind); 8] = [
    ("2.5.29.19", Kind::BasicConstraints),
    ("2.5.29.15", Kind::KeyUsage),
    ("2.5.29.37", Kind::ExtendedKeyUsage),
    ("2.5.29.35", Kind::AuthorityKeyIdentifier),
    ("2.5.29.14", Kind::SubjectKeyIdentifier),
    ("1.3.6.1.5.5.7.1.1", Kind::AuthorityInformationAccess),
    ("2.5.29.31", Kind::CrlDistributionPoints),
    ("1.3.6.1.5.5.7.48.1.5", Kind::OcspNoCheck),
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    BasicConstraints,
    KeyUsage,
    ExtendedKeyUsage,
    AuthorityKeyIdentifier,
    SubjectKeyIdentifier,
    AuthorityInformationAccess,
    CrlDistributionPoints,
    OcspNoCheck,
}

/// Holds the basic constraints extension (RFC 5280, section 4.2.1.9).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct BasicConstraints {
    ca: bool,
    path_len_constraint: Option<u32>,
}

impl BasicConstraints {
    /// Returns `cA`: whether the subject is a CA.
    #[must_use]
    pub const fn is_ca(&self) -> bool {
        self.ca
    }

    /// Returns `pathLenConstraint`: the largest number of intermediate
    /// certificates that may follow this one in a path, if stated. It is
    /// present only with `cA` (RFC 5280, section 4.2.1.9), and at most 255.
    #[must_use]
    pub const fn path_len_constraint(&self) -> Option<u32> {
        self.path_len_constraint
    }
}

/// Names one bit of the key usage extension (RFC 5280, section 4.2.1.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum KeyUsageBit {
    /// `digitalSignature` (0).
    DigitalSignature,
    /// `nonRepudiation` (1), called `contentCommitment` in ITU-T X.509
    /// (10/2019), clause 9.2.2.3.
    NonRepudiation,
    /// `keyEncipherment` (2).
    KeyEncipherment,
    /// `dataEncipherment` (3).
    DataEncipherment,
    /// `keyAgreement` (4).
    KeyAgreement,
    /// `keyCertSign` (5).
    KeyCertSign,
    /// `cRLSign` (6).
    CrlSign,
    /// `encipherOnly` (7).
    EncipherOnly,
    /// `decipherOnly` (8).
    DecipherOnly,
}

impl KeyUsageBit {
    /// The number of the bit in the ASN.1 value.
    const fn number(self) -> u32 {
        match self {
            Self::DigitalSignature => 0,
            Self::NonRepudiation => 1,
            Self::KeyEncipherment => 2,
            Self::DataEncipherment => 3,
            Self::KeyAgreement => 4,
            Self::KeyCertSign => 5,
            Self::CrlSign => 6,
            Self::EncipherOnly => 7,
            Self::DecipherOnly => 8,
        }
    }
}

/// Holds the key usage extension (RFC 5280, section 4.2.1.3): the set of
/// bits it asserts, at least one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct KeyUsage {
    bits: u32,
}

impl KeyUsage {
    /// Returns whether the extension asserts `bit`.
    #[must_use]
    pub const fn contains(self, bit: KeyUsageBit) -> bool {
        self.bits & (1 << bit.number()) != 0
    }
}

/// Holds the authority key identifier extension (RFC 5280,
/// section 4.2.1.1).
///
/// `authorityCertIssuer` and `authorityCertSerialNumber` are both present
/// or both absent (ITU-T X.509 (10/2019), clause 9.2.2.1).
#[derive(Debug, Clone)]
pub struct AuthorityKeyIdentifier {
    key_identifier: Option<Vec<u8>>,
    authority_cert_issuer: Option<Vec<GeneralName>>,
    authority_cert_serial_number: Option<Vec<u8>>,
}

impl AuthorityKeyIdentifier {
    /// Returns `keyIdentifier`, the octets of the key identifier, if
    /// present.
    #[must_use]
    pub fn key_identifier(&self) -> Option<&[u8]> {
        self.key_identifier.as_deref()
    }

    /// Returns `authorityCertIssuer`, at least one general name, if
    /// present.
    #[must_use]
    pub fn authority_cert_issuer(&self) -> Option<&[GeneralName]> {
        self.authority_cert_issuer.as_deref()
    }

    /// Returns `authorityCertSerialNumber`, the contents octets of the
    /// INTEGER, if present.
    #[must_use]
    pub fn authority_cert_serial_number(&self) -> Option<&[u8]> {
        self.authority_cert_serial_number.as_deref()
    }
}

/// Holds one access description of the authority information access
/// extension (RFC 5280, section 4.2.2.1).
#[derive(Debug, Clone)]
pub struct AccessDescription {
    access_method: ObjectIdentifier,
    access_location: GeneralName,
}

impl AccessDescription {
    /// Returns `accessMethod`, such as `id-ad-ocsp` or `id-ad-caIssuers`.
    #[must_use]
    pub const fn access_method(&self) -> &ObjectIdentifier {
        &self.access_method
    }

    /// Returns `accessLocation`.
    #[must_use]
    pub const fn access_location(&self) -> &GeneralName {
        &self.access_location
    }
}

/// Names one bit of `ReasonFlags` (RFC 5280, section 4.2.1.13).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ReasonFlag {
    /// `unused` (0).
    Unused,
    /// `keyCompromise` (1).
    KeyCompromise,
    /// `cACompromise` (2).
    CaCompromise,
    /// `affiliationChanged` (3).
    AffiliationChanged,
    /// `superseded` (4).
    Superseded,
    /// `cessationOfOperation` (5).
    CessationOfOperation,
    /// `certificateHold` (6).
    CertificateHold,
    /// `privilegeWithdrawn` (7).
    PrivilegeWithdrawn,
    /// `aACompromise` (8).
    AaCompromise,
}

impl ReasonFlag {
    /// The number of the bit in the ASN.1 value.
    const fn number(self) -> u32 {
        match self {
            Self::Unused => 0,
            Self::KeyCompromise => 1,
            Self::CaCompromise => 2,
            Self::AffiliationChanged => 3,
            Self::Superseded => 4,
            Self::CessationOfOperation => 5,
            Self::CertificateHold => 6,
            Self::PrivilegeWithdrawn => 7,
            Self::AaCompromise => 8,
        }
    }
}

/// Holds the `reasons` of a distribution point (RFC 5280,
/// section 4.2.1.13).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ReasonFlags {
    bits: u32,
}

impl ReasonFlags {
    /// Returns whether `flag` is set.
    #[must_use]
    pub const fn contains(self, flag: ReasonFlag) -> bool {
        self.bits & (1 << flag.number()) != 0
    }
}

/// Holds the `distributionPoint` of a distribution point (RFC 5280,
/// section 4.2.1.13).
#[derive(Debug, Clone)]
pub enum DistributionPointName {
    /// `fullName`: at least one general name.
    FullName(Vec<GeneralName>),
    /// `nameRelativeToCRLIssuer`: a name relative to the CRL issuer.
    NameRelativeToCrlIssuer(RelativeDistinguishedName),
}

/// Holds one distribution point of the CRL distribution points extension
/// (RFC 5280, section 4.2.1.13). It has `distributionPoint`, `cRLIssuer`
/// or both.
#[derive(Debug, Clone)]
pub struct DistributionPoint {
    distribution_point: Option<DistributionPointName>,
    reasons: Option<ReasonFlags>,
    crl_issuer: Option<Vec<GeneralName>>,
}

impl DistributionPoint {
    /// Returns `distributionPoint`, if present.
    #[must_use]
    pub const fn distribution_point(&self) -> Option<&DistributionPointName> {
        self.distribution_point.as_ref()
    }

    /// Returns `reasons`, if present.
    #[must_use]
    pub const fn reasons(&self) -> Option<ReasonFlags> {
        self.reasons
    }

    /// Returns `cRLIssuer`, at least one general name, if present.
    #[must_use]
    pub fn crl_issuer(&self) -> Option<&[GeneralName]> {
        self.crl_issuer.as_deref()
    }
}

/// One extension of a certificate as it is encoded, located in the input
/// of [`Certificate::from_der`](super::Certificate::from_der).
pub(super) struct Encoded<'a> {
    /// The offset of the `Extension` SEQUENCE.
    pub(super) offset: usize,
    /// The contents octets of `extnID`.
    pub(super) id: &'a [u8],
    /// The offset of `extnID`.
    pub(super) id_offset: usize,
    /// `critical`. In DER, FALSE is never written (ITU-T X.690 (02/2021),
    /// clause 11.5), so it is TRUE when written.
    pub(super) critical: bool,
    /// The contents octets of `extnValue`.
    pub(super) value: &'a [u8],
    /// The offset of the first contents octet of `extnValue`.
    pub(super) value_offset: usize,
}

/// The extensions of one certificate.
#[derive(Debug, Clone, Default)]
pub(super) struct Extensions {
    pub(super) basic_constraints: Option<BasicConstraints>,
    pub(super) key_usage: Option<KeyUsage>,
    pub(super) extended_key_usage: Option<Vec<ObjectIdentifier>>,
    pub(super) authority_key_identifier: Option<AuthorityKeyIdentifier>,
    pub(super) subject_key_identifier: Option<Vec<u8>>,
    pub(super) authority_information_access: Option<Vec<AccessDescription>>,
    pub(super) crl_distribution_points: Option<Vec<DistributionPoint>>,
    pub(super) ocsp_no_check: bool,
    pub(super) unrecognised_critical: Vec<ObjectIdentifier>,
}

/// Decodes the extensions of a certificate.
///
/// `budget` is the number of DER values that may still be decoded, which
/// each recognised extension lowers by the values it holds.
pub(super) fn decode(
    encoded: &[Encoded<'_>],
    limits: &Limits,
    budget: &mut usize,
) -> Result<Extensions, Error> {
    let mut extensions = Extensions::default();
    let mut seen = HashSet::new();
    for extension in encoded {
        let id = ObjectIdentifier::from_contents(extension.id)
            .map_err(|error| error.offset_by(location(extension.id_offset)))?;
        if !seen.insert(id.clone()) {
            return Err(
                Error::new(ErrorKind::Malformed, DUPLICATE).offset_by(location(extension.offset))
            );
        }
        // ADR-0024, rule 2: the walk runs on every extnValue, recognised
        // or not, before anything decodes it.
        let at_value = |error: Error| error.offset_by(location(extension.value_offset));
        der_walk::check(extension.value, limits).map_err(at_value)?;
        let Some(kind) = kind_of(&id) else {
            // x509-cert keeps the value as octets, so its contents are
            // checked here.
            check_contents(extension.value).map_err(at_value)?;
            if extension.critical {
                extensions.unrecognised_critical.push(id);
            }
            continue;
        };
        decode_one(kind, extension.value, budget, &mut extensions).map_err(at_value)?;
        // The values that x509-cert keeps as they are, such as the value of
        // an otherName, are checked once the extension has decoded.
        check_contents(extension.value).map_err(at_value)?;
    }
    Ok(extensions)
}

/// The recognised extension that `id` identifies.
fn kind_of(id: &ObjectIdentifier) -> Option<Kind> {
    RECOGNISED
        .iter()
        .find(|(text, _)| ObjectIdentifier::known(text).as_ref() == Some(id))
        .map(|&(_, kind)| kind)
}

/// Decodes the value of one recognised extension into `extensions`.
/// Errors are located from the start of the value.
fn decode_one(
    kind: Kind,
    value: &[u8],
    budget: &mut usize,
    extensions: &mut Extensions,
) -> Result<(), Error> {
    let general_names = matches!(
        kind,
        Kind::AuthorityKeyIdentifier
            | Kind::AuthorityInformationAccess
            | Kind::CrlDistributionPoints
    );
    *budget = budget
        .checked_sub(count(value)?)
        .ok_or_else(|| Error::new(ErrorKind::NotSupported, TOO_MANY_VALUES))?;
    let undecoded = Decoding {
        general_names,
        extra: Vec::new(),
    };
    match kind {
        Kind::BasicConstraints => {
            extensions.basic_constraints = Some(basic_constraints(value, undecoded)?);
        }
        Kind::KeyUsage => extensions.key_usage = Some(key_usage(value, undecoded)?),
        Kind::ExtendedKeyUsage => {
            let decoded: ExtendedKeyUsage = round_trip(value, undecoded)?;
            let purposes = decoded
                .0
                .iter()
                .map(|purpose| ObjectIdentifier::from_contents(purpose.as_bytes()))
                .collect::<Result<Vec<_>, _>>()?;
            extensions.extended_key_usage = Some(non_empty(purposes)?);
        }
        Kind::AuthorityKeyIdentifier => {
            extensions.authority_key_identifier = Some(authority_key_identifier(value, undecoded)?);
        }
        Kind::SubjectKeyIdentifier => {
            let decoded: SubjectKeyIdentifier = round_trip(value, undecoded)?;
            extensions.subject_key_identifier = Some(decoded.0.as_bytes().to_vec());
        }
        Kind::AuthorityInformationAccess => {
            let decoded: AuthorityInfoAccessSyntax = round_trip(value, undecoded)?;
            let descriptions = decoded
                .0
                .iter()
                .map(|description| {
                    Ok(AccessDescription {
                        access_method: ObjectIdentifier::from_contents(
                            description.access_method.as_bytes(),
                        )?,
                        access_location: name::general_name(&description.access_location)?,
                    })
                })
                .collect::<Result<Vec<_>, Error>>()?;
            extensions.authority_information_access = Some(non_empty(descriptions)?);
        }
        Kind::CrlDistributionPoints => {
            extensions.crl_distribution_points = Some(crl_distribution_points(value, undecoded)?);
        }
        Kind::OcspNoCheck => {
            // RFC 6960, section 4.2.2.2.1: "The value of the extension SHALL
            // be NULL."
            if value != [0x05, 0x00] {
                return Err(Error::new(ErrorKind::Malformed, NO_CHECK_NOT_NULL));
            }
            extensions.ocsp_no_check = true;
        }
    }
    Ok(())
}

/// What [`round_trip`] looks for when `x509-cert` refuses a value.
struct Decoding {
    /// Whether the value holds general names, where `[3]` and `[8]` are
    /// `x400Address` and `registeredID`.
    general_names: bool,
    /// The gaps that only the decoder of the extension can find.
    extra: Vec<Gap>,
}

/// Decodes `value` with `x509-cert` and checks that it encodes again to
/// the same octets.
///
/// When it does not, the refusal is not supported only if the valid
/// encodings that `x509-cert` is known to refuse are the cause: the value
/// with each of them replaced by a stand-in decodes and encodes again to
/// the same octets (the note of 2026-11-29 in ADR-0011). Otherwise it is
/// malformed.
fn round_trip<T>(value: &[u8], decoding: Decoding) -> Result<T, Error>
where
    T: for<'a> Decode<'a, Error = der::Error> + Encode,
{
    let original = match T::from_der(value) {
        Ok(decoded) if decoded.to_der().ok().as_deref() == Some(value) => return Ok(decoded),
        Ok(_) => Error::new(ErrorKind::Malformed, ROUND_TRIP),
        Err(error) => x509(&error),
    };
    let mut found = gaps(value, decoding.general_names)?;
    found.extend(decoding.extra);
    let decodes = |bytes: &[u8]| {
        T::from_der(bytes)
            .ok()
            .and_then(|decoded| decoded.to_der().ok())
            .as_deref()
            == Some(bytes)
    };
    Err(classify(value, found, decodes, original))
}

/// A refusal of `x509-cert`, located where `der` reports it.
fn x509(error: &der::Error) -> Error {
    let refusal = Error::new(ErrorKind::Malformed, NOT_DECODED);
    match error.position() {
        Some(position) => refusal.at(crate::error::Location::Offset(u64::from(u32::from(
            position,
        )))),
        None => refusal,
    }
}

/// A list of an extension that holds at least one element
/// (`SEQUENCE SIZE (1..MAX) OF`, RFC 5280, Appendix A, and section 4.2).
fn non_empty<T>(list: Vec<T>) -> Result<Vec<T>, Error> {
    if list.is_empty() {
        Err(Error::new(ErrorKind::Malformed, EMPTY_LIST))
    } else {
        Ok(list)
    }
}

/// `BasicConstraints` with a `pathLenConstraint` of any size, to tell a
/// value above 255, which `x509-cert` refuses, from a malformed one.
#[derive(Sequence)]
struct WideBasicConstraints<'a> {
    #[asn1(default = "Default::default")]
    ca: bool,
    path_len_constraint: Option<UintRef<'a>>,
}

/// Decodes the basic constraints extension (RFC 5280, section 4.2.1.9).
fn basic_constraints(value: &[u8], undecoded: Decoding) -> Result<BasicConstraints, Error> {
    let decoded: X509BasicConstraints = match round_trip(value, undecoded) {
        Ok(decoded) => decoded,
        Err(error) => {
            // x509-cert reads pathLenConstraint as a u8, but the field is
            // INTEGER (0..MAX). A value in DER above 255 is valid.
            let wide = WideBasicConstraints::from_der(value).ok().filter(|wide| {
                wide.to_der().ok().as_deref() == Some(value)
                    && wide
                        .path_len_constraint
                        .is_some_and(|len| len.as_bytes().len() > 1)
            });
            // The rule on cA applies first, as for a smaller value.
            return Err(match wide {
                Some(wide) if !wide.ca => Error::new(ErrorKind::NotSupported, PATH_LEN_WITHOUT_CA),
                Some(_) => Error::new(ErrorKind::NotSupported, PATH_LEN_TOO_LARGE),
                None => error,
            });
        }
    };
    // "CAs MUST NOT include the pathLenConstraint field unless the cA
    // boolean is asserted" (RFC 5280, section 4.2.1.9). The input is valid
    // DER, so a rule for CAs gives not supported (DIV-16).
    if decoded.path_len_constraint.is_some() && !decoded.ca {
        return Err(Error::new(ErrorKind::NotSupported, PATH_LEN_WITHOUT_CA));
    }
    Ok(BasicConstraints {
        ca: decoded.ca,
        path_len_constraint: decoded.path_len_constraint.map(u32::from),
    })
}

/// Decodes the key usage extension (RFC 5280, section 4.2.1.3).
fn key_usage(value: &[u8], undecoded: Decoding) -> Result<KeyUsage, Error> {
    // The bits are read first, so that a bit that is not named, which
    // x509-cert drops, is not supported rather than malformed.
    let mut values = Values::new(value);
    let bits = match values.next_value()? {
        Some(bit_string) if bit_string.tag == 0x03 => {
            named_bits(bit_string.contents, KEY_USAGE_BITS)?
        }
        _ => 0,
    };
    let decoded: X509KeyUsage = round_trip(value, undecoded)?;
    // "When the keyUsage extension appears in a certificate, at least one
    // of the bits MUST be set to 1" (RFC 5280, section 4.2.1.3).
    if decoded.0.is_empty() {
        return Err(Error::new(ErrorKind::Malformed, NO_KEY_USAGE));
    }
    Ok(KeyUsage { bits })
}

/// Decodes the authority key identifier extension (RFC 5280,
/// section 4.2.1.1).
fn authority_key_identifier(
    value: &[u8],
    undecoded: Decoding,
) -> Result<AuthorityKeyIdentifier, Error> {
    let mut undecoded = undecoded;
    undecoded.extra = match Values::new(value).next_value()? {
        Some(sequence) => long_serials(&sequence, 0x82)?,
        None => Vec::new(),
    };
    let decoded: X509AuthorityKeyIdentifier = round_trip(value, undecoded)?;
    if decoded.authority_cert_issuer.is_some() != decoded.authority_cert_serial_number.is_some() {
        return Err(Error::new(ErrorKind::Malformed, ISSUER_WITHOUT_SERIAL));
    }
    // The serial number of the issuer's certificate follows the rule of
    // the serial number of a certificate (RFC 5280, section 4.1.2.2; DIV-15).
    if let Some(serial) = &decoded.authority_cert_serial_number {
        super::check_serial(serial.as_bytes())?;
    }
    Ok(AuthorityKeyIdentifier {
        key_identifier: decoded
            .key_identifier
            .as_ref()
            .map(|identifier| identifier.as_bytes().to_vec()),
        authority_cert_issuer: decoded
            .authority_cert_issuer
            .as_deref()
            .map(name::general_names)
            .transpose()?,
        authority_cert_serial_number: decoded
            .authority_cert_serial_number
            .as_ref()
            .map(|serial| serial.as_bytes().to_vec()),
    })
}

/// Decodes the CRL distribution points extension (RFC 5280,
/// section 4.2.1.13).
fn crl_distribution_points(
    value: &[u8],
    undecoded: Decoding,
) -> Result<Vec<DistributionPoint>, Error> {
    let mut undecoded = undecoded;
    undecoded.extra = reason_gaps(value)?;
    let decoded: CrlDistributionPoints = round_trip(value, undecoded)?;
    let points = decoded
        .0
        .iter()
        .map(|point| {
            // "a DistributionPoint MUST NOT consist of only the reasons
            // field; either distributionPoint or cRLIssuer MUST be present"
            // (RFC 5280, section 4.2.1.13).
            if point.distribution_point.is_none() && point.crl_issuer.is_none() {
                return Err(Error::new(ErrorKind::Malformed, EMPTY_DISTRIBUTION_POINT));
            }
            let distribution_point = match &point.distribution_point {
                None => None,
                Some(X509DistributionPointName::FullName(names)) => {
                    Some(DistributionPointName::FullName(name::general_names(names)?))
                }
                Some(X509DistributionPointName::NameRelativeToCRLIssuer(rdn)) => Some(
                    DistributionPointName::NameRelativeToCrlIssuer(name::rdn(rdn)?),
                ),
            };
            Ok(DistributionPoint {
                distribution_point,
                reasons: point.reasons.map(|reasons| ReasonFlags {
                    bits: u32::from(reasons.bits()),
                }),
                crl_issuer: point
                    .crl_issuer
                    .as_deref()
                    .map(name::general_names)
                    .transpose()?,
            })
        })
        .collect::<Result<Vec<_>, Error>>()?;
    non_empty(points)
}

/// The `reasons` of the distribution points that set a bit that is not
/// named, which `x509-cert` drops, as gaps with empty reasons as their
/// stand-in. Values of another shape are left to `x509-cert`.
fn reason_gaps(value: &[u8]) -> Result<Vec<Gap>, Error> {
    let mut found = Vec::new();
    let mut top = Values::new(value);
    let Some(list) = top.next_value()?.filter(|list| list.constructed()) else {
        return Ok(found);
    };
    let mut points = top.within(&list);
    while let Some(point) = points.next_value()? {
        if !point.constructed() {
            continue;
        }
        let mut fields = points.within(&point);
        while let Some(field) = fields.next_value()? {
            if field.tag == 0x81
                && named_bits(field.contents, REASON_BITS)
                    .is_err_and(|error| error.kind() == ErrorKind::NotSupported)
            {
                found.push(Gap::at(&field, &[0x81, 0x01, 0x00], UNNAMED_REASON));
            }
        }
    }
    Ok(found)
}

/// The values with leading identifier octet `tag` at the top level of
/// `sequence` that have more than 21 contents octets, which `x509-cert`
/// refuses as serial numbers, as gaps with the serial number 1 as their
/// stand-in. The gaps are located as `sequence` is.
pub(super) fn long_serials(sequence: &Value<'_>, tag: u8) -> Result<Vec<Gap>, Error> {
    let mut found = Vec::new();
    if !sequence.constructed() {
        return Ok(found);
    }
    let mut fields = Values::of(sequence);
    while let Some(field) = fields.next_value()? {
        if field.tag == tag && field.contents.len() > super::MAXIMUM_SERIAL_OCTETS {
            found.push(Gap::at(&field, &[tag, 0x01, 0x01], super::SERIAL_TOO_LONG));
        }
    }
    Ok(found)
}

/// The location of an offset.
fn location(offset: usize) -> u64 {
    u64::try_from(offset).unwrap_or(u64::MAX)
}
