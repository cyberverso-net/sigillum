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
use super::reader::{
    self, FreshOid, Gap, Slot, Value, Values, check_contents, count, gaps, named_bits, set_order,
};
use super::{Deferred, Deviation, DeviationKind, collect_all};
use crate::der_walk;
use crate::error::{Error, ErrorKind};
use crate::limits::{EncodingKind, Limits};
use crate::oid::ObjectIdentifier;

const DUPLICATE: &str = "a certificate extension appears more than once";
const NOT_DECODED: &str = "x509-cert does not decode a certificate extension";
const ROUND_TRIP: &str = "a certificate extension does not encode again to the same octets";
const TOO_MANY_VALUES: &str = "the certificate holds more DER values than sigillum decodes";
const PATH_LEN_TOO_LARGE: &str = "a pathLenConstraint above 255 is not supported";
const NO_KEY_USAGE: &str = "a key usage extension sets no bit";
const EMPTY_LIST: &str = "a certificate extension holds an empty SEQUENCE OF";
const ISSUER_WITHOUT_SERIAL: &str =
    "an authority key identifier has only one of authorityCertIssuer and authorityCertSerialNumber";
const EMPTY_DISTRIBUTION_POINT: &str =
    "a distribution point has neither distributionPoint nor cRLIssuer";
const NO_CHECK_NOT_NULL: &str = "the value of id-pkix-ocsp-nocheck is not NULL";
const SET_OF_ORDER: &str =
    "the elements of a SET OF under an implicit tag are not in ascending order";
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
    /// certificates that may follow this one in a path, if stated, and at
    /// most 255 (DIV-12).
    ///
    /// The value is kept as encoded also when [`is_ca`](Self::is_ca) is
    /// false. "CAs MUST NOT include the pathLenConstraint field unless the
    /// cA boolean is asserted ...", and "The pathLenConstraint field is
    /// meaningful only if the cA boolean is asserted ..." (RFC 5280,
    /// section 4.2.1.9), so such a certificate is accepted (ADR-0028,
    /// decision 1). It breaks a rule for CAs, a conformance finding under
    /// ADR-0017, decision 4. The type of findings is not yet defined: path
    /// validation is to report it, by the test that this method returns a
    /// value while `is_ca` is false, for each certificate of a path, to
    /// ignore the value, and never to accept the certificate as an issuer.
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
    /// `critical`: TRUE when written as `FF`. FALSE, the default, is not
    /// written in DER (ITU-T X.690 (02/2021), clause 11.5); written out, it
    /// is a deviation that the decoder removes before decoding and records,
    /// and any other octet is refused by the check of contents.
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
/// each recognised extension lowers by the values of its value.
///
/// The value of an extension that sigillum does not recognise is kept as
/// octets: nothing is decoded or used from it, and it is neither refused,
/// nor counted, nor checked for a refusal, so a universal type that
/// sigillum does not check, such as the GeneralString of a version extension, is not
/// refused there (ADR-0028, decision 2). When it is not one well-formed
/// DER value, [`DeviationKind::UnrecognisedExtensionValue`] is added to
/// `deviations`, with the deviations found in the values of the
/// recognised ones.
pub(super) fn decode(
    encoded: &[Encoded<'_>],
    limits: &Limits,
    budget: &mut usize,
    deferred: &mut Deferred,
    deviations: &mut Vec<Deviation>,
) -> Result<Extensions, Error> {
    let mut extensions = Extensions::default();
    let mut seen = HashSet::new();
    for extension in encoded {
        // An extnID that is not supported is kept, and its value is kept
        // as octets below, as that of an extension that is not recognised.
        let id = deferred.take(
            ObjectIdentifier::from_contents(extension.id)
                .map_err(|error| error.offset_by(location(extension.id_offset))),
        )?;
        let mut kind = None;
        if let Some(id) = id {
            if !seen.insert(id.clone()) {
                return Err(Error::new(ErrorKind::Malformed, DUPLICATE)
                    .offset_by(location(extension.offset)));
            }
            kind = kind_of(&id);
            if kind.is_none() && extension.critical {
                extensions.unrecognised_critical.push(id);
            }
        }
        // The value of an extension that sigillum does not recognise is
        // kept as octets: nothing is decoded or used from it, so it is
        // neither refused nor counted (ADR-0028, decision 2). It is checked
        // only to record a value that is not one well-formed DER value.
        let Some(kind) = kind else {
            if !well_formed(extension.value) {
                deviations.push(Deviation::new(
                    DeviationKind::UnrecognisedExtensionValue,
                    location(extension.value_offset),
                ));
            }
            continue;
        };
        let at_value = |error: Error| error.offset_by(location(extension.value_offset));
        // ADR-0024, rule 2: the walk runs on every recognised extnValue
        // before anything decodes it. An object identifier that it does
        // not support is kept, the walk goes on, and the value is not
        // decoded, so that x509-cert never sees the identifier (rule 4.4).
        let walked = der_walk::check_all(extension.value, limits).map_err(at_value)?;
        // The values of every recognised extension count against the bound
        // before anything is decoded or substituted, as a resource bound
        // (threat P2), refused at once.
        *budget = budget
            .checked_sub(count(extension.value).map_err(at_value)?)
            .ok_or_else(|| at_value(Error::new(ErrorKind::NotSupported, TOO_MANY_VALUES)))?;
        // The certificate is then classified as a whole, with a stand-in
        // in place of the identifier (ADR-0028, decision 3).
        if let Some(error) = walked {
            deferred.take::<()>(Err(at_value(error)))?;
            continue;
        }
        deferred.take(decode_one(kind, extension.value, &mut extensions).map_err(at_value))?;
        // The values that x509-cert keeps as they are, such as the value
        // of an otherName, are checked, also when the decoding was not
        // supported, so that a malformed value is not hidden.
        let by = extension.value_offset;
        if let Some(strings) = deferred.take(check_contents(extension.value).map_err(at_value))? {
            deviations.extend(strings.into_iter().map(|at| {
                Deviation::new(DeviationKind::CharacterSet, at.saturating_add(location(by)))
            }));
        }
        let slots = extension_slots(kind, extension.value);
        name::syntax_deviations(extension.value, &slots, by, deviations);
    }
    Ok(extensions)
}

/// Whether `value` is one well-formed DER value: the length walk, at the
/// largest depth that a [`Limits`] can allow, and then the check of
/// contents, which holds every header and every value of a universal type
/// that it checks to the rules of DER (ITU-T X.690 (02/2021), clauses 10
/// and 11).
///
/// Only a malformed value is not. What the two checks do not support, an
/// object identifier or a tag number that the walk cannot read, nesting
/// deeper than that depth, or a universal type that the check of contents
/// does not check, is not a fault of the encoding. Where the walk stops,
/// at such a tag number or at that depth, the check of contents does not
/// run, so a fault of the contents, or a header not in the fewest octets,
/// before that point is not recorded either; a fault of a length or of an
/// object identifier, which the walk checks, is. A character outside the
/// set of a string type is not one either: no schema places the string,
/// so its type is not known to be the one that the extension requires.
fn well_formed(value: &[u8]) -> bool {
    let deepest = EncodingKind::Der.maximum_depth();
    let limits = Limits::new()
        .with_depth(EncodingKind::Der, deepest)
        .unwrap_or_else(|_| Limits::new());
    let malformed = |error: &Error| error.kind() == ErrorKind::Malformed;
    match der_walk::check_all(value, &limits) {
        Err(error) => !malformed(&error),
        Ok(_) => !check_contents(value).is_err_and(|error| malformed(&error)),
    }
}

/// Adds the gaps of the value of `extension` to `found`, and the SET OF
/// values under an implicit tag that it holds to `sets`, both at their
/// offsets in the certificate, for the classification of the certificate
/// as a whole (ADR-0028, decision 3).
///
/// The value of an extension that sigillum does not recognise has none:
/// it is kept as octets, and nothing is decoded or used from it.
pub(super) fn certificate_gaps(
    extension: &Encoded<'_>,
    fresh: &mut FreshOid<'_>,
    found: &mut Vec<Gap>,
    sets: &mut Vec<usize>,
) -> Result<(), Error> {
    let Some(kind) = recognised(extension) else {
        return Ok(());
    };
    let value = extension.value;
    let by = extension.value_offset;
    sets.extend(implicit_sets(kind, value).iter().map(|offset| offset + by));
    let slots = extension_slots(kind, value);
    let mut gaps = gaps(value, &slots, fresh).map_err(|error| error.offset_by(location(by)))?;
    gaps.extend(extra_gaps(kind, value));
    found.extend(gaps.into_iter().map(|gap| gap.shifted(by)));
    Ok(())
}

/// Checks the original value of a recognised `extension` as no stand-in
/// may hide: the contents of every value, and the DER order of each SET OF
/// under an implicit tag. The refusal is located in the certificate. The
/// value of an extension that sigillum does not recognise is kept as
/// octets, and nothing is decoded or used from it.
pub(super) fn check_original(extension: &Encoded<'_>) -> Result<(), Error> {
    let Some(kind) = recognised(extension) else {
        return Ok(());
    };
    let value = extension.value;
    let at_value = |error: Error| error.offset_by(location(extension.value_offset));
    if let Err(error) = check_contents(value)
        && error.kind() != ErrorKind::NotSupported
    {
        return Err(at_value(error));
    }
    for offset in implicit_sets(kind, value) {
        check_set_of(value, offset).map_err(at_value)?;
    }
    Ok(())
}

/// Whether sigillum recognises `extension`, so that its value is walked,
/// counted and decoded; the value of any other extension is kept as
/// octets.
pub(super) fn is_recognised(extension: &Encoded<'_>) -> bool {
    recognised(extension).is_some()
}

/// The recognised extension that `extension` is, if any.
fn recognised(extension: &Encoded<'_>) -> Option<Kind> {
    ObjectIdentifier::from_contents(extension.id)
        .ok()
        .as_ref()
        .and_then(kind_of)
}

/// The gaps that only the schema of `kind` shows: a serial number of the
/// authority key identifier longer than `x509-cert` decodes, and reasons
/// of a distribution point with a bit that is not named.
fn extra_gaps(kind: Kind, value: &[u8]) -> Vec<Gap> {
    match kind {
        Kind::AuthorityKeyIdentifier => match Values::new(value).next_value() {
            Ok(Some(sequence)) => long_serials(&sequence, 0x82).unwrap_or_default(),
            _ => Vec::new(),
        },
        Kind::CrlDistributionPoints => reason_gaps(value).unwrap_or_default(),
        _ => Vec::new(),
    }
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
fn decode_one(kind: Kind, value: &[u8], extensions: &mut Extensions) -> Result<(), Error> {
    match kind {
        Kind::BasicConstraints => {
            extensions.basic_constraints = Some(basic_constraints(value)?);
        }
        Kind::KeyUsage => extensions.key_usage = Some(key_usage(value)?),
        Kind::ExtendedKeyUsage => {
            let decoded: ExtendedKeyUsage = round_trip(value)?;
            let purposes = collect_all(
                decoded
                    .0
                    .iter()
                    .map(|purpose| ObjectIdentifier::from_contents(purpose.as_bytes())),
            )?;
            extensions.extended_key_usage = Some(non_empty(purposes)?);
        }
        Kind::AuthorityKeyIdentifier => {
            extensions.authority_key_identifier = Some(authority_key_identifier(value)?);
        }
        Kind::SubjectKeyIdentifier => {
            let decoded: SubjectKeyIdentifier = round_trip(value)?;
            extensions.subject_key_identifier = Some(decoded.0.as_bytes().to_vec());
        }
        Kind::AuthorityInformationAccess => {
            let decoded: AuthorityInfoAccessSyntax = round_trip(value)?;
            let descriptions = collect_all(decoded.0.iter().map(|description| {
                // Both fields are converted before a refusal that is not
                // supported is given.
                let mut deferred = Deferred::default();
                let method = deferred.take(ObjectIdentifier::from_contents(
                    description.access_method.as_bytes(),
                ))?;
                let location = deferred.take(name::general_name(&description.access_location))?;
                deferred.finish()?;
                match (method, location) {
                    (Some(access_method), Some(access_location)) => Ok(AccessDescription {
                        access_method,
                        access_location,
                    }),
                    _ => Err(Error::new(ErrorKind::Malformed, NOT_DECODED)),
                }
            }))?;
            extensions.authority_information_access = Some(non_empty(descriptions)?);
        }
        Kind::CrlDistributionPoints => {
            extensions.crl_distribution_points = Some(crl_distribution_points(value)?);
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

/// Decodes `value` with `x509-cert` and checks that it encodes again to
/// the same octets.
///
/// When it does not, the value is malformed here; the certificate is then
/// classified as a whole, which can find the refusal not supported
/// (ADR-0028, decision 3).
fn round_trip<T>(value: &[u8]) -> Result<T, Error>
where
    T: for<'a> Decode<'a, Error = der::Error> + Encode,
{
    let original = match T::from_der(value) {
        Ok(decoded) if decoded.to_der().ok().as_deref() == Some(value) => return Ok(decoded),
        Ok(_) => Error::new(ErrorKind::Malformed, ROUND_TRIP),
        Err(error) => x509(&error),
    };
    Err(original)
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
fn basic_constraints(value: &[u8]) -> Result<BasicConstraints, Error> {
    let decoded: X509BasicConstraints = match round_trip(value) {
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
            // The bound applies with or without cA (DIV-12).
            return Err(match wide {
                Some(_) => Error::new(ErrorKind::NotSupported, PATH_LEN_TOO_LARGE),
                None => error,
            });
        }
    };
    // "CAs MUST NOT include the pathLenConstraint field unless the cA
    // boolean is asserted ...", and "The pathLenConstraint field is
    // meaningful only if the cA boolean is asserted ..." (RFC 5280,
    // section 4.2.1.9). A breach is kept as encoded, a conformance finding
    // for path validation (ADR-0028, decision 1).
    Ok(BasicConstraints {
        ca: decoded.ca,
        path_len_constraint: decoded.path_len_constraint.map(u32::from),
    })
}

/// Decodes the key usage extension (RFC 5280, section 4.2.1.3).
fn key_usage(value: &[u8]) -> Result<KeyUsage, Error> {
    // The bits are read first, so that a bit that is not named, which
    // x509-cert drops, is not supported rather than malformed.
    let mut values = Values::new(value);
    let bits = match values.next_value()? {
        Some(bit_string) if bit_string.tag == 0x03 => {
            named_bits(bit_string.contents, KEY_USAGE_BITS)?
        }
        _ => 0,
    };
    let decoded: X509KeyUsage = round_trip(value)?;
    // "When the keyUsage extension appears in a certificate, at least one
    // of the bits MUST be set to 1" (RFC 5280, section 4.2.1.3).
    if decoded.0.is_empty() {
        return Err(Error::new(ErrorKind::Malformed, NO_KEY_USAGE));
    }
    Ok(KeyUsage { bits })
}

/// Decodes the authority key identifier extension (RFC 5280,
/// section 4.2.1.1).
fn authority_key_identifier(value: &[u8]) -> Result<AuthorityKeyIdentifier, Error> {
    let decoded: X509AuthorityKeyIdentifier = round_trip(value)?;
    if decoded.authority_cert_issuer.is_some() != decoded.authority_cert_serial_number.is_some() {
        return Err(Error::new(ErrorKind::Malformed, ISSUER_WITHOUT_SERIAL));
    }
    // Every structural rule runs before a refusal that is not supported is
    // given: the issuer must hold a general name (RFC 5280,
    // section 4.2.1.6), and the serial number of the issuer's certificate
    // follows the rule of the serial number of a certificate (section
    // 4.1.2.2; DIV-15).
    let mut deferred = Deferred::default();
    let authority_cert_issuer = match decoded.authority_cert_issuer.as_deref() {
        Some(names) => deferred.take(name::general_names(names))?,
        None => None,
    };
    if let Some(serial) = &decoded.authority_cert_serial_number {
        deferred.take(super::check_serial(serial.as_bytes()))?;
    }
    deferred.finish()?;
    Ok(AuthorityKeyIdentifier {
        key_identifier: decoded
            .key_identifier
            .as_ref()
            .map(|identifier| identifier.as_bytes().to_vec()),
        authority_cert_issuer,
        authority_cert_serial_number: decoded
            .authority_cert_serial_number
            .as_ref()
            .map(|serial| serial.as_bytes().to_vec()),
    })
}

/// Decodes the CRL distribution points extension (RFC 5280,
/// section 4.2.1.13).
fn crl_distribution_points(value: &[u8]) -> Result<Vec<DistributionPoint>, Error> {
    let decoded: CrlDistributionPoints = round_trip(value)?;
    let points = collect_all(decoded.0.iter().map(|point| {
        // "a DistributionPoint MUST NOT consist of only the reasons field;
        // either distributionPoint or cRLIssuer MUST be present" (RFC 5280,
        // section 4.2.1.13).
        if point.distribution_point.is_none() && point.crl_issuer.is_none() {
            return Err(Error::new(ErrorKind::Malformed, EMPTY_DISTRIBUTION_POINT));
        }
        // Both names are converted before a refusal that is not supported
        // is given.
        let mut deferred = Deferred::default();
        let distribution_point = match &point.distribution_point {
            None => None,
            Some(X509DistributionPointName::FullName(names)) => deferred
                .take(name::general_names(names))?
                .map(DistributionPointName::FullName),
            Some(X509DistributionPointName::NameRelativeToCRLIssuer(rdn)) => deferred
                .take(name::rdn(rdn))?
                .map(DistributionPointName::NameRelativeToCrlIssuer),
        };
        let crl_issuer = match point.crl_issuer.as_deref() {
            Some(names) => deferred.take(name::general_names(names))?,
            None => None,
        };
        deferred.finish()?;
        Ok(DistributionPoint {
            distribution_point,
            reasons: point.reasons.map(|reasons| ReasonFlags {
                bits: u32::from(reasons.bits()),
            }),
            crl_issuer,
        })
    }))?;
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
        // An INTEGER in the fewest octets only (ITU-T X.690 (02/2021),
        // clause 8.3.2): another is malformed, not a gap.
        let minimal = !matches!(
            field.contents,
            [0x00, 0x00..=0x7f, ..] | [0xff, 0x80..=0xff, ..]
        );
        if field.tag == tag && minimal && field.contents.len() > super::MAXIMUM_SERIAL_OCTETS {
            found.push(Gap::at(&field, &[tag, 0x01, 0x01], super::SERIAL_TOO_LONG));
        }
    }
    Ok(found)
}

/// The values of an extension of `kind` that `x509-cert` keeps without
/// knowing their type, in its general names and its relative names: the
/// values of `otherName`, the attribute values of names, and the
/// `DirectoryString` of `ediPartyName`. The other extensions that sigillum
/// decodes hold none. Values of another shape are left alone.
fn extension_slots(kind: Kind, value: &[u8]) -> Vec<Slot> {
    let mut slots = Vec::new();
    let Ok(Some(top)) = Values::new(value).next_value() else {
        return slots;
    };
    if !top.constructed() {
        return slots;
    }
    let mut fields = Values::of(&top);
    while let Ok(Some(field)) = fields.next_value() {
        match kind {
            // authorityCertIssuer [1] GeneralNames.
            Kind::AuthorityKeyIdentifier if field.tag == 0xa1 => {
                reader::general_names_slots(&field, &mut slots);
            }
            // AccessDescription ::= SEQUENCE { accessMethod, accessLocation }.
            Kind::AuthorityInformationAccess => {
                if let Ok(location) = Values::of(&field).nth_value(1) {
                    reader::general_name_slots(&location, &mut slots);
                }
            }
            Kind::CrlDistributionPoints => {
                let mut parts = Values::of(&field);
                while let Ok(Some(part)) = parts.next_value() {
                    match part.tag {
                        // distributionPoint [0] EXPLICIT DistributionPointName.
                        0xa0 => {
                            if let Ok(name) = Values::of(&part).expect() {
                                match name.tag {
                                    0xa0 => reader::general_names_slots(&name, &mut slots),
                                    0xa1 => reader::name_slots(&name, &mut slots),
                                    _ => {}
                                }
                            }
                        }
                        // cRLIssuer [2] GeneralNames.
                        0xa2 => reader::general_names_slots(&part, &mut slots),
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }
    slots
}

/// The offsets in `value` of the SET OF values that the schema of `kind`
/// puts under an implicit tag: the `nameRelativeToCRLIssuer` of each
/// distribution point, `[1] IMPLICIT RelativeDistinguishedName` inside
/// `[0] EXPLICIT DistributionPointName` (RFC 5280, section 4.2.1.13, and
/// Appendix A.2). No other extension that sigillum decodes holds one: the
/// names of a `directoryName` are under an explicit tag. Values of
/// another shape are left to `x509-cert`.
fn implicit_sets(kind: Kind, value: &[u8]) -> Vec<usize> {
    let mut found = Vec::new();
    if kind != Kind::CrlDistributionPoints {
        return found;
    }
    let mut top = Values::new(value);
    let Ok(Some(list)) = top.next_value() else {
        return found;
    };
    if !list.constructed() {
        return found;
    }
    let mut points = Values::of(&list);
    while let Ok(Some(point)) = points.next_value() {
        if !point.constructed() {
            continue;
        }
        let mut fields = Values::of(&point);
        while let Ok(Some(field)) = fields.next_value() {
            if field.tag != 0xa0 {
                continue;
            }
            let mut names = Values::of(&field);
            if let Ok(Some(name)) = names.next_value()
                && name.tag == 0xa1
            {
                found.push(name.offset);
            }
        }
    }
    found
}

/// Checks that the SET OF value at `offset` in `value` has its elements in
/// ascending order of their encodings (ITU-T X.690 (02/2021),
/// clause 11.6).
fn check_set_of(value: &[u8], offset: usize) -> Result<(), Error> {
    let Some(rest) = value.get(offset..) else {
        return Ok(());
    };
    let Some(set) = Values::new(rest).next_value()? else {
        return Ok(());
    };
    let mut elements = Values::of(&set);
    let mut previous: Option<Value<'_>> = None;
    while let Some(element) = elements.next_value()? {
        if let Some(previous) = &previous
            && set_order(previous.encoding, element.encoding).is_gt()
        {
            return Err(Error::new(ErrorKind::Malformed, SET_OF_ORDER).offset_by(location(offset)));
        }
        previous = Some(element);
    }
    Ok(())
}

/// The location of an offset.
fn location(offset: usize) -> u64 {
    u64::try_from(offset).unwrap_or(u64::MAX)
}
