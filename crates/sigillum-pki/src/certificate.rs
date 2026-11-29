//! X.509 certificates decoded from untrusted DER (RFC 5280, sections 4.1
//! and 4.2; threats K8, P2 and P3 of the threat model).
//!
//! The rules that decoding applies are listed in the documentation of
//! [`Certificate`].

mod extension;
mod name;
mod reader;

use std::ops::Range;

use der::{Decode as _, Encode as _};
use x509_cert::Certificate as X509Certificate;
use x509_cert::certificate::Version as X509Version;

pub use extension::{
    AccessDescription, AuthorityKeyIdentifier, BasicConstraints, DistributionPoint,
    DistributionPointName, KeyUsage, KeyUsageBit, ReasonFlag, ReasonFlags,
};
pub use name::{AttributeTypeAndValue, GeneralName, Name, RelativeDistinguishedName};

use self::extension::{Encoded, Extensions};
use self::reader::{Gap, Value, Values};
use crate::algorithm::SignatureAlgorithm;
use crate::der_walk;
use crate::error::{Error, ErrorKind, Location};
use crate::limits::{InputKind, Limits};
use crate::oid::ObjectIdentifier;
use crate::time::{UnixTime, X509Time};

const TOO_MANY_VALUES: &str = "the certificate holds more DER values than sigillum decodes";
const NOT_DECODED: &str = "x509-cert does not decode the certificate";
const ROUND_TRIP: &str = "the certificate does not encode again to the same octets";
const ALGORITHMS_DIFFER: &str =
    "the signature algorithm of tbsCertificate differs from signatureAlgorithm";
const EXTENSIONS_NOT_V3: &str = "a certificate with extensions is not version 3";
const UNIQUE_ID_V1: &str = "a certificate with a unique identifier is version 1";
const SERIAL_NOT_POSITIVE: &str = "a serial number that is not positive is not supported";
const SERIAL_TOO_LONG: &str = "a serial number of more than 21 octets is not supported";

/// The most contents octets of a serial number that `x509-cert` 0.3.0
/// decodes: 21, 20 octets with a leading zero octet.
const MAXIMUM_SERIAL_OCTETS: usize = 21;
const EMPTY_ISSUER: &str = "the issuer is an empty name";
const NO_EXTENSION: &str = "the extensions of the certificate are an empty SEQUENCE";
const BIT_PADDING: &str = "an unused bit of a BIT STRING of the certificate is not zero";
const SIGNATURE_BITS: &str = "the signature value is not a whole number of octets";
const STRUCTURE: &str = "the certificate does not have the structure of RFC 5280";

/// Names the version of a certificate (RFC 5280, section 4.1.2.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CertificateVersion {
    /// Version 1, the value 0, written by omitting the field.
    V1,
    /// Version 2, the value 1.
    V2,
    /// Version 3, the value 2.
    V3,
}

/// Holds the validity period of a certificate, from `notBefore` through
/// `notAfter`, inclusive (RFC 5280, section 4.1.2.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Validity {
    not_before: X509Time,
    not_after: X509Time,
}

impl Validity {
    /// Returns `notBefore`, the first second of the period.
    #[must_use]
    pub const fn not_before(&self) -> X509Time {
        self.not_before
    }

    /// Returns `notAfter`, the last second of the period.
    #[must_use]
    pub const fn not_after(&self) -> X509Time {
        self.not_after
    }

    /// Returns whether `time` falls in the period, `notBefore` and
    /// `notAfter` included.
    #[must_use]
    pub fn contains(&self, time: UnixTime) -> bool {
        let time = X509Time::from(time);
        self.not_before <= time && time <= self.not_after
    }
}

/// Holds an X.509 certificate decoded from DER and checked as listed below.
///
/// It keeps the octets it was decoded from, and the octets of
/// `tbsCertificate`, over which the issuer's signature is computed
/// (RFC 5280, section 4.1.1.3). Two certificates are equal when their
/// octets are.
///
/// [`Certificate::from_der`] decodes a certificate into this type,
/// so that every later check works on validated data. It runs, in order:
///
/// | Step | Check | Refusal |
/// | --- | --- | --- |
/// | 1 | The size limit of [`InputKind::Certificate`] (ADR-0024, rule 1) | [`LimitExceeded`](ErrorKind::LimitExceeded) |
/// | 2 | The length walk of [`der_walk`], at the DER depth of the limits (ADR-0024, rule 2) | As the walk refuses |
/// | 3 | At most [`MAXIMUM_VALUES`](Certificate::MAXIMUM_VALUES) DER values in the certificate and the values of the extensions it decodes | [`NotSupported`](ErrorKind::NotSupported) |
/// | 4 | Decoding by `x509-cert` 0.3, and encoding again to the octets read, which refuses what `x509-cert` accepts but DER forbids, such as a default value written out (ITU-T X.690 (02/2021), clause 11.5) or a relative distinguished name out of order (clause 11.6) | [`NotSupported`](ErrorKind::NotSupported) when a valid encoding listed below is the cause, [`Malformed`](ErrorKind::Malformed) otherwise |
/// | 5 | The contents of every value that `x509-cert` keeps as it is, such as attribute values and the parameters of algorithms, by the rules of DER for its universal type, listed below | [`Malformed`](ErrorKind::Malformed), or [`NotSupported`](ErrorKind::NotSupported) for a type that sigillum does not check |
/// | 6 | The structural rules of RFC 5280, section 4.1, listed below | [`Malformed`](ErrorKind::Malformed), or [`NotSupported`](ErrorKind::NotSupported) for a rule for CAs |
/// | 7 | The signature algorithm, through [`SignatureAlgorithm::from_der`] | As it refuses |
/// | 8 | The names, with every attribute type through [`ObjectIdentifier::from_contents`] | As it refuses, or [`Malformed`](ErrorKind::Malformed) |
/// | 9 | Each extension, with each `extnValue` walked before it is decoded and its contents checked as in step 5, as listed below | As listed |
///
/// # Structure
///
/// | Rule | Source |
/// | --- | --- |
/// | The `signature` of `tbsCertificate` is the outer `signatureAlgorithm`, octet for octet | RFC 5280, section 4.1.1.2 |
/// | The version is v3 when extensions are present, and v2 or v3 when a unique identifier is | RFC 5280, sections 4.1.2.1, 4.1.2.8 and 4.1.2.9 |
/// | The serial number is positive, and of at most 21 contents octets, as `x509-cert` decodes; otherwise not supported, a rule for CAs (DIV-15) | RFC 5280, section 4.1.2.2 |
/// | The issuer is not empty | RFC 5280, section 4.1.2.4 |
/// | Every relative distinguished name holds at least one attribute | RFC 5280, section 4.1.2.4 (`SET SIZE (1..MAX)`) |
/// | The unique identifiers, BIT STRINGs under implicit tags, have their unused bits set to zero | ITU-T X.690 (02/2021), clause 11.2.1 |
/// | The signature value states no unused bit: every signature algorithm in scope gives an octet string, which fills the BIT STRING | RFC 3279, sections 2.2.1 and 2.2.3; RFC 4055, section 3.2; RFC 5480, Appendix A; RFC 8410, section 6 |
/// | `extensions` holds at least one extension, and no extension appears twice | RFC 5280, sections 4.1 (`SIZE (1..MAX)`) and 4.2 |
///
/// # Contents
///
/// `x509-cert` keeps some values as they are: the attribute values of
/// names, the parameters of algorithms, the values of `otherName`, and
/// the values of the extensions it does not decode. Their contents, and
/// those of every other value of the certificate and of each extension
/// value, are checked by the rules of DER for their universal type: a
/// BOOLEAN of `00` or `FF`, INTEGERs in the fewest octets, BIT STRINGs
/// with their unused bits zero, empty NULLs, object identifiers through
/// [`ObjectIdentifier::from_contents`], UTF-8, the character sets of
/// NumericString, PrintableString, IA5String and VisibleString, BMPStrings
/// of an even length, UTCTime and GeneralizedTime in their DER forms, and
/// a SET whose elements all have the same tag in ascending order (ITU-T
/// X.690 (02/2021), clauses 8 and 11; ITU-T X.680 (02/2021), clauses 41
/// and 47). A universal type that sigillum does not check, such as REAL,
/// is not supported.
///
/// # Extensions
///
/// Every `extnValue` passes the length walk before anything reads it,
/// whether the extension is recognised or not (ADR-0024, rule 2). An
/// object identifier in it with an arc of 2^28 or more is therefore not
/// supported (DIV-2), even in an extension that this module does not
/// decode, such as the certificate policies of
/// `pki/signer-large-policy-arc` in the corpus.
///
/// | Extension | Rules |
/// | --- | --- |
/// | Basic constraints (RFC 5280, section 4.2.1.9) | A `pathLenConstraint` without `cA` is not supported, a rule for CAs (DIV-16), checked first; a `pathLenConstraint` above 255 is not supported (DIV-12) |
/// | Key usage (section 4.2.1.3) | At least one bit; a bit that is not named is not supported (DIV-13) |
/// | Extended key usage (section 4.2.1.12) | At least one purpose |
/// | Authority key identifier (section 4.2.1.1) | `authorityCertIssuer` and `authorityCertSerialNumber` both present or both absent (ITU-T X.509 (10/2019), clause 9.2.2.1); the serial number as for the certificate (DIV-15) |
/// | Subject key identifier (section 4.2.1.2) | An OCTET STRING |
/// | Authority information access (section 4.2.2.1) | At least one access description |
/// | CRL distribution points (section 4.2.1.13) | At least one distribution point, each with `distributionPoint` or `cRLIssuer`; a reason that is not named is not supported (DIV-13) |
/// | `id-pkix-ocsp-nocheck` (RFC 6960, section 4.2.2.2.1) | NULL |
///
/// Each list of general names holds at least one (`GeneralNames ::=
/// SEQUENCE SIZE (1..MAX) OF GeneralName`, RFC 5280, section 4.2.1.6).
/// The value of each recognised extension encodes again to the octets it
/// was read from. An extension that is not recognised is not decoded, but
/// its contents are checked. When it is critical, its identifier is
/// recorded in
/// [`unrecognised_critical_extensions`](Certificate::unrecognised_critical_extensions),
/// for path validation to refuse (RFC 5280, section 4.2; threat K8). The
/// policy and name extensions and the subject alternative name are not yet
/// recognised.
///
/// # Rules for CAs
///
/// Where the decoder checks a rule that RFC 5280 sets for CAs and the
/// input is valid DER, the certificate is not supported rather than
/// malformed, an intentional restriction under ADR-0019: a serial number
/// that is not positive (DIV-15) and a `pathLenConstraint` without `cA`
/// (DIV-16). The other rules for CAs, such as the criticality of each
/// extension, are left to path validation.
///
/// # Valid encodings that are not supported
///
/// `x509-cert` 0.3.0 and `der` 0.8.3 refuse some valid encodings. A
/// certificate that holds one is not supported, an intentional restriction
/// under ADR-0019 recorded in `docs/design/divergences.md`, as the note of
/// 2026-11-29 in ADR-0011 decides. It is not supported only when such an
/// encoding is the cause: the input, with each of them replaced by a
/// stand-in that `x509-cert` decodes, must decode and encode again to the
/// same octets; otherwise it is malformed. The encodings are:
///
/// - a validity `UTCTime` of 1950 to 1969 (RFC 5280, section 4.1.2.5.1),
///   which the date type of `der` cannot hold (DIV-9);
/// - a validity `GeneralizedTime` of a year before 2050, which RFC 5280,
///   section 4.1.2.5, requires applications to process, and which
///   `x509-cert` encodes again as a `UTCTime`, or refuses before 1970
///   (DIV-14);
/// - in a place that takes any type, such as an attribute value, a value
///   of ObjectDescriptor, EXTERNAL, GraphicString or UniversalString, one
///   of the choices of `DirectoryString` (RFC 5280, section 4.1.2.4)
///   (DIV-10), or of EMBEDDED PDV, TIME, CHARACTER STRING or the universal
///   tags 31 to 36, which `der` does not decode;
/// - an `x400Address` general name (RFC 5280, section 4.2.1.6; DIV-11);
/// - a `pathLenConstraint` above 255 (DIV-12);
/// - a bit that is not named in a key usage or in the reasons of a
///   distribution point, which ITU-T X.680 (02/2021), clause 22.6,
///   permits (DIV-13);
/// - a serial number of more than 21 contents octets, in the certificate
///   or in the authority key identifier (DIV-15);
/// - an object identifier that `const-oid` does not parse, as for any
///   untrusted object identifier (ADR-0024, rule 4.1; DIV-2).
///
/// # Errors
///
/// Each error carries a fixed message, never input content. Its location,
/// where one applies, is an offset from the start of the input of
/// [`Certificate::from_der`], also for an error found inside an
/// `extnValue`, which [`Error::offset_by`] shifts.
#[derive(Debug, Clone)]
pub struct Certificate {
    der: Vec<u8>,
    tbs: Range<usize>,
    version: CertificateVersion,
    serial: Range<usize>,
    signature_algorithm: SignatureAlgorithm,
    issuer: Name,
    validity: Validity,
    subject: Name,
    subject_public_key_info: Range<usize>,
    signature: Range<usize>,
    extensions: Extensions,
}

/// Compares the octets of the certificates.
impl PartialEq for Certificate {
    fn eq(&self, other: &Self) -> bool {
        self.der == other.der
    }
}

impl Eq for Certificate {}

impl Certificate {
    /// The most DER values that a certificate may hold, counted at every
    /// level of nesting, with those of the extension values that are
    /// decoded: 4096.
    ///
    /// It is a fixed stopgap, not a limit of [`Limits`]: whether it should
    /// become one, configurable within a documented maximum, is open.
    ///
    /// `x509-cert` allocates for each value it decodes, so this bounds
    /// what decoding allocates, whatever the number of values an input
    /// declares, before anything is allocated for them (threat P2). The
    /// certificates of the corpus hold at most 80 values, and one with 64
    /// attributes in each name and ten extensions holds a few hundred.
    pub const MAXIMUM_VALUES: usize = 4096;

    /// Decodes a certificate from its DER, with the checks listed in the
    /// documentation of [`Certificate`].
    ///
    /// The input is refused above the size limit of
    /// [`InputKind::Certificate`], 64 KiB by default and at most 1 MiB,
    /// before it is read. The length walk then runs at the DER depth of
    /// `limits`.
    ///
    /// # Errors
    ///
    /// - [`ErrorKind::LimitExceeded`] above the size limit, or for DER
    ///   nested deeper than the depth limit.
    /// - [`ErrorKind::Malformed`] for input that is not a certificate in
    ///   DER, or that breaks a rule listed for [`Certificate`].
    /// - [`ErrorKind::NotSupported`] for a valid encoding that sigillum
    ///   does not decode, an object identifier that
    ///   [`ObjectIdentifier::from_contents`] does not support, such as
    ///   one with an arc of 2^28 or more (DIV-2), a signature algorithm
    ///   that [`SignatureAlgorithm::from_der`] does not recognise, or more
    ///   than [`MAXIMUM_VALUES`](Self::MAXIMUM_VALUES) values.
    pub fn from_der(der: &[u8], limits: &Limits) -> Result<Self, Error> {
        limits.check_input_size(InputKind::Certificate, der.len())?;
        der_walk::check(der, limits)?;
        let mut budget = Self::MAXIMUM_VALUES
            .checked_sub(reader::count(der)?)
            .ok_or_else(|| Error::new(ErrorKind::NotSupported, TOO_MANY_VALUES))?;
        let decoded = match X509Certificate::from_der(der) {
            Ok(decoded) if decoded.to_der().ok().as_deref() == Some(der) => decoded,
            other => {
                let original = match other {
                    Ok(_) => Error::new(ErrorKind::Malformed, ROUND_TRIP),
                    Err(error) => x509(&error),
                };
                let mut found = reader::gaps(der, false)?;
                found.extend(outer_gaps(der).unwrap_or_default());
                return Err(reader::classify(der, found, round_trips, original));
            }
        };
        // x509-cert keeps attribute values, the parameters of algorithms
        // and other values as they are, so their contents are checked.
        reader::check_contents(der)?;
        let parts = Parts::read(der)?;
        let tbs = decoded.tbs_certificate();

        // RFC 5280, section 4.1.1.2: "This field MUST contain the same
        // algorithm identifier as the signature field in the sequence
        // tbsCertificate."
        if parts.inner_algorithm.encoding != parts.outer_algorithm.encoding {
            return Err(malformed_at(ALGORITHMS_DIFFER, &parts.inner_algorithm));
        }
        let signature_algorithm =
            SignatureAlgorithm::from_der(parts.outer_algorithm.encoding, limits)
                .map_err(|error| error.offset_by(reader::offset(&parts.outer_algorithm)))?;

        let version = match tbs.version() {
            X509Version::V1 => CertificateVersion::V1,
            X509Version::V2 => CertificateVersion::V2,
            X509Version::V3 => CertificateVersion::V3,
        };
        if parts.extensions.is_some() && version != CertificateVersion::V3 {
            return Err(malformed_at(EXTENSIONS_NOT_V3, &parts.tbs));
        }
        if !parts.unique_ids.is_empty() && version == CertificateVersion::V1 {
            return Err(malformed_at(UNIQUE_ID_V1, &parts.tbs));
        }
        check_serial(parts.serial.contents)
            .map_err(|error| error.offset_by(reader::offset(&parts.serial)))?;

        let issuer = name::name(tbs.issuer(), parts.issuer.encoding.to_vec())
            .map_err(|error| error.offset_by(reader::offset(&parts.issuer)))?;
        if issuer.is_empty() {
            return Err(malformed_at(EMPTY_ISSUER, &parts.issuer));
        }
        let subject = name::name(tbs.subject(), parts.subject.encoding.to_vec())
            .map_err(|error| error.offset_by(reader::offset(&parts.subject)))?;

        let validity = Validity {
            not_before: time(&tbs.validity().not_before, &parts.validity)?,
            not_after: time(&tbs.validity().not_after, &parts.validity)?,
        };

        // ITU-T X.690 (02/2021), clause 11.2.1, for the unique identifiers,
        // BIT STRINGs under implicit tags, which the check of contents
        // does not recognise.
        for bits in &parts.unique_ids {
            check_padding(bits)?;
        }
        if parts.signature.contents.first() != Some(&0) {
            return Err(malformed_at(SIGNATURE_BITS, &parts.signature));
        }

        let extensions = match &parts.extensions {
            Some(list) => {
                let encoded = encoded_extensions(der, list)?;
                if encoded.is_empty() {
                    return Err(malformed_at(NO_EXTENSION, list));
                }
                extension::decode(&encoded, limits, &mut budget)?
            }
            None => Extensions::default(),
        };

        Ok(Self {
            der: der.to_vec(),
            tbs: range(&parts.tbs),
            version,
            serial: contents_range(&parts.serial),
            signature_algorithm,
            issuer,
            validity,
            subject,
            subject_public_key_info: range(&parts.subject_public_key_info),
            signature: contents_range(&parts.signature).start + 1
                ..parts.signature.offset + parts.signature.encoding.len(),
            extensions,
        })
    }

    /// Returns the DER of the certificate, the octets it was decoded from.
    #[must_use]
    pub fn as_der(&self) -> &[u8] {
        &self.der
    }

    /// Returns the DER of `tbsCertificate`, over which the issuer computed
    /// the signature value (RFC 5280, section 4.1.1.3).
    #[must_use]
    pub fn tbs_certificate(&self) -> &[u8] {
        slice(&self.der, &self.tbs)
    }

    /// Returns the version (RFC 5280, section 4.1.2.1).
    #[must_use]
    pub const fn version(&self) -> CertificateVersion {
        self.version
    }

    /// Returns the serial number as the contents octets of its INTEGER, in
    /// two's complement, in the fewest octets (RFC 5280, section 4.1.2.2).
    /// It is positive, so a leading zero octet appears when the next octet
    /// has bit 8 set.
    #[must_use]
    pub fn serial_number(&self) -> &[u8] {
        slice(&self.der, &self.serial)
    }

    /// Returns the signature algorithm, which `signatureAlgorithm` and the
    /// `signature` of `tbsCertificate` both state (RFC 5280,
    /// sections 4.1.1.2 and 4.1.2.3). It may be an excluded algorithm,
    /// which every operation refuses as not supported.
    #[must_use]
    pub const fn signature_algorithm(&self) -> SignatureAlgorithm {
        self.signature_algorithm
    }

    /// Returns the issuer (RFC 5280, section 4.1.2.4), which is not empty.
    #[must_use]
    pub const fn issuer(&self) -> &Name {
        &self.issuer
    }

    /// Returns the validity period (RFC 5280, section 4.1.2.5).
    #[must_use]
    pub const fn validity(&self) -> Validity {
        self.validity
    }

    /// Returns the subject (RFC 5280, section 4.1.2.6), which may be
    /// empty.
    #[must_use]
    pub const fn subject(&self) -> &Name {
        &self.subject
    }

    /// Returns the DER of `subjectPublicKeyInfo` (RFC 5280,
    /// section 4.1.2.7), not decoded further.
    #[must_use]
    pub fn subject_public_key_info(&self) -> &[u8] {
        slice(&self.der, &self.subject_public_key_info)
    }

    /// Returns the signature value, the octets of `signatureValue`
    /// (RFC 5280, section 4.1.1.3), without the initial octet of the BIT
    /// STRING, which states no unused bit.
    #[must_use]
    pub fn signature_value(&self) -> &[u8] {
        slice(&self.der, &self.signature)
    }

    /// Returns the basic constraints extension, if present (RFC 5280,
    /// section 4.2.1.9).
    #[must_use]
    pub const fn basic_constraints(&self) -> Option<BasicConstraints> {
        self.extensions.basic_constraints
    }

    /// Returns the key usage extension, if present (RFC 5280,
    /// section 4.2.1.3).
    #[must_use]
    pub const fn key_usage(&self) -> Option<KeyUsage> {
        self.extensions.key_usage
    }

    /// Returns the key purposes of the extended key usage extension, at
    /// least one, if present (RFC 5280, section 4.2.1.12).
    #[must_use]
    pub fn extended_key_usage(&self) -> Option<&[ObjectIdentifier]> {
        self.extensions.extended_key_usage.as_deref()
    }

    /// Returns the authority key identifier extension, if present
    /// (RFC 5280, section 4.2.1.1).
    #[must_use]
    pub const fn authority_key_identifier(&self) -> Option<&AuthorityKeyIdentifier> {
        self.extensions.authority_key_identifier.as_ref()
    }

    /// Returns the octets of the subject key identifier extension, if
    /// present (RFC 5280, section 4.2.1.2).
    #[must_use]
    pub fn subject_key_identifier(&self) -> Option<&[u8]> {
        self.extensions.subject_key_identifier.as_deref()
    }

    /// Returns the access descriptions of the authority information
    /// access extension, at least one, if present (RFC 5280,
    /// section 4.2.2.1).
    #[must_use]
    pub fn authority_information_access(&self) -> Option<&[AccessDescription]> {
        self.extensions.authority_information_access.as_deref()
    }

    /// Returns the distribution points of the CRL distribution points
    /// extension, at least one, if present (RFC 5280, section 4.2.1.13).
    #[must_use]
    pub fn crl_distribution_points(&self) -> Option<&[DistributionPoint]> {
        self.extensions.crl_distribution_points.as_deref()
    }

    /// Returns whether the certificate holds the `id-pkix-ocsp-nocheck`
    /// extension (RFC 6960, section 4.2.2.2.1).
    #[must_use]
    pub const fn ocsp_no_check(&self) -> bool {
        self.extensions.ocsp_no_check
    }

    /// Returns the identifiers of the critical extensions that sigillum
    /// does not recognise, in the order of the certificate. A certificate
    /// with any is not valid in a path (RFC 5280, section 4.2; threat K8),
    /// which path validation decides.
    #[must_use]
    pub fn unrecognised_critical_extensions(&self) -> &[ObjectIdentifier] {
        &self.extensions.unrecognised_critical
    }
}

/// The values of a certificate that the decoder locates.
struct Parts<'a> {
    tbs: Value<'a>,
    serial: Value<'a>,
    inner_algorithm: Value<'a>,
    issuer: Value<'a>,
    validity: Value<'a>,
    subject: Value<'a>,
    subject_public_key_info: Value<'a>,
    unique_ids: Vec<Value<'a>>,
    extensions: Option<Value<'a>>,
    outer_algorithm: Value<'a>,
    signature: Value<'a>,
}

impl<'a> Parts<'a> {
    /// Locates the values of a certificate that `x509-cert` decoded and
    /// that encoded again to the same octets, so that it has the
    /// structure of RFC 5280, section 4.1.
    fn read(der: &'a [u8]) -> Result<Self, Error> {
        let mut top = Values::new(der);
        let certificate = top.expect()?;
        let mut outer = top.within(&certificate);
        let tbs = outer.expect()?;
        let outer_algorithm = outer.expect()?;
        let signature = outer.expect()?;
        let mut fields = outer.within(&tbs);
        let mut serial = fields.expect()?;
        if serial.tag == 0xa0 {
            serial = fields.expect()?;
        }
        let inner_algorithm = fields.expect()?;
        let issuer = fields.expect()?;
        let validity = fields.expect()?;
        let subject = fields.expect()?;
        let subject_public_key_info = fields.expect()?;
        let mut unique_ids = Vec::new();
        let mut extensions = None;
        while let Some(field) = fields.next_value()? {
            match field.tag {
                0x81 | 0x82 => unique_ids.push(field),
                0xa3 => extensions = Some(field),
                _ => return Err(malformed_at(STRUCTURE, &field)),
            }
        }
        Ok(Self {
            tbs,
            serial,
            inner_algorithm,
            issuer,
            validity,
            subject,
            subject_public_key_info,
            unique_ids,
            extensions,
            outer_algorithm,
            signature,
        })
    }
}

/// Locates each extension of `[3] EXPLICIT Extensions`.
fn encoded_extensions<'a>(der: &'a [u8], list: &Value<'a>) -> Result<Vec<Encoded<'a>>, Error> {
    let reader = Values::new(der);
    let mut wrapper = reader.within(list);
    let sequence = wrapper.expect()?;
    let mut items = reader.within(&sequence);
    let mut encoded = Vec::new();
    while let Some(item) = items.next_value()? {
        let mut fields = reader.within(&item);
        let id = fields.expect()?;
        let mut value = fields.expect()?;
        let critical = value.tag == 0x01;
        if critical {
            value = fields.expect()?;
        }
        encoded.push(Encoded {
            offset: item.offset,
            id: id.contents,
            id_offset: id.offset,
            critical,
            value: value.contents,
            value_offset: value.contents_offset,
        });
    }
    Ok(encoded)
}

/// A validity time that `x509-cert` decoded, from 1970, since `der` reads
/// no earlier date.
fn time(decoded: &x509_cert::time::Time, validity: &Value<'_>) -> Result<X509Time, Error> {
    let seconds = i64::try_from(decoded.to_unix_duration().as_secs()).unwrap_or(i64::MAX);
    X509Time::from_unix_seconds(seconds).map_err(|_| malformed_at(STRUCTURE, validity))
}

/// Checks that the unused bits of a BIT STRING, or of a value under an
/// implicit tag that is one, are zero (ITU-T X.690 (02/2021),
/// clause 11.2.1). `x509-cert` has already checked the initial octet.
fn check_padding(bits: &Value<'_>) -> Result<(), Error> {
    let unused = bits.contents.first().copied().unwrap_or_default();
    let last = bits
        .contents
        .get(1..)
        .and_then(<[u8]>::last)
        .copied()
        .unwrap_or_default();
    if u32::from(last) & ((1 << (unused & 7)) - 1) != 0 {
        return Err(malformed_at(BIT_PADDING, bits));
    }
    Ok(())
}

/// Checks that a serial number, the contents octets of an INTEGER in DER,
/// is positive (RFC 5280, section 4.1.2.2: "The serial number MUST be a
/// positive integer"). It is zero only as one zero octet, and negative only
/// with bit 8 of its first octet set. The rule binds CAs, and certificate
/// users "SHOULD be prepared to gracefully handle" such serial numbers, so
/// they are not supported rather than malformed (DIV-15).
fn check_serial(contents: &[u8]) -> Result<(), Error> {
    if matches!(contents, [0x00] | [0x80..=0xff, ..]) {
        return Err(Error::new(ErrorKind::NotSupported, SERIAL_NOT_POSITIVE));
    }
    Ok(())
}

/// Whether `bytes` decode with `x509-cert` and encode again to the same
/// octets.
fn round_trips(bytes: &[u8]) -> bool {
    X509Certificate::from_der(bytes)
        .ok()
        .and_then(|decoded| decoded.to_der().ok())
        .as_deref()
        == Some(bytes)
}

/// The gaps that only the structure of a certificate shows: a serial
/// number of more than 21 octets, which `x509-cert` refuses (DIV-15), and
/// the validity times that `der` or `x509-cert` refuse (DIV-9 and
/// DIV-14). The input may not have that structure; what does not fit is
/// left to `x509-cert`.
fn outer_gaps(der: &[u8]) -> Result<Vec<Gap>, Error> {
    let mut top = Values::new(der);
    let certificate = top.expect()?;
    let mut outer = top.within(&certificate);
    let tbs = outer.expect()?;
    // The serial number is the only INTEGER at the top of tbsCertificate.
    let mut found = extension::long_serials(&tbs, 0x02)?;
    let mut fields = outer.within(&tbs);
    let mut field = fields.expect()?;
    if field.tag == 0xa0 {
        field = fields.expect()?;
    }
    // The serial number, the signature algorithm and the issuer come
    // before the validity.
    let validity = if field.tag == 0x02 {
        fields.nth_value(2)?
    } else {
        field
    };
    if validity.tag == 0x30 {
        let mut times = fields.within(&validity);
        while let Some(time) = times.next_value()? {
            found.extend(reader::time_gap(&time));
        }
    }
    Ok(found)
}

/// A refusal of `x509-cert`, located where `der` reports it.
fn x509(error: &der::Error) -> Error {
    let refusal = Error::new(ErrorKind::Malformed, NOT_DECODED);
    match error.position() {
        Some(position) => refusal.at(Location::Offset(u64::from(u32::from(position)))),
        None => refusal,
    }
}

/// A malformed error at `value`.
fn malformed_at(message: &'static str, value: &Value<'_>) -> Error {
    Error::new(ErrorKind::Malformed, message).offset_by(reader::offset(value))
}

/// The range of the whole of `value`.
const fn range(value: &Value<'_>) -> Range<usize> {
    value.offset..value.offset + value.encoding.len()
}

/// The range of the contents of `value`.
const fn contents_range(value: &Value<'_>) -> Range<usize> {
    value.contents_offset..value.contents_offset + value.contents.len()
}

/// The octets of `range` in `der`.
fn slice<'a>(der: &'a [u8], range: &Range<usize>) -> &'a [u8] {
    der.get(range.clone()).unwrap_or_default()
}

#[cfg(test)]
mod tests;
