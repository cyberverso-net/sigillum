//! X.509 certificates decoded from untrusted DER (RFC 5280, sections 4.1
//! and 4.2; threats K8, P2 and P3 of the threat model).
//!
//! The rules that decoding applies are listed in the documentation of
//! [`Certificate`].

mod deviation;
mod extension;
mod name;
mod reader;

use std::ops::Range;

use der::{Decode as _, Encode as _};
use x509_cert::Certificate as X509Certificate;
use x509_cert::certificate::Version as X509Version;

pub use deviation::{Deviation, DeviationKind};
pub use extension::{
    AccessDescription, AuthorityKeyIdentifier, BasicConstraints, DistributionPoint,
    DistributionPointName, KeyUsage, KeyUsageBit, ReasonFlag, ReasonFlags,
};
pub use name::{
    AttributeTypeAndValue, GeneralName, Name, NameComparison, RelativeDistinguishedName,
};

use self::extension::{Encoded, Extensions};
use self::reader::{FreshOid, Gap, Slot, Substituted, Value, Values};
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
/// What [`Certificate::decode`] decodes: the input of the call, or a
/// certificate with stand-ins in place of its gaps.
#[derive(Clone, Copy)]
enum Input {
    /// The input of the call.
    Original,
    /// A certificate with stand-ins, none in the identifier of its
    /// signature algorithms.
    Substituted,
    /// A certificate with a stand-in as the identifier of its signature
    /// algorithms.
    AlgorithmStandIn,
}

/// The end of the decoding of a certificate with a stand-in in its
/// signature algorithms that passes every other check.
const STAND_IN_ALGORITHM: &str = "the signature algorithm holds a stand-in";
const SERIAL_TOO_LONG: &str = "a serial number of more than 20 octets is not supported";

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
/// | 3 | At most [`MAXIMUM_VALUES`](Certificate::MAXIMUM_VALUES) DER values in the certificate and in the values of the extensions that sigillum recognises | [`NotSupported`](ErrorKind::NotSupported) |
/// | 4 | Decoding by `x509-cert` 0.3, and encoding again to the octets read, which refuses what `x509-cert` accepts but DER forbids, such as a default value written out (ITU-T X.690 (02/2021), clause 11.5) or a relative distinguished name out of order (clause 11.6), except the deviations accepted with a record, listed below | [`NotSupported`](ErrorKind::NotSupported) when the valid encodings listed below are the cause, by the rule given there, [`Malformed`](ErrorKind::Malformed) otherwise |
/// | 5 | The contents of every value that `x509-cert` keeps as it is, such as attribute values and the parameters of algorithms, by the rules of DER for its universal type, listed below | [`Malformed`](ErrorKind::Malformed), or [`NotSupported`](ErrorKind::NotSupported) for a type that sigillum does not check; a character outside the set of its type is recorded |
/// | 6 | The structural rules of RFC 5280, section 4.1, listed below | [`Malformed`](ErrorKind::Malformed), or [`NotSupported`](ErrorKind::NotSupported) for a rule for CAs; a breach of the syntax of an attribute is recorded |
/// | 7 | The signature algorithm, through [`SignatureAlgorithm::from_der`], with the two differences for certificates of its module documentation | As it refuses |
/// | 8 | The names, with every attribute type through [`ObjectIdentifier::from_contents`] | As it refuses, or [`Malformed`](ErrorKind::Malformed) |
/// | 9 | Each extension, with each `extnValue` walked before it is decoded, and, when it is recognised, its contents checked as in step 5, as listed below | As listed |
///
/// # Structure
///
/// | Rule | Source |
/// | --- | --- |
/// | The `signature` of `tbsCertificate` is the outer `signatureAlgorithm`, octet for octet | RFC 5280, section 4.1.1.2 |
/// | The version is v3 when extensions are present, and v2 or v3 when a unique identifier is | RFC 5280, sections 4.1.2.1, 4.1.2.8 and 4.1.2.9 |
/// | The serial number is of at most 20 octets, 21 with a leading zero octet; otherwise not supported, a rule for CAs (DIV-15). Zero and negative values are accepted and kept as encoded | RFC 5280, section 4.1.2.2 |
/// | The issuer is not empty | RFC 5280, section 4.1.2.4 |
/// | Every relative distinguished name holds at least one attribute | RFC 5280, section 4.1.2.4 (`SET SIZE (1..MAX)`) |
/// | In every name, the issuer, the subject, a `directoryName` and a `nameRelativeToCRLIssuer`, an attribute value of a standard attribute type has the type and the lower or fixed size of its syntax: a choice of `DirectoryString`, not empty, for the common name and the other `X520` names; PrintableString for countryName (exactly 2 characters), serialNumber (not empty) and dnQualifier; IA5String for domainComponent and emailAddress (not empty). A value that breaks it is accepted with a record (ADR-0028, decision 1). The upper bounds `ub-*` are not applied, and other attribute types are not checked | RFC 5280, Appendix A.1; ADR-0028, decision 1 |
/// | The unique identifiers, BIT STRINGs under implicit tags, have their unused bits set to zero | ITU-T X.690 (02/2021), clause 11.2.1 |
/// | The signature value states no unused bit: every signature algorithm in scope gives an octet string, which fills the BIT STRING | RFC 3279, sections 2.2.1 and 2.2.3; RFC 4055, section 3.2; RFC 5480, Appendix A; RFC 8410, section 6 |
/// | `extensions` holds at least one extension, and no extension appears twice | RFC 5280, sections 4.1 (`SIZE (1..MAX)`) and 4.2 |
///
/// # Contents
///
/// `x509-cert` keeps some values as they are: the attribute values of
/// names, the parameters of algorithms and the values of `otherName`.
/// Their contents, and those of every other value of the certificate and
/// of each recognised extension value, are checked by the rules of DER:
/// identifier and length octets in the fewest octets, and, for their
/// universal type, a BOOLEAN of `00` or `FF`, INTEGERs in the fewest
/// octets, BIT STRINGs with their unused bits zero, empty NULLs, object
/// identifiers through [`ObjectIdentifier::from_contents`], UTF-8, the
/// character sets of NumericString, PrintableString, IA5String and
/// VisibleString, BMPStrings of cells of the Basic Multilingual Plane,
/// UTCTime and GeneralizedTime in their DER forms, and a SET in ascending
/// order of its elements, as a SET OF, or, when the tags of its elements
/// differ, in the canonical order of its tags, as a SET (ITU-T X.690
/// (02/2021), clauses 8, 10.3 and 11; ITU-T X.680 (02/2021), clauses 8.6,
/// 41 and 47). A universal type that sigillum does not check, such as
/// REAL, is not supported; RELATIVE-OID, VideotexString and GeneralString
/// are among them (DIV-17). A character outside the set of its type, such
/// as `*.example` as a PrintableString, is accepted with a record
/// (DIV-18), and so are, in a BMPString, a surrogate, FFFE, FFFF, a
/// signature FEFF in first place, and the control functions that ITU-T
/// X.690 (02/2021), clause 8.23.9, names: ESCAPE, SHIFT OUT, SHIFT IN and
/// SS3. No other control function is refused or recorded. A BMPString of
/// an odd number of octets, a length impossible for the type, is
/// malformed. Where `x509-cert` decodes a string itself, as in the
/// IA5String general names and the `DirectoryString` of an
/// `ediPartyName`, its own check of the character set still refuses it as
/// malformed. None of this applies inside the value of an extension that
/// sigillum does not recognise, which is kept as octets, with a record
/// when it is not well-formed DER.
///
/// # Extensions
///
/// The `extnValue` of a recognised extension passes the length walk, and
/// counts towards [`MAXIMUM_VALUES`](Certificate::MAXIMUM_VALUES), before
/// anything reads it (ADR-0024, rule 2), so an object identifier in it
/// with an arc of 2^32 or more is not supported (DIV-2). The `extnValue`
/// of an extension that this module does not recognise, such as the
/// certificate policies of `pki/signer-large-policy-arc` in the corpus, is
/// kept as octets: nothing is decoded or used from it, it is neither
/// refused nor counted, and it is checked only to decide whether to
/// record [`DeviationKind::UnrecognisedExtensionValue`], when it is not
/// one well-formed DER value (ADR-0028, decision 2).
///
/// | Extension | Rules |
/// | --- | --- |
/// | Basic constraints (RFC 5280, section 4.2.1.9) | A `pathLenConstraint` above 255 is not supported, with or without `cA` (DIV-12); a `pathLenConstraint` of at most 255 without `cA` is kept as encoded, see [`path_len_constraint`](BasicConstraints::path_len_constraint) |
/// | Key usage (section 4.2.1.3) | At least one bit; a bit that is not named is not supported (DIV-13) |
/// | Extended key usage (section 4.2.1.12) | At least one purpose |
/// | Authority key identifier (section 4.2.1.1) | `authorityCertIssuer` and `authorityCertSerialNumber` both present or both absent (ITU-T X.509 (10/2019), clause 9.2.2.1); the serial number as for the certificate (DIV-15) |
/// | Subject key identifier (section 4.2.1.2) | An OCTET STRING |
/// | Authority information access (section 4.2.2.1) | At least one access description |
/// | CRL distribution points (section 4.2.1.13) | At least one distribution point, each with `distributionPoint` or `cRLIssuer`; a reason that is not named is not supported (DIV-13) |
/// | `id-pkix-ocsp-nocheck` (RFC 6960, section 4.2.2.2.1) | NULL |
///
/// Each list of general names holds at least one (`GeneralNames ::=
/// SEQUENCE SIZE (1..MAX) OF GeneralName`, RFC 5280, section 4.2.1.6),
/// and the `nameAssigner` and `partyName` of an `ediPartyName` are not
/// empty, as every choice of `DirectoryString` has `SIZE (1..MAX)`
/// (section 4.1.2.4). The value of each recognised extension encodes
/// again to the octets it was read from. The value of an extension that
/// is not recognised is kept as octets: nothing is decoded or used from
/// it, it is not refused, counted or classified, and it holds no gap.
/// When it is critical, its identifier is recorded in
/// [`unrecognised_critical_extensions`](Certificate::unrecognised_critical_extensions),
/// for path validation to refuse (RFC 5280, section 4.2; threat K8). The
/// policy and name extensions and the subject alternative name are not
/// yet recognised.
///
/// # Rules for CAs
///
/// Where the decoder checks a rule that RFC 5280 sets for CAs and the
/// input is valid DER, the certificate is not supported rather than
/// malformed, an intentional restriction under ADR-0019, decided in
/// ADR-0028, decision 1: a serial number longer than 20 octets (DIV-15).
/// Where RFC 5280 tells certificate users how to treat the breach, the
/// certificate is accepted and the value kept as encoded, a conformance
/// finding for path validation: a serial number that is zero or
/// negative, as section 4.1.2.2 asks of certificate users, see
/// [`serial_number`](Certificate::serial_number), and a
/// `pathLenConstraint` without `cA`, which section 4.2.1.9 makes
/// meaningful only with `cA`, see
/// [`path_len_constraint`](BasicConstraints::path_len_constraint). The
/// other rules for CAs, such as the criticality of each extension, are
/// left to path validation. A universal type that the check of contents
/// does not check is not supported under the same record, decision 2
/// (DIV-17).
///
/// # Valid encodings that are not supported
///
/// `x509-cert` 0.3.0 and `der` 0.8.3 refuse some valid encodings, as the
/// note of 2026-11-29 in ADR-0011 records. Each is a gap, of one kind,
/// also when it breaks a rule for CAs as well. The certificate is
/// classified once, as a whole, the values of the extensions that
/// sigillum recognises included, by
/// ADR-0028, decision 3. It is not supported only when it holds exactly
/// one gap, or two or more gaps all of one kind on the closed list below,
/// and the certificate with all of them replaced in one pass, each by the
/// constant stand-in of its kind, with each SET that holds one sorted
/// again, passes the whole decoding, every rule of this documentation
/// included, with no refusal at all. The outer signature algorithm, which
/// equals the inner one octet for octet, is the same value, so its gaps
/// are not counted again. When the gap is the identifier of the
/// algorithm, the refusal of the stand-in algorithm as one that sigillum
/// does not recognise is the gap's own. A gap elsewhere in the algorithm,
/// such as in its parameters, leaves the identifier as it is, and a
/// refusal of the lookup is not exempted: a refusal that the stand-in
/// itself causes inside the parameters, such as an unknown digest of
/// RSASSA-PSS, cannot be told apart from another fault, so such an input
/// is malformed by choice, as part of the exception below.
///
/// Every other case is malformed, although each of its gaps would be not
/// supported alone: gaps of two or more kinds, two or more gaps of a kind
/// off the list, a gap with any other fault, and gaps whose stand-ins give
/// any refusal, a refusal as not supported included, such as a rule for
/// CAs. This is an exception to condition 3.2 of ADR-0019, decided in
/// ADR-0028 for the cost and risk of a combined classification. Before
/// the stand-ins, the certificate itself passes the length walk, the size
/// and depth limits, the check of contents, the comparison of the two
/// signature algorithms and the order of each SET; a value of a type that
/// the schema does not admit at its place is not a gap. An intentional
/// restriction under ADR-0019, recorded in `docs/design/divergences.md`.
/// The kinds on the list are:
///
/// - a UniversalString as an attribute value of a name: the issuer, the
///   subject, a `directoryName` or a `nameRelativeToCRLIssuer` (RFC 5280,
///   section 4.1.2.4; DIV-10);
/// - a validity `UTCTime` of 1950 to 1969 (RFC 5280, section 4.1.2.5.1),
///   which the date type of `der` cannot hold (DIV-9);
/// - a validity `GeneralizedTime` of a year before 1970, which RFC 5280,
///   section 4.1.2.5, requires applications to process, and which the
///   date type of `der` cannot hold (DIV-14); from 1970 to 2049 it is
///   accepted with a record, as below.
///
/// The kinds off the list are:
///
/// - in a place whose type the schema leaves open (an attribute value,
///   the parameters of an algorithm or the value of an `otherName`), a
///   value of ObjectDescriptor, EXTERNAL or GraphicString (DIV-10), or of
///   EMBEDDED PDV, TIME, CHARACTER STRING or the universal tags 31 to 36,
///   which `der` does not decode, and a UniversalString other than in a
///   name, in such a place or in the `DirectoryString` of an
///   `ediPartyName` (DIV-10). The same value where the schema fixes
///   another type has the wrong type, and is malformed. DATE, TIME-OF-DAY
///   and DATE-TIME are checked for their syntax (ITU-T X.690 (02/2021),
///   clauses 8.26.2 to 8.26.4), and OID-IRI and RELATIVE-OID-IRI for
///   UTF-8 (clauses 8.21.2 and 8.22.2); the contents of the other types
///   are not checked, since their rules rest on registers and notations
///   that sigillum does not implement, so any value of such a type is
///   taken as a gap;
/// - an `x400Address` general name, at the place of a `GeneralName`
///   (RFC 5280, section 4.2.1.6; DIV-11), whose contents are not checked;
/// - a `registeredID` general name, or any object identifier, that
///   `const-oid` does not parse although its contents follow DER (ITU-T
///   X.690 (02/2021), clause 8.19.2), as for any untrusted object
///   identifier (ADR-0024, rule 4.1; DIV-2);
/// - a bit that is not named in the reasons of a distribution point,
///   which ITU-T X.680 (02/2021), clause 22.6, permits (DIV-13);
/// - a serial number of more than 21 contents octets, which `x509-cert`
///   refuses, in the certificate or in the authority key identifier
///   (DIV-15).
///
/// A `pathLenConstraint` above 255 (DIV-12), a bit that is not named in a
/// key usage (DIV-13) and a type of the check of contents that is not
/// checked, outside a place where it is a gap (DIV-17), are not gaps: the
/// decoder refuses them itself as not supported, and with a gap the
/// certificate is malformed.
///
/// # Deviations accepted with a record
///
/// Some certificates in use carry encodings that DER or RFC 5280 forbid,
/// each with one possible reading. The decoder accepts them under
/// ADR-0028, decision 1, keeps the octets as given, and records each in
/// [`deviations`](Certificate::deviations), named by [`DeviationKind`]:
///
/// | Deviation | Kind |
/// | --- | --- |
/// | A character outside the set of a string type, in a value the check of contents reads (DIV-18) | [`CharacterSet`](DeviationKind::CharacterSet) |
/// | An attribute value that breaks the syntax of its standard type (ADR-0028, decision 1) | [`AttributeSyntax`](DeviationKind::AttributeSyntax) |
/// | `ecdsa-with-SHA256`, `-SHA384` or `-SHA512` with NULL parameters (RFC 5758, section 3.2), recorded once for both signature algorithms | [`AlgorithmNullParameters`](DeviationKind::AlgorithmNullParameters) |
/// | `cA` FALSE in the basic constraints, or `critical` FALSE in an extension, written out (ITU-T X.690 (02/2021), clause 11.5) | [`ExplicitDefault`](DeviationKind::ExplicitDefault) |
/// | Trailing zero bits in a key usage (clause 11.2.2) | [`TrailingZeroBits`](DeviationKind::TrailingZeroBits) |
/// | A validity `GeneralizedTime` of 1970 to 2049 without a fraction (RFC 5280, section 4.1.2.5; DIV-14) | [`EarlyGeneralizedTime`](DeviationKind::EarlyGeneralizedTime) |
/// | The value of an extension that sigillum does not recognise, which is not one well-formed DER value (RFC 5280, section 4.2; ADR-0028, decision 2) | [`UnrecognisedExtensionValue`](DeviationKind::UnrecognisedExtensionValue) |
///
/// Those that `x509-cert` cannot decode or encode again to the same
/// octets, `ExplicitDefault`, `TrailingZeroBits` and
/// `EarlyGeneralizedTime`, are decoded from a copy with each replaced by
/// its canonical form; every check runs on that copy, an error is located
/// in the input, and the certificate keeps the input. Each is detected
/// only where the schema places it, in a value that follows the schema
/// around it, and when it is otherwise valid DER, with the identifier and
/// length octets of the value and of every value that encloses it in the
/// fewest octets. A truncated value is refused as before everywhere
/// outside the value of an extension that sigillum does not recognise.
/// Outside the value of an extension that sigillum does not recognise, a
/// BOOLEAN TRUE other than `FF`, a default value written out elsewhere in
/// the schema of RFC 5280, other faults of a BIT STRING, a
/// GeneralizedTime with a fraction and any header not in the fewest
/// octets are refused as before, and so are parameters of
/// `ecdsa-with-SHA256`, `-SHA384` and `-SHA512` other than absent or
/// NULL. Three behaviours of the decoding of algorithms are unchanged and
/// give no record: the `hashAlgorithm`, `maskGenAlgorithm` and
/// `trailerField` of RSASSA-PSS parameters with their default values
/// written out are accepted, as RFC 4055, section 3.1, requires of a
/// verifier; a `saltLength` of 20 written out is accepted too; and the
/// parameters of an excluded algorithm, such as `ecdsa-with-SHA224`, are
/// not interpreted. A deviation never changes
/// whether the certificate is accepted: with another fault, it is refused
/// as it would be without the deviation.
///
/// # Errors
///
/// A malformed input is refused as malformed: a refusal that is not
/// supported, found first, is kept until every rule that can find the
/// input malformed has run. An object identifier that the walk does not
/// support is kept too, and the walk goes on over the whole input. The
/// exceptions are exactly these, refused at once:
///
/// - an input above the size limit, or nested deeper than the DER depth
///   limit, as [`LimitExceeded`](ErrorKind::LimitExceeded);
/// - a tag number of more than four subsequent octets, which the walk
///   refuses as not supported without reading further, since it cannot
///   tell where the length octets start;
/// - more than [`MAXIMUM_VALUES`](Certificate::MAXIMUM_VALUES) values, a
///   resource bound checked as soon as the walk has passed, before
///   anything is allocated for them;
/// - a signature algorithm above the size limit of
///   [`InputKind::AlgorithmIdentifier`], as
///   [`LimitExceeded`](ErrorKind::LimitExceeded), when it is decoded.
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
    deviations: Vec<Deviation>,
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
    /// level of nesting, with those of the value of every extension that
    /// sigillum recognises: 4096. The value of any other extension is kept
    /// as octets, never decoded, and is not counted.
    ///
    /// It is a fixed stopgap, not a limit of [`Limits`]: whether it should
    /// become one, configurable within a documented maximum, is open. As
    /// a resource bound it is refused at once, as not supported, even when
    /// the input is malformed elsewhere.
    ///
    /// `x509-cert` allocates for each value it decodes, and the
    /// classification of refusals copies and substitutes values, so this
    /// bounds what decoding allocates and the work it does, whatever the
    /// number of values an input declares, before anything is allocated
    /// for them (threat P2). The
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
    /// - [`ErrorKind::LimitExceeded`] above the size limit, for DER
    ///   nested deeper than the depth limit, or for a signature algorithm
    ///   above the size limit of [`InputKind::AlgorithmIdentifier`].
    /// - [`ErrorKind::Malformed`] for input that is not a certificate in
    ///   DER, or that breaks a rule listed for [`Certificate`].
    /// - [`ErrorKind::NotSupported`] for a valid encoding that sigillum
    ///   does not decode, an object identifier that
    ///   [`ObjectIdentifier::from_contents`] does not support, such as
    ///   one with an arc of 2^32 or more (DIV-2), a signature algorithm
    ///   that [`SignatureAlgorithm::from_der`] does not recognise, or more
    ///   than [`MAXIMUM_VALUES`](Self::MAXIMUM_VALUES) values.
    pub fn from_der(der: &[u8], limits: &Limits) -> Result<Self, Error> {
        limits.check_input_size(InputKind::Certificate, der.len())?;
        // The refusals given at once, the length walk, the depth and the
        // count of values, of the certificate and of the value of each
        // extension that sigillum recognises, run on the input as given
        // before anything is allocated for its values. They hold for a
        // canonical form too, which is never longer, deeper or of more
        // values.
        Self::exceptions(der, limits)?;
        let rewrites = deviation::rewrites(der);
        if rewrites.is_empty() {
            return Self::decode(der, limits, Input::Original)
                .map_err(|refusal| Self::classify(der, limits, refusal));
        }
        let gaps: Vec<Gap> = rewrites.iter().map(|rewrite| rewrite.gap.clone()).collect();
        let canonical = Substituted::new(der, &gaps, &[])?;
        match Self::decode(&canonical.bytes, limits, Input::Original) {
            Ok(decoded) => decoded.restored(der, &canonical, &rewrites),
            Err(refusal) => {
                Err(canonical.locate(&Self::classify(&canonical.bytes, limits, refusal)))
            }
        }
    }

    /// The certificate decoded from `canonical`, the canonical form of
    /// `der` with each of `rewrites` in place, with the octets of `der`:
    /// its DER, the ranges of `tbsCertificate`, the serial number, the
    /// public key and the signature value, and the DER of the issuer and
    /// the subject. The rewrites change none of the values that the
    /// decoder keeps or compares, other than these. The deviations found
    /// in `canonical` are located in `der`, and those of the rewrites are
    /// added, in order of offset.
    fn restored(
        mut self,
        der: &[u8],
        canonical: &Substituted,
        rewrites: &[deviation::Rewrite],
    ) -> Result<Self, Error> {
        let parts = Parts::read(der)?;
        self.der = der.to_vec();
        self.tbs = range(&parts.tbs);
        self.serial = contents_range(&parts.serial);
        self.subject_public_key_info = range(&parts.subject_public_key_info);
        self.signature = signature_range(&parts.signature);
        self.issuer = self.issuer.with_der(parts.issuer.encoding.to_vec());
        self.subject = self.subject.with_der(parts.subject.encoding.to_vec());
        for found in &mut self.deviations {
            *found = Deviation::new(found.kind(), canonical.original_offset(found.offset()));
        }
        self.deviations
            .extend(rewrites.iter().map(|rewrite| rewrite.deviation));
        self.deviations.sort_by_key(Deviation::offset);
        Ok(self)
    }

    /// Decodes a certificate whose size the caller has checked, with no
    /// classification: a refusal of `x509-cert`, and an object identifier
    /// that the walk does not support, are returned as they are.
    ///
    /// A refusal that is not supported is kept until the end, so that a
    /// rule that finds the input malformed, later in the decoding, takes
    /// precedence over it.
    ///
    /// `input` says whether `der` is the input of the call or a
    /// certificate with stand-ins. Stand-ins can make a value longer, so
    /// the size limits of the structures that the decoding reads, as of
    /// the whole certificate, apply to the original only, which
    /// [`Self::classify`] checks before it substitutes.
    ///
    /// With [`Input::AlgorithmStandIn`], the signature algorithms have a
    /// stand-in as their identifier, which no algorithm that sigillum
    /// recognises can have. A refusal of the lookup of the algorithm as not
    /// supported is then the gap's own, not another fault: it is left out,
    /// and when every other check passes, the decoding ends with
    /// [`STAND_IN_ALGORITHM`].
    fn decode(der: &[u8], limits: &Limits, input: Input) -> Result<Self, Error> {
        let algorithm_stand_in = matches!(input, Input::AlgorithmStandIn);
        if let Some(error) = der_walk::check_all(der, limits)? {
            return Err(error);
        }
        let mut budget = Self::MAXIMUM_VALUES
            .checked_sub(reader::count(der)?)
            .ok_or_else(|| Error::new(ErrorKind::NotSupported, TOO_MANY_VALUES))?;
        let decoded = match X509Certificate::from_der(der) {
            Ok(decoded) if decoded.to_der().ok().as_deref() == Some(der) => decoded,
            Ok(_) => return Err(Error::new(ErrorKind::Malformed, ROUND_TRIP)),
            Err(error) => return Err(x509(&error)),
        };
        let mut deferred = Deferred::default();
        let mut deviations = Vec::new();
        // x509-cert keeps attribute values, the parameters of algorithms
        // and other values as they are, so their contents are checked.
        if let Some(strings) = deferred.take(reader::check_contents(der))? {
            deviations.extend(
                strings
                    .into_iter()
                    .map(|at| Deviation::new(DeviationKind::CharacterSet, at)),
            );
        }
        let parts = Parts::read(der)?;
        let tbs = decoded.tbs_certificate();

        // RFC 5280, section 4.1.1.2: "This field MUST contain the same
        // algorithm identifier as the signature field in the sequence
        // tbsCertificate."
        if parts.inner_algorithm.encoding != parts.outer_algorithm.encoding {
            return Err(malformed_at(ALGORITHMS_DIFFER, &parts.inner_algorithm));
        }
        // The outer algorithm equals the inner one octet for octet, so a
        // deviation inside it is recorded once, at the inner one.
        let outer = range(&parts.outer_algorithm);
        deviations.retain(|found| {
            usize::try_from(found.offset()).map_or(true, |at| !outer.contains(&at))
        });
        let substituted = !matches!(input, Input::Original);
        let signature_algorithm = match SignatureAlgorithm::from_certificate_der(
            parts.outer_algorithm.encoding,
            limits,
            substituted,
        ) {
            Err(error) if algorithm_stand_in && error.kind() == ErrorKind::NotSupported => None,
            result => deferred
                .take(
                    result.map_err(|error| error.offset_by(reader::offset(&parts.outer_algorithm))),
                )?
                .map(|(algorithm, null_parameters)| {
                    // Recorded once, at the parameters of the inner
                    // algorithm, which the outer one equals.
                    if null_parameters
                        && let Ok(parameters) = Values::of(&parts.inner_algorithm).nth_value(1)
                    {
                        deviations.push(Deviation::new(
                            DeviationKind::AlgorithmNullParameters,
                            reader::offset(&parameters),
                        ));
                    }
                    algorithm
                }),
        };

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
        deferred.take(
            check_serial(parts.serial.contents)
                .map_err(|error| error.offset_by(reader::offset(&parts.serial))),
        )?;

        if tbs.issuer().is_empty() {
            return Err(malformed_at(EMPTY_ISSUER, &parts.issuer));
        }
        let issuer = deferred.take(
            name::name(tbs.issuer(), parts.issuer.encoding.to_vec())
                .map_err(|error| error.offset_by(reader::offset(&parts.issuer))),
        )?;
        let subject = deferred.take(
            name::name(tbs.subject(), parts.subject.encoding.to_vec())
                .map_err(|error| error.offset_by(reader::offset(&parts.subject))),
        )?;
        let mut name_slots = Vec::new();
        reader::name_slots(&parts.issuer, &mut name_slots);
        reader::name_slots(&parts.subject, &mut name_slots);
        name::syntax_deviations(der, &name_slots, 0, &mut deviations);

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
                extension::decode(
                    &encoded,
                    limits,
                    &mut budget,
                    &mut deferred,
                    &mut deviations,
                )?
            }
            None => Extensions::default(),
        };

        deferred.finish()?;
        let (Some(signature_algorithm), Some(issuer), Some(subject)) =
            (signature_algorithm, issuer, subject)
        else {
            if algorithm_stand_in {
                return Err(Error::new(ErrorKind::NotSupported, STAND_IN_ALGORITHM));
            }
            return Err(Error::new(ErrorKind::Malformed, STRUCTURE));
        };
        deviations.sort_by_key(Deviation::offset);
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
            signature: signature_range(&parts.signature),
            extensions,
            deviations,
        })
    }

    /// Classifies `refusal`, the refusal of the decoding of `der`, by the
    /// rule of ADR-0028, decision 3, once, over the whole certificate, the
    /// values of the extensions that sigillum recognises included.
    ///
    /// The exceptions of the errors of [`Certificate`] are found first and
    /// returned as they are, and then a value of the certificate whose
    /// contents DER forbids. Then every gap of the certificate is found;
    /// without one, `refusal` stands. Otherwise the checks of the original
    /// that no stand-in may hide come next: the contents of every value of
    /// the extensions, the DER order of each SET OF under an implicit tag,
    /// and the two signature algorithms as they are encoded. Then the certificate with
    /// its gaps replaced is decoded again, with every rule, by
    /// [`Self::decode`], which never classifies, so the certificate is
    /// decoded at most twice. The stand-ins can make the
    /// input longer, so the size limit is not checked again.
    fn classify(der: &[u8], limits: &Limits, refusal: Error) -> Error {
        if refusal.kind() == ErrorKind::LimitExceeded {
            return refusal;
        }
        if let Err(error) = Self::exceptions(der, limits) {
            return error;
        }
        // The original is checked first, as the decoding checks it first: a
        // value that DER forbids makes it malformed, whatever a stand-in
        // would give.
        if let Err(error) = reader::check_contents(der)
            && error.kind() != ErrorKind::NotSupported
        {
            return error;
        }
        let parts = Parts::read(der).ok();
        let encoded = parts
            .as_ref()
            .and_then(|parts| parts.extensions.as_ref())
            .and_then(|list| encoded_extensions(der, list).ok())
            .unwrap_or_default();
        let mut found = Vec::new();
        let mut sets = Vec::new();
        // One stand-in for every unparsed object identifier, computed once
        // for the whole classification.
        let mut fresh = FreshOid::new(der);
        for extension in &encoded {
            if let Err(error) =
                extension::certificate_gaps(extension, &mut fresh, &mut found, &mut sets)
            {
                return error;
            }
        }
        let slots = parts.as_ref().map(Parts::slots).unwrap_or_default();
        match reader::gaps(der, &slots, &mut fresh) {
            Ok(gaps) => found.extend(gaps),
            Err(error) => return error,
        }
        // The outer signature algorithm equals the inner one octet for
        // octet, compared below before any stand-in, so its gaps mirror
        // those of the inner one and are not counted again (ADR-0028,
        // decision 3).
        if let Some(parts) = &parts {
            let outer = &parts.outer_algorithm;
            let range = outer.offset..outer.offset + outer.encoding.len();
            found = found
                .into_iter()
                .map(|gap| {
                    if range.contains(&gap.start) {
                        gap.mirrored()
                    } else {
                        gap
                    }
                })
                .collect();
        }
        found.extend(outer_gaps(der).unwrap_or_default());
        if found.is_empty() {
            return refusal;
        }
        for extension in &encoded {
            if let Err(error) = extension::check_original(extension) {
                return error;
            }
        }
        // RFC 5280, section 4.1.1.2: compared before any stand-in can make
        // them equal.
        if let Some(parts) = &parts
            && parts.inner_algorithm.encoding != parts.outer_algorithm.encoding
        {
            return malformed_at(ALGORITHMS_DIFFER, &parts.inner_algorithm);
        }
        // The size limit of the signature algorithm, the only structure
        // with a limit of its own that the decoding reads, holds for the
        // original; a stand-in may make it longer.
        if let Some(parts) = &parts
            && let Err(error) = limits.check_input_size(
                InputKind::AlgorithmIdentifier,
                parts.outer_algorithm.encoding.len(),
            )
        {
            return error.offset_by(reader::offset(&parts.outer_algorithm));
        }
        // A gap that is the identifier of the inner signature algorithm,
        // which the outer one mirrors, makes the algorithm unrecognised in
        // the substituted certificate, as it is in the original. A gap
        // elsewhere in the algorithm leaves its identifier as it is, and a
        // refusal of the lookup is not exempted: a refusal that the stand-in
        // itself causes inside the parameters cannot be told apart from
        // another fault, so such an input is malformed by choice (ADR-0028,
        // decision 3).
        let algorithm_stand_in = parts.as_ref().is_some_and(|parts| {
            Values::of(&parts.inner_algorithm)
                .expect()
                .is_ok_and(|identifier| found.iter().any(|gap| gap.start == identifier.offset))
        });
        let input = if algorithm_stand_in {
            Input::AlgorithmStandIn
        } else {
            Input::Substituted
        };
        let decodes = |bytes: &[u8]| match Self::decode(bytes, limits, input) {
            Err(error) if error.message() == STAND_IN_ALGORITHM => Ok(()),
            result => result.map(drop),
        };
        reader::classify(der, found, &sets, decodes, refusal)
    }

    /// Finds the refusals that are given at once, whatever the gaps: the
    /// depth limit and a tag number of more than four octets in the walk
    /// of the certificate and of the value of each extension that sigillum
    /// recognises, and more than [`MAXIMUM_VALUES`](Self::MAXIMUM_VALUES)
    /// values in all. The value of an extension that sigillum does not
    /// recognise is kept as octets, neither walked nor counted.
    fn exceptions(der: &[u8], limits: &Limits) -> Result<(), Error> {
        der_walk::check_all(der, limits)?;
        let mut budget = Self::MAXIMUM_VALUES
            .checked_sub(reader::count(der)?)
            .ok_or_else(|| Error::new(ErrorKind::NotSupported, TOO_MANY_VALUES))?;
        let Some(list) = Parts::read(der).ok().and_then(|parts| parts.extensions) else {
            return Ok(());
        };
        for extension in encoded_extensions(der, &list).unwrap_or_default() {
            if !extension::is_recognised(&extension) {
                continue;
            }
            let at_value = |error: Error| {
                error.offset_by(u64::try_from(extension.value_offset).unwrap_or(u64::MAX))
            };
            der_walk::check_all(extension.value, limits).map_err(at_value)?;
            budget = budget
                .checked_sub(reader::count(extension.value).map_err(at_value)?)
                .ok_or_else(|| at_value(Error::new(ErrorKind::NotSupported, TOO_MANY_VALUES)))?;
        }
        Ok(())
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
    /// two's complement, in the fewest octets (RFC 5280, section 4.1.2.2),
    /// as encoded. Serial numbers are compared by these octets.
    ///
    /// A serial number that is zero (`[0x00]`) or negative (first octet
    /// with bit 8 set) is accepted, as RFC 5280 asks of certificate users
    /// (ADR-0028, decision 1). It breaks a rule for CAs, a conformance
    /// finding under ADR-0017, decision 4. The type of findings is not yet
    /// defined: path validation is to report it, from these octets, by the
    /// same test, for the serial number and for the
    /// [`authority_cert_serial_number`](AuthorityKeyIdentifier::authority_cert_serial_number)
    /// of each certificate of a path.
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

    /// Returns the deviations from DER and from RFC 5280 that the
    /// certificate carries and that decoding accepted, in order of offset.
    /// They are listed in the documentation of [`Certificate`], under
    /// "Deviations accepted with a record", and named by [`DeviationKind`].
    ///
    /// This is the record of the decoder. Path validation (#136) is to turn
    /// each into a conformance finding for the certificate, under
    /// ADR-0017, decision 4, which never changes the indication. A
    /// deviation never changes whether the certificate is accepted: a
    /// certificate is refused or accepted as it would be without it.
    #[must_use]
    pub fn deviations(&self) -> &[Deviation] {
        &self.deviations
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
    /// The values of the certificate that `x509-cert` keeps without
    /// knowing their type: the attribute values of the issuer and the
    /// subject, and the parameters of the two signature algorithms and of
    /// the public key algorithm.
    fn slots(&self) -> Vec<Slot> {
        let mut slots = Vec::new();
        reader::name_slots(&self.issuer, &mut slots);
        reader::name_slots(&self.subject, &mut slots);
        reader::algorithm_slots(&self.inner_algorithm, &mut slots);
        reader::algorithm_slots(&self.outer_algorithm, &mut slots);
        if let Ok(algorithm) = Values::of(&self.subject_public_key_info).expect() {
            reader::algorithm_slots(&algorithm, &mut slots);
        }
        slots
    }

    /// Locates the values of a certificate that `x509-cert` decoded and
    /// that encoded again to the same octets, so that it has the
    /// structure of RFC 5280, section 4.1.
    fn read(der: &'a [u8]) -> Result<Self, Error> {
        let mut top = Values::new(der);
        let certificate = top.expect()?;
        // The Certificate and the TBSCertificate are SEQUENCEs (RFC 5280,
        // section 4.1), checked before their contents are read.
        if certificate.tag != 0x30 {
            return Err(malformed_at(STRUCTURE, &certificate));
        }
        let mut outer = top.within(&certificate);
        let tbs = outer.expect()?;
        if tbs.tag != 0x30 {
            return Err(malformed_at(STRUCTURE, &tbs));
        }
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
        // critical BOOLEAN DEFAULT FALSE (RFC 5280, section 4.1): TRUE only
        // as FF, which the check of contents requires of a BOOLEAN.
        let mut critical = false;
        if value.tag == 0x01 {
            critical = value.contents == [0xff];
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

/// The first refusal that is not supported, kept while the rules that can
/// find the input malformed run, so that a malformed input is never
/// reported as not supported.
#[derive(Debug, Default)]
pub(super) struct Deferred {
    first: Option<Error>,
}

impl Deferred {
    /// Returns the value of `result`, or keeps its error and returns
    /// `None` when it is not supported, or returns any other error.
    pub(super) fn take<T>(&mut self, result: Result<T, Error>) -> Result<Option<T>, Error> {
        match result {
            Ok(value) => Ok(Some(value)),
            Err(error) if error.kind() == ErrorKind::NotSupported => {
                self.first.get_or_insert(error);
                Ok(None)
            }
            Err(error) => Err(error),
        }
    }

    /// Returns the first refusal kept, if any.
    pub(super) fn finish(self) -> Result<(), Error> {
        self.first.map_or(Ok(()), Err)
    }
}

/// Converts every item, keeping a refusal that is not supported until all
/// have been converted, so that a malformed item after it is still found
/// (ADR-0028, precedence). Any other refusal is returned at once.
pub(super) fn collect_all<T>(
    items: impl IntoIterator<Item = Result<T, Error>>,
) -> Result<Vec<T>, Error> {
    let mut deferred = Deferred::default();
    let mut converted = Vec::new();
    for item in items {
        if let Some(value) = deferred.take(item)? {
            converted.push(value);
        }
    }
    deferred.finish()?;
    Ok(converted)
}

/// Checks a serial number, the contents octets of an INTEGER in DER,
/// against the rule of RFC 5280, section 4.1.2.2, that "Conforming CAs
/// MUST NOT use serialNumber values longer than 20 octets", a rule for
/// CAs (ADR-0028, decision 1): a value longer than 20 octets is not
/// supported (DIV-15). The value has a leading zero octet only when it is
/// positive and its next octet has bit 8 set, so it is longer than 20
/// octets when it has 21 contents octets without that zero octet, or
/// more.
///
/// A value that is zero or negative is accepted and kept as encoded,
/// since certificate users "SHOULD be prepared to gracefully handle such
/// certificates" (section 4.1.2.2). It is a conformance finding under
/// ADR-0017, decision 4, which the result types of verification are to
/// report; see [`Certificate::serial_number`].
fn check_serial(contents: &[u8]) -> Result<(), Error> {
    let value = contents.strip_prefix(&[0x00]).unwrap_or(contents);
    if value.len() > 20 {
        return Err(Error::new(ErrorKind::NotSupported, SERIAL_TOO_LONG));
    }
    Ok(())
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

/// The range of the octets of the signature value, a BIT STRING, after
/// its initial octet.
const fn signature_range(signature: &Value<'_>) -> Range<usize> {
    contents_range(signature).start + 1..signature.offset + signature.encoding.len()
}

/// The octets of `range` in `der`.
fn slice<'a>(der: &'a [u8], range: &Range<usize>) -> &'a [u8] {
    der.get(range.clone()).unwrap_or_default()
}

#[cfg(test)]
mod tests;
