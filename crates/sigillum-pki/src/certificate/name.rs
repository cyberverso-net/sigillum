//! Distinguished names and general names of certificates (RFC 5280,
//! sections 4.1.2.4 and 4.2.1.6).
//!
//! Names are kept as they are encoded. Their attribute types are object
//! identifiers made through [`ObjectIdentifier::from_contents`], and their
//! values are kept as their DER. They are compared by the rules of
//! RFC 5280, section 7.1, as ADR-0032 applies them, in `comparison`,
//! with three results, so these types do not implement `PartialEq`, which
//! would compare octets.

mod comparison;

use der::Encode as _;
use x509_cert::ext::pkix::name::{DirectoryString, GeneralName as X509GeneralName};
use x509_cert::name::{Name as X509Name, RelativeDistinguishedName as X509Rdn};

use super::collect_all;
use super::reader::{Slot, SlotKind, Values};
use super::{Deviation, DeviationKind};
use crate::error::{Error, ErrorKind};
use crate::oid::ObjectIdentifier;

pub use comparison::NameComparison;

const EMPTY_RDN: &str = "a relative distinguished name has no attribute";
const EMPTY_GENERAL_NAMES: &str = "a GeneralNames has no general name";
const NOT_ENCODED: &str = "x509-cert does not encode a decoded name again";
const EMPTY_DIRECTORY_STRING: &str = "a DirectoryString of an ediPartyName is empty";

/// The syntax of an attribute value, by the ASN.1 module of RFC 5280,
/// Appendix A.1.
#[derive(Clone, Copy)]
enum Syntax {
    /// A choice of `DirectoryString`, `SIZE (1..ub-...)`: TeletexString,
    /// PrintableString, UniversalString, UTF8String or BMPString.
    Directory,
    /// A PrintableString with `SIZE (lower..)`, or exactly `exact` octets.
    Printable { lower: usize, exact: Option<usize> },
    /// An IA5String with `SIZE (lower..)`.
    Ia5 { lower: usize },
}

/// The attribute types of RFC 5280, Appendix A.1, with their syntax.
/// The upper bounds `ub-*` are not applied (ADR-0028, decision 1).
const SYNTAXES: [(&str, Syntax); 17] = [
    // X520name.
    ("2.5.4.41", Syntax::Directory),
    ("2.5.4.4", Syntax::Directory),
    ("2.5.4.42", Syntax::Directory),
    ("2.5.4.43", Syntax::Directory),
    ("2.5.4.44", Syntax::Directory),
    // X520CommonName, X520LocalityName, X520StateOrProvinceName,
    // X520OrganizationName, X520OrganizationalUnitName, X520Title and
    // X520Pseudonym.
    ("2.5.4.3", Syntax::Directory),
    ("2.5.4.7", Syntax::Directory),
    ("2.5.4.8", Syntax::Directory),
    ("2.5.4.10", Syntax::Directory),
    ("2.5.4.11", Syntax::Directory),
    ("2.5.4.12", Syntax::Directory),
    ("2.5.4.65", Syntax::Directory),
    // X520dnQualifier ::= PrintableString.
    (
        "2.5.4.46",
        Syntax::Printable {
            lower: 0,
            exact: None,
        },
    ),
    // X520countryName ::= PrintableString (SIZE (2)).
    (
        "2.5.4.6",
        Syntax::Printable {
            lower: 2,
            exact: Some(2),
        },
    ),
    // X520SerialNumber ::= PrintableString (SIZE (1..ub-serial-number)).
    (
        "2.5.4.5",
        Syntax::Printable {
            lower: 1,
            exact: None,
        },
    ),
    // DomainComponent ::= IA5String.
    ("0.9.2342.19200300.100.1.25", Syntax::Ia5 { lower: 0 }),
    // EmailAddress ::= IA5String (SIZE (1..ub-emailaddress-length)).
    ("1.2.840.113549.1.9.1", Syntax::Ia5 { lower: 1 }),
];

/// Whether the value of an attribute whose type has the contents octets
/// `attribute_type`, as the DER at the start of `value`, breaks its syntax
/// in RFC 5280, Appendix A.1: the type, a choice of DirectoryString,
/// PrintableString or IA5String, and the lower bound, or the fixed size of
/// countryName. The upper bounds `ub-*` are not applied, and an attribute
/// type that Appendix A does not define has no syntax here (ADR-0028,
/// decision 1). A breach is a deviation that the decoder accepts with a
/// record (ADR-0028, decision 1).
fn breaks_syntax(attribute_type: &[u8], value: &[u8]) -> bool {
    let Some(syntax) = SYNTAXES
        .iter()
        .find(|(text, _)| {
            ObjectIdentifier::known(text).is_some_and(|known| known.as_contents() == attribute_type)
        })
        .map(|&(_, syntax)| syntax)
    else {
        return false;
    };
    let Ok(Some(read)) = Values::new(value).next_value() else {
        return true;
    };
    let len = read.contents.len();
    !match syntax {
        Syntax::Directory => matches!(read.tag, 0x14 | 0x13 | 0x1c | 0x0c | 0x1e) && len >= 1,
        Syntax::Printable { lower, exact } => {
            read.tag == 0x13 && len >= lower && exact.is_none_or(|exact| len == exact)
        }
        Syntax::Ia5 { lower } => read.tag == 0x16 && len >= lower,
    }
}

/// Adds to `found` a deviation of kind
/// [`AttributeSyntax`](DeviationKind::AttributeSyntax) for each attribute
/// value of a name among `slots`, in `input`, that breaks the syntax of its
/// attribute type ([`breaks_syntax`]), at the offset of the value moved by
/// `shift`, so that it counts from the input of the certificate.
pub(super) fn syntax_deviations(
    input: &[u8],
    slots: &[Slot],
    shift: usize,
    found: &mut Vec<Deviation>,
) {
    for slot in slots.iter().filter(|slot| slot.kind == SlotKind::Name) {
        let first = |at: usize| {
            input
                .get(at..)
                .and_then(|rest| Values::new(rest).next_value().ok().flatten())
        };
        let (Some(attribute_type), Some(value)) =
            (slot.attribute_type.and_then(first), first(slot.offset))
        else {
            continue;
        };
        if attribute_type.tag == 0x06 && breaks_syntax(attribute_type.contents, value.encoding) {
            let at = u64::try_from(slot.offset.saturating_add(shift)).unwrap_or(u64::MAX);
            found.push(Deviation::new(DeviationKind::AttributeSyntax, at));
        }
    }
}

/// Holds a distinguished name, the `Name` of RFC 5280, section 4.1.2.4: a
/// sequence of relative distinguished names, from the most significant.
///
/// It keeps its DER, and each attribute with its type and its encoded
/// value. Every relative distinguished name holds at least one attribute
/// (`RelativeDistinguishedName ::= SET SIZE (1..MAX) OF
/// AttributeTypeAndValue`), and the attributes of each are in the order
/// of DER (ITU-T X.690 (02/2021), clause 11.6).
#[derive(Debug, Clone)]
pub struct Name {
    der: Vec<u8>,
    rdns: Vec<RelativeDistinguishedName>,
}

impl Name {
    /// Returns the DER of the name, a SEQUENCE.
    #[must_use]
    pub fn as_der(&self) -> &[u8] {
        &self.der
    }

    /// The name, with `der` as its DER.
    pub(super) fn with_der(self, der: Vec<u8>) -> Self {
        Self { der, ..self }
    }

    /// Returns the relative distinguished names, in the order of the
    /// encoding, from the most significant.
    #[must_use]
    pub fn rdns(&self) -> &[RelativeDistinguishedName] {
        &self.rdns
    }

    /// Returns whether the name holds no relative distinguished name.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.rdns.is_empty()
    }
}

/// Holds one relative distinguished name of a [`Name`]: one or more
/// attributes.
#[derive(Debug, Clone)]
pub struct RelativeDistinguishedName {
    attributes: Vec<AttributeTypeAndValue>,
}

impl RelativeDistinguishedName {
    /// Returns the attributes, in the order of DER, which is the ascending
    /// order of their encodings (ITU-T X.690 (02/2021), clause 11.6).
    #[must_use]
    pub fn attributes(&self) -> &[AttributeTypeAndValue] {
        &self.attributes
    }
}

/// Holds one attribute of a relative distinguished name: its type and its
/// value (RFC 5280, section 4.1.2.4).
#[derive(Debug, Clone)]
pub struct AttributeTypeAndValue {
    attribute_type: ObjectIdentifier,
    value: Vec<u8>,
}

impl AttributeTypeAndValue {
    /// Returns the attribute type.
    #[must_use]
    pub const fn attribute_type(&self) -> &ObjectIdentifier {
        &self.attribute_type
    }

    /// Returns the DER of the value, identifier and length octets
    /// included, such as a UTF8String or a PrintableString.
    ///
    /// `x509-cert` keeps the value as it is, and these are its octets as
    /// encoded in the certificate. Its contents have been checked by the
    /// rules of DER for its universal type, at every level of nesting, as
    /// the documentation of [`Certificate`](super::Certificate) lists under
    /// "Contents". For a standard attribute type of RFC 5280, Appendix A.1,
    /// its type and its lower or fixed size have been checked against the
    /// syntax of the attribute type, without the upper bounds `ub-*`. A
    /// character outside the set of the string type (DIV-18), or a breach
    /// of the syntax (ADR-0028, decision 1), is accepted and recorded in
    /// [`Certificate::deviations`](super::Certificate::deviations), at the
    /// offset of the value.
    #[must_use]
    pub fn value_der(&self) -> &[u8] {
        &self.value
    }
}

/// Holds one general name (RFC 5280, section 4.2.1.6), as the extensions
/// of this crate use them: in the authority key identifier, the
/// authority information access and the CRL distribution points.
///
/// More forms may be added before 1.0. An `x400Address`, which
/// `x509-cert` does not decode, makes the certificate not supported.
#[non_exhaustive]
#[derive(Debug, Clone)]
pub enum GeneralName {
    /// `otherName`, `[0]`: a type identifier and a value of that type.
    OtherName {
        /// The type identifier.
        type_id: ObjectIdentifier,
        /// The DER of the value, without its explicit tag `[0]`.
        value: Vec<u8>,
    },
    /// `rfc822Name`, `[1]`: an email address, as an IA5String.
    Rfc822Name(String),
    /// `dNSName`, `[2]`: a domain name, as an IA5String.
    DnsName(String),
    /// `directoryName`, `[4]`: a distinguished name.
    DirectoryName(Name),
    /// `ediPartyName`, `[5]`: kept as the DER of the general name, with its
    /// tag `[5]`.
    EdiPartyName(Vec<u8>),
    /// `uniformResourceIdentifier`, `[6]`: a URI, as an IA5String.
    Uri(String),
    /// `iPAddress`, `[7]`: the octets of an address, or of an address and
    /// a mask.
    IpAddress(Vec<u8>),
    /// `registeredID`, `[8]`: an object identifier.
    RegisteredId(ObjectIdentifier),
}

/// Converts a name that `x509-cert` decoded, whose DER is `der`.
///
/// Errors have no location; the caller locates them.
pub(super) fn name(decoded: &X509Name, der: Vec<u8>) -> Result<Name, Error> {
    let rdns = collect_all(decoded.iter_rdn().map(rdn))?;
    Ok(Name { der, rdns })
}

/// Converts a relative distinguished name that `x509-cert` decoded. It
/// holds at least one attribute.
pub(super) fn rdn(decoded: &X509Rdn) -> Result<RelativeDistinguishedName, Error> {
    if decoded.as_ref().is_empty() {
        return Err(Error::new(ErrorKind::Malformed, EMPTY_RDN));
    }
    let attributes = collect_all(decoded.as_ref().iter().map(|attribute| {
        let value = attribute.value.to_der().map_err(not_encoded)?;
        let attribute_type = ObjectIdentifier::from_contents(attribute.oid.as_bytes())?;
        Ok(AttributeTypeAndValue {
            attribute_type,
            value,
        })
    }))?;
    Ok(RelativeDistinguishedName { attributes })
}

/// Converts a `GeneralNames` that `x509-cert` decoded, which holds at
/// least one general name (`GeneralNames ::= SEQUENCE SIZE (1..MAX) OF
/// GeneralName`, RFC 5280, section 4.2.1.6).
pub(super) fn general_names(decoded: &[X509GeneralName]) -> Result<Vec<GeneralName>, Error> {
    if decoded.is_empty() {
        return Err(Error::new(ErrorKind::Malformed, EMPTY_GENERAL_NAMES));
    }
    collect_all(decoded.iter().map(general_name))
}

/// Converts a general name that `x509-cert` decoded.
///
/// The object identifiers of `otherName` and `registeredID` go through
/// [`ObjectIdentifier::from_contents`], which applies the content check of
/// the length walk to `registeredID` under its implicit tag `[8]`
/// (ADR-0024, rule 4.4).
pub(super) fn general_name(decoded: &X509GeneralName) -> Result<GeneralName, Error> {
    Ok(match decoded {
        X509GeneralName::OtherName(other) => {
            let value = other.value.to_der().map_err(not_encoded)?;
            GeneralName::OtherName {
                type_id: ObjectIdentifier::from_contents(other.type_id.as_bytes())?,
                value,
            }
        }
        X509GeneralName::Rfc822Name(text) => GeneralName::Rfc822Name(text.as_str().to_owned()),
        X509GeneralName::DnsName(text) => GeneralName::DnsName(text.as_str().to_owned()),
        X509GeneralName::DirectoryName(directory) => {
            GeneralName::DirectoryName(name(directory, directory.to_der().map_err(not_encoded)?)?)
        }
        // Every choice of DirectoryString has SIZE (1..MAX) (RFC 5280,
        // section 4.1.2.4), for nameAssigner and partyName (section
        // 4.2.1.6), a rule on the encoding (ADR-0028, decision 1).
        X509GeneralName::EdiPartyName(edi) => {
            if edi.name_assigner.iter().chain([&edi.party_name]).any(empty) {
                return Err(Error::new(ErrorKind::Malformed, EMPTY_DIRECTORY_STRING));
            }
            GeneralName::EdiPartyName(decoded.to_der().map_err(not_encoded)?)
        }
        X509GeneralName::UniformResourceIdentifier(text) => {
            GeneralName::Uri(text.as_str().to_owned())
        }
        X509GeneralName::IpAddress(octets) => GeneralName::IpAddress(octets.as_bytes().to_vec()),
        X509GeneralName::RegisteredId(oid) => {
            GeneralName::RegisteredId(ObjectIdentifier::from_contents(oid.as_bytes())?)
        }
    })
}

/// A value that `x509-cert` decoded and does not encode again. The
/// certificate has already encoded again to its own octets, so this is
/// not expected.
fn not_encoded(_: der::Error) -> Error {
    Error::new(ErrorKind::Malformed, NOT_ENCODED)
}

/// Whether a DirectoryString holds no character.
fn empty(string: &DirectoryString) -> bool {
    string.value().is_empty()
}
