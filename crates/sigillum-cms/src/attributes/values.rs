//! The values of the signed attributes that [`SignedAttributes::from_der`]
//! reads, each decoded to its structure and written again with the
//! encoder of this crate, so that a value is accepted only when it is the
//! DER of its type (ITU-T X.690 (02/2021), clause 10; threat P3).
//!
//! [`SignedAttributes::from_der`]: super::SignedAttributes::from_der

use sigillum_pki::{DigestAlgorithm, Error, ErrorKind, Limits, ObjectIdentifier};

use super::{Attribute, types};
use crate::encoding::{
    GENERALIZED_TIME, INTEGER, OBJECT_IDENTIFIER, OCTET_STRING, SEQUENCE, SET, UTC_TIME,
    UTF8_STRING, constructed, context, oid_der, tlv,
};

const NOT_DER: &str = "a value of the signed attributes is not the DER of its type";
const EXCLUDED_DIGEST: &str = "the digest algorithm of an ESSCertIDv2 is not supported";
const EARLY_TIME: &str = "a signing time before 1950 is not one that sigillum writes";
const NOT_READ: &str = "the attribute type is not one that sigillum reads";
const REQUIRED: &str = "the signed attributes lack content-type or message-digest";
const NOT_DATA: &str = "a content type other than id-data is not supported";
const CERT_HASH: &str = "the certHash of an ESSCertIDv2 does not have the length of its algorithm";
const POLICIES: &str = "the policies of signing-certificate-v2 shall not be used";
const QUALIFIERS: &str = "commitment type qualifiers are not supported";
const ISSUER_SERIAL: &str = "the issuerSerial field of an ESSCertIDv2 is not supported";
const DIRECTORY_STRING: &str =
    "a DirectoryString other than a UTF8String or a PrintableString is not supported";

/// The identifier octets of the string types of `DirectoryString` (ITU-T
/// X.690 (02/2021), clause 8.1.2; ITU-T X.680 (02/2021), clause 8.4,
/// Table 1; RFC 5280, section 4.1.2.4).
const PRINTABLE_STRING: u8 = 0x13;
const TELETEX_STRING: u8 = 0x14;
const UNIVERSAL_STRING: u8 = 0x1C;
const BMP_STRING: u8 = 0x1E;

/// `PostalAddress ::= SEQUENCE SIZE(1..6) OF DirectoryString` (ETSI EN
/// 319 122-1 V1.3.1, clause 5.2.5).
const MAX_POSTAL_LINES: usize = 6;

fn malformed() -> Error {
    Error::new(ErrorKind::Malformed, NOT_DER)
}

fn not_supported(message: &'static str) -> Error {
    Error::new(ErrorKind::NotSupported, message)
}

/// Keeps the first refusal as not supported, and passes every other
/// result on, so that a structure is read to its end before it is refused
/// as not supported, and a malformed value is refused as malformed.
#[derive(Default)]
struct Deferred(Option<Error>);

impl Deferred {
    /// Passes on `result`, unless it is a refusal as not supported, which
    /// is kept.
    fn keep(&mut self, result: Result<(), Error>) -> Result<(), Error> {
        match result {
            Err(error) if error.kind() == ErrorKind::NotSupported => {
                self.0.get_or_insert(error);
                Ok(())
            }
            other => other,
        }
    }

    /// Returns the refusal kept, if any.
    fn finish(self) -> Result<(), Error> {
        self.0.map_or(Ok(()), Err)
    }
}

/// One value read by [`next`]: its identifier octet, its contents and its
/// whole encoding.
struct Tlv<'a> {
    tag: u8,
    contents: &'a [u8],
    whole: &'a [u8],
}

/// Reads the value at the start of `input` and advances `input` past it.
/// A tag number in the high tag number form must be 31 or more and take the
/// fewest octets, and the length must be definite and in the fewest octets
/// (ITU-T X.690 (02/2021), clauses 8.1.2, 10.1). The [`Tlv::tag`] of a
/// value in the high tag number form is its first identifier octet, which
/// no type read here uses.
fn next<'a>(input: &mut &'a [u8]) -> Result<Tlv<'a>, Error> {
    let all = *input;
    let (&tag, mut rest) = all.split_first().ok_or_else(malformed)?;
    if tag & 0x1F == 0x1F {
        rest = high_tag_number(rest)?;
    }
    let (&first, mut rest) = rest.split_first().ok_or_else(malformed)?;
    let len = if first < 0x80 {
        usize::from(first)
    } else {
        let count = usize::from(first & 0x7F);
        if count == 0 || count > 4 || rest.len() < count {
            return Err(malformed());
        }
        let (octets, after) = rest.split_at(count);
        if octets[0] == 0 {
            return Err(malformed());
        }
        let len = octets
            .iter()
            .fold(0usize, |len, &octet| (len << 8) | usize::from(octet));
        if len < 0x80 {
            return Err(malformed());
        }
        rest = after;
        len
    };
    if rest.len() < len {
        return Err(malformed());
    }
    let (contents, after) = rest.split_at(len);
    let header = all.len() - rest.len();
    *input = after;
    Ok(Tlv {
        tag,
        contents,
        whole: &all[..header + len],
    })
}

/// Reads the subsequent identifier octets of a tag number in the high tag
/// number form, and returns what follows them. The first must not be 0x80,
/// and the number must be 31 or more (ITU-T X.690 (02/2021), clauses
/// 8.1.2.2 and 8.1.2.4.2). The walk of `der_walk::check` has refused a
/// number of more than four octets.
fn high_tag_number(input: &[u8]) -> Result<&[u8], Error> {
    let mut number = 0u32;
    for (index, &octet) in input.iter().enumerate().take(4) {
        if index == 0 && octet == 0x80 {
            return Err(malformed());
        }
        number = (number << 7) | u32::from(octet & 0x7F);
        if octet & 0x80 == 0 {
            if number < 31 {
                return Err(malformed());
            }
            return Ok(&input[index + 1..]);
        }
    }
    Err(malformed())
}

/// Reads every value of `input`, and of each constructed value within it,
/// with [`next`], so that every length and tag number of the input is in
/// the fewest octets. The depth is that admitted by `der_walk::check`.
fn walk(mut input: &[u8]) -> Result<(), Error> {
    while !input.is_empty() {
        let value = next(&mut input)?;
        if value.tag & 0x20 != 0 {
            walk(value.contents)?;
        }
    }
    Ok(())
}

/// Reads one value of the identifier octet `tag`.
fn expect<'a>(input: &mut &'a [u8], tag: u8) -> Result<Tlv<'a>, Error> {
    let value = next(input)?;
    if value.tag == tag {
        Ok(value)
    } else {
        Err(malformed())
    }
}

/// Reads the whole of `value` as one value of the identifier octet `tag`.
fn only<'a>(value: &'a [u8], tag: u8) -> Result<Tlv<'a>, Error> {
    let mut input = value;
    let read = expect(&mut input, tag)?;
    if input.is_empty() {
        Ok(read)
    } else {
        Err(malformed())
    }
}

/// Requires `rebuilt` to be the bytes read.
fn same(rebuilt: &[u8], read: &[u8]) -> Result<(), Error> {
    if rebuilt == read {
        Ok(())
    } else {
        Err(malformed())
    }
}

/// Counts the components of one SET OF or SEQUENCE OF as they are read,
/// and refuses one above the element count limit of `limits` before it is
/// read, so that nothing is collected beyond the limit (ADR-0024).
struct Count<'l> {
    limits: &'l Limits,
    count: usize,
}

impl<'l> Count<'l> {
    const fn new(limits: &'l Limits) -> Self {
        Self { limits, count: 0 }
    }

    /// Counts one more component.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LimitExceeded`] when the count is above the limit.
    fn one(&mut self) -> Result<(), Error> {
        self.count = self.count.saturating_add(1);
        self.limits.check_collection_elements(self.count)
    }
}

/// Counts the components of `contents`, the contents of a SET OF or a
/// SEQUENCE OF that the length walk has checked, without reading them
/// further.
fn count_all(mut contents: &[u8], limits: &Limits) -> Result<(), Error> {
    let mut count = Count::new(limits);
    while !contents.is_empty() {
        count.one()?;
        next(&mut contents)?;
    }
    Ok(())
}

/// Reads `SignedAttributes ::= SET SIZE (1..MAX) OF Attribute` and
/// `Attribute ::= SEQUENCE { attrType OBJECT IDENTIFIER, attrValues SET
/// OF AttributeValue }` (RFC 5652, section 5.3) from `der`, which the
/// length walk has checked, and returns the attributes.
///
/// The attributes must be in the order of DER (ITU-T X.690 (02/2021),
/// clause 11.6). Each attribute type that is read may appear once, with a
/// single value (RFC 5652, sections 11.1, 11.2 and 11.3; RFC 5035,
/// section 3; RFC 2634, section 1.3.4; ETSI EN 319 122-1 V1.3.1, clauses
/// 5.2.3 and 5.2.5, and clause 6.3, Table 1), and is refused as malformed
/// as soon as a second instance or a second value is read. Only the
/// attributes of the types read are kept, at most one of each, so what is
/// allocated does not grow with the number of attributes or values. The
/// values of a type that is not read are walked, not kept, and the type is
/// refused as not supported once the whole set has been read. A type that
/// is not read may have no value, since RFC 5652, section 5.3, sets no
/// size on `attrValues`. A set without content-type or message-digest is
/// malformed (RFC 5652, section 5.3). The
/// attributes of the set and the values of each attribute are counted
/// against the element count limit of `limits` as they are read.
pub(super) fn attributes(der: &[u8], limits: &Limits) -> Result<Vec<Attribute>, Error> {
    let set = only(der, SET)?;
    let mut elements = set.contents;
    if elements.is_empty() {
        return Err(malformed());
    }
    let mut previous: Option<&[u8]> = None;
    let mut attributes: Vec<Attribute> = Vec::new();
    let mut deferred = Deferred::default();
    let mut count = Count::new(limits);
    while !elements.is_empty() {
        count.one()?;
        let element = expect(&mut elements, SEQUENCE)?;
        if previous.is_some_and(|previous| previous > element.whole) {
            return Err(malformed());
        }
        previous = Some(element.whole);
        let mut fields = element.contents;
        let identifier = expect(&mut fields, OBJECT_IDENTIFIER)?;
        let values = expect(&mut fields, SET)?;
        if !fields.is_empty() {
            return Err(malformed());
        }
        let attribute_type = ObjectIdentifier::from_contents(identifier.contents)?;
        same(&oid_der(&attribute_type)?, identifier.whole)?;
        let mut rest = values.contents;
        let mut values = Count::new(limits);
        if is_read(&attribute_type) {
            values.one()?;
            let first = next(&mut rest)?;
            if !rest.is_empty() {
                values.one()?;
            }
            if !rest.is_empty()
                || attributes
                    .iter()
                    .any(|kept| kept.attribute_type == attribute_type)
            {
                return Err(malformed());
            }
            deferred.keep(check(&attribute_type, first.whole, limits))?;
            attributes.push(Attribute {
                attribute_type,
                values: vec![first.whole.to_vec()],
            });
        } else {
            // RFC 5652, section 5.3, sets no size on attrValues, so a type
            // that is not read may have no value.
            let mut last: Option<&[u8]> = None;
            while !rest.is_empty() {
                values.one()?;
                let value = next(&mut rest)?;
                if last.is_some_and(|last| last > value.whole) {
                    return Err(malformed());
                }
                walk(value.whole)?;
                last = Some(value.whole);
            }
            deferred.keep(Err(not_supported(NOT_READ)))?;
        }
    }
    // signedAttrs "MUST contain, at a minimum" content-type and
    // message-digest (RFC 5652, section 5.3).
    for required in [types::CONTENT_TYPE, types::MESSAGE_DIGEST] {
        let present = ObjectIdentifier::known(required).is_some_and(|required| {
            attributes
                .iter()
                .any(|kept| kept.attribute_type == required)
        });
        if !present {
            return Err(Error::new(ErrorKind::Malformed, REQUIRED));
        }
    }
    deferred.finish()?;
    Ok(attributes)
}

/// The attribute types that [`check`] reads.
const READ: [&str; 7] = [
    types::CONTENT_TYPE,
    types::MESSAGE_DIGEST,
    types::SIGNING_TIME,
    types::SIGNING_CERTIFICATE_V2,
    types::COMMITMENT_TYPE,
    types::CONTENT_HINTS,
    types::SIGNER_LOCATION,
];

/// Whether [`check`] reads the values of `attribute_type`.
fn is_read(attribute_type: &ObjectIdentifier) -> bool {
    READ.iter()
        .any(|text| ObjectIdentifier::known(text).as_ref() == Some(attribute_type))
}

/// Checks the single value of an attribute of the type `attribute_type`.
///
/// # Errors
///
/// [`ErrorKind::Malformed`] for a value that is not the DER of its type,
/// and [`ErrorKind::NotSupported`] for a type that is not read, or a valid
/// value in a form that sigillum does not read.
fn check(attribute_type: &ObjectIdentifier, value: &[u8], limits: &Limits) -> Result<(), Error> {
    walk(value)?;
    let is = |text: &str| ObjectIdentifier::known(text).as_ref() == Some(attribute_type);
    if is(types::CONTENT_TYPE) {
        content_type(value)
    } else if is(types::MESSAGE_DIGEST) {
        let read = only(value, OCTET_STRING)?;
        same(&tlv(OCTET_STRING, read.contents)?, value)
    } else if is(types::SIGNING_TIME) {
        signing_time(value)
    } else if is(types::SIGNING_CERTIFICATE_V2) {
        signing_certificate_v2(value, limits)
    } else if is(types::COMMITMENT_TYPE) {
        commitment_type(value, limits)
    } else if is(types::CONTENT_HINTS) {
        content_hints(value)
    } else if is(types::SIGNER_LOCATION) {
        signer_location(value, limits)
    } else {
        Err(not_supported(NOT_READ))
    }
}

/// An OBJECT IDENTIFIER, checked by [`ObjectIdentifier::from_contents`]
/// (ADR-0024, rule 4).
fn object_identifier(value: &[u8]) -> Result<(), Error> {
    let read = only(value, OBJECT_IDENTIFIER)?;
    let oid = ObjectIdentifier::from_contents(read.contents)?;
    same(&oid_der(&oid)?, value)
}

/// `ContentType ::= OBJECT IDENTIFIER` (RFC 5652, section 11.1), with the
/// value `id-data`, the only one supported: ETSI EN 319 122-1 V1.3.1,
/// clause 6.3, requirement f), states "The content-type attribute shall
/// have value id-data".
fn content_type(value: &[u8]) -> Result<(), Error> {
    let read = only(value, OBJECT_IDENTIFIER)?;
    let oid = ObjectIdentifier::from_contents(read.contents)?;
    same(&oid_der(&oid)?, value)?;
    if ObjectIdentifier::known(types::ID_DATA).as_ref() == Some(&oid) {
        Ok(())
    } else {
        Err(not_supported(NOT_DATA))
    }
}

/// `SigningTime ::= Time`, a UTCTime for the years 1950 to 2049 and a
/// GeneralizedTime otherwise, in Coordinated Universal Time, with seconds
/// and without fractions (RFC 5652, section 11.3). A valid time before 1950
/// is not supported.
fn signing_time(value: &[u8]) -> Result<(), Error> {
    let mut input = value;
    let read = next(&mut input)?;
    if !input.is_empty() {
        return Err(malformed());
    }
    let text = read.contents;
    let (year, rest) = match (read.tag, text.len()) {
        (UTC_TIME, 13) => {
            let yy = digits(&text[..2])?;
            (if yy >= 50 { 1900 + yy } else { 2000 + yy }, &text[2..])
        }
        (GENERALIZED_TIME, 15) => {
            let year = digits(&text[..4])?;
            if (1950..=2049).contains(&year) {
                return Err(malformed());
            }
            (year, &text[4..])
        }
        _ => return Err(malformed()),
    };
    if rest[10] != b'Z' {
        return Err(malformed());
    }
    let month = digits(&rest[0..2])?;
    let day = digits(&rest[2..4])?;
    let hour = digits(&rest[4..6])?;
    let minute = digits(&rest[6..8])?;
    let second = digits(&rest[8..10])?;
    if !(1..=12).contains(&month)
        || day == 0
        || day > days_in_month(year, month)
        || hour > 23
        || minute > 59
        || second > 59
    {
        return Err(malformed());
    }
    if year < 1950 {
        // RFC 5652, section 11.3, requires a GeneralizedTime for a time
        // before 1950, year 0000 included, and this one is valid, but
        // `SignedAttributes::build` writes no such time, since `UnixTime`
        // starts in 1970. A UTCTime from 1950 is accepted, as section 11.3
        // requires.
        return Err(not_supported(EARLY_TIME));
    }
    Ok(())
}

/// The number written in ASCII decimal digits.
fn digits(text: &[u8]) -> Result<u32, Error> {
    text.iter().try_fold(0u32, |number, &octet| {
        if octet.is_ascii_digit() {
            Ok(number * 10 + u32::from(octet - b'0'))
        } else {
            Err(malformed())
        }
    })
}

/// The days of `month` in `year` of the proleptic Gregorian calendar.
const fn days_in_month(year: u32, month: u32) -> u32 {
    match month {
        4 | 6 | 9 | 11 => 30,
        2 if year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400)) => {
            29
        }
        2 => 28,
        _ => 31,
    }
}

/// `SigningCertificateV2 ::= SEQUENCE { certs SEQUENCE OF ESSCertIDv2,
/// policies SEQUENCE OF PolicyInformation OPTIONAL }` (RFC 5035,
/// section 3), with at least one `ESSCertIDv2`, since the first is that of
/// the signing certificate. The policies field shall not be used (ETSI EN
/// 319 122-1 V1.3.1, clause 5.2.2.3), and is not supported. The
/// `ESSCertIDv2` and the policies are counted against the element count
/// limit of `limits`.
fn signing_certificate_v2(value: &[u8], limits: &Limits) -> Result<(), Error> {
    let mut deferred = Deferred::default();
    let outer = only(value, SEQUENCE)?;
    let mut fields = outer.contents;
    let certs = expect(&mut fields, SEQUENCE)?;
    let policies = if fields.is_empty() {
        None
    } else {
        let policies = expect(&mut fields, SEQUENCE)?;
        if !fields.is_empty() {
            return Err(malformed());
        }
        Some(policies)
    };
    // Each `ESSCertIDv2` is written again and compared with its own
    // octets, one at a time, so that nothing is kept per reference. With
    // the headers read by `next`, in the fewest octets, the whole value is
    // then the DER of its structure.
    let mut ids = certs.contents;
    if ids.is_empty() {
        return Err(malformed());
    }
    let mut count = Count::new(limits);
    while !ids.is_empty() {
        count.one()?;
        let id = expect(&mut ids, SEQUENCE)?;
        same(
            &ess_cert_id_v2(id.contents, limits, &mut deferred)?,
            id.whole,
        )?;
    }
    if let Some(policies) = policies {
        count_all(policies.contents, limits)?;
        deferred.keep(Err(not_supported(POLICIES)))?;
    }
    deferred.finish()
}

/// The contents of `ESSCertIDv2 ::= SEQUENCE { hashAlgorithm
/// AlgorithmIdentifier DEFAULT {algorithm id-sha256}, certHash Hash,
/// issuerSerial IssuerSerial OPTIONAL }` (RFC 5035, section 4), and the
/// DER of the whole written again. A refusal as not supported is kept in
/// `deferred`, so that the whole structure is read first. An
/// `issuerSerial` is not supported: [`SignedAttributes::build`] never
/// writes it (ETSI EN 319 122-1 V1.3.1, clause 6.3, requirement g).
///
/// [`SignedAttributes::build`]: super::SignedAttributes::build
fn ess_cert_id_v2(
    contents: &[u8],
    limits: &Limits,
    deferred: &mut Deferred,
) -> Result<Vec<u8>, Error> {
    let mut fields = contents;
    let mut first = next(&mut fields)?;
    let mut rebuilt = Vec::new();
    // The algorithm of certHash: SHA-256 when hashAlgorithm is absent, its
    // DEFAULT, and none when it is not read.
    let mut digest = Some(DigestAlgorithm::Sha256);
    if first.tag == SEQUENCE {
        let algorithm = match DigestAlgorithm::from_der(first.whole, limits) {
            Ok(algorithm) => Some(algorithm),
            Err(error) if error.kind() == ErrorKind::Malformed => return Err(malformed()),
            Err(error) => {
                deferred.keep(Err(error))?;
                None
            }
        };
        if let Some(algorithm) = algorithm
            && !algorithm.is_supported()
        {
            // The algorithms that `SignedAttributes::build` refuses, SHA-1
            // included, are refused here too.
            deferred.keep(Err(not_supported(EXCLUDED_DIGEST)))?;
        }
        if algorithm == Some(DigestAlgorithm::Sha256)
            && DigestAlgorithm::Sha256.to_der()? == first.whole
        {
            // `{id-sha256}` with absent parameters is the DEFAULT written
            // out (ITU-T X.690 (02/2021), clause 11.5). With NULL
            // parameters it is another value, which RFC 5754, section 2,
            // requires to be accepted.
            return Err(malformed());
        }
        // Every form that `DigestAlgorithm::from_der` reads is kept as it
        // was written: absent or NULL parameters for SHA-2 (RFC 5754,
        // section 2).
        rebuilt.push(first.whole.to_vec());
        digest = algorithm;
        first = next(&mut fields)?;
    }
    if first.tag != OCTET_STRING {
        return Err(malformed());
    }
    // `Hash ::= OCTET STRING`, the digest of the certificate computed with
    // hashAlgorithm (RFC 5035, section 4), so of its output length.
    if let Some(Ok(len)) = digest.map(DigestAlgorithm::output_len)
        && first.contents.len() != len
    {
        return Err(Error::new(ErrorKind::Malformed, CERT_HASH));
    }
    rebuilt.push(tlv(OCTET_STRING, first.contents)?);
    if !fields.is_empty() {
        let issuer_serial = expect(&mut fields, SEQUENCE)?;
        if !fields.is_empty() {
            return Err(malformed());
        }
        issuer_serial_structure(issuer_serial.contents, limits)?;
        deferred.keep(Err(not_supported(ISSUER_SERIAL)))?;
        rebuilt.push(issuer_serial.whole.to_vec());
    }
    let parts: Vec<&[u8]> = rebuilt.iter().map(Vec::as_slice).collect();
    constructed(SEQUENCE, &parts)
}

/// Reads the contents of `IssuerSerial ::= SEQUENCE { issuer
/// GeneralNames, serialNumber CertificateSerialNumber }` (RFC 5035,
/// section 4), with `GeneralNames ::= SEQUENCE SIZE (1..MAX) OF
/// GeneralName` (RFC 5280, section 4.2.1.6), so that a malformed
/// structure is refused as malformed before the field is refused as not
/// supported. The names are not read beyond the length walk, and are
/// counted against the element count limit of `limits`.
fn issuer_serial_structure(contents: &[u8], limits: &Limits) -> Result<(), Error> {
    let mut fields = contents;
    let names = expect(&mut fields, SEQUENCE)?;
    let serial = expect(&mut fields, INTEGER)?;
    if !fields.is_empty() || names.contents.is_empty() {
        return Err(malformed());
    }
    count_all(names.contents, limits)?;
    integer(serial.contents)
}

/// Whether `octet` is a character of PrintableString (ITU-T X.680
/// (02/2021), clause 41.4, Table 10).
fn printable(octet: &u8) -> bool {
    octet.is_ascii_alphanumeric() || b" '()+,-./:=?".contains(octet)
}

/// Checks the contents of an INTEGER: at least one octet, in the fewest
/// octets of two's complement (ITU-T X.690 (02/2021), clause 8.3.2).
fn integer(contents: &[u8]) -> Result<(), Error> {
    match contents {
        [] => Err(malformed()),
        [0x00, next, ..] if next & 0x80 == 0 => Err(malformed()),
        [0xFF, next, ..] if next & 0x80 != 0 => Err(malformed()),
        _ => Ok(()),
    }
}

/// `CommitmentTypeIndication ::= SEQUENCE { commitmentTypeId
/// CommitmentTypeIdentifier, commitmentTypeQualifier SEQUENCE SIZE
/// (1..MAX) OF CommitmentTypeQualifier OPTIONAL }` (ETSI EN 319 122-1
/// V1.3.1, clause 5.2.3). Qualifiers are not supported, once they have
/// been counted against the element count limit of `limits`.
fn commitment_type(value: &[u8], limits: &Limits) -> Result<(), Error> {
    let outer = only(value, SEQUENCE)?;
    let mut fields = outer.contents;
    let id = expect(&mut fields, OBJECT_IDENTIFIER)?;
    object_identifier(id.whole)?;
    if !fields.is_empty() {
        let qualifiers = expect(&mut fields, SEQUENCE)?;
        if !fields.is_empty() || qualifiers.contents.is_empty() {
            return Err(malformed());
        }
        count_all(qualifiers.contents, limits)?;
        return Err(not_supported(QUALIFIERS));
    }
    same(&constructed(SEQUENCE, &[id.whole])?, value)
}

/// `ContentHints ::= SEQUENCE { contentDescription UTF8String (SIZE
/// (1..MAX)) OPTIONAL, contentType ContentType }` (RFC 2634,
/// section 2.9).
fn content_hints(value: &[u8]) -> Result<(), Error> {
    let outer = only(value, SEQUENCE)?;
    let mut fields = outer.contents;
    let mut first = next(&mut fields)?;
    let mut rebuilt = Vec::new();
    if first.tag == UTF8_STRING {
        rebuilt.push(utf8(first.contents)?);
        first = next(&mut fields)?;
    }
    if first.tag != OBJECT_IDENTIFIER || !fields.is_empty() {
        return Err(malformed());
    }
    object_identifier(first.whole)?;
    rebuilt.push(first.whole.to_vec());
    let parts: Vec<&[u8]> = rebuilt.iter().map(Vec::as_slice).collect();
    same(&constructed(SEQUENCE, &parts)?, value)
}

/// A UTF8String of at least one character (ITU-T X.690 (02/2021),
/// clause 8.23.10), written again.
fn utf8(contents: &[u8]) -> Result<Vec<u8>, Error> {
    if contents.is_empty() || std::str::from_utf8(contents).is_err() {
        return Err(malformed());
    }
    tlv(UTF8_STRING, contents)
}

/// Checks that `value` is one `DirectoryString` of at least one character
/// (RFC 5280, section 4.1.2.4): a UTF8String, or a PrintableString of the
/// characters of ITU-T X.680 (02/2021), clause 41.4, Table 10. The other
/// choices are not supported once their contents have been checked: a
/// BMPString of whole code units outside the surrogates, a
/// UniversalString of whole Unicode scalar values (ITU-T X.690 (02/2021),
/// clauses 8.23.7 and 8.23.8), and a TeletexString, whose escape
/// sequences are not read, as written.
fn directory_string(value: &[u8]) -> Result<(), Error> {
    let read = only(value, value.first().copied().unwrap_or(0))?;
    let contents = read.contents;
    if contents.is_empty() {
        return Err(malformed());
    }
    let valid = match read.tag {
        UTF8_STRING => return utf8(contents).map(|_| ()),
        PRINTABLE_STRING if contents.iter().all(printable) => return Ok(()),
        BMP_STRING => {
            let (units, rest) = contents.as_chunks::<2>();
            rest.is_empty() && units.iter().all(|unit| !(0xD8..=0xDF).contains(&unit[0]))
        }
        UNIVERSAL_STRING => {
            let (codes, rest) = contents.as_chunks::<4>();
            rest.is_empty()
                && codes
                    .iter()
                    .all(|&code| char::from_u32(u32::from_be_bytes(code)).is_some())
        }
        TELETEX_STRING => true,
        _ => false,
    };
    if valid {
        Err(not_supported(DIRECTORY_STRING))
    } else {
        Err(malformed())
    }
}

/// `SignerLocation ::= SEQUENCE { countryName [0] DirectoryString
/// OPTIONAL, localityName [1] DirectoryString OPTIONAL, postalAddress [2]
/// PostalAddress OPTIONAL }`, with at least one field, and `PostalAddress
/// ::= SEQUENCE SIZE(1..6) OF DirectoryString` (ETSI EN 319 122-1 V1.3.1,
/// clause 5.2.5), in a module of EXPLICIT TAGS (annex D). The lines of the
/// postal address are counted against the element count limit of
/// `limits` before the bound of six lines is applied.
fn signer_location(value: &[u8], limits: &Limits) -> Result<(), Error> {
    let outer = only(value, SEQUENCE)?;
    let mut fields = outer.contents;
    if fields.is_empty() {
        return Err(malformed());
    }
    // The order of the fields allows at most three. Each is checked in
    // place, without a copy, and a refusal as not supported waits until
    // the whole value has been read.
    let mut deferred = Deferred::default();
    let mut last = None;
    while !fields.is_empty() {
        let field = next(&mut fields)?;
        let number = field.tag.wrapping_sub(context(0));
        if number > 2 || last.is_some_and(|last| number <= last) {
            return Err(malformed());
        }
        last = Some(number);
        if number < 2 {
            deferred.keep(directory_string(field.contents))?;
        } else {
            let address = only(field.contents, SEQUENCE)?;
            let mut lines = address.contents;
            if lines.is_empty() {
                return Err(malformed());
            }
            let mut count = Count::new(limits);
            while !lines.is_empty() {
                count.one()?;
                if count.count > MAX_POSTAL_LINES {
                    return Err(malformed());
                }
                let line = next(&mut lines)?;
                deferred.keep(directory_string(line.whole))?;
            }
        }
    }
    deferred.finish()
}

#[cfg(test)]
mod tests;
