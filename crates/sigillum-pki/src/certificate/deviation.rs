//! The deviations from DER and from RFC 5280 that certificates in use
//! carry and that the decoder accepts with a record (ADR-0028,
//! decision 1), and the rewrites that let `x509-cert` decode a certificate
//! that holds one.

use super::Parts;
use super::reader::{Gap, Value, Values, fewest_octets, generalized_time, write_length};
use crate::oid::ObjectIdentifier;

/// Never shown: a rewrite is not a refusal.
const REWRITTEN: &str = "a deviation is rewritten for decoding";

/// Names a deviation from DER or from RFC 5280 that
/// [`Certificate::from_der`](super::Certificate::from_der) accepts with a
/// record, under ADR-0028, decision 1.
///
/// The list is closed: a deviation joins it only on evidence that
/// certificates in use carry it, and with a change of that record. Each is
/// detected on the octets of the certificate as given, has one possible
/// reading, and leaves the octets as they are: the certificate is kept,
/// compared and verified over them, never encoded again.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DeviationKind {
    /// A character outside the set of a string type (DIV-18): a
    /// NumericString, PrintableString, IA5String or VisibleString with a
    /// character outside its set (ITU-T X.680 (02/2021), clause 41,
    /// Tables 8 to 10), a UTF8String that is not UTF-8 (clause 41.16), or a
    /// BMPString with a surrogate (D800 to DFFF), FFFE or FFFF (clause
    /// 41.15), a signature FEFF in first place (ITU-T X.690 (02/2021),
    /// clause 8.23.8), or a control function that clause 8.23.9 forbids:
    /// ESCAPE, which starts the escape sequences of items a), b), c) and
    /// f), and the control sequences of item e) that begin with it, and
    /// SHIFT OUT, SHIFT IN and SS3 of item c). A control sequence of item
    /// e) that begins with the 8-bit CONTROL SEQUENCE INTRODUCER (9B) is
    /// neither refused nor recorded, and neither is an escape sequence in
    /// a UTF8String, which clause 8.23.10 forbids: only the encoding of
    /// UTF-8 is checked there. The offset is that of the string.
    CharacterSet,
    /// An attribute value of a standard attribute type of RFC 5280,
    /// Appendix A.1, in a name, whose type or lower or fixed size its
    /// syntax does not allow, such as a `countryName` as a UTF8String,
    /// accepted under ADR-0028, decision 1. The offset is that of the
    /// value.
    AttributeSyntax,
    /// The signature algorithm `ecdsa-with-SHA256`, `-SHA384` or
    /// `-SHA512` with NULL parameters, where RFC 5758, section 3.2, says
    /// "the encoding MUST omit the parameters field". The offset is that
    /// of the NULL in the `signature` of `tbsCertificate`;
    /// `signatureAlgorithm`, equal to it octet for octet, is not recorded
    /// again.
    AlgorithmNullParameters,
    /// A DEFAULT value encoded, which ITU-T X.690 (02/2021), clause 11.5,
    /// forbids: `cA` FALSE in the basic constraints (RFC 5280,
    /// section 4.2.1.9), or `critical` FALSE in an extension (section
    /// 4.2). The offset is that of the BOOLEAN.
    ExplicitDefault,
    /// A key usage (RFC 5280, section 4.2.1.3) with trailing zero bits,
    /// which ITU-T X.690 (02/2021), clause 11.2.2, removes. The offset is
    /// that of the BIT STRING.
    TrailingZeroBits,
    /// A validity time in GeneralizedTime with a year of 1970 to 2049,
    /// which RFC 5280, section 4.1.2.5, requires CAs to encode as UTCTime,
    /// while applications "MUST be able to process" both (DIV-14). The
    /// offset is that of the time.
    EarlyGeneralizedTime,
    /// The value of an extension that sigillum does not recognise, which
    /// is not one well-formed DER value: RFC 5280, section 4.1, makes
    /// `extnValue` the DER encoding of the extension's structure. sigillum
    /// decodes and uses nothing from the value, so it keeps it as octets,
    /// and RFC 5280,
    /// section 4.2, lets a non-critical extension that is not recognised
    /// be ignored; a critical one is still recorded for path validation,
    /// which refuses it. The offset is that of the first contents octet of
    /// `extnValue`.
    UnrecognisedExtensionValue,
}

/// Records one deviation that
/// [`Certificate::from_der`](super::Certificate::from_der) accepted: its
/// kind, and where it is.
///
/// This is the record of the decoder, not a verification result. Path
/// validation (#136) is to turn each record into a conformance finding
/// under ADR-0017, decision 4. A deviation never changes whether the
/// certificate is accepted: a certificate refused for another reason is
/// refused as it would be without it.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Deviation {
    kind: DeviationKind,
    offset: u64,
}

impl Deviation {
    pub(super) const fn new(kind: DeviationKind, offset: u64) -> Self {
        Self { kind, offset }
    }

    /// Returns the kind of the deviation.
    #[must_use]
    pub const fn kind(&self) -> DeviationKind {
        self.kind
    }

    /// Returns the offset of the value that carries the deviation, from
    /// the start of the input of
    /// [`Certificate::from_der`](super::Certificate::from_der), as the
    /// locations of errors count, also inside an `extnValue`.
    #[must_use]
    pub const fn offset(&self) -> u64 {
        self.offset
    }
}

/// A value of the certificate as given that carries a deviation, and its
/// canonical form, which `x509-cert` decodes and encodes again to the same
/// octets.
pub(super) struct Rewrite {
    /// The value, with its canonical form as the stand-in.
    pub(super) gap: Gap,
    /// The record of the deviation.
    pub(super) deviation: Deviation,
}

/// The values of `der` that carry a deviation that only a canonical form
/// lets `x509-cert` decode, in order of offset: a validity time in
/// GeneralizedTime of 1970 to 2049, written as the UTCTime of the same
/// instant; `critical` FALSE in an extension and `cA` FALSE in the basic
/// constraints, removed; and the trailing zero bits of a key usage,
/// removed. Each is detected on `der`, at its place in the schema, and
/// only when it is otherwise valid DER: the value that carries it and
/// every value that encloses it, whose lengths the rewrite changes, have
/// their identifier and length octets in the fewest octets (ITU-T X.690
/// (02/2021), clause 10.1), and the values around it follow the schema.
/// Anything else is left to the decoding, which refuses it as before. An
/// input without the structure of a certificate has none.
///
/// The caller has run the length walk and the count of values on `der`.
pub(super) fn rewrites(der: &[u8]) -> Vec<Rewrite> {
    let mut found = Vec::new();
    let (Ok(Some(certificate)), Ok(parts)) = (Values::new(der).next_value(), Parts::read(der))
    else {
        return found;
    };
    if !der_headers(&[&certificate, &parts.tbs]) {
        return found;
    }
    if der_headers(&[&parts.validity]) {
        let mut times = Values::of(&parts.validity);
        while let Ok(Some(time)) = times.next_value() {
            if let Some(rewrite) = early_generalized_time(&time) {
                found.push(rewrite);
            }
        }
    }
    if let Some(list) = &parts.extensions {
        extension_rewrites(list, &mut found);
    }
    found.sort_by_key(|rewrite| rewrite.gap.start);
    found
}

/// Whether each of `values` has its identifier and length octets in the
/// fewest octets, as DER requires.
fn der_headers(values: &[&Value<'_>]) -> bool {
    values.iter().all(|value| fewest_octets(value).is_ok())
}

/// The rewrite of a GeneralizedTime of 1970 to 2049 without a fraction,
/// in its DER form (ITU-T X.690 (02/2021), clause 11.8): the UTCTime of
/// the same instant, `YYMMDDHHMMSSZ`, whose two digits of the year read as
/// the same year from 1970 to 2049 (RFC 5280, section 4.1.2.5.1). Before
/// 1970, `der` cannot hold the time, which stays a gap of ADR-0028,
/// decision 3.
fn early_generalized_time(time: &Value<'_>) -> Option<Rewrite> {
    if time.tag != 0x18 || !der_headers(&[time]) {
        return None;
    }
    let (year, fraction) = generalized_time(time.contents)?;
    if fraction || !(1970..2050).contains(&year) {
        return None;
    }
    let mut utc = vec![0x17, 0x0d];
    utc.extend_from_slice(time.contents.get(2..14)?);
    utc.push(b'Z');
    Some(rewrite(time, &utc, DeviationKind::EarlyGeneralizedTime))
}

/// Adds the rewrites of the extensions of `list`, `[3] EXPLICIT
/// Extensions`: `critical` FALSE, and the values of the basic constraints
/// and the key usage. Values of another shape are left to the decoding.
fn extension_rewrites(list: &Value<'_>, found: &mut Vec<Rewrite>) {
    let Ok(sequence) = Values::of(list).expect() else {
        return;
    };
    if !der_headers(&[list, &sequence]) {
        return;
    }
    let mut items = Values::of(&sequence);
    while let Ok(Some(item)) = items.next_value() {
        let Some((id, critical, value)) = extension_fields(&item) else {
            continue;
        };
        if let Some(critical) = critical
            && critical.contents == [0x00]
        {
            found.push(rewrite(&critical, &[], DeviationKind::ExplicitDefault));
        }
        let shift = value.contents_offset;
        let mut inside = Values::new(value.contents);
        let (Ok(Some(top)), Ok(None)) = (inside.next_value(), inside.next_value()) else {
            continue;
        };
        if !der_headers(&[&top]) {
            continue;
        }
        if is(id.contents, "2.5.29.19") && top.tag == 0x30 {
            if let Some(ca) = explicit_ca_false(&top) {
                found.push(shifted(
                    rewrite(&ca, &[], DeviationKind::ExplicitDefault),
                    shift,
                ));
            }
        } else if is(id.contents, "2.5.29.15")
            && top.tag == 0x03
            && let Some(bits) = without_trailing_zero_bits(top.contents)
        {
            found.push(shifted(
                rewrite(&top, &bits, DeviationKind::TrailingZeroBits),
                shift,
            ));
        }
    }
}

/// The fields of `item` when it follows `Extension ::= SEQUENCE { extnID
/// OBJECT IDENTIFIER, critical BOOLEAN DEFAULT FALSE, extnValue OCTET
/// STRING }` (RFC 5280, section 4.1), with nothing after `extnValue`, and
/// the headers of `item`, of the BOOLEAN and of the OCTET STRING are in
/// the fewest octets: `extnID`, `critical` if present, and `extnValue`.
fn extension_fields<'a>(item: &Value<'a>) -> Option<(Value<'a>, Option<Value<'a>>, Value<'a>)> {
    let mut fields = Values::of(item);
    let id = fields.next_value().ok()??;
    let mut value = fields.next_value().ok()??;
    let mut critical = None;
    if value.tag == 0x01 {
        critical = Some(value);
        value = fields.next_value().ok()??;
    }
    let ends = matches!(fields.next_value(), Ok(None));
    let headers =
        der_headers(&[item, &value]) && critical.as_ref().is_none_or(|c| der_headers(&[c]));
    (item.tag == 0x30 && id.tag == 0x06 && value.tag == 0x04 && ends && headers)
        .then_some((id, critical, value))
}

/// The `cA` of `top`, when it is FALSE written out and `top` follows
/// `BasicConstraints ::= SEQUENCE { cA BOOLEAN DEFAULT FALSE,
/// pathLenConstraint INTEGER (0..MAX) OPTIONAL }` (RFC 5280, section
/// 4.2.1.9): the BOOLEAN, then at most one INTEGER, and nothing else.
fn explicit_ca_false<'a>(top: &Value<'a>) -> Option<Value<'a>> {
    let mut fields = Values::of(top);
    let ca = fields.next_value().ok()??;
    if ca.tag != 0x01 || ca.contents != [0x00] || !der_headers(&[&ca]) {
        return None;
    }
    match fields.next_value() {
        Ok(None) => Some(ca),
        Ok(Some(path)) if path.tag == 0x02 => matches!(fields.next_value(), Ok(None)).then_some(ca),
        _ => None,
    }
}

/// The BIT STRING of the named bits of `contents` without trailing zero
/// bits (ITU-T X.690 (02/2021), clause 11.2.2), if it has any: contents in
/// DER otherwise, an initial octet of at most 7, 0 without subsequent
/// octets, and unused bits zero (clauses 8.6.2.2, 8.6.2.3 and 11.2.1).
fn without_trailing_zero_bits(contents: &[u8]) -> Option<Vec<u8>> {
    let [unused, octets @ ..] = contents else {
        return None;
    };
    let &last = octets.last()?;
    if *unused > 7 || u32::from(last) & ((1 << *unused) - 1) != 0 {
        return None;
    }
    // The number of bits up to and including the last one set.
    let used = octets
        .iter()
        .rposition(|&octet| octet != 0)
        .map_or(0, |index| {
            let octet = octets.get(index).copied().unwrap_or_default();
            index * 8 + 8 - usize::try_from(octet.trailing_zeros()).unwrap_or(0)
        });
    let length = used.div_ceil(8);
    let canonical_unused = u8::try_from(length * 8 - used).ok()?;
    if length == octets.len() && canonical_unused == *unused {
        return None;
    }
    let mut bits = vec![0x03];
    write_length(length + 1, &mut bits);
    bits.push(canonical_unused);
    bits.extend_from_slice(octets.get(..length)?);
    Some(bits)
}

/// Whether `contents` are those of the known identifier `dotted`.
fn is(contents: &[u8], dotted: &str) -> bool {
    ObjectIdentifier::known(dotted).is_some_and(|known| known.as_contents() == contents)
}

fn rewrite(value: &Value<'_>, canonical: &[u8], kind: DeviationKind) -> Rewrite {
    Rewrite {
        gap: Gap::at(value, canonical, REWRITTEN),
        deviation: Deviation::new(kind, super::reader::offset(value)),
    }
}

/// The rewrite of a value found `by` octets into the certificate, inside
/// an `extnValue`.
fn shifted(rewrite: Rewrite, by: usize) -> Rewrite {
    Rewrite {
        deviation: Deviation::new(
            rewrite.deviation.kind,
            rewrite
                .deviation
                .offset
                .saturating_add(u64::try_from(by).unwrap_or(u64::MAX)),
        ),
        gap: rewrite.gap.shifted(by),
    }
}
