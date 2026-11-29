//! A reader of DER that the length walk has accepted, and the checks that
//! run on it before and after `x509-cert` decodes it.
//!
//! The reader borrows its input and allocates nothing. It is used only on
//! bytes that [`der_walk::check`](crate::der_walk::check) accepted, so
//! every length fits in its parent and the identifier and length octets
//! are well formed (ITU-T X.690 (02/2021), clauses 8.1.2 and 8.1.3). It
//! still returns an error rather than assume it, so that no input can make
//! it panic.

use crate::error::{Error, ErrorKind};
use crate::oid::ObjectIdentifier;

const HEADER: &str = "a DER header cannot be read";
const BITS_UNUSED: &str = "a BIT STRING states more than seven unused bits";
const BITS_PADDING: &str = "an unused bit of a BIT STRING is not zero";
const BITS_TRAILING: &str = "a BIT STRING of named bits ends with a zero bit";
const BITS_UNNAMED: &str = "a BIT STRING of named bits sets a bit that is not named";
const EARLY_UTC: &str = "a UTCTime of 1950 to 1969 is not supported";
const EARLY_GENERALIZED: &str = "a GeneralizedTime of a validity before 2050 is not supported";
const UNPARSED_OID: &str = "an object identifier that const-oid does not parse is not supported";
const UNKNOWN_TYPE: &str =
    "a value of a universal type that sigillum does not check is not supported";
const TAG_FORM: &str = "a universal tag below 31 uses the high tag number form";
const CONSTRUCTED: &str = "a value of a primitive universal type has the constructed form";
const CONTENTS: &str = "the contents of a value do not follow DER for its type";
const SET_ORDER: &str = "the elements of a SET OF are not in ascending order";
const UNDECODED_TYPE: &str =
    "a value of a universal type that der does not decode is not supported";
const X400: &str = "an x400Address general name is not supported";

/// One value of DER, located in the input given to [`Values::new`].
#[derive(Debug, Clone, Copy)]
pub(super) struct Value<'a> {
    /// The leading identifier octet (X.690, clause 8.1.2.2).
    pub(super) tag: u8,
    /// The offset of the leading identifier octet.
    pub(super) offset: usize,
    /// The identifier, length and contents octets.
    pub(super) encoding: &'a [u8],
    /// The offset of the first contents octet.
    pub(super) contents_offset: usize,
    /// The contents octets.
    pub(super) contents: &'a [u8],
}

impl Value<'_> {
    /// Bit 6 of the leading identifier octet, the constructed form
    /// (X.690, clause 8.1.2.5).
    pub(super) const fn constructed(&self) -> bool {
        self.tag & 0x20 != 0
    }
}

/// The values that follow each other in a range of the input, such as the
/// contents of a constructed value.
///
/// Each step continues with the octets that follow the value it read,
/// which are shorter by at least its two header octets, so every loop
/// over a reader ends.
pub(super) struct Values<'a> {
    /// The octets not yet read.
    rest: &'a [u8],
    /// The offset of the first of them in the input.
    offset: usize,
}

impl<'a> Values<'a> {
    /// The values of the whole input.
    pub(super) const fn new(input: &'a [u8]) -> Self {
        Self {
            rest: input,
            offset: 0,
        }
    }

    /// The values in the contents of `value`.
    pub(super) const fn within(&self, value: &Value<'a>) -> Self {
        Self {
            rest: value.contents,
            offset: value.contents_offset,
        }
    }

    /// The values in the contents of `value`.
    pub(super) const fn of(value: &Value<'a>) -> Self {
        Self {
            rest: value.contents,
            offset: value.contents_offset,
        }
    }

    /// Reads the next value, or `None` at the end of the range.
    pub(super) fn next_value(&mut self) -> Result<Option<Value<'a>>, Error> {
        if self.rest.is_empty() {
            return Ok(None);
        }
        let read = read(self.rest, self.offset)?;
        self.rest = read.after_value;
        self.offset = read.value.offset + read.value.encoding.len();
        Ok(Some(read.value))
    }

    /// Reads the next value, which must be there.
    pub(super) fn expect(&mut self) -> Result<Value<'a>, Error> {
        self.next_value()?
            .ok_or_else(|| Error::new(ErrorKind::Malformed, HEADER))
    }

    /// Reads the value at `index` among the values that follow, counting
    /// from zero, which must be there.
    pub(super) fn nth_value(&mut self, index: usize) -> Result<Value<'a>, Error> {
        for _ in 0..index {
            self.expect()?;
        }
        self.expect()
    }
}

/// One value read, and what follows its header and the value.
struct Read<'a> {
    value: Value<'a>,
    /// The octets after the identifier and length octets: the contents,
    /// then what follows the value.
    after_header: &'a [u8],
    /// The octets after the value.
    after_value: &'a [u8],
}

/// Reads the value at the start of `bytes`, whose first octet is at
/// `offset` in the input.
fn read(bytes: &[u8], offset: usize) -> Result<Read<'_>, Error> {
    let malformed = || Error::new(ErrorKind::Malformed, HEADER);
    let mut octets = bytes.iter();
    let &tag = octets.next().ok_or_else(malformed)?;
    if tag & 0x1f == 0x1f {
        // The high tag number form (X.690, clause 8.1.2.4.2): subsequent
        // octets up to the first whose bit 8 is zero.
        loop {
            let &octet = octets.next().ok_or_else(malformed)?;
            if octet & 0x80 == 0 {
                break;
            }
        }
    }
    let &initial = octets.next().ok_or_else(malformed)?;
    let len = if initial < 0x80 {
        usize::from(initial)
    } else {
        // The walk refuses the indefinite form and more than four
        // subsequent octets, so the count is from one to four.
        let mut len = 0usize;
        for _ in 0..(initial & 0x7f) {
            let &octet = octets.next().ok_or_else(malformed)?;
            len = len.checked_mul(256).ok_or_else(malformed)? | usize::from(octet);
        }
        len
    };
    let after_header = octets.as_slice();
    let (contents, after_value) = after_header.split_at_checked(len).ok_or_else(malformed)?;
    let header = bytes.len() - after_header.len();
    let encoding = bytes
        .get(..bytes.len() - after_value.len())
        .ok_or_else(malformed)?;
    Ok(Read {
        value: Value {
            tag,
            offset,
            encoding,
            contents_offset: offset + header,
            contents,
        },
        after_header,
        after_value,
    })
}

/// Counts the values of `input`, at every level of nesting, without the
/// values that a primitive value may hold in its contents.
///
/// The input has passed the length walk, so each value is read once, in
/// the order of the input: the contents of a constructed value are the
/// values that follow its header, and the next value after a primitive
/// one starts after its contents.
pub(super) fn count(input: &[u8]) -> Result<usize, Error> {
    let mut values = 0;
    let mut rest = input;
    while !rest.is_empty() {
        let read = read(rest, input.len() - rest.len())?;
        values += 1;
        rest = next(&read);
    }
    Ok(values)
}

/// The octets that follow `read` in the order of a visit of every value:
/// its contents when it is constructed, what follows it otherwise.
const fn next<'a>(read: &Read<'a>) -> &'a [u8] {
    if read.value.constructed() {
        read.after_header
    } else {
        read.after_value
    }
}

/// A valid encoding that `der` 0.8.3 or `x509-cert` 0.3.0 does not
/// decode, with a stand-in that they decode in the same place.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Gap {
    /// The offset of the value.
    pub(super) start: usize,
    /// The offset after the value.
    pub(super) end: usize,
    /// The encoding put in its place when the input is decoded again.
    pub(super) stand_in: Vec<u8>,
    /// The refusal when the gap is the cause, located at the value.
    pub(super) error: Error,
}

impl Gap {
    /// A gap at `value`, with `stand_in` and the not-supported `message`.
    pub(super) fn at(value: &Value<'_>, stand_in: &[u8], message: &'static str) -> Self {
        Self {
            start: value.offset,
            end: value.offset + value.encoding.len(),
            stand_in: stand_in.to_vec(),
            error: Error::new(ErrorKind::NotSupported, message).offset_by(offset(value)),
        }
    }
}

/// An empty OCTET STRING, which `der` decodes in every place that takes
/// any type.
const ANY_STAND_IN: [u8; 2] = [0x04, 0x00];

/// The UTF8String `a`, which `x509-cert` decodes as a DirectoryString and
/// `der` in every place that takes any type.
const STRING_STAND_IN: [u8; 3] = [0x0c, 0x01, 0x61];

/// The object identifier `1.2.3.4`, which `const-oid` parses.
const OID_STAND_IN: [u8; 5] = [0x06, 0x03, 0x2a, 0x03, 0x04];

/// `registeredID` `1.2.3.4`, under its implicit tag `[8]`.
const REGISTERED_ID_STAND_IN: [u8; 5] = [0x88, 0x03, 0x2a, 0x03, 0x04];

/// An empty `uniformResourceIdentifier`, a GeneralName that `x509-cert`
/// decodes.
const GENERAL_NAME_STAND_IN: [u8; 2] = [0x86, 0x00];

/// The UTCTime `700101000000Z`, which `der` decodes.
pub(super) const TIME_STAND_IN: [u8; 15] = *b"\x17\x0d700101000000Z";

/// Finds, at every level of nesting of `input`, the values that may be
/// valid encodings that `der` 0.8.3 or `x509-cert` 0.3.0 refuse (the note
/// of 2026-11-29 in ADR-0011):
///
/// - a value of a universal type that `der` does not decode in a place
///   that takes any type: ObjectDescriptor (7), EXTERNAL (8), GraphicString
///   (25) and UniversalString (28) (DIV-10), with a UTF8String as the
///   stand-in of UniversalString, and EMBEDDED PDV (11), TIME
///   (14), CHARACTER STRING (29) and the universal tags 31 to 36 in the
///   fewest octets, such as DATE (31) (ITU-T X.680 (02/2021), clause 8.4,
///   Table 1). The stand-in of the others is an empty OCTET STRING;
/// - an object identifier that `const-oid` does not parse, which
///   [`ObjectIdentifier::from_contents`] refuses as not supported, such as
///   `88 37 03` (`2.999.3`), with `1.2.3.4` as the stand-in, under its
///   universal tag or, with `general_names`, as a `registeredID` under its
///   implicit tag `[8]`;
/// - with `general_names`, the context-specific constructed tag `[3]`,
///   which in a GeneralName is its `x400Address`, which `x509-cert` does
///   not decode (RFC 5280, section 4.2.1.6; DIV-11). The stand-in is an
///   empty `uniformResourceIdentifier`.
///
/// A gap is only a candidate. [`classify`] decides whether it is the
/// cause of a refusal, by decoding the input again with the stand-ins in
/// place: a stand-in in a place that does not take it makes that decoding
/// fail too, and the refusal stays malformed.
pub(super) fn gaps(input: &[u8], general_names: bool) -> Result<Vec<Gap>, Error> {
    let mut found = Vec::new();
    let mut rest = input;
    while !rest.is_empty() {
        let read = read(rest, input.len() - rest.len())?;
        let value = &read.value;
        let gap = match value.tag {
            // UniversalString is a choice of DirectoryString, so its stand-in
            // is another choice of it (RFC 5280, section 4.1.2.4).
            0x1c => Some(Gap::at(value, &STRING_STAND_IN, UNDECODED_TYPE)),
            0x07 | 0x0e | 0x19 | 0x28 | 0x2b | 0x3d => {
                Some(Gap::at(value, &ANY_STAND_IN, UNDECODED_TYPE))
            }
            0x1f | 0x3f if high_universal(value) => {
                Some(Gap::at(value, &ANY_STAND_IN, UNDECODED_TYPE))
            }
            0x06 if object_identifier(value.contents).is_some() => {
                Some(Gap::at(value, &OID_STAND_IN, UNPARSED_OID))
            }
            0x88 if general_names && object_identifier(value.contents).is_some() => {
                Some(Gap::at(value, &REGISTERED_ID_STAND_IN, UNPARSED_OID))
            }
            0xa3 if general_names => Some(Gap::at(value, &GENERAL_NAME_STAND_IN, X400)),
            _ => None,
        };
        // A gap is replaced whole, so what it holds is not visited.
        rest = match gap {
            Some(gap) => {
                found.push(gap);
                read.after_value
            }
            None => next(&read),
        };
    }
    Ok(found)
}

/// Whether `value` has a universal tag of 31 to 36 in the high tag number
/// form with one subsequent octet, the fewest octets (ITU-T X.690
/// (02/2021), clause 8.1.2.4). A smaller number in that form breaks
/// clause 8.1.2.2 and is malformed.
fn high_universal(value: &Value<'_>) -> bool {
    matches!(value.encoding, [_, 0x1f..=0x24, ..])
}

/// The not-supported refusal of [`ObjectIdentifier::from_contents`] for
/// `contents`, if it gives one.
fn object_identifier(contents: &[u8]) -> Option<Error> {
    ObjectIdentifier::from_contents(contents)
        .err()
        .filter(|error| error.kind() == ErrorKind::NotSupported)
}

/// The gap of a validity time, `notBefore` or `notAfter` (RFC 5280,
/// section 4.1.2.5), if it is one: a valid UTCTime of 1950 to 1969, which
/// `der` refuses (DIV-9), or a valid GeneralizedTime of a year before
/// 2050, which `x509-cert` encodes again as a UTCTime, or refuses before
/// 1970 (DIV-14).
pub(super) fn time_gap(value: &Value<'_>) -> Option<Gap> {
    match value.tag {
        0x17 if utc_time(value.contents).is_some_and(|year| (1950..1970).contains(&year)) => {
            Some(Gap::at(value, &TIME_STAND_IN, EARLY_UTC))
        }
        0x18 if generalized_time(value.contents)
            .is_some_and(|(year, fraction)| year < 2050 && !fraction) =>
        {
            Some(Gap::at(value, &TIME_STAND_IN, EARLY_GENERALIZED))
        }
        _ => None,
    }
}

/// Decides what a refusal of `x509-cert` is: when `gaps` is not empty and
/// `input`, with each gap replaced by its stand-in, decodes and encodes
/// again to the same octets, as `decodes` says, the gaps are the cause,
/// and the refusal is not supported, at the first of them. Otherwise it
/// is `original`.
pub(super) fn classify(
    input: &[u8],
    mut gaps: Vec<Gap>,
    decodes: impl Fn(&[u8]) -> bool,
    original: Error,
) -> Error {
    gaps.sort_by_key(|gap| gap.start);
    gaps.dedup_by_key(|gap| gap.start);
    let Some(first) = gaps.first().map(|gap| gap.error.clone()) else {
        return original;
    };
    let mut substituted = Vec::with_capacity(input.len());
    match substitute(input, 0, &gaps, &mut substituted) {
        Ok(()) if decodes(&substituted) => first,
        _ => original,
    }
}

/// Writes the values of `bytes`, whose first octet is at `offset` in the
/// input, to `out`, with each gap replaced by its stand-in and the length
/// of every constructed value that holds one written again.
fn substitute(bytes: &[u8], offset: usize, gaps: &[Gap], out: &mut Vec<u8>) -> Result<(), Error> {
    let mut rest = bytes;
    while !rest.is_empty() {
        let read = read(rest, offset + (bytes.len() - rest.len()))?;
        let value = &read.value;
        let end = value.offset + value.encoding.len();
        if let Some(gap) = gaps
            .iter()
            .find(|gap| gap.start == value.offset && gap.end == end)
        {
            out.extend_from_slice(&gap.stand_in);
        } else if value.constructed()
            && gaps
                .iter()
                .any(|gap| gap.start >= value.contents_offset && gap.end <= end)
        {
            let mut contents = Vec::new();
            substitute(value.contents, value.contents_offset, gaps, &mut contents)?;
            let identifier =
                value.encoding.len() - value.contents.len() - length_octets(value.contents.len());
            out.extend_from_slice(value.encoding.get(..identifier).unwrap_or_default());
            write_length(contents.len(), out);
            out.extend_from_slice(&contents);
        } else {
            out.extend_from_slice(value.encoding);
        }
        rest = read.after_value;
    }
    Ok(())
}

/// The number of length octets of DER for `len` (X.690, clauses 8.1.3
/// and 10.1).
fn length_octets(len: usize) -> usize {
    if len < 0x80 {
        1
    } else {
        1 + len
            .to_be_bytes()
            .iter()
            .skip_while(|&&octet| octet == 0)
            .count()
    }
}

/// Writes the length octets of DER for `len`.
fn write_length(len: usize, out: &mut Vec<u8>) {
    let octets: Vec<u8> = len
        .to_be_bytes()
        .into_iter()
        .skip_while(|&octet| octet == 0)
        .collect();
    match octets.as_slice() {
        [] => out.push(0),
        [short] if *short < 0x80 => out.push(*short),
        long => {
            out.push(0x80 | u8::try_from(long.len()).unwrap_or(0x7f));
            out.extend_from_slice(long);
        }
    }
}

/// Checks the contents of every value of `input` that is not inside a
/// primitive value, at every level of nesting, by the rules of DER for
/// its universal type. `x509-cert` keeps some values as they are, such as
/// attribute values, the parameters of algorithms and the values of
/// extensions it does not decode, so their contents are checked here:
///
/// | Type | Rule | Source |
/// | --- | --- | --- |
/// | BOOLEAN | `00` or `FF` | ITU-T X.690 (02/2021), clauses 8.2.1 and 11.1 |
/// | INTEGER, ENUMERATED | At least one octet, in the fewest octets | Clauses 8.3.2 and 8.4 |
/// | BIT STRING | An initial octet of at most 7, 0 without subsequent octets, unused bits zero | Clauses 8.6.2.2, 8.6.2.3 and 11.2.1 |
/// | NULL | No contents | Clause 8.8.2 |
/// | OBJECT IDENTIFIER | [`ObjectIdentifier::from_contents`] | ADR-0024, rule 4 |
/// | UTF8String | UTF-8 | ITU-T X.680 (02/2021), clause 41.16 |
/// | NumericString | Digits and space | X.680, clause 41.2, Table 9 |
/// | PrintableString | Letters, digits, space and `'()+,-./:=?` | X.680, clause 41.4, Table 10 |
/// | IA5String | Octets 0x00 to 0x7F | X.680, clause 41, Table 8 |
/// | VisibleString | Octets 0x20 to 0x7E | X.680, clause 41, Table 8 |
/// | BMPString | An even number of octets | X.680, clause 41.15; X.690, clause 8.23.8 |
/// | UTCTime | `YYMMDDHHMMSSZ`, a valid date and time | X.680, clause 47.3; X.690, clauses 11.8.1 and 11.8.2 |
/// | GeneralizedTime | `YYYYMMDDHHMMSS`, a fraction without trailing zeros, `Z`, a valid date and time | X.690, clause 11.7 |
/// | SET whose elements all have the same tag, so a SET OF, since the components of a SET have distinct tags | Elements in ascending order | X.690, clause 11.6; X.680, clause 27.3 |
///
/// OCTET STRING, TeletexString, SEQUENCE, SET with elements of distinct
/// tags, and every value of another class have no rule of their own here;
/// the contents of constructed values are checked. TeletexString is kept
/// as octets: its character sets are those of ITU-T T.61, which is not
/// among the cited texts. The constructed form of a universal type other
/// than SEQUENCE and SET is malformed (X.690, clauses 8.2 to 8.23 and
/// 10.2), except for EXTERNAL, EMBEDDED PDV and CHARACTER STRING. A
/// universal type that the table does not list, such as REAL (9),
/// RELATIVE-OID (13), VideotexString (21) or GeneralString (27), and
/// those that `der` does not decode, is not supported.
///
/// # Errors
///
/// [`ErrorKind::Malformed`] or [`ErrorKind::NotSupported`], located at
/// the value, from the start of `input`.
pub(super) fn check_contents(input: &[u8]) -> Result<(), Error> {
    let mut rest = input;
    while !rest.is_empty() {
        let read = read(rest, input.len() - rest.len())?;
        check_value(&read.value).map_err(|error| error.offset_by(offset(&read.value)))?;
        rest = next(&read);
    }
    Ok(())
}

/// Checks one value as [`check_contents`] describes, without a location.
fn check_value(value: &Value<'_>) -> Result<(), Error> {
    let contents = value.contents;
    let malformed = |message| Err(Error::new(ErrorKind::Malformed, message));
    let valid = match value.tag {
        0x01 => matches!(contents, [0x00] | [0xff]),
        0x02 | 0x0a => !matches!(
            contents,
            [] | [0x00, 0x00..=0x7f, ..] | [0xff, 0x80..=0xff, ..]
        ),
        0x03 => {
            return named_bits_structure(contents);
        }
        0x04 | 0x14 | 0x30 => true,
        0x05 => contents.is_empty(),
        0x06 => return ObjectIdentifier::from_contents(contents).map(drop),
        0x0c => std::str::from_utf8(contents).is_ok(),
        0x12 => contents.iter().all(|&c| c.is_ascii_digit() || c == b' '),
        0x13 => contents
            .iter()
            .all(|&c| c.is_ascii_alphanumeric() || b" '()+,-./:=?".contains(&c)),
        0x16 => contents.is_ascii(),
        0x17 => utc_time(contents).is_some(),
        0x18 => generalized_time(contents).is_some(),
        0x1a => contents.iter().all(|&c| (0x20..=0x7e).contains(&c)),
        0x1e => contents.len().is_multiple_of(2),
        0x31 => return check_set(value),
        0x07 | 0x08 | 0x09 | 0x0b | 0x0d | 0x0e | 0x0f | 0x10 | 0x11 | 0x15 | 0x19 | 0x1b
        | 0x1c | 0x1d | 0x28 | 0x2b | 0x3d => {
            return Err(Error::new(ErrorKind::NotSupported, UNKNOWN_TYPE));
        }
        0x1f | 0x3f if high_universal(value) => {
            return Err(Error::new(ErrorKind::NotSupported, UNKNOWN_TYPE));
        }
        0x1f | 0x3f => return malformed(TAG_FORM),
        tag if tag & 0xc0 == 0 && tag & 0x20 != 0 => return malformed(CONSTRUCTED),
        _ => true,
    };
    if valid { Ok(()) } else { malformed(CONTENTS) }
}

/// Checks the contents of a BIT STRING (ITU-T X.690 (02/2021), clauses
/// 8.6.2.2, 8.6.2.3 and 11.2.1), without the rule of named bits.
fn named_bits_structure(contents: &[u8]) -> Result<(), Error> {
    let malformed = |message| Err(Error::new(ErrorKind::Malformed, message));
    match contents {
        [] => malformed(BITS_UNUSED),
        [0x00] => Ok(()),
        [_] => malformed(BITS_UNUSED),
        [unused, .., _] if *unused > 7 => malformed(BITS_UNUSED),
        [unused, .., last] if u32::from(*last) & ((1 << *unused) - 1) != 0 => {
            malformed(BITS_PADDING)
        }
        _ => Ok(()),
    }
}

/// Checks that the elements of a SET whose elements all have the same
/// leading identifier octet are in ascending order of their encodings,
/// the shorter padded with zero octets (ITU-T X.690 (02/2021),
/// clause 11.6). The components of a SET have distinct tags (ITU-T X.680
/// (02/2021), clause 27.3), so such a SET is a SET OF. A SET with
/// elements of distinct tags may be either, and is not checked.
fn check_set(value: &Value<'_>) -> Result<(), Error> {
    let mut elements = Values::new(value.contents);
    let mut previous: Option<Value<'_>> = None;
    let mut ordered = true;
    let mut same_tag = true;
    while let Some(element) = elements.next_value()? {
        if let Some(previous) = &previous {
            same_tag &= previous.tag == element.tag;
            ordered &= set_order(previous.encoding, element.encoding).is_le();
        }
        previous = Some(element);
    }
    if same_tag && !ordered {
        return Err(Error::new(ErrorKind::Malformed, SET_ORDER));
    }
    Ok(())
}

/// Compares two encodings as X.690, clause 11.6, compares the elements of
/// a SET OF.
fn set_order(left: &[u8], right: &[u8]) -> std::cmp::Ordering {
    let len = left.len().max(right.len());
    let padded = |bytes: &[u8]| {
        bytes
            .iter()
            .copied()
            .chain(std::iter::repeat(0))
            .take(len)
            .collect::<Vec<u8>>()
    };
    padded(left).cmp(&padded(right))
}

/// The year of `contents` if they are a UTCTime of RFC 5280,
/// section 4.1.2.5.1, `YYMMDDHHMMSSZ`, with a valid date and time: the
/// form of ITU-T X.680 (02/2021), clause 47.3, with the seconds and the
/// `Z` that ITU-T X.690 (02/2021), clauses 11.8.1 and 11.8.2, require. A
/// year of 50 to 99 is 19YY, and of 00 to 49 is 20YY.
pub(super) fn utc_time(contents: &[u8]) -> Option<u32> {
    let [digits @ .., b'Z'] = contents else {
        return None;
    };
    let [yy, month, day, hour, minute, second] = two_digit_fields::<6>(digits)?;
    let year = if yy >= 50 { 1900 + yy } else { 2000 + yy };
    valid_date_time(year, month, day, hour, minute, second).then_some(year)
}

/// The year of `contents`, and whether they have a fraction of a second,
/// if they are a GeneralizedTime in DER: `YYYYMMDDHHMMSS`, then a fraction
/// of one digit or more without trailing zeros, if any, then `Z` (ITU-T
/// X.690 (02/2021), clause 11.7), with a valid date and time.
pub(super) fn generalized_time(contents: &[u8]) -> Option<(u32, bool)> {
    let [main @ .., b'Z'] = contents else {
        return None;
    };
    let (digits, fraction) = match main.iter().position(|&c| c == b'.') {
        Some(dot) => (main.get(..dot)?, Some(main.get(dot + 1..)?)),
        None => (main, None),
    };
    if let Some(fraction) = fraction {
        let [.., last] = fraction else {
            return None;
        };
        if *last == b'0' || !fraction.iter().all(u8::is_ascii_digit) {
            return None;
        }
    }
    let [centuries, yy, month, day, hour, minute, second] = two_digit_fields::<7>(digits)?;
    let year = centuries * 100 + yy;
    valid_date_time(year, month, day, hour, minute, second).then_some((year, fraction.is_some()))
}

/// `N` fields of two decimal digits each, if `digits` holds exactly them.
fn two_digit_fields<const N: usize>(digits: &[u8]) -> Option<[u32; N]> {
    if digits.len() != 2 * N {
        return None;
    }
    let mut fields = [0u32; N];
    for (field, pair) in fields.iter_mut().zip(digits.chunks_exact(2)) {
        let &[high, low] = pair else {
            return None;
        };
        if !high.is_ascii_digit() || !low.is_ascii_digit() {
            return None;
        }
        *field = u32::from(high - b'0') * 10 + u32::from(low - b'0');
    }
    Some(fields)
}

/// Whether the fields are a date of the Gregorian calendar and a time of
/// day with an hour of 00 to 23 and minutes and seconds of 00 to 59.
const fn valid_date_time(
    year: u32,
    month: u32,
    day: u32,
    hour: u32,
    minute: u32,
    second: u32,
) -> bool {
    let leap = year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400));
    let days = match month {
        2 if leap => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        _ => 0,
    };
    day >= 1 && day <= days && hour < 24 && minute < 60 && second < 60
}

/// Whether `contents` are a valid UTCTime of a year from 1950 to 1969.
#[cfg_attr(not(test), allow(dead_code))]
pub(super) fn is_early_utc_time(contents: &[u8]) -> bool {
    utc_time(contents).is_some_and(|year| (1950..1970).contains(&year))
}

/// Reads the contents of a BIT STRING of named bits, such as `KeyUsage`
/// (RFC 5280, section 4.2.1.3) or `ReasonFlags` (section 4.2.1.13), as a
/// set of bits, bit `n` of the ASN.1 value in bit `n` of the result.
///
/// The contents must be in DER: an initial octet of at most 7 unused bits
/// (ITU-T X.690 (02/2021), clause 8.6.2.2), 0 when there is no subsequent
/// octet, unused bits set to zero (clause 11.2.1), and no trailing zero
/// bit (clause 11.2.2, which applies through ITU-T X.680 (02/2021),
/// clause 22.7). Such a value may set bits that are not named (X.680,
/// clause 22.6), which `x509-cert` does not keep.
///
/// # Errors
///
/// [`ErrorKind::Malformed`] for contents that are not in DER, and
/// [`ErrorKind::NotSupported`] for a bit at position `named` or beyond.
/// The error has no location.
pub(super) fn named_bits(contents: &[u8], named: u32) -> Result<u32, Error> {
    let malformed = |message| Err(Error::new(ErrorKind::Malformed, message));
    let [unused, octets @ ..] = contents else {
        return malformed(BITS_UNUSED);
    };
    let unused = u32::from(*unused);
    let Some(&last) = octets.last() else {
        return if unused == 0 {
            Ok(0)
        } else {
            malformed(BITS_UNUSED)
        };
    };
    if unused > 7 {
        return malformed(BITS_UNUSED);
    }
    if u32::from(last) & ((1 << unused) - 1) != 0 {
        return malformed(BITS_PADDING);
    }
    if u32::from(last) & (1 << unused) == 0 {
        return malformed(BITS_TRAILING);
    }
    let mut bits = 0;
    for (index, &octet) in (0u32..).zip(octets) {
        for bit in 0..8 {
            if octet & (0x80 >> bit) != 0 {
                let number = index.saturating_mul(8).saturating_add(bit);
                bits |= 1u32
                    .checked_shl(number)
                    .filter(|_| number < named)
                    .ok_or_else(|| Error::new(ErrorKind::NotSupported, BITS_UNNAMED))?;
            }
        }
    }
    Ok(bits)
}

/// The offset of `value` as a location.
pub(super) fn offset(value: &Value<'_>) -> u64 {
    u64::try_from(value.offset).unwrap_or(u64::MAX)
}
