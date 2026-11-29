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

/// What [`scan`] found in a value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Scan {
    /// The number of values, at every level of nesting, not counting the
    /// values that a primitive value may hold in its contents.
    pub(super) values: usize,
    /// The first valid encoding found that `x509-cert` 0.3 and `der` 0.8
    /// refuse, as a not-supported error.
    pub(super) undecoded: Option<Error>,
}

/// Visits every value of `input`, at every level of nesting, and counts
/// them.
///
/// It also finds the valid encodings that `der` 0.8.3 and `x509-cert`
/// 0.3.0 refuse to decode, so that a refusal by them can be reported as
/// not supported rather than malformed (the note of 2026-11-29 in
/// ADR-0011):
///
/// - a universal type that `der` does not decode: ObjectDescriptor (7),
///   EXTERNAL (8), EMBEDDED PDV (11), TIME (14), GraphicString (25),
///   UniversalString (28), CHARACTER STRING (29), and the universal tag
///   numbers of 31 and above, which take the high tag number form, such
///   as DATE (31) (ITU-T X.680 (02/2021), clause 8.4, Table 1);
/// - a UTCTime of 1950 to 1969 that is otherwise valid, which `der` reads
///   but refuses, because its date type starts in 1970 (RFC 5280,
///   section 4.1.2.5.1, reads a year of 50 to 99 as 19YY);
/// - with `general_names`, the context-specific constructed tag `[3]`,
///   which in the extensions that hold a GeneralName is its
///   `x400Address`, which `x509-cert` does not decode (RFC 5280,
///   section 4.2.1.6);
/// - an object identifier that `const-oid` does not parse, which
///   [`ObjectIdentifier::from_contents`] refuses as not supported, such as
///   `88 37 03` (`2.999.3`), under its universal tag or, with
///   `general_names`, as a `registeredID` under its implicit tag `[8]`.
///
/// The input has passed the length walk, so each value is read once, in
/// the order of the input: the contents of a constructed value are the
/// values that follow its header, and the next value after a primitive
/// one starts after its contents.
pub(super) fn scan(input: &[u8], general_names: bool) -> Result<Scan, Error> {
    let mut found = Scan {
        values: 0,
        undecoded: None,
    };
    let mut rest = input;
    while !rest.is_empty() {
        let read = read(rest, input.len() - rest.len())?;
        found.values += 1;
        if found.undecoded.is_none() {
            found.undecoded = undecoded(&read.value, general_names)
                .map(|error| error.offset_by(offset(&read.value)));
        }
        rest = if read.value.constructed() {
            read.after_header
        } else {
            read.after_value
        };
    }
    Ok(found)
}

/// The refusal of a valid encoding that `der` or `x509-cert` refuses, if
/// `value` is one, without a location.
fn undecoded(value: &Value<'_>, general_names: bool) -> Option<Error> {
    let not_supported = |message| Some(Error::new(ErrorKind::NotSupported, message));
    match value.tag {
        0x07 | 0x0e | 0x19 | 0x1c | 0x1f | 0x28 | 0x2b | 0x3d | 0x3f => {
            not_supported(UNDECODED_TYPE)
        }
        0x17 if is_early_utc_time(value.contents) => not_supported(EARLY_UTC),
        0xa3 if general_names => not_supported(X400),
        // An object identifier that the walk accepts but that const-oid
        // does not parse, which x509-cert therefore refuses, is not
        // supported (ADR-0024, rule 4.1). In a general name, `[8]` is a
        // `registeredID`.
        0x06 => object_identifier(value.contents),
        0x88 if general_names => object_identifier(value.contents),
        _ => None,
    }
}

/// The not-supported refusal of [`ObjectIdentifier::from_contents`] for
/// `contents`, if it gives one.
fn object_identifier(contents: &[u8]) -> Option<Error> {
    ObjectIdentifier::from_contents(contents)
        .err()
        .filter(|error| error.kind() == ErrorKind::NotSupported)
}

/// Whether `contents` are a valid UTCTime of RFC 5280,
/// section 4.1.2.5.1, `YYMMDDHHMMSSZ`, with a year of 1950 to 1969.
///
/// The form follows ITU-T X.680 (02/2021), clause 47.3, with the seconds
/// and the `Z` that RFC 5280 and ITU-T X.690 (02/2021), clauses 11.8.1
/// and 11.8.2, require: a month of 01 to 12, a day that the month has, an
/// hour of 00 to 23, and minutes and seconds of 00 to 59.
pub(super) fn is_early_utc_time(contents: &[u8]) -> bool {
    let [digits @ .., b'Z'] = contents else {
        return false;
    };
    if digits.len() != 12 {
        return false;
    }
    let mut fields = [0u32; 6];
    for (field, pair) in fields.iter_mut().zip(digits.chunks_exact(2)) {
        let &[high, low] = pair else {
            return false;
        };
        if !high.is_ascii_digit() || !low.is_ascii_digit() {
            return false;
        }
        *field = u32::from(high - b'0') * 10 + u32::from(low - b'0');
    }
    let [year, month, day, hour, minute, second] = fields;
    // Every year from 1950 to 1969 that is a multiple of four is a leap
    // year, since none is a century year.
    let days = match month {
        2 if year % 4 == 0 => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        _ => 0,
    };
    (50..=69).contains(&year)
        && (1..=days).contains(&day)
        && hour < 24
        && minute < 60
        && second < 60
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
