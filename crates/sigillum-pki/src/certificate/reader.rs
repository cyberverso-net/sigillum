//! A reader of DER that the length walk has accepted, and the checks that
//! run on it before and after `x509-cert` decodes it.
//!
//! The reader borrows its input and allocates nothing. It is used only on
//! bytes that [`der_walk::check`](crate::der_walk::check) accepted, so
//! every length fits in its parent and the identifier and length octets
//! are well formed (ITU-T X.690 (02/2021), clauses 8.1.2 and 8.1.3). It
//! still returns an error rather than assume it, so that no input can make
//! it panic.

use std::collections::HashSet;

use crate::der_walk;
use crate::error::{Error, ErrorKind, Location};
use crate::limits::EncodingKind;
use crate::oid::ObjectIdentifier;

const HEADER: &str = "a DER header cannot be read";
const BITS_UNUSED: &str = "a BIT STRING states more than seven unused bits";
const BITS_PADDING: &str = "an unused bit of a BIT STRING is not zero";
const BITS_TRAILING: &str = "a BIT STRING of named bits ends with a zero bit";
const BITS_UNNAMED: &str = "a BIT STRING of named bits sets a bit that is not named";
const EARLY_UTC: &str = "a UTCTime of 1950 to 1969 is not supported";
const EARLY_GENERALIZED: &str = "a GeneralizedTime of a validity before 1970 is not supported";
const UNPARSED_OID: &str = "an object identifier that const-oid does not parse is not supported";
const UNKNOWN_TYPE: &str =
    "a value of a universal type that sigillum does not check is not supported";
const TAG_FORM: &str = "a tag number below 31 uses the high tag number form";
const TAG_LEADING: &str = "a tag number in the high tag number form starts with a zero group";
const TOO_DEEP: &str = "DER values are nested deeper than the depth limit";
const NOT_ALONE: &str =
    "a valid encoding that sigillum does not decode is not the only fault of the input";
const LENGTH_FORM: &str = "a DER length does not use the fewest octets";
const BMP_LENGTH: &str = "a BMPString has an odd number of octets";
const RESERVED_HIGH: &str = "a universal tag number of 37 or more is reserved";
const RESERVED: &str = "a universal tag is end of contents or reserved";
const PRIMITIVE: &str = "a value of a constructed universal type has the primitive form";
const CONSTRUCTED: &str = "a value of a primitive universal type has the constructed form";
const CONTENTS: &str = "the contents of a value do not follow DER for its type";
const SET_ORDER: &str =
    "the elements of a SET are neither in the order of their tags nor in ascending order";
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

    /// The values in the contents of `value`; see [`Self::of`].
    pub(super) const fn within(&self, value: &Value<'a>) -> Self {
        Self::of(value)
    }

    /// The values in the contents of `value`, none when it is primitive:
    /// the walk and [`count`] skip the contents of a primitive value, so
    /// no traversal reads values out of them, whatever its tag, and every
    /// traversal stays within the values that the walk bounded.
    pub(super) const fn of(value: &Value<'a>) -> Self {
        if value.constructed() {
            Self {
                rest: value.contents,
                offset: value.contents_offset,
            }
        } else {
            Self {
                rest: &[],
                offset: value.contents_offset,
            }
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
    /// The kind of the gap, for the closed list of ADR-0028, decision 3.
    pub(super) kind: GapKind,
    /// Whether the gap mirrors another, as the outer signature algorithm
    /// mirrors the inner one, which it equals octet for octet: it is
    /// replaced, but not counted (ADR-0028, decision 3).
    pub(super) mirror: bool,
}

/// The kinds of gap that ADR-0028, decision 3, puts on its closed list,
/// whose gaps are replaced together in one pass, and every other kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum GapKind {
    /// A UniversalString as an attribute value of a `Name` (DIV-10).
    UniversalStringInName,
    /// A validity time in UTCTime with a year of 1950 to 1969 (DIV-9).
    EarlyUtcTime,
    /// A validity time in GeneralizedTime with a year before 1970
    /// (DIV-14).
    EarlyGeneralizedTime,
    /// A gap of a kind off the list.
    Other,
}

impl Gap {
    /// A gap at `value`, of a kind off the list, with `stand_in` and the
    /// not-supported `message`.
    pub(super) fn at(value: &Value<'_>, stand_in: &[u8], message: &'static str) -> Self {
        Self {
            start: value.offset,
            end: value.offset + value.encoding.len(),
            stand_in: stand_in.to_vec(),
            error: Error::new(ErrorKind::NotSupported, message).offset_by(offset(value)),
            kind: GapKind::Other,
            mirror: false,
        }
    }

    /// The gap, as the mirror of another.
    pub(super) const fn mirrored(mut self) -> Self {
        self.mirror = true;
        self
    }

    /// The gap, of `kind`.
    const fn of_kind(mut self, kind: GapKind) -> Self {
        self.kind = kind;
        self
    }

    /// The gap of a value found at `by` octets into the input, such as
    /// the value of an extension, located in the input.
    pub(super) fn shifted(self, by: usize) -> Self {
        Self {
            start: self.start + by,
            end: self.end + by,
            error: self.error.offset_by(u64::try_from(by).unwrap_or(u64::MAX)),
            ..self
        }
    }
}

/// An empty OCTET STRING, which `der` decodes in every place that takes
/// any type.
const ANY_STAND_IN: [u8; 2] = [0x04, 0x00];

/// The UTF8String `a`, which `x509-cert` decodes as a DirectoryString and
/// `der` in every place that takes any type.
const STRING_STAND_IN: [u8; 3] = [0x0c, 0x01, 0x61];

/// The empty UTF8String, the stand-in of an empty UniversalString where
/// any type is admitted, so that a syntax that requires a value that is
/// not empty finds both empty.
const EMPTY_STRING_STAND_IN: [u8; 2] = [0x0c, 0x00];

/// The contents octets of `1.2.3.4`, under which the stand-ins of object
/// identifiers are numbered, `1.2.3.4.n`.
const OID_STAND_IN_ARC: [u8; 3] = [0x2a, 0x03, 0x04];

/// The contents octets of the stand-in of an object identifier of
/// `input`: `1.2.3.4.n` for the smallest `n` that the input does not hold
/// anywhere, as contents octets after their length, so that the stand-in
/// equals no identifier of the input. The identifiers present are
/// collected in one pass and looked up in a set, so the search takes time
/// linear in the input.
pub(super) fn fresh_oid(input: &[u8]) -> Vec<u8> {
    let present: HashSet<&[u8]> = input
        .windows(OID_STAND_IN_ARC.len() + 1)
        .enumerate()
        .filter(|(_, window)| window.get(1..) == Some(OID_STAND_IN_ARC.as_slice()))
        .filter_map(|(at, window)| {
            let len = usize::from(*window.first()?);
            input.get(at + 1..at + 1 + len)
        })
        .collect();
    let n = (0..u32::MAX)
        .find(|&n| !present.contains(numbered_arc(n).as_slice()))
        .unwrap_or(u32::MAX);
    numbered_arc(n)
}

/// The contents octets of `1.2.3.4.n` (ITU-T X.690 (02/2021),
/// clause 8.19).
fn numbered_arc(n: u32) -> Vec<u8> {
    let mut arc = vec![u8::try_from(n & 0x7f).unwrap_or(0)];
    let mut rest = n >> 7;
    while rest != 0 {
        arc.push(0x80 | u8::try_from(rest & 0x7f).unwrap_or(0));
        rest >>= 7;
    }
    arc.reverse();
    let mut contents = OID_STAND_IN_ARC.to_vec();
    contents.extend(arc);
    contents
}

/// `tag` and `contents`, with a length in the short form, for stand-ins of
/// fewer than 128 octets.
fn short(tag: u8, contents: &[u8]) -> Vec<u8> {
    let mut out = vec![tag, u8::try_from(contents.len()).unwrap_or(0x7f)];
    out.extend_from_slice(contents);
    out
}

/// The `uniformResourceIdentifier` `a`, a GeneralName that `x509-cert`
/// decodes, not empty, since RFC 5280, section 4.2.1.6, forbids empty
/// GeneralName fields in a subject alternative name.
const GENERAL_NAME_STAND_IN: [u8; 3] = [0x86, 0x01, 0x61];

/// The UTCTime `700101000000Z`, which `der` decodes.
pub(super) const TIME_STAND_IN: [u8; 15] = *b"\x17\x0d700101000000Z";

/// The stand-in of every unparsed object identifier of one
/// classification, computed once, on first use, from the whole input.
///
/// One stand-in serves every such gap: the kind is off the closed list of
/// ADR-0028, decision 3, so at most one of them is counted, and its mirror
/// in the outer signature algorithm takes the same stand-in, which keeps
/// the two algorithms equal.
pub(super) struct FreshOid<'a> {
    whole: &'a [u8],
    contents: Option<Vec<u8>>,
}

impl<'a> FreshOid<'a> {
    /// The stand-in for the identifiers of `whole`, not yet computed.
    pub(super) const fn new(whole: &'a [u8]) -> Self {
        Self {
            whole,
            contents: None,
        }
    }

    /// The contents octets of the stand-in, from [`fresh_oid`].
    fn get(&mut self) -> Vec<u8> {
        self.contents
            .get_or_insert_with(|| fresh_oid(self.whole))
            .clone()
    }
}

/// Finds, at every level of nesting of `input`, the values that may be
/// valid encodings that `der` 0.8.3 or `x509-cert` 0.3.0 refuse (the note
/// of 2026-11-29 in ADR-0011):
///
/// - a value of a universal type that `der` does not decode in a place
///   that takes any type, as `slots` gives it from the schema: ObjectDescriptor (7), EXTERNAL (8), GraphicString
///   (25) and UniversalString (28) (DIV-10), with a UTF8String as the
///   stand-in of a UniversalString whose length is a multiple of four
///   (ITU-T X.690 (02/2021), clause 8.23.7), and EMBEDDED PDV (11), TIME
///   (14), CHARACTER STRING (29) and the universal tags 31 to 36 in the
///   primitive form, such as DATE (31) (ITU-T X.680 (02/2021), clause 8.4,
///   Table 1). The stand-in of the others is an empty OCTET STRING;
/// - an object identifier that `const-oid` does not parse, which
///   [`ObjectIdentifier::from_contents`] refuses as not supported, such as
///   `88 37 03` (`2.999.3`), with `1.2.3.4` as the stand-in, under its
///   universal tag or, with `general_names`, as a `registeredID` under its
///   implicit tag `[8]`;
/// - with `general_names`, the context-specific constructed tag `[3]`,
///   which in a GeneralName is its `x400Address`, which `x509-cert` does
///   not decode (RFC 5280, section 4.2.1.6; DIV-11). The stand-in is the
///   `uniformResourceIdentifier` `a`.
///
/// A gap is only a candidate. [`classify`] decides whether the gaps are
/// the only cause of a refusal, by decoding the input again with their
/// stand-ins in place, when the rule of ADR-0028, decision 3, lets them
/// be replaced together, with every rule of the decoder: a stand-in in
/// a place that does not take it makes that decoding fail too, as does
/// any other fault of the input, and the refusal stays malformed. A SET
/// whose contents change is sorted again, as DER requires.
pub(super) fn gaps(
    input: &[u8],
    slots: &[Slot],
    fresh: &mut FreshOid<'_>,
) -> Result<Vec<Gap>, Error> {
    let mut found = Vec::new();
    let mut rest = input;
    while !rest.is_empty() {
        let read = read(rest, input.len() - rest.len())?;
        let value = &read.value;
        let gap = match value.tag {
            // UniversalString is a choice of DirectoryString, so its stand-in
            // is another choice of it (RFC 5280, section 4.1.2.4).
            // Four octets for each character (ITU-T X.690 (02/2021),
            // clause 8.23.7).
            // A value of a type that der does not decode is a gap only where
            // the schema admits that type: anywhere in a slot of any type,
            // and a UniversalString also in a DirectoryString. Elsewhere its
            // type is wrong, and the input is malformed.
            // A UniversalString as an attribute value of a name is of a kind
            // on the list of ADR-0028, decision 3.
            // UniversalString itself has no size constraint, but every
            // choice of DirectoryString has SIZE (1..MAX) (RFC 5280, section
            // 4.1.2.4). Where any type is admitted, an empty one is a gap
            // with an empty UTF8String as its stand-in, which the syntax of
            // a standard attribute type then records as a deviation if it
            // takes a DirectoryString; in the DirectoryString of an
            // ediPartyName, it is no gap.
            0x1c if universal_string(value.contents)
                && (any_type(slot(slots, value))
                    || (slot(slots, value) == Some(SlotKind::DirectoryString)
                        && !value.contents.is_empty())) =>
            {
                let stand_in: &[u8] = if value.contents.is_empty() {
                    &EMPTY_STRING_STAND_IN
                } else {
                    &STRING_STAND_IN
                };
                let gap = Gap::at(value, stand_in, UNDECODED_TYPE);
                Some(if slot(slots, value) == Some(SlotKind::Name) {
                    gap.of_kind(GapKind::UniversalStringInName)
                } else {
                    gap
                })
            }
            0x07 | 0x0e | 0x19 | 0x28 | 0x2b | 0x3d if any_type(slot(slots, value)) => {
                Some(Gap::at(value, &ANY_STAND_IN, UNDECODED_TYPE))
            }
            0x1f if high_universal(value) && any_type(slot(slots, value)) => {
                Some(Gap::at(value, &ANY_STAND_IN, UNDECODED_TYPE))
            }
            // A universal identifier has passed the walk, which refuses one
            // whose contents do not follow DER, so only const-oid refuses it.
            0x06 if object_identifier(value.contents).is_some() => {
                Some(Gap::at(value, &short(0x06, &fresh.get()), UNPARSED_OID))
            }
            // A registeredID, only at the place of a GeneralName, is a gap
            // only when its contents follow DER (ITU-T X.690 (02/2021),
            // clause 8.19.2), which the walk does not check under an
            // implicit tag: const-oid refuses more than 39 contents octets
            // before it reads them. Elsewhere, [8] is a value that x509-cert
            // keeps as it is.
            0x88 if slot(slots, value) == Some(SlotKind::GeneralName)
                && object_identifier(value.contents).is_some() =>
            {
                if let Err(error) = der_walk::check_object_identifier(value.contents)
                    && error.kind() == ErrorKind::Malformed
                {
                    return Err(error.offset_by(offset(value)));
                }
                Some(Gap::at(value, &short(0x88, &fresh.get()), UNPARSED_OID))
            }
            // An x400Address only as a general name, never inside a value
            // that x509-cert keeps as it is.
            0xa3 if slot(slots, value) == Some(SlotKind::GeneralName) => {
                Some(Gap::at(value, &GENERAL_NAME_STAND_IN, X400))
            }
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

/// Whether a slot of `kind` admits a value of any type.
fn any_type(kind: Option<SlotKind>) -> bool {
    matches!(kind, Some(SlotKind::Any | SlotKind::Name))
}

/// What the schema admits at a value that `x509-cert` keeps without
/// knowing its type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum SlotKind {
    /// A `GeneralName` (RFC 5280, section 4.2.1.6), where `[3]` is an
    /// `x400Address` and `[8]` a `registeredID`.
    GeneralName,
    /// An attribute value of a `Name`, which takes any type
    /// (`AttributeValue ::= ANY`, RFC 5280, section 4.1.2.4).
    Name,
    /// A value of any type other than an attribute value of a name: the
    /// parameters of an algorithm (RFC 5280, section 4.1.1.2) or the value
    /// of an `otherName` (section 4.2.1.6).
    Any,
    /// A `DirectoryString`, a CHOICE of string types that includes
    /// UniversalString (section 4.1.2.4), as in an `ediPartyName`.
    DirectoryString,
}

/// A value, by its offset, at which the schema admits a type that `der`
/// may not decode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Slot {
    pub(super) offset: usize,
    pub(super) kind: SlotKind,
    /// For an attribute value of a name, the offset of its attribute type.
    pub(super) attribute_type: Option<usize>,
}

/// The kind of the slot that starts at `value`, if any.
fn slot(slots: &[Slot], value: &Value<'_>) -> Option<SlotKind> {
    slots
        .iter()
        .find(|slot| slot.offset == value.offset)
        .map(|slot| slot.kind)
}

/// Adds the slots of the attribute values of a `Name` or of a
/// `RelativeDistinguishedName`: the second element of each
/// `AttributeTypeAndValue`. Values of another shape are left alone.
pub(super) fn name_slots(name: &Value<'_>, slots: &mut Vec<Slot>) {
    let mut sets = Values::of(name);
    while let Ok(Some(set)) = sets.next_value() {
        if set.tag == 0x30 {
            // The element of a RelativeDistinguishedName itself.
            attribute_slot(&set, slots);
            continue;
        }
        let mut attributes = Values::of(&set);
        while let Ok(Some(attribute)) = attributes.next_value() {
            attribute_slot(&attribute, slots);
        }
    }
}

fn attribute_slot(attribute: &Value<'_>, slots: &mut Vec<Slot>) {
    if attribute.tag != 0x30 {
        return;
    }
    let mut fields = Values::of(attribute);
    if let (Ok(attribute_type), Ok(value)) = (fields.expect(), fields.expect()) {
        slots.push(Slot {
            offset: value.offset,
            kind: SlotKind::Name,
            attribute_type: Some(attribute_type.offset),
        });
    }
}

/// Adds the slot of the parameters of an `AlgorithmIdentifier`.
pub(super) fn algorithm_slots(algorithm: &Value<'_>, slots: &mut Vec<Slot>) {
    if algorithm.tag != 0x30 {
        return;
    }
    if let Ok(parameters) = Values::of(algorithm).nth_value(1) {
        slots.push(Slot {
            offset: parameters.offset,
            kind: SlotKind::Any,
            attribute_type: None,
        });
    }
}

/// Adds the slots of each general name of `names`, the contents of a
/// `GeneralNames`.
pub(super) fn general_names_slots(names: &Value<'_>, slots: &mut Vec<Slot>) {
    let mut values = Values::of(names);
    while let Ok(Some(name)) = values.next_value() {
        general_name_slots(&name, slots);
    }
}

/// Adds the slots of one general name (RFC 5280, section 4.2.1.6): the
/// value of an `otherName`, `[0]`, under its explicit tag `[0]`; the
/// attribute values of a `directoryName`, `[4]`; and the two
/// `DirectoryString` of an `ediPartyName`, `[5]`, under explicit tags.
pub(super) fn general_name_slots(name: &Value<'_>, slots: &mut Vec<Slot>) {
    slots.push(Slot {
        offset: name.offset,
        kind: SlotKind::GeneralName,
        attribute_type: None,
    });
    match name.tag {
        0xa0 => {
            if let Ok(explicit) = Values::of(name).nth_value(1)
                && explicit.tag == 0xa0
                && let Ok(value) = Values::of(&explicit).expect()
            {
                slots.push(Slot {
                    offset: value.offset,
                    kind: SlotKind::Any,
                    attribute_type: None,
                });
            }
        }
        0xa4 => {
            if let Ok(directory) = Values::of(name).expect() {
                name_slots(&directory, slots);
            }
        }
        0xa5 => {
            let mut fields = Values::of(name);
            while let Ok(Some(field)) = fields.next_value() {
                if let Ok(value) = Values::of(&field).expect() {
                    slots.push(Slot {
                        offset: value.offset,
                        kind: SlotKind::DirectoryString,
                        attribute_type: None,
                    });
                }
            }
        }
        _ => {}
    }
}

/// Whether `contents` are a UniversalString: four octets for each
/// character, in the canonical form of ISO/IEC 10646, so a code point of
/// at most 10FFFF and not a surrogate, D800 to DFFF, and no signature,
/// the code point FEFF in first place (ITU-T X.690 (02/2021),
/// clause 8.23.7).
fn universal_string(contents: &[u8]) -> bool {
    if !contents.len().is_multiple_of(4) || contents.starts_with(&[0x00, 0x00, 0xfe, 0xff]) {
        return false;
    }
    // The length is a multiple of four, so no octet is left over.
    let (cells, _) = contents.as_chunks::<4>();
    cells.iter().all(|&cell| {
        let point = u32::from_be_bytes(cell);
        point <= 0x0010_ffff && !(0xd800..=0xdfff).contains(&point)
    })
}

/// Whether `value` is a primitive value of a universal tag of 31 to 36,
/// DATE, TIME-OF-DAY, DATE-TIME, DURATION, OID-IRI and RELATIVE-OID-IRI
/// (ITU-T X.680 (02/2021), clause 8.4, Table 1), in the high tag number
/// form (ITU-T X.690 (02/2021), clause 8.1.2.4).
fn high_universal(value: &Value<'_>) -> bool {
    value.tag == 0x1f && high_number(value).is_some_and(|number| (31..=36).contains(&number))
}

/// The tag number of a value in the high tag number form, from its
/// subsequent identifier octets (X.690, clause 8.1.2.4.2), which the walk
/// has bounded to four.
fn high_number(value: &Value<'_>) -> Option<u32> {
    let mut number: u32 = 0;
    for &octet in value.encoding.get(1..)? {
        number = number.checked_mul(128)? | u32::from(octet & 0x7f);
        if octet & 0x80 == 0 {
            return Some(number);
        }
    }
    None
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
/// 1970, which `der` refuses (DIV-14). A GeneralizedTime of 1970 to 2049
/// is no gap: the decoder accepts it with a record, through the UTCTime of
/// the same instant.
pub(super) fn time_gap(value: &Value<'_>) -> Option<Gap> {
    match value.tag {
        0x17 if utc_time(value.contents).is_some_and(|year| (1950..1970).contains(&year)) => {
            Some(Gap::at(value, &TIME_STAND_IN, EARLY_UTC).of_kind(GapKind::EarlyUtcTime))
        }
        0x18 if generalized_time(value.contents)
            .is_some_and(|(year, fraction)| year < 1970 && !fraction) =>
        {
            Some(
                Gap::at(value, &TIME_STAND_IN, EARLY_GENERALIZED)
                    .of_kind(GapKind::EarlyGeneralizedTime),
            )
        }
        _ => None,
    }
}

/// Decides what a refusal is, by the rule of ADR-0028, decision 3. The
/// input is not supported only when it holds exactly one gap, or two or
/// more gaps all of one kind on the closed list, not counting a gap that
/// mirrors another, and the input with all
/// of them replaced in one pass by their stand-ins passes `decodes`, every
/// rule of the decoder, with no refusal at all. The refusal is then
/// `original` when it is not supported, as the walk gives for an object
/// identifier, or else the error of the first gap.
///
/// Every other case is malformed: without gaps, `original`; with gaps of
/// two or more kinds, two or more of a kind off the list, or when the
/// substituted input is refused only as not supported, a gap that is not
/// the only fault; when the substituted input is refused otherwise, that
/// refusal, located in `input`. A limit, which no stand-in raises, is
/// returned as it is.
///
/// `sets` are the offsets of the values that the schema makes a SET OF
/// under an implicit tag, which the substitution sorts again like a SET.
pub(super) fn classify(
    input: &[u8],
    mut gaps: Vec<Gap>,
    sets: &[usize],
    decodes: impl Fn(&[u8]) -> Result<(), Error>,
    original: Error,
) -> Error {
    gaps.sort_by_key(|gap| gap.start);
    gaps.dedup_by_key(|gap| gap.start);
    let mut counted = gaps.iter().filter(|gap| !gap.mirror);
    let Some(first) = counted.next() else {
        return original;
    };
    let several = counted.clone().next().is_some();
    if several && (first.kind == GapKind::Other || counted.any(|gap| gap.kind != first.kind)) {
        return not_alone(first);
    }
    let substituted = match Substituted::new(input, &gaps, sets) {
        Ok(substituted) => substituted,
        Err(error) if error.kind() == ErrorKind::LimitExceeded => return error,
        Err(_) => return not_alone(first),
    };
    match decodes(&substituted.bytes) {
        // The refusal of the walk names the identifier that it does not
        // support; any other refusal is the error of the first gap.
        Ok(()) if original.kind() == ErrorKind::NotSupported => original,
        Ok(()) => first.error.clone(),
        Err(error) if error.kind() == ErrorKind::LimitExceeded => error,
        Err(error) if error.kind() == ErrorKind::NotSupported => not_alone(first),
        Err(error) => substituted.locate(&error),
    }
}

/// The refusal of an input whose gap is not its only fault.
fn not_alone(gap: &Gap) -> Error {
    Error::new(ErrorKind::Malformed, NOT_ALONE).at(Location::Offset(
        u64::try_from(gap.start).unwrap_or(u64::MAX),
    ))
}

/// An input with its gaps replaced by their stand-ins, and the map from
/// its offsets to those of the input.
pub(super) struct Substituted {
    pub(super) bytes: Vec<u8>,
    segments: Vec<Segment>,
}

/// A run of octets of a substituted input that comes from the input.
#[derive(Debug, Clone, Copy)]
struct Segment {
    /// The offset in the substituted input.
    at: usize,
    /// The offset in the input.
    from: usize,
    /// The number of octets.
    len: usize,
    /// Whether the octets are those of the input, one for one. Otherwise
    /// they were written again, as a stand-in, a length or the elements
    /// of a SET sorted again, and every offset among them is located at
    /// `from`.
    exact: bool,
}

impl Substituted {
    /// Writes `input` with each of `gaps`, sorted by offset and apart,
    /// replaced by its stand-in, and sorts again every SET that holds one,
    /// and the SET OF values under an implicit tag that start at the
    /// offsets of `sets`. A gap may lie in the contents of an OCTET STRING,
    /// the value of an extension, which is written again as DER.
    pub(super) fn new(input: &[u8], gaps: &[Gap], sets: &[usize]) -> Result<Self, Error> {
        let mut out = Self {
            bytes: Vec::with_capacity(input.len()),
            segments: Vec::new(),
        };
        out.write(input, 0, gaps, sets, 0)?;
        Ok(out)
    }

    /// `error`, with an offset in the substituted input moved to the
    /// offset in the input that it comes from.
    pub(super) fn locate(&self, error: &Error) -> Error {
        let Some(Location::Offset(offset)) = error.location() else {
            return error.clone();
        };
        Error::new(error.kind(), error.message())
            .at(Location::Offset(self.original_offset(*offset)))
    }

    /// The offset in the input that `offset`, in the substituted input,
    /// comes from: the same octet where the octets are those of the input,
    /// and otherwise the start of the run that was written again.
    pub(super) fn original_offset(&self, offset: u64) -> u64 {
        let offset = usize::try_from(offset).unwrap_or(usize::MAX);
        let original = self
            .segments
            .iter()
            .rev()
            .find(|segment| segment.at <= offset)
            .map_or(0, |segment| {
                if segment.exact && offset - segment.at < segment.len {
                    segment.from + (offset - segment.at)
                } else {
                    segment.from
                }
            });
        u64::try_from(original).unwrap_or(u64::MAX)
    }

    fn push(&mut self, octets: &[u8], from: usize, exact: bool) {
        self.segments.push(Segment {
            at: self.bytes.len(),
            from,
            len: octets.len(),
            exact,
        });
        self.bytes.extend_from_slice(octets);
    }

    /// Writes the values of `bytes`, whose first octet is at `offset` in
    /// the input, with each gap replaced by its stand-in and the length of
    /// every constructed value that holds one written again.
    ///
    /// `depth` is the number of constructed values around `bytes`, counted
    /// from the start of the certificate or of the extension value that
    /// holds them, since the walk of the certificate and that of each
    /// extension value bound their nesting apart. Beyond the largest DER
    /// depth limit, the input is refused, as defence in depth: those walks
    /// have already bounded the nesting of any input that reaches here.
    fn write(
        &mut self,
        bytes: &[u8],
        offset: usize,
        gaps: &[Gap],
        sets: &[usize],
        depth: u32,
    ) -> Result<(), Error> {
        if depth > EncodingKind::Der.maximum_depth() {
            return Err(Error::new(ErrorKind::LimitExceeded, TOO_DEEP));
        }
        let mut rest = bytes;
        while !rest.is_empty() {
            let read = read(rest, offset + (bytes.len() - rest.len()))?;
            let value = &read.value;
            let end = value.offset + value.encoding.len();
            // The gaps are sorted and apart, so the first gap from the
            // value on is the only one that can be the value, and the first
            // from its contents on is inside it when it ends within it.
            let from = |at: usize| gaps.get(gaps.partition_point(|gap| gap.start < at));
            let here = from(value.offset).filter(|gap| gap.end == end && gap.start == value.offset);
            let inside = from(value.contents_offset).is_some_and(|gap| gap.end <= end);
            if let Some(gap) = here {
                self.push(&gap.stand_in, gap.start, false);
            } else if (value.constructed() || value.tag == 0x04) && inside {
                let mut contents = Self {
                    bytes: Vec::new(),
                    segments: Vec::new(),
                };
                // The contents of an OCTET STRING, an extension value, were
                // walked apart, from depth zero, so their depth starts again.
                let inner = if value.constructed() { depth + 1 } else { 0 };
                contents.write(value.contents, value.contents_offset, gaps, sets, inner)?;
                if value.tag == 0x31 || sets.contains(&value.offset) {
                    let (sorted, moved) = sorted_set(&contents.bytes)?;
                    if moved {
                        contents.segments = vec![Segment {
                            at: 0,
                            from: value.contents_offset,
                            len: sorted.len(),
                            exact: false,
                        }];
                    }
                    contents.bytes = sorted;
                }
                let identifier = value.encoding.len()
                    - value.contents.len()
                    - length_octets(value.contents.len());
                self.push(
                    value.encoding.get(..identifier).unwrap_or_default(),
                    value.offset,
                    true,
                );
                let mut length = Vec::new();
                write_length(contents.bytes.len(), &mut length);
                self.push(&length, value.offset, false);
                let base = self.bytes.len();
                self.segments
                    .extend(contents.segments.iter().map(|segment| Segment {
                        at: segment.at + base,
                        ..*segment
                    }));
                self.bytes.extend_from_slice(&contents.bytes);
            } else {
                self.push(value.encoding, value.offset, true);
            }
            rest = read.after_value;
        }
        Ok(())
    }
}

/// The elements of the contents of a SET, written again in the order of
/// ITU-T X.690 (02/2021), clause 11.6, since a stand-in can change the
/// order of an element among the others, and whether any moved.
fn sorted_set(contents: &[u8]) -> Result<(Vec<u8>, bool), Error> {
    let mut elements = Vec::new();
    let mut values = Values::new(contents);
    while let Some(element) = values.next_value()? {
        elements.push(element.encoding);
    }
    let before = elements.clone();
    elements.sort_by(|left, right| set_order(left, right));
    let moved = elements != before;
    Ok((elements.concat(), moved))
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
pub(super) fn write_length(len: usize, out: &mut Vec<u8>) {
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
/// attribute values, the parameters of algorithms and the value of an
/// `otherName`, and sigillum decodes the values of the extensions it
/// recognises itself, so their contents are checked here. The value of an
/// extension that sigillum does not recognise is kept as octets, and this
/// check runs on it only to record a fault of DER, never to refuse it
/// (ADR-0028, decision 2):
///
/// | Type | Rule | Source |
/// | --- | --- | --- |
/// | BOOLEAN | `00` or `FF` | ITU-T X.690 (02/2021), clauses 8.2.1 and 11.1 |
/// | INTEGER, ENUMERATED | At least one octet, in the fewest octets | Clauses 8.3.2 and 8.4 |
/// | BIT STRING | An initial octet of at most 7, 0 without subsequent octets, unused bits zero | Clauses 8.6.2.2, 8.6.2.3 and 11.2.1 |
/// | NULL | No contents | Clause 8.8.2 |
/// | OBJECT IDENTIFIER | [`ObjectIdentifier::from_contents`] | ADR-0024, rule 4 |
/// | UTF8String | UTF-8, or a deviation | ITU-T X.680 (02/2021), clause 41.16 |
/// | NumericString | Digits and space, or a deviation | X.680, clause 41.2, Table 9 |
/// | PrintableString | Letters, digits, space and `'()+,-./:=?`, or a deviation | X.680, clause 41.4, Table 10 |
/// | IA5String | Octets 0x00 to 0x7F, or a deviation | X.680, clause 41, Table 8 |
/// | VisibleString | Octets 0x20 to 0x7E, or a deviation | X.680, clause 41, Table 8 |
/// | BMPString | Two octets for each cell; and no surrogate (D800 to DFFF), neither FFFE nor FFFF, no signature FEFF in first place, and none of the control functions of clause 8.23.9 that [`forbidden_control`] lists, or a deviation | X.680, clause 41.15; X.690, clauses 8.23.8 and 8.23.9 |
/// | UTCTime | `YYMMDDHHMMSSZ`, a valid date and time | X.680, clause 47.3; X.690, clauses 11.8.1 and 11.8.2 |
/// | GeneralizedTime | `YYYYMMDDHHMMSS`, a fraction without trailing zeros, `Z`, a valid date and time | X.690, clause 11.7 |
/// | SET | Elements in ascending order of their encodings, as a SET OF, or, when their tags differ, in the canonical order of their tags, as a SET | X.690, clauses 10.3 and 11.6; X.680, clauses 8.6 and 27.3 |
///
/// OCTET STRING, TeletexString, SEQUENCE and every value of another class
/// have no rule of their own here;
/// the contents of constructed values are checked. TeletexString is kept
/// as octets: its character sets are those of ITU-T T.61, which is not
/// among the cited texts. The universal tags follow ITU-T X.680 (02/2021),
/// clause 8.4, Table 1:
///
/// - end of contents (0), which DER never uses (X.690, clause 10.1), and
///   the reserved number 15 are malformed;
/// - SEQUENCE, SET, EXTERNAL, EMBEDDED PDV and CHARACTER STRING in the
///   primitive form are malformed (X.690, clauses 8.9.1, 8.11.1, 8.17.1,
///   8.18.1 and 8.24.1), and every other universal type in the constructed
///   form (clauses 8.2 to 8.23 and 10.2);
/// - ObjectDescriptor (7), REAL (9), RELATIVE-OID (13), TIME (14),
///   VideotexString (21), GraphicString (25), GeneralString (27),
///   UniversalString (28), EXTERNAL, EMBEDDED PDV and CHARACTER STRING,
///   and the tags 31 to 36 in the primitive form, are types that sigillum
///   does not check, so not supported, except that a UniversalString is
///   first checked by clause 8.23.7 and is malformed when it fails;
/// - in the high tag number form, a number below 31 is malformed (X.690,
///   clause 8.1.2.4), as are 31 to 36 in the constructed form and every
///   number from 37, which is reserved.
///
/// Every value, whatever its type, also has its identifier and length
/// octets in the fewest octets, which the walk leaves to the decoder (X.690,
/// clauses 8.1.2.3 and 10.1).
///
/// A string with a character outside the set of its type, other than by a
/// length impossible for the type, is a deviation that the decoder accepts
/// with a record (DIV-18; ADR-0028, decision 1), not a refusal: its offset
/// is returned.
///
/// The whole input is checked: a value that is not supported does not
/// hide a malformed value later in it.
///
/// # Errors
///
/// The first [`ErrorKind::Malformed`], or, if there is none, the first
/// [`ErrorKind::NotSupported`], located at the value, from the start of
/// `input`.
pub(super) fn check_contents(input: &[u8]) -> Result<Vec<u64>, Error> {
    let mut not_supported = None;
    let mut deviations = Vec::new();
    let mut rest = input;
    while !rest.is_empty() {
        let read = read(rest, input.len() - rest.len())?;
        match fewest_octets(&read.value).and_then(|()| check_value(&read.value)) {
            Ok(Checked::Valid) => {}
            Ok(Checked::CharacterSet) => deviations.push(offset(&read.value)),
            // A value that is not supported does not hide a malformed one
            // later in the input.
            Err(error) if error.kind() == ErrorKind::NotSupported => {
                not_supported.get_or_insert(error.offset_by(offset(&read.value)));
            }
            Err(error) => return Err(error.offset_by(offset(&read.value))),
        }
        rest = next(&read);
    }
    not_supported.map_or(Ok(deviations), Err)
}

/// What the check of one value found, when it does not refuse it.
enum Checked {
    /// The value follows the rules of its type.
    Valid,
    /// A string with a character outside the set of its type (DIV-18).
    CharacterSet,
}

/// Checks one value as [`check_contents`] describes, without a location.
fn check_value(value: &Value<'_>) -> Result<Checked, Error> {
    let contents = value.contents;
    let malformed = |message| Err(Error::new(ErrorKind::Malformed, message));
    // A string of characters outside the set of its type.
    let characters = |valid: bool| {
        Ok(if valid {
            Checked::Valid
        } else {
            Checked::CharacterSet
        })
    };
    let valid = match value.tag {
        0x01 => matches!(contents, [0x00] | [0xff]),
        0x02 | 0x0a => !matches!(
            contents,
            [] | [0x00, 0x00..=0x7f, ..] | [0xff, 0x80..=0xff, ..]
        ),
        0x03 => {
            return named_bits_structure(contents).map(|()| Checked::Valid);
        }
        0x04 | 0x14 | 0x30 => true,
        0x05 => contents.is_empty(),
        0x06 => return ObjectIdentifier::from_contents(contents).map(|_| Checked::Valid),
        0x0c => return characters(std::str::from_utf8(contents).is_ok()),
        0x12 => return characters(contents.iter().all(|&c| c.is_ascii_digit() || c == b' ')),
        0x13 => {
            return characters(
                contents
                    .iter()
                    .all(|&c| c.is_ascii_alphanumeric() || b" '()+,-./:=?".contains(&c)),
            );
        }
        0x16 => return characters(contents.is_ascii()),
        0x17 => utc_time(contents).is_some(),
        0x18 => generalized_time(contents).is_some(),
        0x1a => return characters(contents.iter().all(|&c| (0x20..=0x7e).contains(&c))),
        // Two octets for each character (ITU-T X.690 (02/2021),
        // clause 8.23.8): any other length is impossible for the type.
        0x1e if !contents.len().is_multiple_of(2) => return malformed(BMP_LENGTH),
        0x1e => return characters(bmp_string(contents)),
        0x31 => return check_set(value).map(|()| Checked::Valid),
        // End of contents, which DER never uses (clause 10.1), and the
        // reserved number 15 (ITU-T X.680 (02/2021), clause 8.4, Table 1).
        0x00 | 0x0f => return malformed(RESERVED),
        // SEQUENCE, SET, EXTERNAL, EMBEDDED PDV and CHARACTER STRING are
        // constructed (X.690, clauses 8.9.1, 8.11.1, 8.17.1, 8.18.1
        // and 8.24.1).
        0x08 | 0x0b | 0x10 | 0x11 | 0x1d => return malformed(PRIMITIVE),
        0x1c if !universal_string(contents) => return malformed(CONTENTS),
        0x07 | 0x09 | 0x0d | 0x0e | 0x15 | 0x19 | 0x1b | 0x1c | 0x28 | 0x2b | 0x3d => {
            return Err(Error::new(ErrorKind::NotSupported, UNKNOWN_TYPE));
        }
        0x1f | 0x3f => return high_tag(value).map(|()| Checked::Valid),
        tag if tag & 0xc0 == 0 && tag & 0x20 != 0 => return malformed(CONSTRUCTED),
        _ => true,
    };
    if valid {
        Ok(Checked::Valid)
    } else {
        malformed(CONTENTS)
    }
}

/// Checks that the identifier and length octets of `value` use the fewest
/// octets, as DER requires and the walk leaves to the decoder: a tag
/// number below 31 in one identifier octet, whatever its class (ITU-T
/// X.690 (02/2021), clause 8.1.2.3), and a length in the short form below
/// 128 and in the long form with no leading zero octet (clause 10.1; a
/// longer form is a sender's option in BER only, clause 8.1.3.5, NOTE 2).
pub(super) fn fewest_octets(value: &Value<'_>) -> Result<(), Error> {
    let malformed = |message| Err(Error::new(ErrorKind::Malformed, message));
    let mut octets = value.encoding.iter().skip(1);
    if value.tag & 0x1f == 0x1f {
        // Bits 7 to 1 of the first subsequent octet shall not all be zero
        // (X.690, clause 8.1.2.4.2 c).
        if value.encoding.get(1) == Some(&0x80) {
            return malformed(TAG_LEADING);
        }
        if high_number(value).is_none_or(|number| number < 31) {
            return malformed(TAG_FORM);
        }
        // Past the subsequent octets of the tag number.
        for &octet in octets.by_ref() {
            if octet & 0x80 == 0 {
                break;
            }
        }
    }
    match (octets.next(), octets.next()) {
        (Some(&initial), Some(&first))
            if initial >= 0x80 && (first == 0 || value.contents.len() < 0x80) =>
        {
            malformed(LENGTH_FORM)
        }
        _ => Ok(()),
    }
}

/// Whether `contents` are a DATE in DER: `YYYYMMDD`, the value notation
/// `YYYY-MM-DD` without its HYPHEN-MINUS characters (ITU-T X.690
/// (02/2021), clause 8.26.2.2), with a year of 1582 to 9999, as the
/// setting "Year=Basic" requires (ITU-T X.680 (02/2021), clause 38.4.1 and
/// Table 6), and a day of its month in the Gregorian calendar.
fn date(contents: &[u8]) -> bool {
    let [y1, y2, y3, y4, m1, m2, d1, d2] = *contents else {
        return false;
    };
    let number = |digits: &[u8]| {
        digits.iter().try_fold(0u32, |sum, &digit| {
            digit
                .is_ascii_digit()
                .then(|| sum * 10 + u32::from(digit - b'0'))
        })
    };
    let (Some(year), Some(month), Some(day)) = (
        number(&[y1, y2, y3, y4]),
        number(&[m1, m2]),
        number(&[d1, d2]),
    ) else {
        return false;
    };
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let days = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return false,
    };
    (1582..=9999).contains(&year) && (1..=days).contains(&day)
}

/// Whether `contents` are a TIME-OF-DAY in DER: `hhmmss`, the value
/// notation `hh:mm:ss` without its COLON characters (ITU-T X.690 (02/2021),
/// clause 8.26.3.2), with midnight at the end of the day, `240000`, as
/// ITU-T X.680 (02/2021), clause 38.4.2, note, allows. A second of 60 is
/// not refused as malformed: X.680 takes the term leap second from ISO
/// 8601 (clause 3.7), which sigillum does not cite, so such a value is
/// left to the refusal as not supported that every value of the type
/// receives.
fn time_of_day(contents: &[u8]) -> bool {
    if contents == b"240000" {
        return true;
    }
    let [h1, h2, m1, m2, s1, s2] = *contents else {
        return false;
    };
    let pair = |high: u8, low: u8| {
        (high.is_ascii_digit() && low.is_ascii_digit())
            .then(|| u32::from(high - b'0') * 10 + u32::from(low - b'0'))
    };
    matches!(
        (pair(h1, h2), pair(m1, m2), pair(s1, s2)),
        (Some(0..=23), Some(0..=59), Some(0..=60))
    )
}

/// Checks a value of a universal tag in the high tag number form: a
/// number below 31 must use the low form (ITU-T X.690 (02/2021),
/// clause 8.1.2.4), 31 to 36 are types that sigillum does not check,
/// primitive only, and 37 and above are reserved (ITU-T X.680 (02/2021),
/// clause 8.4, Table 1).
fn high_tag(value: &Value<'_>) -> Result<(), Error> {
    let malformed = |message| Err(Error::new(ErrorKind::Malformed, message));
    // A number below 31 is refused by [`fewest_octets`] before.
    let contents = value.contents;
    match high_number(value) {
        // DATE, TIME-OF-DAY and DATE-TIME (ITU-T X.690 (02/2021), clauses
        // 8.26.2 to 8.26.4; X.680, clause 38.4), and OID-IRI and
        // RELATIVE-OID-IRI in UTF-8 (X.690, clauses 8.21.2 and 8.22.2).
        Some(31) if value.tag == 0x1f && !date(contents) => malformed(CONTENTS),
        Some(32) if value.tag == 0x1f && !time_of_day(contents) => malformed(CONTENTS),
        Some(33)
            if value.tag == 0x1f
                && !contents
                    .split_at_checked(8)
                    .is_some_and(|(day, time)| date(day) && time_of_day(time)) =>
        {
            malformed(CONTENTS)
        }
        Some(35 | 36) if value.tag == 0x1f && std::str::from_utf8(contents).is_err() => {
            malformed(CONTENTS)
        }
        Some(31..=36) if value.tag == 0x1f => {
            Err(Error::new(ErrorKind::NotSupported, UNKNOWN_TYPE))
        }
        Some(31..=36) => malformed(CONSTRUCTED),
        _ => malformed(RESERVED_HIGH),
    }
}

/// Whether `contents` are a BMPString: two octets for each character
/// (ITU-T X.690 (02/2021), clause 8.23.8), each a cell of the first 64K-2
/// that is not a surrogate, which addresses a character outside the Basic
/// Multilingual Plane (ITU-T X.680 (02/2021), clause 41.15), no
/// signature, the cell FEFF in first place (X.690, clause 8.23.8), and no
/// control function that clause 8.23.9 forbids ([`forbidden_control`]).
fn bmp_string(contents: &[u8]) -> bool {
    if !contents.len().is_multiple_of(2) || contents.starts_with(&[0xfe, 0xff]) {
        return false;
    }
    // The length is even, so no octet is left over.
    let (cells, _) = contents.as_chunks::<2>();
    cells.iter().all(|&cell| {
        let cell = u16::from_be_bytes(cell);
        !(0xd800..=0xdfff).contains(&cell) && cell < 0xfffe && !forbidden_control(cell.into())
    })
}

/// Whether `cell` is a control function that ITU-T X.690 (02/2021),
/// clause 8.23.9, forbids in a BMPString or a UniversalString, which allow
/// "the useful control functions such as LF, CR, TAB" (NOTE 1). It is
/// checked here in a BMPString only: a UniversalString is a gap of
/// ADR-0028, decision 3, checked by clause 8.23.7 alone. The functions
/// forbidden are:
///
/// - ESCAPE (1B), with which every escape sequence of ISO/IEC 2022 starts:
///   the announcers of item a), the designating and identifying sequences
///   of item b), the invoking escape sequences of item c), and the
///   sequences of items e) and f), which ISO/IEC 10646 defines;
/// - SHIFT OUT (0E), SHIFT IN (0F) and SS3 (8F), the control functions
///   that item c) names.
///
/// ISO/IEC 2022, ISO/IEC 6429 and ISO/IEC 10646 are not among the texts
/// that sigillum cites, so the list holds only the control functions that
/// clause 8.23.9 names, ESCAPE, SHIFT OUT, SHIFT IN and SS3, and nothing
/// that only those texts define: any other control function, such as SS2
/// (8E) or the 8-bit CONTROL SEQUENCE INTRODUCER (9B), is neither refused
/// nor recorded. A cell that it matches is recorded as a deviation, not
/// refused.
const fn forbidden_control(cell: u32) -> bool {
    matches!(cell, 0x0e | 0x0f | 0x1b | 0x8f)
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

/// Checks the order of the elements of a SET. Without the schema, a SET
/// may be a SET, whose components have distinct tags (ITU-T X.680
/// (02/2021), clause 27.3) and appear in the canonical order of their
/// tags (ITU-T X.690 (02/2021), clause 10.3, and X.680, clause 8.6), or a
/// SET OF, whose elements appear in ascending order of their encodings,
/// the shorter padded with zero octets (X.690, clause 11.6). A SET whose
/// elements all have the same tag, the same class and tag number, can
/// only be a SET OF. Any other SET is
/// accepted when its order follows either rule, and malformed otherwise.
///
/// This is an inherent limit of a check without the schema: a SET and a
/// SET OF a CHOICE cannot be told apart from their encoding, so an
/// encoding in the order of the other rule is accepted as well.
fn check_set(value: &Value<'_>) -> Result<(), Error> {
    let mut elements = Values::new(value.contents);
    let mut previous: Option<Value<'_>> = None;
    let mut ascending = true;
    let mut canonical = true;
    let mut same_tag = true;
    while let Some(element) = elements.next_value()? {
        if let Some(previous) = &previous {
            same_tag &= tag_order(previous) == tag_order(&element);
            ascending &= set_order(previous.encoding, element.encoding).is_le();
            canonical &= tag_order(previous) < tag_order(&element);
        }
        previous = Some(element);
    }
    if ascending || (canonical && !same_tag) {
        Ok(())
    } else {
        Err(Error::new(ErrorKind::Malformed, SET_ORDER))
    }
}

/// The place of the tag of `value` in the canonical order of ITU-T X.680
/// (02/2021), clause 8.6: universal, application, context-specific and
/// private classes in turn, and the tag number within each.
fn tag_order(value: &Value<'_>) -> (u8, u32) {
    let number = if value.tag & 0x1f == 0x1f {
        high_number(value).unwrap_or(u32::MAX)
    } else {
        u32::from(value.tag & 0x1f)
    };
    (value.tag >> 6, number)
}

/// Compares two encodings as X.690, clause 11.6, compares the elements of
/// a SET OF.
pub(super) fn set_order(left: &[u8], right: &[u8]) -> std::cmp::Ordering {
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
    // The length is exactly 2 * N, so no digit is left over.
    let (pairs, _) = digits.as_chunks::<2>();
    for (field, &[high, low]) in fields.iter_mut().zip(pairs) {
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
