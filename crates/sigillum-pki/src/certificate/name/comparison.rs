//! The comparison of distinguished names of RFC 5280, section 7.1, as
//! ADR-0032 applies it, with three results.
//!
//! RFC 5280, section 7.1, compares attribute values after the string
//! preparation of RFC 4518, section 2, with the case folding of table
//! B.2 of RFC 3454 and the insignificant space handling of RFC 4518,
//! section 2.6.1. sigillum applies it in full to the values made only of
//! the characters U+0020 to U+007E in a PrintableString or a UTF8String,
//! for which the preparation changes only the case of the letters A to Z
//! and the spaces (decision 3). Any other pair of values is equal only
//! when the encodings are identical and the preparation would not fail
//! on a prohibited code point, and undetermined otherwise (decision 4).
//! No Unicode normalisation and no case folding beyond ASCII is carried
//! (decision 8).

mod prohibited;

use super::{AttributeTypeAndValue, Name, RelativeDistinguishedName};
use crate::certificate::reader::Values;

/// The universal tag of UTF8String.
const UTF8_STRING: u8 = 0x0c;
/// The universal tag of PrintableString.
const PRINTABLE_STRING: u8 = 0x13;
/// The universal tag of UniversalString.
const UNIVERSAL_STRING: u8 = 0x1c;
/// The universal tag of BMPString.
const BMP_STRING: u8 = 0x1e;

/// The result of comparing two names, two relative distinguished names or
/// two attribute values by the rules of RFC 5280, section 7.1, as
/// ADR-0032 applies them (decision 1).
///
/// [`Undetermined`](Self::Undetermined) is not a match: the comparison
/// that RFC 5280 requires could not be established, either because the
/// preparation of RFC 4518 would fail on a prohibited code point, which
/// makes the comparison Undefined (RFC 4518, section 2), or because the
/// values are outside the ASCII case that sigillum compares in full
/// (DIV-19). A candidate issuer is considered only when its name is
/// [`Equal`](Self::Equal) (decision 5), a name is within a permitted
/// subtree only when it is [`Equal`](Self::Equal), and a name whose
/// comparison with an excluded subtree is undetermined fails the
/// constraint (decision 6).
///
/// The three results are the whole set: an undetermined case may become
/// equal or different if a later version compares more values in full,
/// never a fourth result.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NameComparison {
    /// The two compare equal.
    Equal,
    /// The two are different: a value, a number of relative distinguished
    /// names or attributes, or a set of attribute types differs.
    Different,
    /// The comparison is not established, and is not a match.
    Undetermined,
}

impl NameComparison {
    /// Combines the results of the parts of a name or of a relative
    /// distinguished name: different if any part is different, equal if
    /// every part is equal, and undetermined otherwise (decision 2).
    fn all(results: impl IntoIterator<Item = Self>) -> Self {
        let mut combined = Self::Equal;
        for result in results {
            match result {
                Self::Different => return Self::Different,
                Self::Undetermined => combined = Self::Undetermined,
                Self::Equal => {}
            }
        }
        combined
    }
}

impl Name {
    /// Compares the name with `other` by the rules of RFC 5280, section
    /// 7.1, as ADR-0032, decision 2, applies them.
    ///
    /// The relative distinguished names are compared in order, each with
    /// [`RelativeDistinguishedName::compare`]. Names with different
    /// numbers of relative distinguished names are
    /// [`Different`](NameComparison::Different). The names are
    /// [`Equal`](NameComparison::Equal) when every relative distinguished
    /// name is equal, different when any is different, and
    /// [`Undetermined`](NameComparison::Undetermined) otherwise. Two
    /// names with identical encodings are therefore equal unless a value
    /// in them holds a code point that RFC 4518, section 2.4, prohibits,
    /// or cannot be read in its string type.
    ///
    /// The comparison is symmetric. Its cost is linear in the sizes of
    /// the two names, except for sorting the attributes of each relative
    /// distinguished name by type, which takes n log n in their number.
    #[must_use]
    pub fn compare(&self, other: &Self) -> NameComparison {
        if self.rdns.len() != other.rdns.len() {
            return NameComparison::Different;
        }
        NameComparison::all(self.rdns.iter().zip(&other.rdns).map(|(a, b)| a.compare(b)))
    }

    /// Compares the name with the name of a subtree, as name constraints
    /// use it (RFC 5280, sections 4.2.1.10 and 7.1; ADR-0032, decision 6).
    ///
    /// The name is within the subtree when it has at least as many
    /// relative distinguished names as `subtree` and its leading relative
    /// distinguished names compare equal to those of `subtree`; its
    /// trailing ones are ignored. The result is
    /// [`Different`](NameComparison::Different) when the name is shorter
    /// than `subtree`, and otherwise the comparison of the leading
    /// relative distinguished names, as [`Name::compare`] combines them.
    /// An empty `subtree` holds every name, so an empty name among the
    /// excluded subtrees excludes every name.
    ///
    /// A name is within a permitted subtree only when the result is
    /// [`Equal`](NameComparison::Equal). A result of
    /// [`Undetermined`](NameComparison::Undetermined) against an excluded
    /// subtree fails the constraint. A name constraint never passes
    /// because a comparison was undetermined.
    #[must_use]
    pub fn compare_within_subtree(&self, subtree: &Self) -> NameComparison {
        if self.rdns.len() < subtree.rdns.len() {
            return NameComparison::Different;
        }
        NameComparison::all(
            self.rdns
                .iter()
                .zip(&subtree.rdns)
                .map(|(a, b)| a.compare(b)),
        )
    }
}

impl RelativeDistinguishedName {
    /// Compares the relative distinguished name with `other` as a set of
    /// attributes (RFC 5280, section 7.1; ADR-0032, decision 2).
    ///
    /// They are [`Different`](NameComparison::Different) if their numbers
    /// of attributes or their sets of attribute types differ. Otherwise,
    /// when each attribute type appears once, each value is compared with
    /// the value of the same type, with [`AttributeTypeAndValue::compare`],
    /// and the results are combined as [`Name::compare`] combines them.
    /// When an attribute type appears more than once, the two are
    /// [`Equal`](NameComparison::Equal) if their encodings are identical
    /// and no value holds a prohibited code point, and
    /// [`Undetermined`](NameComparison::Undetermined) otherwise.
    #[must_use]
    pub fn compare(&self, other: &Self) -> NameComparison {
        let (ours, theirs) = (&self.attributes, &other.attributes);
        if ours.len() != theirs.len() {
            return NameComparison::Different;
        }
        // Each side sorted by attribute type, so that the sets of types,
        // the repeated types and the pairs of values of one type are
        // found by walking the two lists once, after sorting them.
        let (ours_sorted, theirs_sorted) = (by_type(ours), by_type(theirs));
        if !distinct_types(&ours_sorted).eq(distinct_types(&theirs_sorted)) {
            return NameComparison::Different;
        }
        let repeated = ours_sorted
            .windows(2)
            .any(|pair| matches!(pair, [a, b] if a.attribute_type == b.attribute_type));
        if repeated {
            // The attributes of each are in the order of DER, so their
            // encodings are identical when the attributes are, one by one.
            let identical = ours
                .iter()
                .zip(theirs)
                .all(|(a, b)| a.attribute_type == b.attribute_type && a.value == b.value);
            return if identical && ours.iter().all(|a| identical_value(&a.value)) {
                NameComparison::Equal
            } else {
                NameComparison::Undetermined
            };
        }
        // Each type appears once on each side, and the two sets of types
        // are equal, so the sorted lists pair each value with the one
        // value of its type.
        NameComparison::all(
            ours_sorted
                .iter()
                .zip(&theirs_sorted)
                .map(|(a, b)| a.compare(b)),
        )
    }
}

/// The attributes sorted by the contents octets of their types.
fn by_type(attributes: &[AttributeTypeAndValue]) -> Vec<&AttributeTypeAndValue> {
    let mut sorted: Vec<&AttributeTypeAndValue> = attributes.iter().collect();
    sorted.sort_unstable_by(|a, b| {
        a.attribute_type
            .as_contents()
            .cmp(b.attribute_type.as_contents())
    });
    sorted
}

/// The distinct attribute types of attributes sorted by [`by_type`].
fn distinct_types<'a>(
    sorted: &'a [&'a AttributeTypeAndValue],
) -> impl Iterator<Item = &'a [u8]> + 'a {
    let mut previous: Option<&[u8]> = None;
    sorted.iter().filter_map(move |attribute| {
        let contents = attribute.attribute_type.as_contents();
        (previous != Some(contents)).then(|| {
            previous = Some(contents);
            contents
        })
    })
}

impl AttributeTypeAndValue {
    /// Compares the attribute with `other` (RFC 5280, section 7.1;
    /// ADR-0032, decisions 3 and 4).
    ///
    /// Attributes of different types are
    /// [`Different`](NameComparison::Different). Two values of the same
    /// type are compared as follows, whatever the type:
    ///
    /// - when both are a PrintableString or a UTF8String, in either
    ///   combination, and both hold only the characters U+0020 to U+007E,
    ///   they are compared as RFC 5280, section 7.1, requires, with the
    ///   string type ignored, the letters A to Z folded to a to z (table
    ///   B.2 of RFC 3454) and the spaces handled as RFC 4518, section
    ///   2.6.1, sets: [`Equal`](NameComparison::Equal) or different;
    /// - otherwise, two values with identical encodings, tag included,
    ///   are equal, unless a UTF8String, BMPString or UniversalString
    ///   value holds a code point that RFC 4518, section 2.4, prohibits
    ///   (tables A.1, C.3, C.4 and C.5 of RFC 3454, and U+FFFD), or cannot
    ///   be read in its string type. Every other pair is
    ///   [`Undetermined`](NameComparison::Undetermined): values with a
    ///   character outside U+0020 to U+007E, TeletexString, BMPString,
    ///   UniversalString and IA5String values, and values of any other
    ///   type, unless identical.
    #[must_use]
    pub fn compare(&self, other: &Self) -> NameComparison {
        if self.attribute_type != other.attribute_type {
            return NameComparison::Different;
        }
        if let (Some(a), Some(b)) = (ascii_case(&self.value), ascii_case(&other.value)) {
            return if prepare(a) == prepare(b) {
                NameComparison::Equal
            } else {
                NameComparison::Different
            };
        }
        if self.value == other.value && identical_value(&self.value) {
            NameComparison::Equal
        } else {
            NameComparison::Undetermined
        }
    }
}

/// The tag and the contents of the value whose DER is `value`, if it is
/// exactly one value whose header can be read.
fn read(value: &[u8]) -> Option<(u8, &[u8])> {
    let mut values = Values::new(value);
    let read = values.next_value().ok()??;
    let tag = read.tag;
    let contents = read.contents;
    values
        .next_value()
        .ok()?
        .is_none()
        .then_some((tag, contents))
}

/// The contents of a value in the ASCII case of decision 3: a
/// PrintableString or a UTF8String that holds only the characters U+0020
/// to U+007E.
fn ascii_case(value: &[u8]) -> Option<&[u8]> {
    let (tag, contents) = read(value)?;
    (matches!(tag, PRINTABLE_STRING | UTF8_STRING)
        && contents.iter().all(|&octet| (0x20..=0x7e).contains(&octet)))
    .then_some(contents)
}

/// Whether a value equal to another octet for octet is equal to it under
/// decision 4: its header can be read, and if it is a UTF8String, a
/// BMPString or a UniversalString, its code points can be read and none
/// is prohibited by RFC 4518, section 2.4. A value that cannot be read is
/// not equal, so that the comparison fails closed.
fn identical_value(value: &[u8]) -> bool {
    let Some((tag, contents)) = read(value) else {
        return false;
    };
    let allowed = |code: u32| !prohibited::prohibited(code);
    match tag {
        UTF8_STRING => std::str::from_utf8(contents)
            .is_ok_and(|text| text.chars().all(|character| allowed(u32::from(character)))),
        // Two octets for each code point; a surrogate is in table C.5.
        BMP_STRING => {
            let (units, rest) = contents.as_chunks::<2>();
            rest.is_empty()
                && units
                    .iter()
                    .map(|&unit| u32::from(u16::from_be_bytes(unit)))
                    .all(allowed)
        }
        // Four octets for each code point, at most U+10FFFF.
        UNIVERSAL_STRING => {
            let (codes, rest) = contents.as_chunks::<4>();
            rest.is_empty()
                && codes
                    .iter()
                    .map(|&code| u32::from_be_bytes(code))
                    .all(|code| code <= 0x10_ffff && allowed(code))
        }
        _ => true,
    }
}

/// The words of an ASCII value, the runs of characters other than SPACE,
/// with the letters A to Z folded to a to z.
fn words(contents: &[u8]) -> impl Iterator<Item = impl Iterator<Item = u8> + '_> + '_ {
    contents
        .split(|&octet| octet == b' ')
        .filter(|word| !word.is_empty())
        .map(|word| word.iter().map(u8::to_ascii_lowercase))
}

/// An ASCII value prepared as RFC 4518, section 2, prepares it for case
/// ignore matching, the steps that change such a value: the letters A to
/// Z folded to a to z (section 2.2, table B.2 of RFC 3454), and the
/// insignificant space handling of section 2.6.1. A value with no
/// character other than SPACE gives exactly two SPACEs; any other starts
/// and ends with exactly one SPACE, with each inner run of SPACEs replaced
/// by exactly two.
fn prepare(contents: &[u8]) -> Vec<u8> {
    let mut out = vec![b' '];
    for (at, word) in words(contents).enumerate() {
        if at > 0 {
            out.extend(b"  ");
        }
        out.extend(word);
    }
    out.push(b' ');
    out
}

#[cfg(test)]
mod tests;
