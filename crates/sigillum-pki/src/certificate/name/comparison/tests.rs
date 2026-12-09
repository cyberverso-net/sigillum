//! The comparison of ADR-0032 on names built in the tests: the ASCII case
//! against the full preparation of RFC 4518 for the 95 characters U+0020
//! to U+007E, the prohibition tables against RFC 3454, the known answers
//! of RFC 4518, section 2.6.1, pairs of values, relative distinguished
//! names and names, subtrees, and properties.
//!
//! The tables are checked against the published texts in two ways. The
//! SHA-256 of each table in the notation of RFC 3454 is compared with
//! that of the published text, always. When the environment variables
//! below name local copies of the published texts, the tables are also
//! read from them and compared entry by entry, and the facts about the 95
//! characters are read from them:
//!
//! - `SIGILLUM_PKI_RFC3454`: the text of RFC 3454, for tables A.1, B.2,
//!   C.3, C.4, C.5 and C.8;
//! - `SIGILLUM_PKI_RFC4518`: the text of RFC 4518, for the two complete
//!   lists of section 2.2;
//! - `SIGILLUM_PKI_UNICODE_DATA`: `UnicodeData.txt` of the Unicode
//!   Character Database 3.2.0, the repertoire of RFC 4518 (section 2), for
//!   normalisation form KC.
//!
//! Without them, those tests say that they did not run.

use proptest::prelude::*;

use super::prohibited::{
    NON_CHARACTERS, PRIVATE_USE, REPLACEMENT_CHARACTER, SURROGATES, TABLES, UNASSIGNED, prohibited,
};
use super::*;
use crate::{DigestAlgorithm, ObjectIdentifier};

use NameComparison::{Different, Equal, Undetermined};

type TestResult = Result<(), Box<dyn std::error::Error>>;

const UTF8: u8 = 0x0c;
const PRINTABLE: u8 = 0x13;
const TELETEX: u8 = 0x14;
const IA5: u8 = 0x16;
const UNIVERSAL: u8 = 0x1c;
const BMP: u8 = 0x1e;

const CN: &str = "2.5.4.3";
const O: &str = "2.5.4.10";
const OU: &str = "2.5.4.11";
const C: &str = "2.5.4.6";
/// domainComponent, whose identifier is longer than those above, so that
/// the order of DER and the order of the types differ.
const DC: &str = "0.9.2342.19200300.100.1.25";

// ---------------------------------------------------------------------
// Names built in the tests.

/// The value of `tag` with `contents`, its length in the fewest octets.
fn tlv(tag: u8, contents: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let len = contents.len();
    if len < 0x80 {
        out.push(u8::try_from(len).unwrap_or(0));
    } else {
        let octets: Vec<u8> = len
            .to_be_bytes()
            .into_iter()
            .skip_while(|&octet| octet == 0)
            .collect();
        out.push(0x80 | u8::try_from(octets.len()).unwrap_or(0));
        out.extend(octets);
    }
    out.extend_from_slice(contents);
    out
}

/// The attribute type of `text`, one of the identifiers above, which
/// `the_attribute_types_of_the_tests_are_known` checks; commonName, which
/// is known, in place of an unknown one.
fn oid(text: &str) -> ObjectIdentifier {
    ObjectIdentifier::known(text).unwrap_or_else(|| oid(CN))
}

#[test]
fn the_attribute_types_of_the_tests_are_known() {
    for text in [CN, O, OU, C, DC] {
        assert!(ObjectIdentifier::known(text).is_some(), "{text}");
    }
}

/// An attribute of type `kind` whose value is `contents` under `tag`.
fn attribute(kind: &str, tag: u8, contents: &[u8]) -> AttributeTypeAndValue {
    AttributeTypeAndValue {
        attribute_type: oid(kind),
        value: tlv(tag, contents),
    }
}

/// The DER of an attribute: a SEQUENCE of its type and its value.
fn attribute_der(attribute: &AttributeTypeAndValue) -> Vec<u8> {
    let mut contents = tlv(0x06, attribute.attribute_type.as_contents());
    contents.extend_from_slice(&attribute.value);
    tlv(0x30, &contents)
}

/// A relative distinguished name of `attributes`, sorted as DER sorts a
/// SET OF, by their encodings.
fn rdn(mut attributes: Vec<AttributeTypeAndValue>) -> RelativeDistinguishedName {
    attributes.sort_by_key(attribute_der);
    RelativeDistinguishedName { attributes }
}

fn rdn_der(rdn: &RelativeDistinguishedName) -> Vec<u8> {
    tlv(
        0x31,
        &rdn.attributes
            .iter()
            .flat_map(attribute_der)
            .collect::<Vec<_>>(),
    )
}

fn name(rdns: Vec<RelativeDistinguishedName>) -> Name {
    let der = tlv(0x30, &rdns.iter().flat_map(rdn_der).collect::<Vec<_>>());
    Name { der, rdns }
}

/// A name of one relative distinguished name per attribute.
fn simple(attributes: &[(&str, u8, &[u8])]) -> Name {
    name(
        attributes
            .iter()
            .map(|&(kind, tag, contents)| rdn(vec![attribute(kind, tag, contents)]))
            .collect(),
    )
}

/// UTF-16 code units, big endian, of `text`, as a BMPString holds them.
fn bmp(units: &[u16]) -> Vec<u8> {
    units.iter().flat_map(|unit| unit.to_be_bytes()).collect()
}

/// UTF-32 code points, big endian, as a UniversalString holds them.
fn universal(codes: &[u32]) -> Vec<u8> {
    codes.iter().flat_map(|code| code.to_be_bytes()).collect()
}

/// The comparison of two attributes, checked to be symmetric.
fn compare_attributes(a: &AttributeTypeAndValue, b: &AttributeTypeAndValue) -> NameComparison {
    let result = a.compare(b);
    assert_eq!(b.compare(a), result, "symmetry");
    result
}

/// The comparison of two values of a common name.
fn values(a: (u8, &[u8]), b: (u8, &[u8])) -> NameComparison {
    compare_attributes(&attribute(CN, a.0, a.1), &attribute(CN, b.0, b.1))
}

/// The comparison of two names, checked to be symmetric.
fn names(a: &Name, b: &Name) -> NameComparison {
    let result = a.compare(b);
    assert_eq!(b.compare(a), result, "symmetry");
    result
}

// ---------------------------------------------------------------------
// The full preparation of RFC 4518, section 2, for the code points
// U+0000 to U+007F, which the test of the 95 characters compares with the
// ASCII case. The lists are those of the published texts; the tests at
// the end of this file read them from the texts when they are given.

/// The code points that RFC 4518, section 2.2, maps to nothing, named in
/// its first and fourth paragraphs. The published text gives the
/// variation selectors as "U+180B-180D, FF00-FE0F"; the second range is
/// read as FE00-FE0F, the block of the variation selectors. Neither
/// reading reaches U+0020 to U+007E.
const MAPPED_TO_NOTHING: &[(u32, u32)] = &[
    (0x00AD, 0x00AD),
    (0x1806, 0x1806),
    (0x034F, 0x034F),
    (0x180B, 0x180D),
    (0xFE00, 0xFE0F),
    (0xFFFC, 0xFFFC),
    (0x200B, 0x200B),
];

/// The complete list of section 2.2 of the control code points mapped to
/// nothing.
const CONTROLS: &[(u32, u32)] = &[
    (0x0000, 0x0008),
    (0x000E, 0x001F),
    (0x007F, 0x0084),
    (0x0086, 0x009F),
    (0x06DD, 0x06DD),
    (0x070F, 0x070F),
    (0x180E, 0x180E),
    (0x200C, 0x200F),
    (0x202A, 0x202E),
    (0x2060, 0x2063),
    (0x206A, 0x206F),
    (0xFEFF, 0xFEFF),
    (0xFFF9, 0xFFFB),
    (0x1D173, 0x1D17A),
    (0xE0001, 0xE0001),
    (0xE0020, 0xE007F),
];

/// The code points that section 2.2 maps to SPACE: those named in its
/// second paragraph.
const MAPPED_TO_SPACE: &[(u32, u32)] = &[(0x0009, 0x000D), (0x0085, 0x0085)];

/// The complete list of section 2.2 of the separators mapped to SPACE.
const SEPARATORS: &[(u32, u32)] = &[
    (0x0020, 0x0020),
    (0x00A0, 0x00A0),
    (0x1680, 0x1680),
    (0x2000, 0x200A),
    (0x2028, 0x2029),
    (0x202F, 0x202F),
    (0x205F, 0x205F),
    (0x3000, 0x3000),
];

/// The entries of table B.2 of RFC 3454 from a code point below U+0080:
/// the letters A to Z, each mapped to its small letter.
fn case_folding_below_0080() -> Vec<(u32, Vec<u32>)> {
    (0x41..=0x5a)
        .map(|code| (code, vec![code + 0x20]))
        .collect()
}

/// Table C.8 of RFC 3454, which decision 4 does not check.
const C_8: &[(u32, u32)] = &[
    (0x0340, 0x0341),
    (0x200E, 0x200F),
    (0x202A, 0x202E),
    (0x206A, 0x206F),
];

fn in_ranges(ranges: &[(u32, u32)], code: u32) -> bool {
    ranges
        .iter()
        .any(|&(low, high)| low <= code && code <= high)
}

/// The full preparation of RFC 4518, section 2, of a string of code
/// points below U+0080, for case ignore matching: map (section 2.2, with
/// the case folding of table B.2), normalise to form KC (section 2.3:
/// the identity on these code points, which
/// `nfkc_leaves_the_95_characters_unchanged` checks against the Unicode
/// Character Database 3.2.0), prohibit (section 2.4, with table C.8),
/// and the insignificant space handling of section 2.6.1. `None` when a
/// step fails.
fn full_preparation(codes: &[u32]) -> Option<Vec<u32>> {
    let folding = case_folding_below_0080();
    let mut mapped = Vec::new();
    for &code in codes {
        assert!(code < 0x80, "the model covers U+0000 to U+007F");
        if in_ranges(MAPPED_TO_NOTHING, code) || in_ranges(CONTROLS, code) {
            continue;
        }
        if in_ranges(MAPPED_TO_SPACE, code) || in_ranges(SEPARATORS, code) {
            mapped.push(0x20);
            continue;
        }
        match folding.iter().find(|(from, _)| *from == code) {
            Some((_, to)) => mapped.extend(to),
            None => mapped.push(code),
        }
    }
    if mapped
        .iter()
        .any(|&code| prohibited(code) || in_ranges(C_8, code))
    {
        return None;
    }
    let words: Vec<&[u32]> = mapped
        .split(|&code| code == 0x20)
        .filter(|word| !word.is_empty())
        .collect();
    if words.is_empty() {
        return Some(vec![0x20, 0x20]);
    }
    let mut out = vec![0x20];
    for (at, word) in words.iter().enumerate() {
        if at > 0 {
            out.extend([0x20, 0x20]);
        }
        out.extend(*word);
    }
    out.push(0x20);
    Some(out)
}

#[test]
fn the_ascii_case_equals_the_full_preparation_for_the_95_characters() {
    for code in 0x20..=0x7e_u32 {
        let character = u8::try_from(code).unwrap_or(0);
        // Each character is in no prohibited table, C.8 included.
        assert!(!prohibited(code), "U+{code:04X}");
        assert!(!in_ranges(C_8, code), "U+{code:04X}");
        // It is mapped by nothing but the case folding of table B.2, and
        // only the letters A to Z are, to a to z.
        assert!(!in_ranges(MAPPED_TO_NOTHING, code) && !in_ranges(CONTROLS, code));
        assert_eq!(
            in_ranges(MAPPED_TO_SPACE, code) || in_ranges(SEPARATORS, code),
            code == 0x20
        );
        let folded = case_folding_below_0080()
            .into_iter()
            .find(|(from, _)| *from == code);
        assert_eq!(folded.is_some(), character.is_ascii_uppercase());
        // The preparation of the ASCII case equals the full preparation,
        // alone and between other characters, with spaces around.
        for text in [
            vec![character],
            vec![b'x', character, b'y'],
            vec![b' ', character, b' ', b' ', character],
        ] {
            let codes: Vec<u32> = text.iter().copied().map(u32::from).collect();
            let full = full_preparation(&codes);
            let ascii: Vec<u32> = prepare(&text).into_iter().map(u32::from).collect();
            assert_eq!(full, Some(ascii), "U+{code:04X}");
        }
    }
}

// ---------------------------------------------------------------------
// The prohibition tables.

/// The entries of a table in the notation of RFC 3454: a code point, or
/// a range, in hexadecimal of at least four digits.
fn notation(table: &[(u32, u32)]) -> String {
    table
        .iter()
        .map(|&(low, high)| {
            if low == high {
                format!("{low:04X}")
            } else {
                format!("{low:04X}-{high:04X}")
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn hex(octets: &[u8]) -> String {
    octets.iter().map(|octet| format!("{octet:02x}")).collect()
}

#[test]
fn the_tables_are_those_of_the_published_rfc_3454() -> TestResult {
    // The SHA-256 of the entries of each table in the published text of
    // RFC 3454, in its notation and order, joined by line feeds.
    let digests = [
        (
            "A.1",
            396,
            "6c7efc66a7c337652bcb4e251ad267aae68ab31937146b778319feddcf743810",
        ),
        (
            "C.3",
            3,
            "0796e10ec4f15c0d3cc9342656e57a321ed408c6fc2d2cc5a52def96b1a339c6",
        ),
        (
            "C.4",
            18,
            "5466f5f18b0c8cc01722756ec72568520b9b4d9283c451d9d65d48c2f8252323",
        ),
        (
            "C.5",
            1,
            "6f17b66f89d1205b170ad235e526f40a617fd8de1cce20795d25e266b7ae0436",
        ),
    ];
    assert_eq!(TABLES.len(), digests.len());
    for ((name, table), (expected_name, entries, digest)) in TABLES.iter().zip(digests) {
        assert_eq!(*name, expected_name);
        assert_eq!(table.len(), entries, "{name}");
        let text = notation(table);
        let found = DigestAlgorithm::Sha256.digest(text.as_bytes())?;
        assert_eq!(hex(&found), digest, "{name}");
        // Ascending and disjoint, as the lookup needs.
        assert!(table.iter().all(|&(low, high)| low <= high), "{name}");
        assert!(table.windows(2).all(|pair| pair[0].1 < pair[1].0), "{name}");
    }
    assert_eq!(
        TABLES.iter().map(|(_, table)| table.len()).sum::<usize>(),
        418
    );
    assert_eq!(UNASSIGNED.len() + PRIVATE_USE.len(), 399);
    assert_eq!(NON_CHARACTERS.len() + SURROGATES.len(), 19);
    Ok(())
}

#[test]
fn the_lookup_agrees_with_the_tables() {
    for (code, expected) in [
        (0x0221, true),
        (0x0220, false),
        (0x0041, false),
        (0x00e9, false),
        (0x00e4, false),
        (0x00c4, false),
        (REPLACEMENT_CHARACTER, true),
        (0xfffc, false),
        (0xe000, true),
        (0xf8ff, true),
        (0xf900, false),
        (0xdc00, true),
        (0x200f, false),
        (0x0340, false),
        (0x20b9, true),
        (0x20ac, false),
        (0x10ffff, true),
        (0x1d400, false),
        (0, false),
        (0x110000, false),
        (u32::MAX, false),
    ] {
        assert_eq!(prohibited(code), expected, "U+{code:04X}");
    }
    // At both ends of every range, and next to them.
    for (_, table) in TABLES {
        for &(low, high) in table {
            for code in [low.saturating_sub(1), low, high, high.saturating_add(1)] {
                let inside = code == REPLACEMENT_CHARACTER
                    || TABLES.iter().any(|(_, table)| in_ranges(table, code));
                assert_eq!(prohibited(code), inside, "U+{code:04X}");
            }
        }
    }
}

// ---------------------------------------------------------------------
// The known answers of RFC 4518, section 2.6.1.

#[test]
fn spaces_are_handled_as_rfc_4518_section_2_6_1_sets() {
    // The example of the section: "foo<SPACE>bar<SPACE><SPACE>" gives
    // "<SPACE>foo<SPACE><SPACE>bar<SPACE>".
    assert_eq!(prepare(b"foo bar  "), b" foo  bar ");
    // A value of spaces only, and an empty one, give exactly two spaces.
    assert_eq!(prepare(b" "), b"  ");
    assert_eq!(prepare(b"    "), b"  ");
    assert_eq!(prepare(b""), b"  ");
    // One space at each end, two between words, letters folded.
    assert_eq!(prepare(b"Foo"), b" foo ");
    assert_eq!(prepare(b"   A    B C   "), b" a  b  c ");
    assert_eq!(prepare(b"Example-CA (Test)"), b" example-ca  (test) ");
    // Only U+0020 is a space here.
    assert_eq!(prepare(b"a\tb"), b" a\tb ");
}

// ---------------------------------------------------------------------
// Pairs of values (ADR-0032, decisions 3 and 4).

#[test]
fn ascii_values_ignore_the_string_type_the_case_and_the_spaces() {
    // Only the string type.
    assert_eq!(
        values((PRINTABLE, b"Example CA"), (UTF8, b"Example CA")),
        Equal
    );
    assert_eq!(values((UTF8, b"Example CA"), (UTF8, b"Example CA")), Equal);
    // Only the case.
    assert_eq!(
        values((PRINTABLE, b"Example CA"), (PRINTABLE, b"EXAMPLE ca")),
        Equal
    );
    // Only the spaces.
    assert_eq!(
        values((UTF8, b"Example CA"), (PRINTABLE, b"  Example   CA ")),
        Equal
    );
    // A value of spaces only equals an empty one and any other one.
    assert_eq!(values((PRINTABLE, b"   "), (UTF8, b" ")), Equal);
    assert_eq!(values((PRINTABLE, b""), (UTF8, b"  ")), Equal);
    // Every character of the range counts.
    assert_eq!(
        values((PRINTABLE, b"Example CA"), (UTF8, b"Example CB")),
        Different
    );
    assert_eq!(
        values((PRINTABLE, b"Example CA"), (UTF8, b"ExampleCA")),
        Different
    );
    assert_eq!(values((UTF8, b"a-b"), (UTF8, b"a_b")), Different);
    assert_eq!(values((UTF8, b"@ ~"), (UTF8, b"@ ~")), Equal);
    assert_eq!(values((UTF8, b"["), (UTF8, b"{")), Different);
    assert_eq!(values((UTF8, b"x"), (UTF8, b"   ")), Different);
    // For any attribute type, also one that RFC 5280 gives another
    // syntax, such as countryName.
    let country = |tag, text: &[u8]| attribute(C, tag, text);
    assert_eq!(
        compare_attributes(&country(PRINTABLE, b"IT"), &country(UTF8, b"it")),
        Equal
    );
}

#[test]
fn other_values_are_equal_only_when_identical_and_free_of_prohibited_code_points() {
    let e4 = "Bär".as_bytes();
    let c4 = "BÄr".as_bytes();
    // Non-ASCII text: identical is equal, a case difference undetermined.
    assert_eq!(values((UTF8, e4), (UTF8, e4)), Equal);
    assert_eq!(values((UTF8, e4), (UTF8, c4)), Undetermined);
    // An ASCII value against a non-ASCII one.
    assert_eq!(values((PRINTABLE, b"Bar"), (UTF8, e4)), Undetermined);
    assert_eq!(values((UTF8, b"B r"), (UTF8, e4)), Undetermined);
    // The string types outside the ASCII case.
    for tag in [TELETEX, IA5] {
        assert_eq!(values((tag, b"Example"), (tag, b"Example")), Equal);
        assert_eq!(values((tag, b"Example"), (tag, b"example")), Undetermined);
        assert_eq!(
            values((tag, b"Example"), (PRINTABLE, b"Example")),
            Undetermined
        );
        assert_eq!(values((tag, b"Example"), (UTF8, b"Example")), Undetermined);
    }
    let text = bmp(&[0x45, 0x78]);
    assert_eq!(values((BMP, &text), (BMP, &text)), Equal);
    assert_eq!(
        values((BMP, &text), (BMP, &bmp(&[0x65, 0x78]))),
        Undetermined
    );
    assert_eq!(values((BMP, &text), (UTF8, b"Ex")), Undetermined);
    let text = universal(&[0x45, 0x4e2d, 0x1_0400]);
    assert_eq!(values((UNIVERSAL, &text), (UNIVERSAL, &text)), Equal);
    // A character outside U+0020 to U+007E in a PrintableString or a
    // UTF8String, such as DEL or a control character.
    assert_eq!(values((UTF8, b"a\x7f"), (UTF8, b"a\x7f")), Equal);
    assert_eq!(values((UTF8, b"a\x7f"), (UTF8, b"A\x7f")), Undetermined);
    assert_eq!(values((PRINTABLE, b"a\tb"), (PRINTABLE, b"a\tb")), Equal);
    assert_eq!(
        values((PRINTABLE, b"a\tb"), (PRINTABLE, b"a b")),
        Undetermined
    );
    // Identical values of another type than the string types.
    assert_eq!(values((0x04, b"\x00\xff"), (0x04, b"\x00\xff")), Equal);
    assert_eq!(
        values((0x04, b"\x00\xff"), (0x04, b"\x00\xfe")),
        Undetermined
    );
}

#[test]
fn identical_values_holding_a_prohibited_code_point_are_undetermined() {
    // One code point of each table, and U+FFFD, in a UTF8String, a
    // BMPString and a UniversalString.
    for code in [0x0221, 0x20b9, 0xe000, 0xf0000, 0xfdd0, 0x10ffff, 0xfffd] {
        let text = char::from_u32(code).map(String::from).unwrap_or_default();
        let utf8 = [b"x", text.as_bytes()].concat();
        assert_eq!(
            values((UTF8, &utf8), (UTF8, &utf8)),
            Undetermined,
            "U+{code:04X}"
        );
        let text = universal(&[0x78, code]);
        assert_eq!(
            values((UNIVERSAL, &text), (UNIVERSAL, &text)),
            Undetermined,
            "U+{code:04X}"
        );
        if let Ok(unit) = u16::try_from(code) {
            let text = bmp(&[0x78, unit]);
            assert_eq!(
                values((BMP, &text), (BMP, &text)),
                Undetermined,
                "U+{code:04X}"
            );
        }
    }
    // Surrogates, table C.5: in a BMPString, and in a UniversalString.
    let text = bmp(&[0xd800, 0xdc00]);
    assert_eq!(values((BMP, &text), (BMP, &text)), Undetermined);
    let text = universal(&[0xdfff]);
    assert_eq!(values((UNIVERSAL, &text), (UNIVERSAL, &text)), Undetermined);
    // Table C.8 is not checked (decision 4).
    let text = "a\u{200e}b".as_bytes();
    assert_eq!(values((UTF8, text), (UTF8, text)), Equal);
    // A PrintableString, a TeletexString or an IA5String holds no
    // prohibited code point.
    let text = b"\xef\xbf\xbd";
    for tag in [PRINTABLE, TELETEX, IA5] {
        assert_eq!(values((tag, text), (tag, text)), Equal);
    }
}

#[test]
fn identical_values_that_cannot_be_read_in_their_type_are_undetermined() {
    // A UTF8String that is not UTF-8, an encoded surrogate among them.
    for text in [&b"a\xff"[..], b"A\xed\xa0\x80", b"\xc3"] {
        assert_eq!(values((UTF8, text), (UTF8, text)), Undetermined);
    }
    // A BMPString of an odd length.
    assert_eq!(
        values((BMP, b"\x00A\x00"), (BMP, b"\x00A\x00")),
        Undetermined
    );
    // A UniversalString of a length that is not a multiple of four, or
    // beyond U+10FFFF.
    assert_eq!(
        values(
            (UNIVERSAL, b"\x00\x00\x00A\x00"),
            (UNIVERSAL, b"\x00\x00\x00A\x00")
        ),
        Undetermined
    );
    let text = universal(&[0x11_0000]);
    assert_eq!(values((UNIVERSAL, &text), (UNIVERSAL, &text)), Undetermined);
    // A value whose header cannot be read.
    for value in [
        &[][..],
        &[0x0c],
        &[0x0c, 0x05, b'a'],
        &[0x0c, 0x81],
        &[0x0c, 0x01, b'a', 0x00],
    ] {
        let odd = AttributeTypeAndValue {
            attribute_type: oid(CN),
            value: value.to_vec(),
        };
        assert_eq!(compare_attributes(&odd, &odd.clone()), Undetermined);
        assert_eq!(
            compare_attributes(&odd, &attribute(CN, UTF8, b"a")),
            Undetermined
        );
    }
}

#[test]
fn a_long_value_is_read_through_its_length_octets() {
    let long = vec![b'a'; 300];
    let upper = vec![b'A'; 300];
    assert_eq!(values((UTF8, &long), (PRINTABLE, &upper)), Equal);
    let mut other = long.clone();
    other[299] = b'b';
    assert_eq!(values((UTF8, &long), (UTF8, &other)), Different);
}

#[test]
fn attributes_of_different_types_are_different() {
    let a = attribute(CN, UTF8, b"Example");
    let b = attribute(O, UTF8, b"Example");
    assert_eq!(compare_attributes(&a, &b), Different);
    let b = attribute(O, UTF8, "Bär".as_bytes());
    assert_eq!(compare_attributes(&a, &b), Different);
}

// ---------------------------------------------------------------------
// Relative distinguished names and names (decision 2).

fn rdns(a: &RelativeDistinguishedName, b: &RelativeDistinguishedName) -> NameComparison {
    let result = a.compare(b);
    assert_eq!(b.compare(a), result, "symmetry");
    result
}

#[test]
fn relative_distinguished_names_compare_as_sets_of_attributes() {
    let cn = |text: &[u8]| attribute(CN, UTF8, text);
    let o = |text: &[u8]| attribute(O, PRINTABLE, text);
    // Several attributes, compared by type whatever their order.
    let a = rdn(vec![cn(b"Example"), o(b"Org")]);
    let b = rdn(vec![
        attribute(O, UTF8, b"ORG"),
        attribute(CN, PRINTABLE, b"example"),
    ]);
    assert_eq!(rdns(&a, &b), Equal);
    // Another number of attributes.
    assert_eq!(rdns(&a, &rdn(vec![cn(b"Example")])), Different);
    // Another set of types.
    assert_eq!(
        rdns(&a, &rdn(vec![cn(b"Example"), attribute(OU, UTF8, b"Org")])),
        Different
    );
    // One value different, another undetermined: different.
    let c = rdn(vec![cn("Bär".as_bytes()), o(b"Other")]);
    let d = rdn(vec![cn("BÄr".as_bytes()), o(b"Org")]);
    assert_eq!(rdns(&c, &d), Different);
    // Only undetermined: undetermined.
    let d = rdn(vec![cn("BÄr".as_bytes()), o(b"Other")]);
    assert_eq!(rdns(&c, &d), Undetermined);
}

#[test]
fn relative_distinguished_names_with_two_attributes_of_one_type() {
    let cn = |tag, text: &[u8]| attribute(CN, tag, text);
    let a = rdn(vec![cn(UTF8, b"One"), cn(UTF8, b"Two")]);
    // Identical encodings, free of prohibited code points: equal.
    assert_eq!(rdns(&a, &a.clone()), Equal);
    // Encodings that differ only in case or string type: undetermined,
    // although each value alone would be equal.
    let b = rdn(vec![cn(UTF8, b"one"), cn(UTF8, b"Two")]);
    assert_eq!(rdns(&a, &b), Undetermined);
    let b = rdn(vec![cn(PRINTABLE, b"One"), cn(UTF8, b"Two")]);
    assert_eq!(rdns(&a, &b), Undetermined);
    // Identical, with a prohibited code point: undetermined.
    let c = rdn(vec![cn(UTF8, "\u{20b9}".as_bytes()), cn(UTF8, b"Two")]);
    assert_eq!(rdns(&c, &c.clone()), Undetermined);
    // Identical, with a value that cannot be read: undetermined.
    let c = rdn(vec![cn(UTF8, b"\xff"), cn(UTF8, b"Two")]);
    assert_eq!(rdns(&c, &c.clone()), Undetermined);
    // The same number of attributes and the same set of types, with the
    // duplicate on one side only: compared as encodings, undetermined.
    let d = rdn(vec![
        cn(UTF8, b"One"),
        cn(UTF8, b"Two"),
        attribute(O, UTF8, b"Org"),
    ]);
    let e = rdn(vec![
        cn(UTF8, b"One"),
        attribute(O, UTF8, b"Org"),
        attribute(O, UTF8, b"Two"),
    ]);
    assert_eq!(rdns(&d, &e), Undetermined);
    // Another set of types: different.
    let f = rdn(vec![cn(UTF8, b"One"), attribute(O, UTF8, b"Two")]);
    assert_eq!(rdns(&a, &f), Different);
}

/// A relative distinguished name of `count` attributes, each of its own
/// type under `1.3.6.1.4.1.32473.9`, with the value `value`.
fn wide_rdn(
    count: u32,
    value: impl Fn(u32) -> Vec<u8>,
) -> Result<RelativeDistinguishedName, crate::error::Error> {
    Ok(rdn((0..count)
        .map(|arc| {
            Ok(AttributeTypeAndValue {
                attribute_type: ObjectIdentifier::from_dotted(&format!(
                    "1.3.6.1.4.1.32473.9.{arc}"
                ))?,
                value: value(arc),
            })
        })
        .collect::<Result<_, crate::error::Error>>()?))
}

#[test]
fn a_relative_distinguished_name_of_many_types_is_compared_by_type() -> TestResult {
    // On the order of the attributes a certificate of 1 MiB can hold,
    // each of its own type: the comparison pairs them by type without
    // comparing each attribute with every other, and a comparison of
    // each with every other would take minutes here.
    const COUNT: u32 = 100_000;
    let a = wide_rdn(COUNT, |arc| tlv(UTF8, format!("v{arc}").as_bytes()))?;
    let b = wide_rdn(COUNT, |arc| tlv(PRINTABLE, format!("V{arc}").as_bytes()))?;
    assert_eq!(rdns(&a, &b), Equal);
    let c = wide_rdn(COUNT, |arc| {
        tlv(
            PRINTABLE,
            format!("V{}", if arc == COUNT - 1 { 0 } else { arc }).as_bytes(),
        )
    })?;
    assert_eq!(rdns(&a, &c), Different);
    let d = wide_rdn(COUNT, |arc| {
        if arc == 7 {
            tlv(UTF8, "Ä".as_bytes())
        } else {
            tlv(UTF8, format!("v{arc}").as_bytes())
        }
    })?;
    let e = wide_rdn(COUNT, |arc| {
        if arc == 7 {
            tlv(UTF8, "ä".as_bytes())
        } else {
            tlv(UTF8, format!("v{arc}").as_bytes())
        }
    })?;
    assert_eq!(rdns(&d, &e), Undetermined);
    Ok(())
}

#[test]
fn names_compare_relative_distinguished_names_in_order() {
    let a = simple(&[
        (C, PRINTABLE, b"IT"),
        (O, UTF8, b"Example"),
        (CN, UTF8, b"Example CA"),
    ]);
    // Only the string type, the case or the spaces.
    let b = simple(&[
        (C, PRINTABLE, b"it"),
        (O, PRINTABLE, b"EXAMPLE"),
        (CN, PRINTABLE, b" Example  CA"),
    ]);
    assert_eq!(names(&a, &b), Equal);
    // Another order of the relative distinguished names.
    let b = simple(&[
        (O, UTF8, b"Example"),
        (C, PRINTABLE, b"IT"),
        (CN, UTF8, b"Example CA"),
    ]);
    assert_eq!(names(&a, &b), Different);
    // Another number of relative distinguished names.
    let b = simple(&[(C, PRINTABLE, b"IT"), (O, UTF8, b"Example")]);
    assert_eq!(names(&a, &b), Different);
    // Another number of attributes in one relative distinguished name.
    let b = name(vec![
        rdn(vec![attribute(C, PRINTABLE, b"IT")]),
        rdn(vec![
            attribute(O, UTF8, b"Example"),
            attribute(OU, UTF8, b"Unit"),
        ]),
        rdn(vec![attribute(CN, UTF8, b"Example CA")]),
    ]);
    assert_eq!(names(&a, &b), Different);
    // Both names empty.
    assert_eq!(names(&name(vec![]), &name(vec![])), Equal);
    assert_eq!(names(&name(vec![]), &a), Different);
}

#[test]
fn names_that_differ_in_the_case_of_a_non_ascii_letter_are_undetermined() {
    // Case (a) of DIV-19: U+00E4 against U+00C4 in a UTF8String.
    let a = simple(&[
        (C, PRINTABLE, b"IT"),
        (CN, UTF8, "Example CA \u{e4}".as_bytes()),
    ]);
    let b = simple(&[
        (C, PRINTABLE, b"IT"),
        (CN, UTF8, "Example CA \u{c4}".as_bytes()),
    ]);
    assert_eq!(names(&a, &b), Undetermined);
    // A difference in an ASCII value makes them different.
    let c = simple(&[
        (C, PRINTABLE, b"FR"),
        (CN, UTF8, "Example CA \u{c4}".as_bytes()),
    ]);
    assert_eq!(names(&a, &c), Different);
    // Identical, they are equal.
    assert_eq!(names(&a, &a.clone()), Equal);
}

#[test]
fn identical_names_holding_a_prohibited_code_point_are_undetermined() {
    // Case (b) of DIV-19: U+20B9, assigned after Unicode 3.2.
    let a = simple(&[
        (C, PRINTABLE, b"IN"),
        (CN, UTF8, "Example CA \u{20b9}".as_bytes()),
    ]);
    assert_eq!(names(&a, &a.clone()), Undetermined);
    let b = simple(&[(CN, BMP, &bmp(&[0xfffd]))]);
    assert_eq!(names(&b, &b.clone()), Undetermined);
    // Another value makes them different still.
    let c = simple(&[
        (C, PRINTABLE, b"IT"),
        (CN, UTF8, "Example CA \u{20b9}".as_bytes()),
    ]);
    assert_eq!(names(&a, &c), Different);
}

// ---------------------------------------------------------------------
// Subtrees (decision 6).

#[test]
fn a_name_is_within_a_subtree_by_its_leading_relative_distinguished_names() {
    let base = simple(&[(C, PRINTABLE, b"IT"), (O, UTF8, b"Example")]);
    let under = simple(&[
        (C, PRINTABLE, b"it"),
        (O, PRINTABLE, b"EXAMPLE"),
        (CN, UTF8, b"Signer"),
    ]);
    assert_eq!(under.compare_within_subtree(&base), Equal);
    // The name of the subtree itself.
    assert_eq!(base.compare_within_subtree(&base), Equal);
    // Fewer relative distinguished names than the subtree.
    assert_eq!(base.compare_within_subtree(&under), Different);
    // Another leading relative distinguished name.
    let other = simple(&[
        (C, PRINTABLE, b"FR"),
        (O, UTF8, b"Example"),
        (CN, UTF8, b"Signer"),
    ]);
    assert_eq!(other.compare_within_subtree(&base), Different);
    // An undetermined leading value: undetermined, never equal.
    let base = simple(&[(C, PRINTABLE, b"IT"), (O, UTF8, "B\u{e4}r".as_bytes())]);
    let under = simple(&[
        (C, PRINTABLE, b"IT"),
        (O, UTF8, "B\u{c4}r".as_bytes()),
        (CN, UTF8, b"x"),
    ]);
    assert_eq!(under.compare_within_subtree(&base), Undetermined);
    // A prohibited code point in a trailing value does not count.
    let under = simple(&[
        (C, PRINTABLE, b"IT"),
        (O, UTF8, "B\u{e4}r".as_bytes()),
        (CN, UTF8, "\u{20b9}".as_bytes()),
    ]);
    assert_eq!(under.compare_within_subtree(&base), Equal);
    // The empty name is the subtree of every name.
    assert_eq!(under.compare_within_subtree(&name(vec![])), Equal);
}

// ---------------------------------------------------------------------
// Properties.

/// An attribute drawn from a small set of types, string types and
/// characters, ASCII and not, so that pairs often compare equal.
fn arb_attribute() -> impl Strategy<Value = AttributeTypeAndValue> {
    let kinds = prop::sample::select(vec![CN, O, C, DC]);
    let tags = prop::sample::select(vec![UTF8, PRINTABLE, IA5, BMP]);
    let characters = prop::collection::vec(
        prop::sample::select(vec!['a', 'A', ' ', 'b', '\u{e4}', '\u{c4}', '\u{20b9}']),
        0..4,
    );
    (kinds, tags, characters).prop_map(|(kind, tag, characters)| {
        let text: String = characters.into_iter().collect();
        let contents = if tag == BMP {
            bmp(&text.encode_utf16().collect::<Vec<_>>())
        } else {
            text.into_bytes()
        };
        attribute(kind, tag, &contents)
    })
}

fn arb_name() -> impl Strategy<Value = Name> {
    prop::collection::vec(
        prop::collection::vec(arb_attribute(), 1..3).prop_map(rdn),
        0..4,
    )
    .prop_map(name)
}

/// An ASCII word of letters, digits and punctuation, without spaces.
fn arb_word() -> impl Strategy<Value = Vec<u8>> {
    prop::collection::vec(
        prop::sample::select((0x21..=0x7e_u8).collect::<Vec<_>>()),
        1..6,
    )
}

/// `words` joined by runs of spaces of the lengths `gaps`, with leading
/// and trailing runs.
fn spaced(words: &[Vec<u8>], gaps: &[usize]) -> Vec<u8> {
    let run = |at: usize| vec![b' '; gaps.get(at).copied().unwrap_or(1)];
    let mut out = run(0).into_iter().skip(1).collect::<Vec<_>>();
    for (at, word) in words.iter().enumerate() {
        if at > 0 {
            out.extend(run(at));
        }
        out.extend(word);
    }
    out.extend(run(words.len()).into_iter().skip(1));
    out
}

proptest! {
    #[test]
    fn the_comparison_is_symmetric(a in arb_name(), b in arb_name()) {
        prop_assert_eq!(a.compare(&b), b.compare(&a));
        for (x, y) in a.rdns.iter().zip(&b.rdns) {
            prop_assert_eq!(x.compare(y), y.compare(x));
            for (p, q) in x.attributes.iter().zip(&y.attributes) {
                prop_assert_eq!(p.compare(q), q.compare(p));
            }
        }
    }

    #[test]
    fn a_name_is_never_different_from_itself(a in arb_name()) {
        let result = a.compare(&a.clone());
        prop_assert_ne!(result, Different);
        // Undetermined only for a prohibited code point, U+20B9 here.
        let prohibited = a.rdns.iter().flat_map(|rdn| &rdn.attributes).any(|attribute| {
            attribute.value.windows(3).any(|w| w == "\u{20b9}".as_bytes())
                || attribute.value.windows(2).any(|w| w == [0x20, 0xb9])
        });
        if !prohibited {
            prop_assert_eq!(result, Equal);
        }
    }

    #[test]
    fn ascii_values_are_equal_whatever_the_case_and_the_spaces(
        words in prop::collection::vec(arb_word(), 0..4),
        gaps in prop::collection::vec(1..4_usize, 5),
        other_gaps in prop::collection::vec(1..4_usize, 5),
        flips in prop::collection::vec(any::<bool>(), 30),
        tags in (prop::sample::select(vec![UTF8, PRINTABLE]), prop::sample::select(vec![UTF8, PRINTABLE])),
    ) {
        let a = spaced(&words, &gaps);
        let mut flipped: Vec<Vec<u8>> = words.clone();
        let mut at = 0;
        for word in &mut flipped {
            for octet in word.iter_mut() {
                if flips.get(at).copied().unwrap_or(false) {
                    *octet = if octet.is_ascii_lowercase() {
                        octet.to_ascii_uppercase()
                    } else {
                        octet.to_ascii_lowercase()
                    };
                }
                at += 1;
            }
        }
        let b = spaced(&flipped, &other_gaps);
        prop_assert_eq!(values((tags.0, &a), (tags.1, &b)), Equal);
    }

    #[test]
    fn undetermined_is_never_a_match_within_a_subtree(
        a in arb_name(),
        b in arb_name(),
        tail in arb_name(),
    ) {
        // The name a followed by tail, within the subtree of b, compares
        // as a with b: in particular, it is never equal when a and b are
        // undetermined.
        let mut rdns = a.rdns.clone();
        rdns.extend(tail.rdns.iter().cloned());
        let longer = name(rdns);
        let within = longer.compare_within_subtree(&b);
        if a.rdns.len() == b.rdns.len() {
            prop_assert_eq!(within, a.compare(&b));
        }
        if within == Equal {
            prop_assert!(b.rdns.iter().zip(&longer.rdns).all(|(x, y)| x.compare(y) == Equal));
        }
        prop_assert_eq!(a.compare_within_subtree(&a.clone()), a.compare(&a.clone()));
    }

    #[test]
    fn values_that_are_not_ascii_are_equal_only_when_identical(
        a in arb_attribute(),
        b in arb_attribute(),
    ) {
        let result = a.compare(&b);
        let ascii = |attribute: &AttributeTypeAndValue| {
            matches!(attribute.value.first(), Some(&(UTF8 | PRINTABLE)))
                && attribute.value.get(2..).is_some_and(|text| text.iter().all(|c| (0x20..=0x7e).contains(c)))
        };
        if result == Equal && !(ascii(&a) && ascii(&b)) {
            prop_assert_eq!(&a.value, &b.value);
        }
    }
}

// ---------------------------------------------------------------------
// The published texts, when local copies are given.

/// The text of the file that the environment variable `variable` names,
/// or `None`, with a message, when it names none.
fn published(variable: &str) -> Result<Option<String>, Box<dyn std::error::Error>> {
    match std::env::var(variable).ok().filter(|path| !path.is_empty()) {
        Some(path) => Ok(Some(std::fs::read_to_string(path)?)),
        None => {
            println!("{variable} is not set: the check against the published text did not run");
            Ok(None)
        }
    }
}

/// A code point, or a range, in the hexadecimal notation of RFC 3454 and
/// RFC 4518.
fn range(entry: &str) -> Result<(u32, u32), std::num::ParseIntError> {
    let (low, high) = entry.split_once('-').unwrap_or((entry, entry));
    Ok((
        u32::from_str_radix(low, 16)?,
        u32::from_str_radix(high, 16)?,
    ))
}

/// The first fields of the lines of table `name` of RFC 3454, without the
/// page breaks.
fn rfc_3454_table<'a>(text: &'a str, name: &str) -> Result<Vec<&'a str>, String> {
    let start = format!("----- Start Table {name} -----");
    let end = format!("----- End Table {name} -----");
    let from = text
        .find(&start)
        .ok_or_else(|| format!("no table {name}"))?
        + start.len();
    let to = text[from..]
        .find(&end)
        .ok_or_else(|| format!("no end of table {name}"))?
        + from;
    Ok(text[from..to]
        .lines()
        .map(str::trim)
        .filter(|line| {
            !line.is_empty() && !line.starts_with("Hoffman") && !line.starts_with("RFC 3454")
        })
        .collect())
}

#[test]
fn the_tables_are_read_from_the_published_rfc_3454() -> TestResult {
    let Some(text) = published("SIGILLUM_PKI_RFC3454")? else {
        return Ok(());
    };
    for (name, table) in TABLES {
        let entries = rfc_3454_table(&text, name)?
            .into_iter()
            .map(|line| range(line.split(';').next().unwrap_or_default().trim()))
            .collect::<Result<Vec<_>, _>>()?;
        assert_eq!(entries.as_slice(), table, "table {name}");
    }
    let c_8 = rfc_3454_table(&text, "C.8")?
        .into_iter()
        .map(|line| range(line.split(';').next().unwrap_or_default().trim()))
        .collect::<Result<Vec<_>, _>>()?;
    let codes = |ranges: &[(u32, u32)]| -> Vec<u32> {
        ranges.iter().flat_map(|&(low, high)| low..=high).collect()
    };
    assert_eq!(codes(&c_8), codes(C_8));
    // Table B.2: the entries from a code point below U+0080.
    let mut below = Vec::new();
    for line in rfc_3454_table(&text, "B.2")? {
        let fields: Vec<&str> = line.split(';').map(str::trim).collect();
        let from = u32::from_str_radix(fields.first().copied().unwrap_or_default(), 16)?;
        if from < 0x80 {
            let to = fields
                .get(1)
                .copied()
                .unwrap_or_default()
                .split_whitespace()
                .map(|code| u32::from_str_radix(code, 16))
                .collect::<Result<Vec<_>, _>>()?;
            below.push((from, to));
        }
    }
    assert_eq!(below, case_folding_below_0080());
    Ok(())
}

/// The ranges of a list of RFC 4518 at the start of `list`, up to the
/// full stop that ends it, in text whose white space is flattened.
fn rfc_4518_list(list: &str) -> Result<Vec<(u32, u32)>, Box<dyn std::error::Error>> {
    let list = list.split(". ").next().ok_or("no end of list")?;
    Ok(list
        .split(',')
        .map(|entry| {
            range(
                entry
                    .trim()
                    .trim_start_matches("U+")
                    .replace("- ", "-")
                    .as_str(),
            )
        })
        .collect::<Result<Vec<_>, _>>()?)
}

#[test]
fn the_lists_of_rfc_4518_section_2_2_are_read_from_the_published_text() -> TestResult {
    let Some(text) = published("SIGILLUM_PKI_RFC4518")? else {
        return Ok(());
    };
    let section = text.split("2.2.  Map").nth(1).ok_or("no section 2.2")?;
    let section = section
        .split("2.3.  Normalize")
        .next()
        .ok_or("no section 2.3")?;
    // White space flattened, so that a sentence across lines is found.
    let flat = section.split_whitespace().collect::<Vec<_>>().join(" ");
    let mut lists = flat
        .split("The following is a complete list of these code points: ")
        .skip(1);
    let controls = rfc_4518_list(lists.next().ok_or("no list of control code points")?)?;
    let separators = rfc_4518_list(lists.next().ok_or("no list of separators")?)?;
    assert!(lists.next().is_none());
    assert_eq!(controls, CONTROLS);
    assert_eq!(separators, SEPARATORS);
    // The code points named in the other paragraphs.
    for named in [
        "SOFT HYPHEN (U+00AD)",
        "MONGOLIAN TODO SOFT HYPHEN (U+1806)",
        "COMBINING GRAPHEME JOINER (U+034F)",
        "VARIATION SELECTORs (U+180B-180D, FF00-FE0F)",
        "OBJECT REPLACEMENT CHARACTER (U+FFFC)",
        "ZERO WIDTH SPACE (U+200B) is mapped to nothing",
        "CHARACTER TABULATION (U+0009), LINE FEED (LF) (U+000A), LINE TABULATION (U+000B), \
         FORM FEED (FF) (U+000C), CARRIAGE RETURN (CR) (U+000D), and NEXT LINE (NEL) (U+0085) \
         are mapped to SPACE (U+0020)",
    ] {
        assert!(flat.contains(named), "{named}");
    }
    Ok(())
}

#[test]
fn nfkc_leaves_the_95_characters_unchanged() -> TestResult {
    let Some(text) = published("SIGILLUM_PKI_UNICODE_DATA")? else {
        return Ok(());
    };
    let mut seen = 0;
    for line in text.lines() {
        let fields: Vec<&str> = line.split(';').collect();
        let (Some(code), Some(class), Some(decomposition)) =
            (fields.first(), fields.get(3), fields.get(5))
        else {
            continue;
        };
        let code = u32::from_str_radix(code, 16)?;
        if (0x20..=0x7e).contains(&code) {
            // No decomposition, canonical or compatibility, and the
            // canonical combining class 0: decomposition leaves the
            // character as it is, and reordering does not move it.
            assert!(decomposition.is_empty(), "U+{code:04X}");
            assert_eq!(*class, "0", "U+{code:04X}");
            seen += 1;
        }
        // No canonical decomposition of two code points ends in one of
        // them, so composition never joins one to the character before.
        if !decomposition.is_empty() && !decomposition.starts_with('<') {
            let parts: Vec<&str> = decomposition.split(' ').collect();
            if let [_, second] = parts.as_slice() {
                let second = u32::from_str_radix(second, 16)?;
                assert!(!(0x20..=0x7e).contains(&second), "U+{code:04X}");
            }
        }
    }
    assert_eq!(seen, 95);
    Ok(())
}
