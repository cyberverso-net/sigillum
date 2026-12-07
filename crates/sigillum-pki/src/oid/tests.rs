use std::collections::HashSet;
use std::hash::{BuildHasher, RandomState};

use proptest::prelude::*;

use super::ObjectIdentifier;
use crate::der_walk::check_object_identifier;
use crate::{Error, ErrorKind};

/// id-sha256, 2.16.840.1.101.3.4.2.1 (RFC 5754, section 2.2).
const SHA256: [u8; 9] = [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01];

#[test]
fn an_identifier_keeps_its_contents_octets() {
    let oid = ObjectIdentifier::from_contents(&SHA256);
    assert_eq!(
        oid.as_ref().map(ObjectIdentifier::as_contents),
        Ok(&SHA256[..])
    );
}

#[test]
fn equality_compares_the_contents_octets() -> Result<(), Error> {
    let first = ObjectIdentifier::from_contents(&SHA256)?;
    let copy = SHA256.to_vec();
    let second = ObjectIdentifier::from_contents(copy.as_slice())?;
    assert_eq!(first, second);
    // id-sha384 differs in its last octet only.
    let mut sha384 = SHA256;
    sha384[8] = 0x02;
    let other = ObjectIdentifier::from_contents(&sha384)?;
    assert_ne!(first, other);
    // A prefix is another identifier.
    let prefix = ObjectIdentifier::from_contents(&SHA256[..8])?;
    assert_ne!(first, prefix);
    let set: HashSet<ObjectIdentifier> = [first.clone(), second, other].into_iter().collect();
    assert_eq!(set.len(), 2);
    assert!(set.contains(&first));
    Ok(())
}

#[test]
fn contents_that_the_check_refuses_are_refused() {
    let refused: [(&[u8], ErrorKind); 4] = [
        (&[], ErrorKind::Malformed),
        (&[0x2a, 0x80, 0x01], ErrorKind::Malformed),
        (&[0x2a, 0x81], ErrorKind::Malformed),
        (
            &[0x2a, 0x90, 0x80, 0x80, 0x80, 0x00],
            ErrorKind::NotSupported,
        ),
    ];
    for (contents, kind) in refused {
        let result = ObjectIdentifier::from_contents(contents);
        assert_eq!(result.as_ref().map_err(Error::kind), Err(kind));
        assert_eq!(result.err(), check_object_identifier(contents).err());
    }
}

const TOO_LONG: &str = "an object identifier has more than 39 contents octets";

/// `len` contents octets of a valid encoding: 1.2 and then arcs of 1.
fn valid(len: usize) -> Vec<u8> {
    let mut contents = vec![0x2a];
    contents.resize(len, 0x01);
    contents
}

#[test]
fn the_limit_is_39_contents_octets() {
    assert_eq!(ObjectIdentifier::MAXIMUM_CONTENTS, 39);
    let longest = valid(39);
    let oid = ObjectIdentifier::from_contents(&longest);
    assert_eq!(
        oid.as_ref().map(ObjectIdentifier::as_contents),
        Ok(&longest[..])
    );
    let longer = valid(40);
    assert_eq!(check_object_identifier(&longer), Ok(()));
    assert_eq!(
        ObjectIdentifier::from_contents(&longer),
        Err(Error::new(ErrorKind::NotSupported, TOO_LONG))
    );
}

#[test]
fn a_very_long_valid_encoding_is_refused() {
    let long = valid(10_001);
    assert_eq!(check_object_identifier(&long), Ok(()));
    assert_eq!(
        ObjectIdentifier::from_contents(&long),
        Err(Error::new(ErrorKind::NotSupported, TOO_LONG))
    );
    // The identifier holds its octets inline, so it never allocates.
    assert!(std::mem::size_of::<ObjectIdentifier>() <= 48);
}

#[test]
fn the_length_is_checked_before_the_contents() {
    // Too long and malformed: the length is refused first.
    let mut contents = valid(40);
    contents.push(0x81);
    assert_eq!(
        ObjectIdentifier::from_contents(&contents),
        Err(Error::new(ErrorKind::NotSupported, TOO_LONG))
    );
}

#[test]
fn a_trailing_zero_subidentifier_makes_another_identifier() -> Result<(), Error> {
    let short = ObjectIdentifier::from_contents(&[0x2a, 0x03])?;
    let long = ObjectIdentifier::from_contents(&[0x2a, 0x03, 0x00])?;
    assert_ne!(short, long);
    let set: HashSet<ObjectIdentifier> = [short.clone(), long, short.clone()].into_iter().collect();
    assert_eq!(set.len(), 2);
    assert_eq!(short.as_contents(), &[0x2a, 0x03]);
    Ok(())
}

proptest! {
    #[test]
    fn an_identifier_is_made_exactly_from_checked_contents(
        contents in proptest::collection::vec(any::<u8>(), 0..48),
    ) {
        let oid = ObjectIdentifier::from_contents(&contents);
        if contents.len() > ObjectIdentifier::MAXIMUM_CONTENTS {
            prop_assert_eq!(oid, Err(Error::new(ErrorKind::NotSupported, TOO_LONG)));
        } else {
            match check_object_identifier(&contents) {
                // const-oid reads the first subidentifier as one octet, with
                // a first arc of at most 2 and a second of at most 39.
                Ok(()) if contents.first().is_some_and(|&first| first < 0x78) => {
                    prop_assert_eq!(
                        oid.as_ref().map(ObjectIdentifier::as_contents),
                        Ok(&contents[..])
                    );
                }
                Ok(()) => prop_assert_eq!(oid, Err(not_supported(NOT_PARSED))),
                Err(error) => prop_assert_eq!(oid, Err(error)),
            }
        }
    }

    #[test]
    fn equal_identifiers_have_equal_contents(
        first in contents_strategy(),
        second in contents_strategy(),
    ) {
        let a = ObjectIdentifier::from_contents(&first);
        let b = ObjectIdentifier::from_contents(&second);
        prop_assert_eq!(a.is_ok() && b.is_ok(), true);
        prop_assert_eq!(a == b, first == second);
    }
}

#[test]
fn an_identifier_hashes_as_its_contents_octets() -> Result<(), Error> {
    let oid = ObjectIdentifier::from_contents(&SHA256)?;
    let hasher = RandomState::new();
    assert_eq!(hasher.hash_one(&oid), hasher.hash_one(&SHA256[..]));
    Ok(())
}

#[test]
fn an_identifier_is_debugged_as_its_contents_octets() -> Result<(), Error> {
    let oid = ObjectIdentifier::from_contents(&[0x2a, 0x03])?;
    assert_eq!(format!("{oid:?}"), "ObjectIdentifier { contents: [42, 3] }");
    Ok(())
}

// The dotted form, the round trip and the constructor for known
// identifiers (ADR-0024, rules 4.1 to 4.5).

const NOT_PARSED: &str = "const-oid does not parse an object identifier";

fn not_supported(message: &'static str) -> Error {
    Error::new(ErrorKind::NotSupported, message)
}

/// Contents octets that `const-oid` parses: a first octet below 0x78,
/// then subidentifiers of one octet.
fn contents_strategy() -> impl Strategy<Value = Vec<u8>> {
    (0..0x78u8, proptest::collection::vec(0..0x80u8, 0..38)).prop_map(|(first, rest)| {
        let mut contents = vec![first];
        contents.extend(rest);
        contents
    })
}

/// A reference encoder for the tests, written differently from the one
/// under test: each subidentifier in groups of seven bits from the least
/// significant end, then reversed (ITU-T X.690 (02/2021), clauses 8.19.2
/// to 8.19.5).
fn reference_contents(arcs: &[u64]) -> Vec<u8> {
    let mut subidentifiers = vec![arcs[0] * 40 + arcs[1]];
    subidentifiers.extend_from_slice(&arcs[2..]);
    let mut contents = Vec::new();
    for mut value in subidentifiers {
        let mut groups = vec![u8::try_from(value & 0x7f).unwrap_or_default()];
        value >>= 7;
        while value != 0 {
            groups.push(0x80 | u8::try_from(value & 0x7f).unwrap_or_default());
            value >>= 7;
        }
        groups.reverse();
        contents.extend(groups);
    }
    contents
}

/// The dotted text of `arcs`.
fn dotted(arcs: &[u64]) -> String {
    arcs.iter()
        .map(u64::to_string)
        .collect::<Vec<_>>()
        .join(".")
}

/// The known answers: dotted text and DER contents octets.
const KNOWN_ANSWERS: [(&str, &[u8]); 24] = [
    // sha256WithRSAEncryption (RFC 4055, section 5).
    (
        "1.2.840.113549.1.1.11",
        &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b],
    ),
    // id-sha256 (RFC 5754, section 2.2).
    ("2.16.840.1.101.3.4.2.1", &SHA256),
    // id-ce-certificatePolicies (RFC 5280, section 4.2.1.4).
    ("2.5.29.32", &[0x55, 0x1d, 0x20]),
    // The sigillum test arc (testdata/README.md).
    (
        "1.3.6.1.4.1.32473.1",
        &[0x2b, 0x06, 0x01, 0x04, 0x01, 0x81, 0xfd, 0x59, 0x01],
    ),
    // The edges of the first subidentifier (X.690, clause 8.19.4; ITU-T
    // X.660 (07/2011), clause 7.6).
    ("0.0", &[0x00]),
    ("0.39", &[0x27]),
    ("1.0", &[0x28]),
    ("1.39", &[0x4f]),
    ("2.0", &[0x50]),
    ("2.39", &[0x77]),
    ("1.2", &[0x2a]),
    // The edges of each number of octets, and the arcs of the
    // RustCrypto/formats#1520 family: 128, 16384 to 16511, and 2^21 to
    // 2^21 + 16383.
    ("1.2.127", &[0x2a, 0x7f]),
    ("1.2.128", &[0x2a, 0x81, 0x00]),
    ("1.2.16383", &[0x2a, 0xff, 0x7f]),
    ("1.2.16384", &[0x2a, 0x81, 0x80, 0x00]),
    ("1.2.16511", &[0x2a, 0x81, 0x80, 0x7f]),
    ("1.2.16512", &[0x2a, 0x81, 0x81, 0x00]),
    ("1.2.2097151", &[0x2a, 0xff, 0xff, 0x7f]),
    ("1.2.2097152", &[0x2a, 0x81, 0x80, 0x80, 0x00]),
    ("1.2.2113535", &[0x2a, 0x81, 0x80, 0xff, 0x7f]),
    // The largest arc in four octets, the smallest in five, and the
    // largest that is supported, 2^32 - 1 (ADR-0024, note of 2026-12-07).
    ("1.2.268435455", &[0x2a, 0xff, 0xff, 0xff, 0x7f]),
    ("1.2.268435456", &[0x2a, 0x81, 0x80, 0x80, 0x80, 0x00]),
    ("1.2.1111111111", &[0x2a, 0x84, 0x91, 0xe8, 0xeb, 0x47]),
    ("1.2.4294967295", &[0x2a, 0x8f, 0xff, 0xff, 0xff, 0x7f]),
];

#[test]
fn the_own_encoder_gives_the_known_answers() {
    for (text, contents) in KNOWN_ANSWERS {
        let encoded = super::encode(text.as_bytes());
        assert_eq!(
            encoded.as_ref().map(super::Encoded::as_contents),
            Ok(contents),
            "{text}"
        );
    }
    // The example of X.690, clause 8.19.5, which const-oid does not parse.
    let encoded = super::encode(b"2.999.3");
    assert_eq!(
        encoded.as_ref().map(super::Encoded::as_contents),
        Ok(&[0x88, 0x37, 0x03][..])
    );
}

#[test]
fn known_answers_pass_in_both_directions() -> Result<(), Error> {
    for (text, contents) in KNOWN_ANSWERS {
        let from_text = ObjectIdentifier::from_dotted(text)?;
        assert_eq!(from_text.as_contents(), contents, "{text}");
        let from_der = ObjectIdentifier::from_contents(contents)?;
        assert_eq!(from_der, from_text, "{text}");
        assert_eq!(ObjectIdentifier::known(text), Some(from_text), "{text}");
    }
    Ok(())
}

#[test]
fn every_arc_of_the_1520_family_passes_in_both_directions() -> Result<(), Error> {
    let family = std::iter::once(128)
        .chain(16_384..=16_511)
        .chain((1 << 21)..=(1 << 21) + 16_383);
    let mut count = 0;
    for arc in family {
        let arcs = [1, 2, arc];
        let text = dotted(&arcs);
        let contents = reference_contents(&arcs);
        let from_text = ObjectIdentifier::from_dotted(&text)?;
        assert_eq!(from_text.as_contents(), &contents[..], "{text}");
        assert_eq!(ObjectIdentifier::from_contents(&contents)?, from_text);
        count += 1;
    }
    assert_eq!(count, 1 + 128 + 16_384);
    Ok(())
}

#[test]
fn an_arc_of_2_to_the_32_or_more_is_not_supported() {
    const ARC_TOO_LARGE: &str = "an object identifier arc in dotted text is 2^32 or more";
    for text in [
        "1.2.4294967296",
        "1.2.4294967301",
        "1.2.10000000000",
        "1.2.99999999999999999999999999999999",
        "4294967296.1",
        "1.4294967296",
        "2.4294967296",
        "2.25.329800735698586629295641978511506172918",
    ] {
        assert_eq!(
            ObjectIdentifier::from_dotted(text),
            Err(not_supported(ARC_TOO_LARGE)),
            "{text}"
        );
        assert_eq!(ObjectIdentifier::known(text), None, "{text}");
    }
    // The same arcs in DER: a subidentifier of 2^32 or more.
    for contents in [
        &[0x2a, 0x90, 0x80, 0x80, 0x80, 0x00][..],
        &[0x2a, 0x90, 0x80, 0x80, 0x80, 0x05],
        &[0x2a, 0x81, 0x80, 0x80, 0x80, 0x80, 0x00],
    ] {
        assert_eq!(
            ObjectIdentifier::from_contents(contents),
            Err(not_supported(
                "an object identifier subidentifier is 2^32 or more"
            )),
            "{contents:02x?}"
        );
    }
}

#[test]
fn arcs_from_2_to_the_28_to_2_to_the_32_minus_1_are_supported() -> Result<(), Error> {
    for arc in [
        1u64 << 28,
        (1 << 28) + 1,
        1_111_111_111,
        (1 << 31) - 1,
        1 << 31,
        u64::from(u32::MAX) - 1,
        u64::from(u32::MAX),
    ] {
        for arcs in [vec![1, 2, arc], vec![1, 3, 6, 1, 4, 1, 32_473, 1, 3, arc]] {
            let text = dotted(&arcs);
            let contents = reference_contents(&arcs);
            let from_text = ObjectIdentifier::from_dotted(&text)?;
            assert_eq!(from_text.as_contents(), &contents[..], "{text}");
            assert_eq!(ObjectIdentifier::from_contents(&contents)?, from_text);
            assert_eq!(ObjectIdentifier::known(&text), Some(from_text), "{text}");
        }
    }
    Ok(())
}

#[test]
fn text_outside_the_canonical_syntax_is_not_supported() {
    const SYNTAX: &str = "dotted text is not digits separated by single dots";
    const LEADING_ZERO: &str = "an object identifier arc in dotted text has a leading zero";
    const TOO_FEW: &str = "dotted text has fewer than two arcs";
    const FIRST: &str = "the first arc of an object identifier is not 0, 1 or 2";
    const SECOND: &str = "the second arc of an object identifier under 0 or 1 is 40 or more";
    let refused: [(&str, &str); 30] = [
        ("", SYNTAX),
        (".", SYNTAX),
        ("1.", SYNTAX),
        (".1", SYNTAX),
        ("1..2", SYNTAX),
        ("1.2.", SYNTAX),
        ("1.2..3", SYNTAX),
        ("a.b", SYNTAX),
        ("1.2a", SYNTAX),
        ("1.2.3a", SYNTAX),
        (" 1.2", SYNTAX),
        ("1.2 ", SYNTAX),
        ("+1.2", SYNTAX),
        ("1.-2", SYNTAX),
        ("1.2\n", SYNTAX),
        ("1,2", SYNTAX),
        ("1.2/3", SYNTAX),
        ("1.2:3", SYNTAX),
        ("\u{ff11}.\u{ff12}", SYNTAX),
        ("urn:oid:1.2", SYNTAX),
        ("01.2", LEADING_ZERO),
        ("1.02", LEADING_ZERO),
        ("1.2.00", LEADING_ZERO),
        ("1.2.0123", LEADING_ZERO),
        ("1", TOO_FEW),
        ("2", TOO_FEW),
        ("3.1", FIRST),
        ("10.1", FIRST),
        ("0.40", SECOND),
        ("1.40", SECOND),
    ];
    for (text, message) in refused {
        assert_eq!(
            ObjectIdentifier::from_dotted(text),
            Err(not_supported(message)),
            "{text:?}"
        );
        assert_eq!(ObjectIdentifier::known(text), None, "{text:?}");
    }
    // Zero arcs are canonical.
    assert!(ObjectIdentifier::from_dotted("0.0.0").is_ok());
}

#[test]
fn identifiers_that_const_oid_does_not_parse_are_not_supported() {
    // Root 2 with a second arc of 40 or more is canonical (X.660,
    // clause 7.6), but const-oid reads the first subidentifier as one
    // octet with a second arc of at most 39.
    for text in [
        "2.40",
        "2.47",
        "2.48",
        "2.999.3",
        "2.268435375",
        "2.268435376",
        "2.4294967215",
    ] {
        assert!(super::encode(text.as_bytes()).is_ok(), "{text}");
        assert_eq!(
            ObjectIdentifier::from_dotted(text),
            Err(not_supported(NOT_PARSED)),
            "{text}"
        );
        assert_eq!(ObjectIdentifier::known(text), None, "{text}");
    }
    for contents in [
        &[0x78][..],
        &[0x7f],
        &[0x81, 0x00],
        &[0x88, 0x37, 0x03],
        &[0x8f, 0xff, 0xff, 0xff, 0x7f],
    ] {
        assert_eq!(check_object_identifier(contents), Ok(()));
        assert_eq!(
            ObjectIdentifier::from_contents(contents),
            Err(not_supported(NOT_PARSED)),
            "{contents:02x?}"
        );
    }
}

#[test]
fn under_root_2_the_walk_refuses_a_first_subidentifier_of_2_to_the_32_or_more() {
    // 2.4294967216 and 2.4294967295: the first subidentifier, 80 + Y, is
    // 2^32 and 2^32 + 79, although Y is below 2^32 (X.690, clause 8.19.4).
    let cases: [(&str, &[u8]); 2] = [
        ("2.4294967216", &[0x90, 0x80, 0x80, 0x80, 0x00]),
        ("2.4294967295", &[0x90, 0x80, 0x80, 0x80, 0x4f]),
    ];
    for (text, contents) in cases {
        let encoded = super::encode(text.as_bytes());
        assert_eq!(
            encoded.as_ref().map(super::Encoded::as_contents),
            Ok(contents),
            "{text}"
        );
        assert_eq!(
            ObjectIdentifier::from_dotted(text),
            Err(not_supported(
                "an object identifier subidentifier is 2^32 or more"
            )),
            "{text}"
        );
        assert_eq!(ObjectIdentifier::known(text), None, "{text}");
    }
}

#[test]
fn the_most_arcs_are_40() {
    const TOO_MANY: &str = "dotted text has more than 40 arcs";
    assert_eq!(ObjectIdentifier::MAXIMUM_ARCS, 40);
    let mut text = String::from("1.2");
    for _ in 2..40 {
        text.push_str(".1");
    }
    let oid = ObjectIdentifier::from_dotted(&text);
    assert_eq!(
        oid.as_ref().map(|oid| oid.as_contents().len()),
        Ok(ObjectIdentifier::MAXIMUM_CONTENTS)
    );
    text.push_str(".1");
    assert_eq!(
        ObjectIdentifier::from_dotted(&text),
        Err(not_supported(TOO_MANY))
    );
    assert_eq!(ObjectIdentifier::known(&text), None);
}

#[test]
fn the_dotted_text_is_refused_beyond_39_contents_octets() {
    const ENCODING_TOO_LONG: &str = "dotted text encodes to more than 39 contents octets";
    // 40 arcs, with one subidentifier of two octets: 40 octets.
    let mut text = String::from("1.2.128");
    for _ in 3..40 {
        text.push_str(".1");
    }
    assert_eq!(
        ObjectIdentifier::from_dotted(&text),
        Err(not_supported(ENCODING_TOO_LONG))
    );
    assert_eq!(ObjectIdentifier::known(&text), None);
}

#[test]
fn the_longest_dotted_text_is_156_characters() {
    const TEXT_TOO_LONG: &str = "dotted text has more than 156 characters";
    assert_eq!(ObjectIdentifier::MAXIMUM_DOTTED_LEN, 156);
    // 39 contents octets, each holding the most digits it can: 1.39 and
    // then 38 arcs of 127.
    let mut text = String::from("1.39");
    for _ in 0..38 {
        text.push_str(".127");
    }
    assert_eq!(text.len(), ObjectIdentifier::MAXIMUM_DOTTED_LEN);
    let oid = ObjectIdentifier::from_dotted(&text);
    assert_eq!(
        oid.as_ref().map(|oid| oid.as_contents().len()),
        Ok(ObjectIdentifier::MAXIMUM_CONTENTS)
    );
    // Any longer text is refused before it is read.
    for longer in [format!("{text}7"), format!("{text}x"), "1".repeat(10_000)] {
        assert_eq!(
            ObjectIdentifier::from_dotted(&longer),
            Err(not_supported(TEXT_TOO_LONG))
        );
        assert_eq!(ObjectIdentifier::known(&longer), None);
    }
}

#[test]
fn a_mismatch_in_either_round_trip_is_not_supported() {
    const ROUND_TRIP: &str = "an object identifier does not survive the round trip";
    // The dotted form that const-oid gives must equal the text exactly.
    assert_eq!(super::check_text(b"1.2.3", b"1.2.3"), Ok(()));
    for formatted in [&b"1.2.4"[..], b"1.2.3.0", b"1.2", b""] {
        assert_eq!(
            super::check_text(b"1.2.3", formatted),
            Err(not_supported(ROUND_TRIP))
        );
    }
    // The own encoder applied to that dotted form must give the contents
    // octets again.
    assert_eq!(super::check_contents(&[0x2a, 0x03], b"1.2.3"), Ok(()));
    for formatted in [&b"1.2.4"[..], b"1.2.3.0", b"1.02.3", b"x"] {
        assert_eq!(
            super::check_contents(&[0x2a, 0x03], formatted),
            Err(not_supported(ROUND_TRIP)),
            "{formatted:?}"
        );
    }
}

#[test]
fn a_known_identifier_equals_the_same_identifier_from_untrusted_input() -> Result<(), Error> {
    // Made at run time, so that a change to the encoder fails this test
    // rather than the build of the tests. The examples of `known` make
    // them at compile time.
    let not_known = Error::new(ErrorKind::InvalidInput, "not a known object identifier");
    let id_sha256 = ObjectIdentifier::known("2.16.840.1.101.3.4.2.1").ok_or(not_known.clone())?;
    let id_ce_certificate_policies = ObjectIdentifier::known("2.5.29.32").ok_or(not_known)?;
    assert_eq!(id_sha256.as_contents(), &SHA256);
    assert_eq!(ObjectIdentifier::from_contents(&SHA256)?, id_sha256);
    assert_eq!(
        ObjectIdentifier::from_dotted("2.16.840.1.101.3.4.2.1")?,
        id_sha256
    );
    assert_ne!(id_sha256, id_ce_certificate_policies);
    assert_eq!(
        ObjectIdentifier::from_contents(&[0x55, 0x1d, 0x20])?,
        id_ce_certificate_policies
    );
    Ok(())
}

#[test]
fn errors_of_the_dotted_form_carry_no_location() {
    for text in ["1.02", "2.40", "2.4294967216", "1.2.4294967296"] {
        let error = ObjectIdentifier::from_dotted(text).err();
        assert_eq!(error.as_ref().map(Error::location), Some(None), "{text}");
    }
}

/// Arcs that form an identifier in the canonical syntax: a first arc of 0
/// or 1 with a second below 40, or 2 with a second below 40, then arcs
/// below 2^32.
fn arcs_strategy() -> impl Strategy<Value = Vec<u64>> {
    (
        0..3u64,
        0..40u64,
        proptest::collection::vec(
            prop_oneof![
                0..128u64,
                0..(1u64 << 14),
                0..(1u64 << 28),
                (1u64 << 28)..(1u64 << 32),
                (u64::from(u32::MAX) - 2)..=u64::from(u32::MAX),
            ],
            0..12,
        ),
    )
        .prop_map(|(first, second, rest)| {
            let mut arcs = vec![first, second];
            arcs.extend(rest);
            arcs
        })
}

proptest! {
    #[test]
    fn canonical_identifiers_pass_in_both_directions(arcs in arcs_strategy()) {
        let text = dotted(&arcs);
        let contents = reference_contents(&arcs);
        let oid = ObjectIdentifier::from_dotted(&text);
        // Twelve trailing arcs of up to five octets can exceed the limit of
        // 39 contents octets, which is then refused on both paths. The text
        // stays within 156 characters, so the length of the encoding is
        // the check that refuses it.
        prop_assert!(text.len() <= ObjectIdentifier::MAXIMUM_DOTTED_LEN);
        if contents.len() > ObjectIdentifier::MAXIMUM_CONTENTS {
            prop_assert_eq!(
                oid,
                Err(not_supported("dotted text encodes to more than 39 contents octets"))
            );
            prop_assert_eq!(
                ObjectIdentifier::from_contents(&contents),
                Err(not_supported(TOO_LONG))
            );
            prop_assert_eq!(ObjectIdentifier::known(&text), None);
        } else {
            prop_assert_eq!(oid.as_ref().map(ObjectIdentifier::as_contents), Ok(&contents[..]));
            prop_assert_eq!(ObjectIdentifier::from_contents(&contents), oid.clone());
            prop_assert_eq!(ObjectIdentifier::known(&text), oid.ok());
        }
    }

    #[test]
    fn the_own_encoder_agrees_with_the_walk(
        first in 0..3u64,
        second in prop_oneof![0..(1u64 << 29), (1u64 << 31)..(1u64 << 33)],
        rest in proptest::collection::vec(
            prop_oneof![0..(1u64 << 29), (1u64 << 31)..(1u64 << 33)],
            0..6,
        ),
    ) {
        // Arcs of any size below 2^33, also outside the canonical syntax.
        let mut arcs = vec![first, second];
        arcs.extend(rest);
        let text = dotted(&arcs);
        let encoded = super::encode(text.as_bytes());
        let canonical = (first == 2 || second < 40) && arcs.iter().all(|&arc| arc < 1 << 32);
        prop_assert_eq!(encoded.is_ok(), canonical);
        if let Ok(encoded) = encoded {
            let contents = encoded.as_contents();
            prop_assert_eq!(contents, &reference_contents(&arcs)[..]);
            // The walk accepts the wrapped contents unless a subidentifier,
            // which under root 2 may be the first, is 2^32 or more.
            let mut wrapped = vec![0x06, u8::try_from(contents.len()).unwrap_or(u8::MAX)];
            wrapped.extend_from_slice(contents);
            let walked = crate::der_walk::check(&wrapped, &crate::Limits::new());
            let short = first * 40 + second < 1 << 32;
            prop_assert_eq!(walked.is_ok(), short);
            prop_assert_eq!(check_object_identifier(contents).is_ok(), short);
        }
    }

    #[test]
    fn every_arc_up_to_2_to_the_32_minus_1_passes_and_every_larger_one_is_not_supported(
        arc in prop_oneof![
            (1u64 << 28)..=u64::from(u32::MAX),
            (1u64 << 32)..(1u64 << 36),
            (1u64 << 36)..=u64::MAX,
        ],
        position in 0..3usize,
    ) {
        // The arc in third place, under 1.2, or after a test arc.
        let arcs = match position {
            0 => vec![1, 2, arc],
            1 => vec![1, 3, 6, 1, 4, 1, 32_473, 1, 4, arc],
            _ => vec![2, 5, arc, 1],
        };
        let text = dotted(&arcs);
        if arc <= u64::from(u32::MAX) {
            let contents = reference_contents(&arcs);
            let oid = ObjectIdentifier::from_dotted(&text);
            prop_assert_eq!(oid.as_ref().map(ObjectIdentifier::as_contents), Ok(&contents[..]));
            prop_assert_eq!(ObjectIdentifier::from_contents(&contents), oid.clone());
            prop_assert_eq!(ObjectIdentifier::known(&text), oid.ok());
        } else {
            prop_assert_eq!(
                ObjectIdentifier::from_dotted(&text),
                Err(not_supported("an object identifier arc in dotted text is 2^32 or more"))
            );
            prop_assert_eq!(ObjectIdentifier::known(&text), None);
            prop_assert_eq!(
                ObjectIdentifier::from_contents(&reference_contents(&arcs)),
                Err(not_supported("an object identifier subidentifier is 2^32 or more"))
            );
        }
    }

    #[test]
    fn any_text_is_refused_or_passes_in_both_directions(text in "[0-9.]{0,24}|\\PC{0,24}") {
        match ObjectIdentifier::from_dotted(&text) {
            Ok(oid) => {
                prop_assert_eq!(ObjectIdentifier::from_contents(oid.as_contents()), Ok(oid.clone()));
                prop_assert_eq!(ObjectIdentifier::known(&text), Some(oid));
            }
            Err(error) => {
                prop_assert_eq!(error.kind(), ErrorKind::NotSupported);
                prop_assert_eq!(ObjectIdentifier::known(&text), None);
            }
        }
    }

    #[test]
    fn any_contents_are_refused_or_pass_in_both_directions(
        contents in proptest::collection::vec(any::<u8>(), 0..40),
    ) {
        if let Ok(oid) = ObjectIdentifier::from_contents(&contents) {
            let text = const_oid::ObjectIdentifier::from_bytes(&contents)
                .map(|parsed| parsed.to_string())
                .unwrap_or_default();
            prop_assert_eq!(ObjectIdentifier::from_dotted(&text), Ok(oid));
        }
    }
}
