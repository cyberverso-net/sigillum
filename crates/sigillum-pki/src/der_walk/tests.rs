use proptest::prelude::*;

use super::{check, check_object_identifier, leading_value_len};
use crate::{EncodingKind, Error, ErrorKind, Limits, Location};

const TAG_TRUNCATED: &str = "the DER identifier octets run past their parent or the input";
const TAG_NOT_MINIMAL: &str = "a DER tag number does not use the fewest octets";
const TAG_TOO_LONG: &str = "a DER tag number has more than four subsequent octets";
const LENGTH_TRUNCATED: &str = "the DER length octets run past their parent or the input";
const INDEFINITE: &str = "a DER length has the indefinite form";
const LENGTH_TOO_LONG: &str = "a DER length has more than four subsequent octets";
const PAST_PARENT: &str = "a DER length runs past its parent";
const PAST_INPUT: &str = "a DER length runs past the input";
const TRAILING: &str = "bytes follow the outermost DER value";
const TOO_DEEP: &str = "DER values are nested deeper than the depth limit";
const OID_CONSTRUCTED: &str = "an object identifier has the constructed form";
const OID_EMPTY: &str = "an object identifier has no contents octets";
const OID_NOT_MINIMAL: &str = "an object identifier subidentifier does not use the fewest octets";
const OID_UNTERMINATED: &str = "the last object identifier subidentifier is not terminated";
const OID_TOO_LARGE: &str = "an object identifier subidentifier is 2^32 or more";

fn limits() -> Limits {
    Limits::new()
}

fn depth(levels: u32) -> Limits {
    let limits = Limits::new().with_depth(EncodingKind::Der, levels);
    assert!(limits.is_ok(), "the depth {levels} is above the maximum");
    limits.unwrap_or_default()
}

fn error(kind: ErrorKind, message: &'static str, offset: u64) -> Error {
    Error::new(kind, message).at(Location::Offset(offset))
}

fn malformed(message: &'static str, offset: u64) -> Error {
    error(ErrorKind::Malformed, message, offset)
}

/// Encodes a definite length in the fewest octets (X.690, clause 10.1).
fn length(len: usize) -> Vec<u8> {
    if len < 0x80 {
        return vec![u8::try_from(len).unwrap_or_default()];
    }
    let octets: Vec<u8> = len
        .to_be_bytes()
        .into_iter()
        .skip_while(|&octet| octet == 0)
        .collect();
    let mut encoded = vec![0x80 | u8::try_from(octets.len()).unwrap_or_default()];
    encoded.extend(octets);
    encoded
}

fn tlv(identifier: u8, contents: &[u8]) -> Vec<u8> {
    let mut encoded = vec![identifier];
    encoded.extend(length(contents.len()));
    encoded.extend_from_slice(contents);
    encoded
}

/// `levels` SEQUENCEs nested inside each other around a NULL, with the
/// offset of each SEQUENCE from the start, outermost first.
fn nested(levels: usize) -> (Vec<u8>, Vec<u64>) {
    let mut encoded = vec![0x05, 0x00];
    let mut headers = Vec::new();
    for _ in 0..levels {
        let wrapped = tlv(0x30, &encoded);
        headers.push(wrapped.len() - encoded.len());
        encoded = wrapped;
    }
    let mut offsets = Vec::new();
    let mut offset = 0;
    for header in headers.iter().rev() {
        offsets.push(offset);
        offset += u64::try_from(*header).unwrap_or_default();
    }
    (encoded, offsets)
}

#[test]
fn primitive_values_with_definite_lengths_are_accepted() {
    let accepted: [&[u8]; 9] = [
        &[0x05, 0x00],
        &[0x02, 0x01, 0x00],
        &[0x04, 0x81, 0x01, 0xaa],
        &[0x04, 0x82, 0x00, 0x01, 0xaa],
        &[0x04, 0x83, 0x00, 0x00, 0x01, 0xaa],
        // Four subsequent length octets, longer than the minimum: left to
        // the decoder.
        &[0x04, 0x84, 0x00, 0x00, 0x00, 0x01, 0xaa],
        &[0x80, 0x00],
        &[0xdf, 0x7f, 0x00],
        // A tag number in four subsequent octets.
        &[0x1f, 0x81, 0x81, 0x81, 0x01, 0x00],
    ];
    for der in accepted {
        assert_eq!(check(der, &limits()), Ok(()), "{der:02x?}");
        assert_eq!(
            leading_value_len(der, &limits()),
            Ok(der.len()),
            "{der:02x?}"
        );
    }
}

#[test]
fn a_length_of_256_octets_in_two_subsequent_octets_is_accepted() {
    let der = tlv(0x04, &[0xaa; 256]);
    assert_eq!(der.get(..4), Some(&[0x04, 0x82, 0x01, 0x00][..]));
    assert_eq!(check(&der, &limits()), Ok(()));
}

#[test]
fn constructed_values_are_walked() {
    let accepted: [&[u8]; 6] = [
        &[0x30, 0x00],
        &[0x30, 0x03, 0x02, 0x01, 0x00],
        &[0x31, 0x06, 0x05, 0x00, 0x30, 0x02, 0x05, 0x00],
        &[0xa0, 0x03, 0x02, 0x01, 0x05],
        &[0xbf, 0x1f, 0x02, 0x05, 0x00],
        &[0x30, 0x04, 0x30, 0x00, 0x30, 0x00],
    ];
    for der in accepted {
        assert_eq!(check(der, &limits()), Ok(()), "{der:02x?}");
    }
}

#[test]
fn an_empty_input_is_malformed() {
    assert_eq!(check(&[], &limits()), Err(malformed(TAG_TRUNCATED, 0)));
    assert_eq!(
        leading_value_len(&[], &limits()),
        Err(malformed(TAG_TRUNCATED, 0))
    );
}

#[test]
fn truncated_identifier_octets_are_malformed() {
    assert_eq!(check(&[0x1f], &limits()), Err(malformed(TAG_TRUNCATED, 0)));
    assert_eq!(
        check(&[0x1f, 0x81], &limits()),
        Err(malformed(TAG_TRUNCATED, 0))
    );
    assert_eq!(
        check(&[0x1f, 0x81, 0x81, 0x81, 0x81], &limits()),
        Err(malformed(TAG_TRUNCATED, 0))
    );
    // Inside a parent, the identifier octets end with the parent.
    assert_eq!(
        check(&[0x30, 0x02, 0x1f, 0x81, 0x01, 0x00], &limits()),
        Err(malformed(TAG_TRUNCATED, 2))
    );
}

#[test]
fn a_tag_number_beyond_four_subsequent_octets_is_refused() {
    assert_eq!(
        check(&[0x1f, 0x81, 0x81, 0x81, 0x81, 0x01, 0x00], &limits()),
        Err(error(ErrorKind::NotSupported, TAG_TOO_LONG, 0))
    );
    // X.690, clause 8.1.2.4.2 c): bits 7 to 1 of the first subsequent
    // octet are not all zero.
    assert_eq!(
        check(&[0x1f, 0x80, 0x81, 0x81, 0x81, 0x01, 0x00], &limits()),
        Err(malformed(TAG_NOT_MINIMAL, 0))
    );
    assert_eq!(
        check(
            &[0x30, 0x07, 0x1f, 0x81, 0x81, 0x81, 0x81, 0x01, 0x00],
            &limits()
        ),
        Err(error(ErrorKind::NotSupported, TAG_TOO_LONG, 2))
    );
}

#[test]
fn truncated_length_octets_are_malformed() {
    assert_eq!(
        check(&[0x04], &limits()),
        Err(malformed(LENGTH_TRUNCATED, 0))
    );
    assert_eq!(
        check(&[0x04, 0x82, 0x01], &limits()),
        Err(malformed(LENGTH_TRUNCATED, 0))
    );
    assert_eq!(
        check(&[0x30, 0x02, 0x04, 0x81, 0x01], &limits()),
        Err(malformed(LENGTH_TRUNCATED, 2))
    );
}

#[test]
fn the_indefinite_form_is_malformed() {
    assert_eq!(
        check(&[0x30, 0x80, 0x05, 0x00, 0x00, 0x00], &limits()),
        Err(malformed(INDEFINITE, 0))
    );
    assert_eq!(
        check(&[0x30, 0x04, 0x24, 0x80, 0x00, 0x00], &limits()),
        Err(malformed(INDEFINITE, 2))
    );
    // A primitive value with the indefinite form, which clause 8.1.3.2 a)
    // also forbids.
    assert_eq!(
        check(&[0x04, 0x80, 0x00, 0x00], &limits()),
        Err(malformed(INDEFINITE, 0))
    );
}

#[test]
fn a_length_beyond_four_subsequent_octets_is_malformed() {
    assert_eq!(
        check(&[0x04, 0x85, 0x00, 0x00, 0x00, 0x00, 0x01, 0xaa], &limits()),
        Err(malformed(LENGTH_TOO_LONG, 0))
    );
    // X.690, clause 8.1.3.5 c): the initial octet 0xff is not used.
    assert_eq!(
        check(&[0x04, 0xff], &limits()),
        Err(malformed(LENGTH_TOO_LONG, 0))
    );
}

#[test]
fn a_length_past_the_input_is_malformed() {
    assert_eq!(
        check(&[0x04, 0x02, 0x00], &limits()),
        Err(malformed(PAST_INPUT, 0))
    );
    assert_eq!(
        check(&[0x04, 0x84, 0xff, 0xff, 0xff, 0xff], &limits()),
        Err(malformed(PAST_INPUT, 0))
    );
    assert_eq!(
        leading_value_len(&[0x30, 0x05, 0x05, 0x00], &limits()),
        Err(malformed(PAST_INPUT, 0))
    );
}

#[test]
fn a_length_past_its_parent_is_malformed() {
    assert_eq!(
        check(&[0x30, 0x03, 0x04, 0x02, 0x00, 0x00], &limits()),
        Err(malformed(PAST_PARENT, 2))
    );
    // The parent ends at the end of the input.
    assert_eq!(
        check(&[0x30, 0x03, 0x04, 0x02, 0x00], &limits()),
        Err(malformed(PAST_PARENT, 2))
    );
    // Two levels down.
    assert_eq!(
        check(
            &[0x30, 0x06, 0x31, 0x04, 0x04, 0x03, 0x00, 0x00, 0x00],
            &limits()
        ),
        Err(malformed(PAST_PARENT, 4))
    );
}

#[test]
fn bytes_after_the_outermost_value_are_malformed() {
    assert_eq!(
        check(&[0x05, 0x00, 0x00], &limits()),
        Err(malformed(TRAILING, 2))
    );
    assert_eq!(
        check(&[0x30, 0x00, 0x30, 0x00], &limits()),
        Err(malformed(TRAILING, 2))
    );
}

#[test]
fn the_leading_value_is_measured_without_reading_what_follows() {
    assert_eq!(leading_value_len(&[0x05, 0x00, 0x00], &limits()), Ok(2));
    assert_eq!(
        leading_value_len(&[0x30, 0x02, 0x05, 0x00, 0xff, 0xff], &limits()),
        Ok(4)
    );
    // What follows would be refused on its own.
    assert_eq!(
        leading_value_len(&[0x30, 0x00, 0x30, 0x80, 0x1f], &limits()),
        Ok(2)
    );
    // Zero padding, as after a CMS signature in a PDF (threat D10).
    let mut padded = tlv(0x30, &[0x02, 0x01, 0x07]);
    padded.extend([0x00; 64]);
    assert_eq!(leading_value_len(&padded, &limits()), Ok(5));
}

#[test]
fn the_leading_value_is_walked_in_full() {
    assert_eq!(
        leading_value_len(&[0x30, 0x03, 0x04, 0x02, 0x00, 0x00], &limits()),
        Err(malformed(PAST_PARENT, 2))
    );
    assert_eq!(
        leading_value_len(&[0x30, 0x80, 0x00, 0x00], &limits()),
        Err(malformed(INDEFINITE, 0))
    );
    assert_eq!(
        leading_value_len(&[0x30, 0x02, 0x06, 0x00, 0x00], &limits()),
        Err(malformed(OID_EMPTY, 2))
    );
}

#[test]
fn the_default_depth_accepts_32_nested_constructed_values() {
    let (accepted, _) = nested(32);
    assert_eq!(check(&accepted, &limits()), Ok(()));
    let (refused, offsets) = nested(33);
    assert_eq!(
        check(&refused, &limits()),
        Err(error(
            ErrorKind::LimitExceeded,
            TOO_DEEP,
            offsets.get(32).copied().unwrap_or_default()
        ))
    );
    assert_eq!(
        leading_value_len(&refused, &limits()).map_err(|e| e.kind()),
        Err(ErrorKind::LimitExceeded)
    );
}

#[test]
fn the_maximum_depth_accepts_64_nested_constructed_values() {
    let maximum = depth(EncodingKind::Der.maximum_depth());
    assert_eq!(maximum.depth(EncodingKind::Der), 64);
    let (accepted, _) = nested(64);
    assert_eq!(check(&accepted, &maximum), Ok(()));
    let (refused, offsets) = nested(65);
    assert_eq!(
        check(&refused, &maximum),
        Err(error(
            ErrorKind::LimitExceeded,
            TOO_DEEP,
            offsets.get(64).copied().unwrap_or_default()
        ))
    );
}

#[test]
fn a_lower_depth_limit_refuses_more() {
    for levels in 0..8 {
        let limits = depth(levels);
        let (accepted, _) = nested(levels as usize);
        assert_eq!(check(&accepted, &limits), Ok(()), "{levels}");
        let (refused, offsets) = nested(levels as usize + 1);
        assert_eq!(
            check(&refused, &limits),
            Err(error(
                ErrorKind::LimitExceeded,
                TOO_DEEP,
                offsets.get(levels as usize).copied().unwrap_or_default()
            )),
            "{levels}"
        );
    }
}

#[test]
fn primitive_values_do_not_count_towards_the_depth() {
    assert_eq!(check(&[0x05, 0x00], &depth(0)), Ok(()));
    assert_eq!(
        check(&[0x30, 0x00], &depth(0)),
        Err(error(ErrorKind::LimitExceeded, TOO_DEEP, 0))
    );
    assert_eq!(
        check(&[0x30, 0x04, 0x05, 0x00, 0x04, 0x00], &depth(1)),
        Ok(())
    );
    // Siblings do not add to the depth.
    let siblings = tlv(0x30, &[0x30, 0x00, 0x30, 0x00, 0x30, 0x00]);
    assert_eq!(check(&siblings, &depth(2)), Ok(()));
}

#[test]
fn the_depth_counts_from_the_parent_of_each_value() {
    // After a nested SEQUENCE closes, its sibling is at the depth of the
    // nested SEQUENCE, not deeper.
    let inner = tlv(0x30, &tlv(0x30, &[]));
    let mut contents = inner.clone();
    contents.extend(&inner);
    let der = tlv(0x30, &contents);
    assert_eq!(check(&der, &depth(3)), Ok(()));
    assert_eq!(
        check(&der, &depth(2)),
        Err(error(ErrorKind::LimitExceeded, TOO_DEEP, 4))
    );
}

#[test]
fn well_formed_object_identifiers_are_accepted() {
    let accepted: [&[u8]; 13] = [
        // 1.2, one subidentifier: two components (X.680, clause 32.11).
        &[0x06, 0x01, 0x2a],
        // 1.2.840.113549
        &[0x06, 0x06, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d],
        // 1.2.128, 1.2.16384 and 1.2.2097152
        &[0x06, 0x03, 0x2a, 0x81, 0x00],
        &[0x06, 0x04, 0x2a, 0x81, 0x80, 0x00],
        &[0x06, 0x05, 0x2a, 0x81, 0x80, 0x80, 0x00],
        // 1.2.268435455, the largest arc in four octets.
        &[0x06, 0x05, 0x2a, 0xff, 0xff, 0xff, 0x7f],
        // 1.2.268435456, 2^28, the smallest arc in five octets.
        &[0x06, 0x06, 0x2a, 0x81, 0x80, 0x80, 0x80, 0x00],
        // 1.2.1111111111 and 1.2.4294967295, 2^32 - 1, the largest arc
        // that the walk accepts (ADR-0024, note of 2026-12-07).
        &[0x06, 0x06, 0x2a, 0x84, 0x91, 0xe8, 0xeb, 0x47],
        &[0x06, 0x06, 0x2a, 0x8f, 0xff, 0xff, 0xff, 0x7f],
        // Two subidentifiers of five octets.
        &[
            0x06, 0x0b, 0x2a, 0x8f, 0xff, 0xff, 0xff, 0x7f, 0x81, 0x80, 0x80, 0x80, 0x00,
        ],
        // A subidentifier of five octets, then one of two octets whose
        // first octet is above 0x8f: the bound on the first octet applies
        // to five octets only.
        &[0x06, 0x08, 0x2a, 0x8f, 0xff, 0xff, 0xff, 0x7f, 0xff, 0x7f],
        // 2.268435376, whose first subidentifier, 80 + 268435376, is 2^28.
        &[0x06, 0x06, 0x81, 0x80, 0x80, 0x80, 0x00, 0x03],
        // 2.999.3 (X.690, clause 8.19.5, example).
        &[0x06, 0x03, 0x88, 0x37, 0x03],
    ];
    for der in accepted {
        assert_eq!(check(der, &limits()), Ok(()), "{der:02x?}");
        let contents = der.get(2..).unwrap_or_default();
        assert_eq!(check_object_identifier(contents), Ok(()), "{der:02x?}");
    }
}

/// The contents octets that rule 4.4 of ADR-0024 refuses, with the kind
/// and message expected.
fn refused_contents() -> Vec<(Vec<u8>, ErrorKind, &'static str)> {
    use ErrorKind::{Malformed, NotSupported};
    vec![
        (vec![], Malformed, OID_EMPTY),
        // X.690, clause 8.19.2: no leading octet 0x80, in the first
        // subidentifier or a later one, whatever the number of octets.
        (vec![0x80, 0x01], Malformed, OID_NOT_MINIMAL),
        (vec![0x2a, 0x80], Malformed, OID_NOT_MINIMAL),
        (vec![0x2a, 0x80, 0x01], Malformed, OID_NOT_MINIMAL),
        (
            vec![0x2a, 0x03, 0x80, 0x80, 0x01],
            Malformed,
            OID_NOT_MINIMAL,
        ),
        (
            vec![0x2a, 0x80, 0x80, 0x80, 0x01],
            Malformed,
            OID_NOT_MINIMAL,
        ),
        (
            vec![0x2a, 0x80, 0x80, 0x80, 0x80, 0x01],
            Malformed,
            OID_NOT_MINIMAL,
        ),
        (
            vec![0x2a, 0x80, 0x80, 0x80, 0x80, 0x80, 0x01],
            Malformed,
            OID_NOT_MINIMAL,
        ),
        (
            vec![0x2a, 0x80, 0x8f, 0xff, 0xff, 0xff, 0x7f],
            Malformed,
            OID_NOT_MINIMAL,
        ),
        // Bit 8 of the last octet is zero.
        (vec![0x2a, 0x81], Malformed, OID_UNTERMINATED),
        (vec![0x81], Malformed, OID_UNTERMINATED),
        (vec![0x2a, 0x03, 0xff, 0xff], Malformed, OID_UNTERMINATED),
        // A subidentifier of five octets whose first octet is above 0x8f:
        // 2^32 or more.
        (
            vec![0x2a, 0x90, 0x80, 0x80, 0x80, 0x00],
            NotSupported,
            OID_TOO_LARGE,
        ),
        (
            vec![0x2a, 0x90, 0x80, 0x80, 0x80, 0x05],
            NotSupported,
            OID_TOO_LARGE,
        ),
        (
            vec![0x2a, 0xff, 0xff, 0xff, 0xff, 0x7f],
            NotSupported,
            OID_TOO_LARGE,
        ),
        (
            vec![0x90, 0x80, 0x80, 0x80, 0x00, 0x03],
            NotSupported,
            OID_TOO_LARGE,
        ),
        // A subidentifier of more than five octets: 2^35 or more.
        (
            vec![0x2a, 0x81, 0x80, 0x80, 0x80, 0x80, 0x00],
            NotSupported,
            OID_TOO_LARGE,
        ),
        (
            vec![0x2a, 0x81, 0x80, 0x80, 0x80, 0x80, 0x80, 0x00],
            NotSupported,
            OID_TOO_LARGE,
        ),
        // A subidentifier of 2^32 or more after one that is accepted, and
        // one of six octets whose first octet is at most 0x8f: the octets
        // past the fifth are counted, not toggled.
        (
            vec![
                0x2a, 0x8f, 0xff, 0xff, 0xff, 0x7f, 0x90, 0x80, 0x80, 0x80, 0x00,
            ],
            NotSupported,
            OID_TOO_LARGE,
        ),
        (
            vec![0x2a, 0x8f, 0xff, 0xff, 0xff, 0xff, 0x7f],
            NotSupported,
            OID_TOO_LARGE,
        ),
        (
            vec![
                0x2a, 0x81, 0x80, 0x80, 0x80, 0x80, 0x00, 0x81, 0x80, 0x80, 0x80, 0x80, 0x00,
            ],
            NotSupported,
            OID_TOO_LARGE,
        ),
        // A malformed encoding is malformed, whatever the size of its arcs.
        (
            vec![0x2a, 0x90, 0x80, 0x80, 0x80, 0x00, 0x80, 0x01],
            Malformed,
            OID_NOT_MINIMAL,
        ),
        (
            vec![0x2a, 0x90, 0x80, 0x80, 0x80, 0x00, 0x81],
            Malformed,
            OID_UNTERMINATED,
        ),
        (
            vec![0x2a, 0x90, 0x80, 0x80, 0x80],
            Malformed,
            OID_UNTERMINATED,
        ),
        (
            vec![0x2a, 0x81, 0x81, 0x81, 0x81, 0x81, 0x81],
            Malformed,
            OID_UNTERMINATED,
        ),
    ]
}

#[test]
fn object_identifier_contents_are_checked_under_tag_6() {
    for (contents, kind, message) in refused_contents() {
        let der = tlv(0x06, &contents);
        assert_eq!(
            check(&der, &limits()),
            Err(error(kind, message, 0)),
            "{der:02x?}"
        );
        assert_eq!(
            leading_value_len(&der, &limits()),
            Err(error(kind, message, 0)),
            "{der:02x?}"
        );
    }
}

#[test]
fn nested_object_identifiers_are_located_at_their_identifier_octet() {
    for (contents, kind, message) in refused_contents() {
        let mut algorithm = tlv(0x06, &[0x2a, 0x03]);
        algorithm.extend(tlv(0x06, &contents));
        let der = tlv(0x30, &tlv(0x30, &algorithm));
        assert_eq!(
            check(&der, &limits()),
            Err(error(kind, message, 8)),
            "{der:02x?}"
        );
    }
}

#[test]
fn the_helper_applies_the_same_check_without_a_location() {
    for (contents, kind, message) in refused_contents() {
        assert_eq!(
            check_object_identifier(&contents),
            Err(Error::new(kind, message)),
            "{contents:02x?}"
        );
    }
}

#[test]
fn an_object_identifier_in_the_constructed_form_is_malformed() {
    // X.690, clause 8.19.1: the encoding is primitive.
    assert_eq!(
        check(&[0x26, 0x03, 0x04, 0x01, 0x2a], &limits()),
        Err(malformed(OID_CONSTRUCTED, 0))
    );
    assert_eq!(
        check(&[0x30, 0x02, 0x26, 0x00], &limits()),
        Err(malformed(OID_CONSTRUCTED, 2))
    );
}

#[test]
fn universal_tag_6_is_recognised_in_the_high_tag_number_form() {
    assert_eq!(
        check(&[0x1f, 0x06, 0x01, 0x81], &limits()),
        Err(malformed(OID_UNTERMINATED, 0))
    );
    assert_eq!(
        check(&[0x1f, 0x80, 0x06, 0x01, 0x81], &limits()),
        Err(malformed(OID_UNTERMINATED, 0))
    );
    assert_eq!(
        check(&[0x3f, 0x06, 0x00], &limits()),
        Err(malformed(OID_CONSTRUCTED, 0))
    );
}

#[test]
fn other_classes_with_tag_number_6_are_left_to_the_decoder() {
    // [APPLICATION 6], [6] and [PRIVATE 6]: an implicit tag, which the
    // decoder checks with check_object_identifier where the schema says.
    let accepted: [&[u8]; 4] = [
        &[0x46, 0x01, 0x81],
        &[0x86, 0x01, 0x81],
        &[0xc6, 0x00],
        &[0xa6, 0x00],
    ];
    for der in accepted {
        assert_eq!(check(der, &limits()), Ok(()), "{der:02x?}");
    }
    // Universal tags next to 6.
    assert_eq!(check(&[0x05, 0x01, 0x81], &limits()), Ok(()));
    assert_eq!(check(&[0x07, 0x01, 0x81], &limits()), Ok(()));
    assert_eq!(check(&[0x16, 0x01, 0x81], &limits()), Ok(()));
    // Universal tag numbers in the high form whose last octet is 6: 134
    // (0x81 0x06) and 2^21 + 6 (0x81 0x80 0x06).
    assert_eq!(check(&[0x1f, 0x81, 0x06, 0x01, 0x81], &limits()), Ok(()));
    assert_eq!(
        check(&[0x1f, 0x81, 0x80, 0x06, 0x01, 0x81], &limits()),
        Ok(())
    );
}

#[test]
fn the_first_error_in_the_walk_is_reported() {
    // The object identifier comes before the length that runs past its
    // parent.
    let der = [0x30, 0x06, 0x06, 0x00, 0x04, 0x03, 0x00, 0x00];
    assert_eq!(check(&der, &limits()), Err(malformed(OID_EMPTY, 2)));
    let der = [0x30, 0x05, 0x04, 0x04, 0x00, 0x00, 0x06, 0x00];
    assert_eq!(check(&der, &limits()), Err(malformed(PAST_PARENT, 2)));
}

#[test]
fn errors_carry_fixed_messages_only() {
    let secret = [0x04, 0x07, 0x53, 0x45, 0x43, 0x52, 0x45, 0x54];
    let text = check(&secret, &limits())
        .err()
        .map(|error| error.to_string())
        .unwrap_or_default();
    assert!(!text.contains("SECRET") && !text.contains("SECR"), "{text}");
    assert_eq!(
        text,
        "malformed input: a DER length runs past the input, at offset 0"
    );
}

#[test]
fn the_limit_is_on_subidentifiers_not_on_arcs() {
    // Under root 2 the first subidentifier is 80 + Y (X.690, clause
    // 8.19.4). From 2^32 to 2^32 + 79 it is 2^32 or more although Y, from
    // 2^32 - 80 to 2^32 - 1, is below 2^32: 2.4294967216 and 2.4294967295
    // are refused too.
    let refused: [&[u8]; 2] = [
        &[0x90, 0x80, 0x80, 0x80, 0x00],
        &[0x90, 0x80, 0x80, 0x80, 0x4f],
    ];
    for contents in refused {
        assert_eq!(
            check_object_identifier(contents),
            Err(Error::new(ErrorKind::NotSupported, OID_TOO_LARGE)),
            "{contents:02x?}"
        );
        assert_eq!(
            check(&tlv(0x06, contents), &limits()),
            Err(error(ErrorKind::NotSupported, OID_TOO_LARGE, 0)),
            "{contents:02x?}"
        );
    }
    // 2.4294967215, first subidentifier 2^32 - 1, passes the walk.
    assert_eq!(
        check_object_identifier(&[0x8f, 0xff, 0xff, 0xff, 0x7f]),
        Ok(())
    );
}

/// The contents octets of `subidentifiers`, each in base 128, most
/// significant group first, in the fewest octets (X.690, clause 8.19.2).
fn encode_subidentifiers(subidentifiers: &[u64]) -> Vec<u8> {
    let mut contents = Vec::new();
    for &value in subidentifiers {
        let mut septets = vec![u8::try_from(value & 0x7f).unwrap_or_default()];
        let mut rest = value >> 7;
        while rest > 0 {
            septets.push(0x80 | u8::try_from(rest & 0x7f).unwrap_or_default());
            rest >>= 7;
        }
        contents.extend(septets.into_iter().rev());
    }
    contents
}

proptest! {
    #[test]
    fn the_walk_never_panics(
        bytes in proptest::collection::vec(any::<u8>(), 0..256),
        levels in 0..=64u32,
    ) {
        let limits = depth(levels);
        let _ = check(&bytes, &limits);
        let _ = leading_value_len(&bytes, &limits);
        let _ = check_object_identifier(&bytes);
    }

    #[test]
    fn the_two_modes_agree(bytes in proptest::collection::vec(any::<u8>(), 0..64)) {
        let whole = check(&bytes, &limits());
        let leading = leading_value_len(&bytes, &limits());
        match (&whole, &leading) {
            (Ok(()), Ok(len)) => prop_assert_eq!(*len, bytes.len()),
            (Err(whole), Ok(len)) => {
                prop_assert!(*len < bytes.len());
                prop_assert_eq!(whole, &malformed(TRAILING, *len as u64));
                prop_assert_eq!(check(bytes.get(..*len).unwrap_or_default(), &limits()), Ok(()));
            }
            (Err(whole), Err(leading)) => prop_assert_eq!(whole, leading),
            (Ok(()), Err(_)) => prop_assert!(false, "the whole input passes, but not its leading value"),
        }
    }

    #[test]
    fn a_value_is_measured_whatever_follows(
        contents in proptest::collection::vec(any::<u8>(), 0..300),
        after in proptest::collection::vec(any::<u8>(), 0..16),
    ) {
        let value = tlv(0x04, &contents);
        let mut input = value.clone();
        input.extend(&after);
        prop_assert_eq!(leading_value_len(&input, &limits()), Ok(value.len()));
        prop_assert_eq!(check(&value, &limits()), Ok(()));
    }

    #[test]
    fn subidentifiers_below_2_pow_32_are_accepted(
        subidentifiers in proptest::collection::vec(0..=u64::from(u32::MAX), 1..12),
    ) {
        let contents = encode_subidentifiers(&subidentifiers);
        prop_assert_eq!(check_object_identifier(&contents), Ok(()));
        prop_assert_eq!(check(&tlv(0x06, &contents), &limits()), Ok(()));
    }

    #[test]
    fn a_subidentifier_of_2_pow_32_or_more_is_not_supported(
        before in proptest::collection::vec(0..=u64::from(u32::MAX), 0..4),
        large in prop_oneof![(1u64 << 32)..(1u64 << 36), (1u64 << 36)..=u64::MAX],
        after in proptest::collection::vec(0..=u64::from(u32::MAX), 0..4),
    ) {
        let mut subidentifiers = before;
        subidentifiers.push(large);
        subidentifiers.extend(after);
        let contents = encode_subidentifiers(&subidentifiers);
        prop_assert_eq!(
            check_object_identifier(&contents),
            Err(Error::new(ErrorKind::NotSupported, OID_TOO_LARGE))
        );
        prop_assert_eq!(
            check(&tlv(0x06, &contents), &limits()),
            Err(error(ErrorKind::NotSupported, OID_TOO_LARGE, 0))
        );
    }
}
