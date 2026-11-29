use proptest::prelude::*;

use super::{
    BAD_FORMAT, BAD_UTF8, EXTRA_FIELDS, FIELD_MISMATCH, INTEGER_TOO_LARGE, LIST_IN_LIST,
    LIST_TOO_LONG, MISSING_FIELDS, NOT_CANONICAL, NOT_STATE, NOT_VALUE, OTHER_FORMAT, OTHER_STEP,
    OTHER_VERSION, StateField, StateLayout, StateStep, StateValue, TOO_LARGE, TOO_MANY_FIELDS,
    TOO_NESTED, VALUES_MISMATCH, WALK_UNSUPPORTED,
};
use crate::{EncodingKind, Error, ErrorKind, InputKind, Limits};

type TestResult = Result<(), Box<dyn std::error::Error>>;

use StateField as F;
use StateValue as V;

/// A prepared state that keeps one digest, as ADR-0026, decision 6,
/// point 4, allows.
const PREPARED: StateLayout = StateLayout::new("test", 1, StateStep::Prepared, &[F::Bytes]);

/// The kinds of the fields of an assembly state of ADR-0026, decision 6,
/// point 4, in one possible layout: the digest of point 3, the signature
/// value, the pending requests with their identifiers and nonces, the
/// round counter, the running total of requests, the evidence of earlier
/// rounds with a number for its kind, and the sources that failed.
const PENDING: StateField = F::Sequence(&[F::Integer, F::Bytes]);
const EVIDENCE: StateField = F::Sequence(&[F::Integer, F::Bytes]);
const ASSEMBLY_FIELDS: &[StateField] = &[
    F::Bytes,
    F::Bytes,
    F::SequenceOf(&PENDING),
    F::Integer,
    F::Integer,
    F::SequenceOf(&EVIDENCE),
    F::SequenceOf(&F::Bytes),
];
const ASSEMBLY: StateLayout = StateLayout::new("test", 1, StateStep::Assembly, ASSEMBLY_FIELDS);

fn assembly_values() -> Vec<StateValue> {
    vec![
        V::Bytes(vec![0xd1; 32]),
        V::Bytes(vec![0x51; 64]),
        V::Sequence(vec![
            V::Sequence(vec![V::Integer(1), V::Bytes(vec![0x4e; 8])]),
            V::Sequence(vec![V::Integer(2), V::Bytes(vec![])]),
        ]),
        V::Integer(1),
        V::Integer(2),
        V::Sequence(vec![V::Sequence(vec![
            V::Integer(3),
            V::Bytes(vec![0x30, 0x00]),
        ])]),
        V::Sequence(vec![]),
    ]
}

fn refusal<T>(result: Result<T, Error>) -> Option<(ErrorKind, &'static str)> {
    result.err().map(|error| (error.kind(), error.message()))
}

/// A value with its length in the fewest octets, for the tests only.
fn tlv(tag: u8, contents: &[u8]) -> Vec<u8> {
    let mut value = vec![tag];
    let len = contents.len();
    if len < 0x80 {
        value.push(len as u8);
    } else if len < 0x100 {
        value.extend([0x81, len as u8]);
    } else if len < 0x1_0000 {
        value.extend([0x82, (len >> 8) as u8, len as u8]);
    } else {
        value.extend([0x83, (len >> 16) as u8, (len >> 8) as u8, len as u8]);
    }
    value.extend_from_slice(contents);
    value
}

/// A state written by hand: the format, the version and the step as
/// given, and the fields.
fn written(format: &[u8], version: &[u8], step: &[u8], fields: &[Vec<u8>]) -> Vec<u8> {
    let mut contents = tlv(0x0c, format);
    contents.extend(tlv(0x02, version));
    contents.extend(tlv(0x02, step));
    contents.extend(fields.concat());
    tlv(0x30, &contents)
}

#[test]
fn a_state_is_encoded_as_documented() -> TestResult {
    let state = PREPARED.encode(&[V::Bytes(vec![0xaa; 3])], &Limits::new())?;
    let expected = [
        0x30, 0x11, // SEQUENCE
        0x0c, 0x04, b't', b'e', b's', b't', // UTF8String, the format
        0x02, 0x01, 0x01, // INTEGER, the version
        0x02, 0x01, 0x00, // INTEGER, the step: prepared
        0x04, 0x03, 0xaa, 0xaa, 0xaa, // OCTET STRING
    ];
    assert_eq!(state, expected);
    let assembly = StateLayout::new("test", 1, StateStep::Assembly, &[]);
    assert_eq!(
        assembly.encode(&[], &Limits::new())?,
        written(b"test", &[1], &[1], &[])
    );
    Ok(())
}

#[test]
fn integers_take_the_fewest_octets() -> TestResult {
    const LAYOUT: StateLayout = StateLayout::new("test", 0, StateStep::Prepared, &[F::Integer]);
    let cases: [(u64, &[u8]); 7] = [
        (0, &[0]),
        (1, &[1]),
        (0x7f, &[0x7f]),
        (0x80, &[0, 0x80]),
        (0x100, &[1, 0]),
        (
            0x7fff_ffff_ffff_ffff,
            &[0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
        ),
        (
            u64::MAX,
            &[0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
        ),
    ];
    for (number, contents) in cases {
        let state = LAYOUT.encode(&[V::Integer(number)], &Limits::new())?;
        assert_eq!(
            state,
            written(b"test", &[0], &[0], &[tlv(0x02, contents)]),
            "{number}"
        );
        assert_eq!(LAYOUT.decode(&state, &Limits::new())?, [V::Integer(number)]);
    }
    let version = StateLayout::new("test", u32::MAX, StateStep::Prepared, &[]);
    let state = version.encode(&[], &Limits::new())?;
    assert_eq!(
        state,
        written(b"test", &[0, 0xff, 0xff, 0xff, 0xff], &[0], &[])
    );
    assert_eq!(version.decode(&state, &Limits::new())?, []);
    Ok(())
}

#[test]
fn lengths_take_the_fewest_octets() -> TestResult {
    for len in [0, 1, 0x7f, 0x80, 0xff, 0x100, 0xffff, 0x1_0000] {
        let contents = vec![0x5a; len];
        let state = PREPARED.encode(&[V::Bytes(contents.clone())], &Limits::new())?;
        assert_eq!(
            state,
            written(b"test", &[1], &[0], &[tlv(0x04, &contents)]),
            "{len}"
        );
        assert_eq!(
            PREPARED.decode(&state, &Limits::new())?,
            [V::Bytes(contents)]
        );
    }
    // The length of a nested SEQUENCE, and of the outer one, in the long
    // form, computed before the contents are written.
    const LIST: StateLayout =
        StateLayout::new("test", 1, StateStep::Prepared, &[F::SequenceOf(&F::Bytes)]);
    for len in [0x7c, 0x7d, 0xfd, 0xfe, 0x1_0000] {
        let values = [V::Sequence(vec![
            V::Bytes(vec![0x5a; len]),
            V::Bytes(vec![]),
        ])];
        let state = LIST.encode(&values, &Limits::new())?;
        let list = tlv(
            0x30,
            &[tlv(0x04, &vec![0x5a; len]), tlv(0x04, &[])].concat(),
        );
        assert_eq!(state, written(b"test", &[1], &[0], &[list]), "{len}");
        assert_eq!(LIST.decode(&state, &Limits::new())?, values);
    }
    Ok(())
}

#[test]
fn an_assembly_state_round_trips() -> TestResult {
    let values = assembly_values();
    let state = ASSEMBLY.encode(&values, &Limits::new())?;
    assert_eq!(ASSEMBLY.decode(&state, &Limits::new())?, values);
    Ok(())
}

#[test]
fn another_format_version_or_step_is_a_state_mismatch() -> TestResult {
    let limits = Limits::new();
    let state = PREPARED.encode(&[V::Bytes(vec![1])], &limits)?;
    let others = [
        (
            StateLayout::new("other", 1, StateStep::Prepared, &[F::Bytes]),
            OTHER_FORMAT,
        ),
        (
            StateLayout::new("tes", 1, StateStep::Prepared, &[F::Bytes]),
            OTHER_FORMAT,
        ),
        (
            StateLayout::new("test-", 1, StateStep::Prepared, &[F::Bytes]),
            OTHER_FORMAT,
        ),
        (
            StateLayout::new("test", 0, StateStep::Prepared, &[F::Bytes]),
            OTHER_VERSION,
        ),
        (
            StateLayout::new("test", 2, StateStep::Prepared, &[F::Bytes]),
            OTHER_VERSION,
        ),
        (
            StateLayout::new("test", 1, StateStep::Assembly, &[F::Bytes]),
            OTHER_STEP,
        ),
    ];
    for (layout, message) in others {
        assert_eq!(
            refusal(layout.decode(&state, &limits)),
            Some((ErrorKind::StateMismatch, message)),
            "{layout:?}"
        );
    }
    // The format is checked first, then the version, then the step.
    let all = StateLayout::new("other", 2, StateStep::Assembly, &[]);
    assert_eq!(
        refusal(all.decode(&state, &limits)),
        Some((ErrorKind::StateMismatch, OTHER_FORMAT))
    );
    let two = StateLayout::new("test", 2, StateStep::Assembly, &[]);
    assert_eq!(
        refusal(two.decode(&state, &limits)),
        Some((ErrorKind::StateMismatch, OTHER_VERSION))
    );
    Ok(())
}

#[test]
fn versions_and_steps_outside_their_range_are_a_state_mismatch() {
    let limits = Limits::new();
    let digest = tlv(0x04, &[1]);
    let cases = [
        // The version 2^32 + 1, which a u32 cannot hold, and 2^64 - 1.
        (
            written(
                b"test",
                &[1, 0, 0, 0, 1],
                &[0],
                std::slice::from_ref(&digest),
            ),
            OTHER_VERSION,
        ),
        (
            written(
                b"test",
                &[0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
                &[0],
                std::slice::from_ref(&digest),
            ),
            OTHER_VERSION,
        ),
        // Steps other than 0 and 1.
        (
            written(b"test", &[1], &[2], std::slice::from_ref(&digest)),
            OTHER_STEP,
        ),
        (
            written(
                b"test",
                &[1],
                &[0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
                std::slice::from_ref(&digest),
            ),
            OTHER_STEP,
        ),
        // A format that is not a valid identifier, compared octet by octet.
        (
            written(b"TEST", &[1], &[0], std::slice::from_ref(&digest)),
            OTHER_FORMAT,
        ),
        (written(b"", &[1], &[0], &[digest]), OTHER_FORMAT),
    ];
    for (state, message) in cases {
        assert_eq!(
            refusal(PREPARED.decode(&state, &limits)),
            Some((ErrorKind::StateMismatch, message)),
            "{state:02x?}"
        );
    }
}

#[test]
fn extra_missing_or_other_fields_are_a_state_mismatch() -> TestResult {
    let limits = Limits::new();
    let digest = tlv(0x04, &[1]);
    let cases = [
        (vec![digest.clone(), digest.clone()], EXTRA_FIELDS),
        (vec![digest.clone(), tlv(0x02, &[0])], EXTRA_FIELDS),
        (vec![digest.clone(), tlv(0x30, &[])], EXTRA_FIELDS),
        (vec![], MISSING_FIELDS),
        (vec![tlv(0x02, &[1])], FIELD_MISMATCH),
        (vec![tlv(0x30, &digest)], FIELD_MISMATCH),
    ];
    for (fields, message) in cases {
        let state = written(b"test", &[1], &[0], &fields);
        assert_eq!(
            refusal(PREPARED.decode(&state, &limits)),
            Some((ErrorKind::StateMismatch, message)),
            "{state:02x?}"
        );
    }
    // Inside sequences, the kinds and the number of the values must match.
    let mut values = assembly_values();
    let nested_cases = [
        // A pending request with an extra value, or without its nonce.
        (
            2,
            V::Sequence(vec![V::Sequence(vec![
                V::Integer(1),
                V::Bytes(vec![]),
                V::Integer(0),
            ])]),
        ),
        (2, V::Sequence(vec![V::Sequence(vec![V::Integer(1)])])),
        // A pending request with its values in the other order.
        (
            2,
            V::Sequence(vec![V::Sequence(vec![V::Bytes(vec![]), V::Integer(1)])]),
        ),
        // A list of byte strings holding an integer.
        (6, V::Sequence(vec![V::Bytes(vec![]), V::Integer(0)])),
        // A sequence in place of the round counter.
        (3, V::Sequence(vec![])),
    ];
    for (index, replacement) in nested_cases {
        let original = std::mem::replace(&mut values[index], replacement);
        let state = encode_unchecked(&ASSEMBLY, &values)?;
        assert_eq!(
            refusal(ASSEMBLY.decode(&state, &limits)),
            Some((ErrorKind::StateMismatch, FIELD_MISMATCH)),
            "{index}"
        );
        values[index] = original;
    }
    Ok(())
}

/// Encodes values that need not match the layout, by encoding them under
/// a layout made for them.
fn encode_unchecked(layout: &StateLayout, values: &[StateValue]) -> Result<Vec<u8>, Error> {
    let fields: &'static [StateField] = Box::leak(values.iter().map(layout_of).collect());
    StateLayout::new(layout.format(), layout.version(), layout.step(), fields)
        .encode(values, &Limits::new())
}

/// The layout of a value, with each sequence as a fixed sequence.
fn layout_of(value: &StateValue) -> StateField {
    match value {
        V::Integer(_) => F::Integer,
        V::Bytes(_) => F::Bytes,
        V::Sequence(values) => F::Sequence(Box::leak(values.iter().map(layout_of).collect())),
    }
}

#[test]
fn non_canonical_encodings_are_malformed() -> TestResult {
    let limits = Limits::new();
    let digest = tlv(0x04, &[1]);
    // Each case is accepted by the length walk and differs from the
    // encoding of what it decodes to.
    let cases = [
        // A version with a leading zero octet (ITU-T X.690 (02/2021),
        // clause 8.3.2), negative, or with no contents octets
        // (clause 8.3.1).
        written(b"test", &[0, 1], &[0], std::slice::from_ref(&digest)),
        written(b"test", &[0xff], &[0], std::slice::from_ref(&digest)),
        written(b"test", &[], &[0], std::slice::from_ref(&digest)),
        written(b"test", &[0, 0, 1], &[0], std::slice::from_ref(&digest)),
        // The same for the step and for an integer field.
        written(b"test", &[1], &[0, 0], std::slice::from_ref(&digest)),
        written(b"test", &[1], &[0x80], std::slice::from_ref(&digest)),
        written(b"test", &[1], &[0], &[tlv(0x02, &[0, 0, 5])]),
    ];
    for state in cases {
        let refused = PREPARED.decode(&state, &limits).err();
        assert_eq!(
            refused
                .as_ref()
                .map(|error| (error.kind(), error.message())),
            Some((ErrorKind::Malformed, NOT_CANONICAL)),
            "{state:02x?}"
        );
        assert_eq!(refused.and_then(|error| error.location().cloned()), None);
    }
    // An integer that does not fit in 64 bits, in the fewest octets.
    let largest = [&[0x7f][..], &[0xff; 8][..]].concat();
    for contents in [&[1, 0, 0, 0, 0, 0, 0, 0, 0][..], &largest[..]] {
        let state = written(b"test", &[1], &[0], &[tlv(0x02, contents)]);
        assert_eq!(
            refusal(PREPARED.decode(&state, &limits)),
            Some((ErrorKind::Malformed, INTEGER_TOO_LARGE))
        );
    }
    // A length in more octets than needed (clause 10.1), outside and
    // inside.
    let valid = PREPARED.encode(&[V::Bytes(vec![1])], &limits)?;
    let long_outer = [&[0x30, 0x81][..], &valid[1..]].concat();
    let long_inner = written(b"test", &[1], &[0], &[vec![0x04, 0x81, 0x01, 0x01]]);
    let zero_inner = written(b"test", &[1], &[0], &[vec![0x04, 0x82, 0x00, 0x01, 0x01]]);
    let mut wide = vec![0x04, 0x82, 0x00, 0x80];
    wide.extend([0x5a; 0x80]);
    let zero_wide = written(b"test", &[1], &[0], &[wide]);
    for state in [long_outer, long_inner, zero_inner, zero_wide] {
        assert_eq!(
            refusal(PREPARED.decode(&state, &limits)),
            Some((ErrorKind::Malformed, NOT_CANONICAL)),
            "{state:02x?}"
        );
    }
    // An OCTET STRING in the constructed form (clause 10.2).
    let constructed = written(b"test", &[1], &[0], &[tlv(0x24, &tlv(0x04, &[1]))]);
    assert_eq!(
        refusal(PREPARED.decode(&constructed, &limits)),
        Some((ErrorKind::Malformed, NOT_VALUE))
    );
    Ok(())
}

#[test]
fn a_format_identifier_that_is_not_utf8_is_malformed() {
    let limits = Limits::new();
    let digest = tlv(0x04, &[1]);
    for format in [&[0xff][..], &[0xff, 0xfe][..], &[b't', 0xc3][..]] {
        let state = written(format, &[1], &[0], std::slice::from_ref(&digest));
        assert_eq!(
            refusal(PREPARED.decode(&state, &limits)),
            Some((ErrorKind::Malformed, BAD_UTF8)),
            "{state:02x?}"
        );
    }
    // Valid UTF-8 of another format is another format.
    let state = written("tèst".as_bytes(), &[1], &[0], &[digest]);
    assert_eq!(
        refusal(PREPARED.decode(&state, &limits)),
        Some((ErrorKind::StateMismatch, OTHER_FORMAT))
    );
}

#[test]
fn many_small_fields_are_refused_before_they_are_copied() -> TestResult {
    // A state of 2^20 empty byte strings, 2 MiB, under a layout of one
    // field: refused as soon as the fields are counted, before any is
    // decoded.
    let limits = Limits::new();
    let mut fields = vec![tlv(0x04, &[1])];
    fields.extend(std::iter::repeat_n(vec![0x04, 0x00], 1 << 20));
    let state = written(b"test", &[1], &[0], &fields);
    assert_eq!(
        refusal(PREPARED.decode(&state, &limits)),
        Some((ErrorKind::StateMismatch, EXTRA_FIELDS))
    );
    // The same elements in one list: refused at the first element beyond
    // the request limit of the context.
    const LIST: StateLayout =
        StateLayout::new("test", 1, StateStep::Prepared, &[F::SequenceOf(&F::Bytes)]);
    let elements = [0x04, 0x00].repeat(1 << 20);
    let state = written(b"test", &[1], &[0], &[tlv(0x30, &elements)]);
    assert_eq!(
        refusal(LIST.decode(&state, &limits)),
        Some((ErrorKind::LimitExceeded, LIST_TOO_LONG))
    );
    // A list at the request limit is decoded, one more is refused, and the
    // encoder refuses it too.
    let requests = limits.requests() as usize;
    for (count, accepted) in [(requests, true), (requests + 1, false)] {
        let values = [V::Sequence(vec![V::Bytes(vec![]); count])];
        let state = written(
            b"test",
            &[1],
            &[0],
            &[tlv(0x30, &[0x04, 0x00].repeat(count))],
        );
        let decoded = LIST.decode(&state, &limits);
        let encoded = LIST.encode(&values, &limits);
        if accepted {
            assert_eq!(decoded?, values);
            assert_eq!(encoded?, state);
        } else {
            assert_eq!(
                refusal(decoded),
                Some((ErrorKind::LimitExceeded, LIST_TOO_LONG))
            );
            assert_eq!(
                refusal(encoded),
                Some((ErrorKind::LimitExceeded, LIST_TOO_LONG))
            );
        }
    }
    // A request limit of zero allows empty lists only.
    let none = Limits::new().with_requests(0)?;
    let empty = [V::Sequence(vec![])];
    assert_eq!(LIST.decode(&LIST.encode(&empty, &none)?, &none)?, empty);
    Ok(())
}

#[test]
fn nested_singleton_sequences_are_decoded() -> TestResult {
    // A list of fixed sequences, each nested seven levels deep around one
    // integer.
    let mut inner = F::Integer;
    for _ in 0..7 {
        inner = F::Sequence(Box::leak(Box::new([inner])));
    }
    let fields: &'static [StateField] =
        Box::leak(Box::new([F::SequenceOf(Box::leak(Box::new(inner)))]));
    let layout = StateLayout::new("test", 1, StateStep::Prepared, fields);
    let element = |number| {
        let mut value = V::Integer(number);
        for _ in 0..7 {
            value = V::Sequence(vec![value]);
        }
        value
    };
    let values = [V::Sequence(vec![element(1), element(2), element(3)])];
    let limits = Limits::new();
    let state = layout.encode(&values, &limits)?;
    assert_eq!(layout.decode(&state, &limits)?, values);
    // One level missing in one element.
    let mut short = element(4);
    if let V::Sequence(inner) = &mut short {
        *inner = vec![V::Integer(4)];
    }
    let altered = encode_unchecked(&layout, &[V::Sequence(vec![element(1), short])])?;
    assert_eq!(
        refusal(layout.decode(&altered, &limits)),
        Some((ErrorKind::StateMismatch, FIELD_MISMATCH))
    );
    Ok(())
}

#[test]
fn values_outside_the_vocabulary_of_a_state_are_malformed() {
    let limits = Limits::new();
    let cases = [
        // BOOLEAN, NULL, an object identifier, a UTF8String and a
        // context-specific value among the fields.
        written(b"test", &[1], &[0], &[tlv(0x01, &[0xff])]),
        written(b"test", &[1], &[0], &[tlv(0x05, &[])]),
        written(b"test", &[1], &[0], &[tlv(0x06, &[0x2a, 0x03])]),
        written(b"test", &[1], &[0], &[tlv(0x0c, b"test")]),
        written(b"test", &[1], &[0], &[tlv(0xa0, &[])]),
        // The same inside a sequence.
        written(b"test", &[1], &[0], &[tlv(0x30, &tlv(0x05, &[]))]),
        // A SET in place of a SEQUENCE.
        written(b"test", &[1], &[0], &[tlv(0x31, &[])]),
    ];
    for state in cases {
        assert_eq!(
            refusal(PREPARED.decode(&state, &limits)),
            Some((ErrorKind::Malformed, NOT_VALUE)),
            "{state:02x?}"
        );
    }
}

#[test]
fn a_state_without_its_identification_is_malformed() {
    let limits = Limits::new();
    let format = tlv(0x0c, b"test");
    let one = tlv(0x02, &[1]);
    let zero = tlv(0x02, &[0]);
    let cases = [
        // A SET or an OCTET STRING in place of the SEQUENCE.
        tlv(0x31, &[format.clone(), one.clone(), zero.clone()].concat()),
        tlv(0x04, &[]),
        // The format as an OCTET STRING or a PrintableString.
        tlv(
            0x30,
            &[tlv(0x04, b"test"), one.clone(), zero.clone()].concat(),
        ),
        tlv(
            0x30,
            &[tlv(0x13, b"test"), one.clone(), zero.clone()].concat(),
        ),
        // No version or no step, or either as another type.
        tlv(0x30, &[]),
        tlv(0x30, &format),
        tlv(0x30, &[format.clone(), one.clone()].concat()),
        tlv(
            0x30,
            &[format.clone(), tlv(0x04, &[1]), zero.clone()].concat(),
        ),
        tlv(
            0x30,
            &[format.clone(), one.clone(), tlv(0x30, &[])].concat(),
        ),
        tlv(0x30, &[format, one, tlv(0x05, &[])].concat()),
    ];
    for state in cases {
        assert_eq!(
            refusal(PREPARED.decode(&state, &limits)),
            Some((ErrorKind::Malformed, NOT_STATE)),
            "{state:02x?}"
        );
    }
}

#[test]
fn the_length_walk_runs_before_decoding() -> TestResult {
    let limits = Limits::new();
    let valid = PREPARED.encode(&[V::Bytes(vec![1])], &limits)?;
    let cases = [
        (
            vec![],
            "the DER identifier octets run past their parent or the input",
        ),
        (
            [&valid[..], &[0]].concat(),
            "bytes follow the outermost DER value",
        ),
        (
            valid[..valid.len() - 1].to_vec(),
            "a DER length runs past the input",
        ),
        (
            [&[0x30, 0x80][..], &valid[2..], &[0, 0]].concat(),
            "a DER length has the indefinite form",
        ),
    ];
    for (state, message) in cases {
        let refused = PREPARED.decode(&state, &limits).err();
        assert_eq!(
            refused.as_ref().map(|e| (e.kind(), e.message())),
            Some((ErrorKind::Malformed, message))
        );
        assert!(refused.is_some_and(|error| error.location().is_some()));
    }
    // What the walk refuses as not supported, an object identifier with an
    // arc of 2^28 or a tag number of more than four octets, is not a
    // state, which holds neither.
    let cases = [
        written(
            b"test",
            &[1],
            &[0],
            &[tlv(0x06, &[0x2a, 0x81, 0x80, 0x80, 0x80, 0x00])],
        ),
        written(
            b"test",
            &[1],
            &[0],
            &[vec![0x1f, 0x81, 0x81, 0x81, 0x81, 0x01, 0x00]],
        ),
    ];
    for state in cases {
        let refused = PREPARED.decode(&state, &limits).err();
        assert_eq!(
            refused.as_ref().map(|e| (e.kind(), e.message())),
            Some((ErrorKind::Malformed, WALK_UNSUPPORTED))
        );
        assert!(refused.is_some_and(|error| error.location().is_some()));
    }
    Ok(())
}

#[test]
fn malformed_is_reported_before_a_state_mismatch() -> TestResult {
    let limits = Limits::new();
    let other = StateLayout::new("other", 9, StateStep::Assembly, &[]);
    let state = written(b"test", &[0, 1], &[0], &[tlv(0x04, &[1])]);
    assert_eq!(
        refusal(other.decode(&state, &limits)),
        Some((ErrorKind::Malformed, NOT_CANONICAL))
    );
    let state = written(b"test", &[1], &[0], &[tlv(0x05, &[])]);
    assert_eq!(
        refusal(other.decode(&state, &limits)),
        Some((ErrorKind::Malformed, NOT_VALUE))
    );
    Ok(())
}

#[test]
fn the_size_limit_bounds_decoding_and_encoding() -> TestResult {
    let values = [V::Bytes(vec![0x5a; 100])];
    let state = PREPARED.encode(&values, &Limits::new())?;
    let len = state.len() as u64;
    let at = Limits::new().with_input_size(InputKind::State, len)?;
    let below = Limits::new().with_input_size(InputKind::State, len - 1)?;
    assert_eq!(PREPARED.decode(&state, &at)?, values);
    assert_eq!(PREPARED.encode(&values, &at)?, state);
    assert_eq!(
        refusal(PREPARED.decode(&state, &below)),
        Some((ErrorKind::LimitExceeded, TOO_LARGE))
    );
    assert_eq!(
        refusal(PREPARED.encode(&values, &below)),
        Some((ErrorKind::LimitExceeded, TOO_LARGE))
    );
    // The encoder refuses a state above the limit before it writes it:
    // here a byte string of 2 MiB under a limit of 1 KiB, and a state whose
    // contents fit the limit but whose outer header does not.
    let kib = Limits::new().with_input_size(InputKind::State, 1024)?;
    assert_eq!(
        refusal(PREPARED.encode(&[V::Bytes(vec![0; 2 << 20])], &kib)),
        Some((ErrorKind::LimitExceeded, TOO_LARGE))
    );
    let contents = len - 2;
    let header_only = Limits::new().with_input_size(InputKind::State, contents)?;
    assert_eq!(
        refusal(PREPARED.encode(&values, &header_only)),
        Some((ErrorKind::LimitExceeded, TOO_LARGE))
    );
    // The size limit comes after the check of the layout and before
    // anything else, even for bytes that are not a state.
    let zero = Limits::new().with_input_size(InputKind::State, 0)?;
    assert_eq!(
        refusal(PREPARED.decode(&[0xff], &zero)),
        Some((ErrorKind::LimitExceeded, TOO_LARGE))
    );
    Ok(())
}

#[test]
fn the_depth_limit_bounds_decoding_and_encoding() -> TestResult {
    let values = assembly_values();
    let state = ASSEMBLY.encode(&values, &Limits::new())?;
    // The outer SEQUENCE, the list of pending requests and each request:
    // three levels.
    let three = Limits::new().with_depth(EncodingKind::Der, 3)?;
    let two = Limits::new().with_depth(EncodingKind::Der, 2)?;
    assert_eq!(ASSEMBLY.decode(&state, &three)?, values);
    assert_eq!(ASSEMBLY.encode(&values, &three)?, state);
    assert_eq!(
        ASSEMBLY.decode(&state, &two).err().map(|e| e.kind()),
        Some(ErrorKind::LimitExceeded)
    );
    let refused = ASSEMBLY.encode(&values, &two).err();
    assert_eq!(
        refused.as_ref().map(Error::kind),
        Some(ErrorKind::LimitExceeded)
    );
    // The location would point into bytes the caller never received.
    assert!(refused.is_some_and(|error| error.location().is_none()));
    Ok(())
}

#[test]
fn values_that_do_not_match_the_layout_are_not_encoded() {
    let limits = Limits::new();
    let cases: [&[StateValue]; 5] = [
        &[],
        &[V::Bytes(vec![]), V::Bytes(vec![])],
        &[V::Integer(1)],
        &[V::Sequence(vec![])],
        &[V::Sequence(vec![V::Bytes(vec![])])],
    ];
    for values in cases {
        assert_eq!(
            refusal(PREPARED.encode(values, &limits)),
            Some((ErrorKind::InvalidInput, VALUES_MISMATCH)),
            "{values:?}"
        );
    }
    for index in 0..ASSEMBLY_FIELDS.len() {
        let mut values = assembly_values();
        values[index] = match &values[index] {
            V::Integer(_) => V::Bytes(vec![]),
            V::Bytes(_) => V::Integer(0),
            V::Sequence(_) => V::Sequence(vec![V::Integer(0)]),
        };
        assert_eq!(
            refusal(ASSEMBLY.encode(&values, &limits)),
            Some((ErrorKind::InvalidInput, VALUES_MISMATCH)),
            "{index}"
        );
    }
}

#[test]
fn a_format_identifier_has_1_to_32_lowercase_letters_digits_or_hyphens() -> TestResult {
    let limits = Limits::new();
    let longest = "abcdefghijklmnopqrstuvwxyz-01239";
    assert_eq!(longest.len(), StateLayout::MAXIMUM_FORMAT_LEN);
    for format in ["a", "0", "-", "cades", "jades-2", longest] {
        let layout = StateLayout::new(format, 1, StateStep::Prepared, &[]);
        let state = layout.encode(&[], &limits)?;
        assert_eq!(layout.decode(&state, &limits)?, [], "{format}");
    }
    let state = PREPARED.encode(&[V::Bytes(vec![])], &limits)?;
    let longer = "abcdefghijklmnopqrstuvwxyz-012399";
    for format in [
        "", "Cades", "ca des", "ca_des", "ca.des", "cadès", "/", ":", "`", "{", longer,
    ] {
        let layout = StateLayout::new(format, 1, StateStep::Prepared, &[F::Bytes]);
        assert_eq!(
            refusal(layout.encode(&[V::Bytes(vec![])], &limits)),
            Some((ErrorKind::InvalidInput, BAD_FORMAT)),
            "{format}"
        );
        assert_eq!(
            refusal(layout.decode(&state, &limits)),
            Some((ErrorKind::InvalidInput, BAD_FORMAT)),
            "{format}"
        );
    }
    Ok(())
}

/// Fields nested `levels` deep, the innermost an integer.
fn nested(levels: u32, list: bool) -> &'static [StateField] {
    let mut field = F::Integer;
    for _ in 0..levels {
        field = if list {
            F::SequenceOf(Box::leak(Box::new(field)))
        } else {
            F::Sequence(Box::leak(Box::new([field])))
        };
    }
    Box::leak(Box::new([field]))
}

/// A value for [`nested`].
fn nested_value(levels: u32) -> Vec<StateValue> {
    let mut value = V::Integer(7);
    for _ in 0..levels {
        value = V::Sequence(vec![value]);
    }
    vec![value]
}

/// Refers to itself: a list of lists of lists, without end.
static CYCLE: StateField = F::SequenceOf(&CYCLE);

#[test]
fn a_layout_nests_at_most_eight_levels() -> TestResult {
    let limits = Limits::new();
    let layout = StateLayout::new("test", 1, StateStep::Prepared, nested(8, false));
    let values = nested_value(8);
    let state = layout.encode(&values, &limits)?;
    assert_eq!(layout.decode(&state, &limits)?, values);
    let deeper = StateLayout::new("test", 1, StateStep::Prepared, nested(9, false));
    assert_eq!(
        refusal(deeper.encode(&nested_value(9), &limits)),
        Some((ErrorKind::InvalidInput, TOO_NESTED))
    );
    assert_eq!(
        refusal(deeper.decode(&state, &limits)),
        Some((ErrorKind::InvalidInput, TOO_NESTED))
    );
    // A layout with eight levels in one field and one in another.
    let mut fields = nested(8, false).to_vec();
    fields.push(F::SequenceOf(&F::Sequence(&[F::Bytes])));
    let wide = StateLayout::new(
        "test",
        1,
        StateStep::Prepared,
        Box::leak(fields.into_boxed_slice()),
    );
    let mut values = nested_value(8);
    values.push(V::Sequence(vec![V::Sequence(vec![V::Bytes(vec![1])])]));
    let state = wide.encode(&values, &limits)?;
    assert_eq!(wide.decode(&state, &limits)?, values);
    Ok(())
}

#[test]
fn a_layout_has_no_list_inside_a_list() -> TestResult {
    let limits = Limits::new();
    let one = StateLayout::new("test", 1, StateStep::Prepared, nested(1, true));
    let values = nested_value(1);
    assert_eq!(one.decode(&one.encode(&values, &limits)?, &limits)?, values);
    let two = StateLayout::new("test", 1, StateStep::Prepared, nested(2, true));
    assert_eq!(
        refusal(two.encode(&nested_value(2), &limits)),
        Some((ErrorKind::InvalidInput, LIST_IN_LIST))
    );
    assert_eq!(
        refusal(two.decode(&[], &limits)),
        Some((ErrorKind::InvalidInput, LIST_IN_LIST))
    );
    // A list inside a fixed sequence inside a list.
    const INNER: StateField = F::SequenceOf(&F::Integer);
    const OUTER: StateField = F::SequenceOf(&F::Sequence(&[F::Integer, INNER]));
    let layout = StateLayout::new("test", 1, StateStep::Prepared, &[OUTER]);
    assert_eq!(
        refusal(layout.decode(&[], &limits)),
        Some((ErrorKind::InvalidInput, LIST_IN_LIST))
    );
    // A layout that refers to itself is refused at once.
    let cycle = StateLayout::new("test", 1, StateStep::Prepared, std::slice::from_ref(&CYCLE));
    assert_eq!(
        refusal(cycle.encode(&[V::Sequence(vec![])], &limits)),
        Some((ErrorKind::InvalidInput, LIST_IN_LIST))
    );
    Ok(())
}

/// Sixteen integers, sixteen sequences of them, and so on: layouts whose
/// fields share their slices, so that each level has sixteen times the
/// fields of the one below.
static LEVEL_1: [StateField; 16] = [F::Integer; 16];
static LEVEL_2: [StateField; 16] = [F::Sequence(&LEVEL_1); 16];
static LEVEL_3: [StateField; 16] = [F::Sequence(&LEVEL_2); 16];
static LEVEL_4: [StateField; 16] = [F::Sequence(&LEVEL_3); 16];

static LEVEL_5: [StateField; 16] = [F::Sequence(&LEVEL_4); 16];
static LEVEL_6: [StateField; 16] = [F::Sequence(&LEVEL_5); 16];
static LEVEL_7: [StateField; 16] = [F::Sequence(&LEVEL_6); 16];
/// Eight levels, within the nesting limit: 16^8 fields in tree form,
/// which a check without a bound on the fields visited would take hours to
/// visit.
static LEVEL_8: [StateField; 16] = [F::Sequence(&LEVEL_7); 16];

#[test]
fn a_layout_has_at_most_1024_fields() -> TestResult {
    let limits = Limits::new();
    assert_eq!(StateLayout::MAXIMUM_FIELDS, 1024);
    // 16 + 16^2 = 272 fields are accepted, 16 + 16^2 + 16^3 are not.
    let small = StateLayout::new("test", 1, StateStep::Prepared, &LEVEL_2);
    let values: Vec<StateValue> = vec![V::Sequence(vec![V::Integer(0); 16]); 16];
    assert_eq!(
        small.decode(&small.encode(&values, &limits)?, &limits)?,
        values
    );
    for fields in [&LEVEL_3[..], &LEVEL_4[..], &LEVEL_8[..]] {
        let large = StateLayout::new("test", 1, StateStep::Prepared, fields);
        assert_eq!(
            refusal(large.decode(&[], &limits)),
            Some((ErrorKind::InvalidInput, TOO_MANY_FIELDS))
        );
    }
    let wide = StateLayout::new("test", 1, StateStep::Prepared, &LEVEL_8);
    assert_eq!(
        refusal(wide.decode(&[], &limits)),
        Some((ErrorKind::InvalidInput, TOO_MANY_FIELDS))
    );
    Ok(())
}

#[test]
fn the_layout_keeps_what_it_was_given() {
    assert_eq!(ASSEMBLY.format(), "test");
    assert_eq!(ASSEMBLY.version(), 1);
    assert_eq!(ASSEMBLY.step(), StateStep::Assembly);
    assert_eq!(ASSEMBLY.fields(), ASSEMBLY_FIELDS);
}

fn value_strategy() -> impl Strategy<Value = StateValue> {
    let leaf = prop_oneof![
        any::<u64>().prop_map(V::Integer),
        (0..4u64).prop_map(V::Integer),
        prop::collection::vec(any::<u8>(), 0..40).prop_map(V::Bytes),
    ];
    leaf.prop_recursive(4, 32, 5, |inner| {
        prop::collection::vec(inner, 0..5).prop_map(V::Sequence)
    })
}

fn assembly_strategy() -> impl Strategy<Value = Vec<StateValue>> {
    let bytes = || prop::collection::vec(any::<u8>(), 0..300).prop_map(V::Bytes);
    let pair = || {
        (any::<u64>(), prop::collection::vec(any::<u8>(), 0..20))
            .prop_map(|(number, bytes)| V::Sequence(vec![V::Integer(number), V::Bytes(bytes)]))
    };
    (
        bytes(),
        bytes(),
        prop::collection::vec(pair(), 0..4),
        any::<u64>(),
        any::<u64>(),
        prop::collection::vec(pair(), 0..4),
        prop::collection::vec(bytes(), 0..3),
    )
        .prop_map(
            |(digest, value, pending, rounds, requests, evidence, failed)| {
                vec![
                    digest,
                    value,
                    V::Sequence(pending),
                    V::Integer(rounds),
                    V::Integer(requests),
                    V::Sequence(evidence),
                    V::Sequence(failed),
                ]
            },
        )
}

proptest! {
    #[test]
    fn values_round_trip_under_their_layout(values in prop::collection::vec(value_strategy(), 0..5)) {
        let fields: &'static [StateField] = Box::leak(values.iter().map(layout_of).collect());
        let layout = StateLayout::new("test", 3, StateStep::Assembly, fields);
        let state = layout.encode(&values, &Limits::new());
        prop_assert!(state.is_ok(), "{:?}", state);
        let state = state.unwrap_or_default();
        prop_assert_eq!(layout.decode(&state, &Limits::new()), Ok(values));
    }

    #[test]
    fn assembly_states_round_trip(values in assembly_strategy()) {
        let state = ASSEMBLY.encode(&values, &Limits::new());
        prop_assert!(state.is_ok(), "{:?}", state);
        let state = state.unwrap_or_default();
        prop_assert_eq!(ASSEMBLY.decode(&state, &Limits::new()), Ok(values));
    }

    #[test]
    fn decoding_accepts_only_its_own_encodings(bytes in prop::collection::vec(any::<u8>(), 0..200)) {
        for layout in [PREPARED, ASSEMBLY] {
            match layout.decode(&bytes, &Limits::new()) {
                Ok(values) => prop_assert_eq!(layout.encode(&values, &Limits::new()), Ok(bytes.clone())),
                Err(error) => prop_assert!(matches!(
                    error.kind(),
                    ErrorKind::Malformed | ErrorKind::LimitExceeded | ErrorKind::StateMismatch
                ), "{:?}", error),
            }
        }
    }

    #[test]
    fn a_changed_octet_is_refused_or_decodes_to_other_values(
        values in assembly_strategy(),
        position in any::<prop::sample::Index>(),
        flip in 1..=255u8,
    ) {
        let mut state = ASSEMBLY.encode(&values, &Limits::new()).unwrap_or_default();
        let index = position.index(state.len());
        if let Some(octet) = state.get_mut(index) {
            *octet ^= flip;
        }
        match ASSEMBLY.decode(&state, &Limits::new()) {
            Ok(other) => {
                prop_assert_ne!(&other, &values);
                prop_assert_eq!(ASSEMBLY.encode(&other, &Limits::new()), Ok(state));
            }
            Err(error) => prop_assert!(matches!(
                error.kind(),
                ErrorKind::Malformed | ErrorKind::LimitExceeded | ErrorKind::StateMismatch
            ), "{:?}", error),
        }
    }
}
