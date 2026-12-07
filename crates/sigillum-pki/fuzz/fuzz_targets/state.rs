//! Fuzz target for the decoding of states (ADR-0024, rules 1, 2, 4.7 and
//! 5; ADR-0026, decision 6, point 7): the size limit, the length walk, the
//! decoding of the structure, the check of canonical DER and the checks
//! against the layout, with every object identifier of the input formatted
//! and iterated.

#![no_main]

use const_oid::ObjectIdentifier as ConstOid;
use der::asn1::Any;
use der::{Decode, Tag, Tagged};
use libfuzzer_sys::fuzz_target;
use sigillum_pki::der_walk::{self, check_object_identifier};
use sigillum_pki::{
    Error, ErrorKind, InputKind, Limits, StateField, StateLayout, StateStep, StateValue,
};

/// A size limit of 4096 octets, below the default, so that inputs at and
/// above the limit are reached quickly.
const LIMIT: usize = 4096;

const PENDING: StateField = StateField::Sequence(&[StateField::Integer, StateField::Bytes]);

/// Layouts of one format: a prepared state with a digest, an assembly
/// state with the fields that ADR-0026, decision 6, point 4, allows, and a
/// state without fields, of another version.
const LAYOUTS: [StateLayout; 3] = [
    StateLayout::new("test", 1, StateStep::Prepared, &[StateField::Bytes]),
    StateLayout::new(
        "test",
        1,
        StateStep::Assembly,
        &[
            StateField::Bytes,
            StateField::Bytes,
            StateField::SequenceOf(&PENDING),
            StateField::Integer,
            StateField::Integer,
            StateField::SequenceOf(&PENDING),
            StateField::SequenceOf(&StateField::Bytes),
        ],
    ),
    StateLayout::new("test", 2, StateStep::Prepared, &[]),
];

fuzz_target!(|data: &[u8]| {
    let Ok(limits) = Limits::new().with_input_size(InputKind::State, LIMIT as u64) else {
        return;
    };
    let results: Vec<Result<Vec<StateValue>, Error>> = LAYOUTS
        .iter()
        .map(|layout| layout.decode(data, &limits))
        .collect();
    // The size limit is checked before the walk and any decoding.
    if data.len() > LIMIT {
        for result in results {
            let error = result.err();
            assert_eq!(
                error.as_ref().map(Error::kind),
                Some(ErrorKind::LimitExceeded)
            );
            assert!(error.is_some_and(|e| e.location().is_none()));
        }
        return;
    }
    // A refusal of the walk is the refusal of every layout.
    match der_walk::check(data, &limits) {
        Err(walk) => {
            for result in &results {
                let error = result.as_ref().err();
                let expected = match walk.kind() {
                    ErrorKind::NotSupported => ErrorKind::Malformed,
                    kind => kind,
                };
                assert_eq!(error.map(Error::kind), Some(expected));
                assert_eq!(error.map(Error::location), Some(walk.location()));
            }
        }
        Ok(()) => visit_identifiers(data),
    }
    // What is malformed does not depend on the layout, so every layout
    // gives the same refusal.
    if let Some(malformed) = results.iter().find_map(|result| {
        result
            .as_ref()
            .err()
            .filter(|e| e.kind() == ErrorKind::Malformed)
    }) {
        for result in &results {
            assert_eq!(result.as_ref().err(), Some(malformed));
        }
    }
    for (layout, result) in LAYOUTS.iter().zip(&results) {
        match result {
            // A state is accepted only in its own encoding: the values
            // encode to the same bytes, and the other layouts refuse it as
            // a state mismatch.
            Ok(values) => {
                assert_eq!(layout.encode(values, &limits).as_deref(), Ok(data));
                for (other, other_result) in LAYOUTS.iter().zip(&results) {
                    if other != layout {
                        let kind = other_result.as_ref().err().map(Error::kind);
                        assert_eq!(kind, Some(ErrorKind::StateMismatch));
                    }
                }
            }
            Err(error) => assert!(matches!(
                error.kind(),
                ErrorKind::Malformed | ErrorKind::LimitExceeded | ErrorKind::StateMismatch
            )),
        }
    }
});

/// Decodes the walked input as a tree of values and formats and iterates
/// every object identifier that the content check accepts (ADR-0024,
/// rule 4.7).
fn visit_identifiers(data: &[u8]) {
    let Ok(value) = Any::from_der(data) else {
        return;
    };
    let mut pending = vec![value];
    while let Some(value) = pending.pop() {
        if value.tag() == Tag::ObjectIdentifier {
            format_and_iterate(value.value());
        } else if value.tag().is_constructed() {
            let mut contents = value.value();
            while let Ok((inner, rest)) = Any::from_der_partial(contents) {
                pending.push(inner);
                if rest.len() >= contents.len() {
                    break;
                }
                contents = rest;
            }
        }
    }
}

/// Parses checked contents octets with `const-oid`, then formats the
/// identifier and iterates its arcs, each of which must be the
/// matching component of the dotted form.
fn format_and_iterate(contents: &[u8]) {
    if check_object_identifier(contents).is_err() {
        return;
    }
    let Ok(oid) = ConstOid::from_bytes(contents) else {
        return;
    };
    let text = oid.to_string();
    let arcs: Vec<u32> = oid.arcs().collect();
    assert_eq!(text.split('.').count(), arcs.len());
    for (arc, part) in arcs.iter().zip(text.split('.')) {
        assert_eq!(part, arc.to_string(), "{text}");
    }
}
