//! Fuzz target for object identifiers in DER contents octets (ADR-0024,
//! rules 4.1, 4.4, 4.5 and 4.7): the length limit, the content check of
//! the walk, the parsing by `const-oid` and the round trip through the own
//! encoder, with every identifier accepted formatted and iterated.

#![no_main]

use const_oid::ObjectIdentifier as ConstOid;
use libfuzzer_sys::fuzz_target;
use sigillum_pki::der_walk::check_object_identifier;
use sigillum_pki::{ErrorKind, ObjectIdentifier};

fuzz_target!(|data: &[u8]| {
    let made = ObjectIdentifier::from_contents(data);
    // Malformed contents are refused as the walk refuses them.
    let helper = check_object_identifier(data);
    if let Err(error) = &helper
        && data.len() <= ObjectIdentifier::MAXIMUM_CONTENTS
    {
        assert_eq!(made.as_ref().err(), Some(error));
    }
    // Every input that the content check accepts is parsed with const-oid,
    // and formatted and iterated when it parses, whatever from_contents
    // returns (ADR-0024, rule 4.7).
    let parsed = helper
        .is_ok()
        .then(|| ConstOid::from_bytes(data).ok())
        .flatten();
    let text = parsed.as_ref().map(format_and_iterate);
    let oid = match made {
        Ok(oid) => oid,
        Err(error) => {
            assert!(error.location().is_none());
            if error.kind() == ErrorKind::Malformed {
                assert_eq!(helper.as_ref().err(), Some(&error));
            } else {
                assert_eq!(error.kind(), ErrorKind::NotSupported);
            }
            return;
        }
    };
    assert_eq!(oid.as_contents(), data);
    assert!(helper.is_ok());
    // const-oid parses the contents, and its dotted form gives the same
    // identifier through the dotted path (ADR-0024, rule 4.5).
    let Some(text) = text else {
        panic!("const-oid does not parse contents that were accepted");
    };
    assert!(text.len() <= ObjectIdentifier::MAXIMUM_DOTTED_LEN);
    assert_eq!(ObjectIdentifier::from_dotted(&text).as_ref(), Ok(&oid));
    assert_eq!(ObjectIdentifier::known(&text).as_ref(), Some(&oid));
});

/// Formats an identifier that const-oid parsed and iterates its arcs. The
/// content check allows no subidentifier of 2^32 or more, and every arc
/// must be the matching component of the dotted form.
fn format_and_iterate(parsed: &ConstOid) -> String {
    let text = parsed.to_string();
    let arcs: Vec<u32> = parsed.arcs().collect();
    assert!(arcs.len() >= 2 && arcs.len() <= ObjectIdentifier::MAXIMUM_ARCS);
    assert_eq!(text.split('.').count(), arcs.len());
    for (arc, part) in arcs.iter().zip(text.split('.')) {
        assert_eq!(part, arc.to_string(), "{text}");
    }
    text
}
