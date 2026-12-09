//! Fuzz target for object identifiers in dotted text (ADR-0024,
//! rules 4.1 to 4.3, 4.5 and 4.7): the canonical syntax, the own encoder,
//! the walk, the parsing by `const-oid` and the round trip, with every
//! identifier accepted formatted and iterated.

#![no_main]

use const_oid::ObjectIdentifier as ConstOid;
use libfuzzer_sys::fuzz_target;
use sigillum_pki::{ErrorKind, ObjectIdentifier};

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let made = ObjectIdentifier::from_dotted(text);
    // The constructor for known identifiers accepts exactly the same text.
    assert_eq!(ObjectIdentifier::known(text), made.as_ref().ok().cloned());
    let oid = match made {
        Ok(oid) => oid,
        Err(error) => {
            // Dotted text is never malformed (ADR-0024, rule 4.1), and an
            // error carries no location.
            assert_eq!(error.kind(), ErrorKind::NotSupported);
            assert!(error.location().is_none());
            return;
        }
    };
    assert!(text.len() <= ObjectIdentifier::MAXIMUM_DOTTED_LEN);
    let contents = oid.as_contents();
    assert!(contents.len() <= ObjectIdentifier::MAXIMUM_CONTENTS);
    // The contents octets give the same identifier in DER.
    assert_eq!(ObjectIdentifier::from_contents(contents).as_ref(), Ok(&oid));
    // const-oid gives back the text exactly, and every arc is the matching
    // component of it (ADR-0024, rule 4.7).
    let Ok(parsed) = ConstOid::from_bytes(contents) else {
        panic!("const-oid does not parse an identifier that was accepted: {text}");
    };
    assert_eq!(parsed.to_string(), text);
    let arcs: Vec<u32> = parsed.arcs().collect();
    assert!(arcs.len() >= 2 && arcs.len() <= ObjectIdentifier::MAXIMUM_ARCS);
    assert_eq!(text.split('.').count(), arcs.len());
    for (arc, part) in arcs.iter().zip(text.split('.')) {
        assert_eq!(part, arc.to_string(), "{text}");
    }
});
