//! Fuzz target for the decoder of signed attributes used by the
//! re-encoding checks (ADR-0024, rules 1, 2 and 5; threat P3): the size
//! limit, the length walk, the decoding of a SET OF `Attribute` and the
//! comparison of the bytes encoded again.

#![no_main]

use const_oid::ObjectIdentifier as ConstOid;
use der::asn1::SetOfVec;
use der::{Decode, Encode};
use libfuzzer_sys::fuzz_target;
use sigillum_cms::SignedAttributes;
use sigillum_pki::{ErrorKind, InputKind, Limits, ObjectIdentifier};
use x509_cert::attr::Attribute;

/// A size limit of 4096 octets, so that inputs at and above the limit are
/// reached quickly.
const LIMIT: usize = 4096;

fuzz_target!(|data: &[u8]| {
    let Ok(limits) = Limits::new().with_input_size(InputKind::Document, LIMIT as u64) else {
        return;
    };
    let result = SignedAttributes::from_der(data, &limits);
    // The size limit is checked before anything else.
    if data.len() > LIMIT {
        assert_eq!(
            result.map(|_| ()).map_err(|e| e.kind()),
            Err(ErrorKind::LimitExceeded)
        );
        return;
    }
    match result {
        Ok(attributes) => {
            // The input is kept, and it is DER: `der` reads the same
            // attributes, which encode again to the same bytes.
            assert_eq!(attributes.as_der(), data);
            assert!(!attributes.attributes().is_empty());
            let set = SetOfVec::<Attribute>::from_der(data);
            let Ok(set) = set else {
                // `der` refuses some valid DER that sigillum reads only
                // as a tree of values, such as an object identifier that
                // `const-oid` does not parse; nothing more to compare.
                return;
            };
            assert_eq!(set.len(), attributes.attributes().len());
            for (decoded, attribute) in set.iter().zip(attributes.attributes()) {
                let oid = ObjectIdentifier::from_contents(decoded.oid.as_bytes());
                assert_eq!(oid.as_ref().ok(), Some(attribute.attribute_type()));
                // Each attribute type is read with a single value.
                assert_eq!(decoded.values.len(), 1);
                assert_eq!(attribute.values().len(), 1);
                for (value, bytes) in decoded.values.iter().zip(attribute.values()) {
                    assert_eq!(value.to_der().ok().as_ref(), Some(bytes));
                }
            }
            // Every object identifier read, attribute types and those in
            // the values, is formatted and its arcs iterated (ADR-0024,
            // rule 4.7).
            for attribute in attributes.attributes() {
                format_and_iterate(attribute.attribute_type().as_contents());
                for value in attribute.values() {
                    object_identifiers(value, &mut format_and_iterate);
                }
            }
            // Decoding again gives the same value.
            let again = SignedAttributes::from_der(attributes.as_der(), &limits);
            assert_eq!(again.as_ref().ok(), Some(&attributes));
        }
        Err(error) => {
            assert!(matches!(
                error.kind(),
                ErrorKind::Malformed | ErrorKind::NotSupported | ErrorKind::LimitExceeded
            ));
        }
    }
});

/// Calls `found` with the contents of every OBJECT IDENTIFIER in `input`,
/// DER that the decoder has accepted, at every depth of constructed values.
fn object_identifiers(mut input: &[u8], found: &mut impl FnMut(&[u8])) {
    while let Some((tag, contents, rest)) = split(input) {
        if tag == 0x06 {
            found(contents);
        } else if tag & 0x20 != 0 {
            object_identifiers(contents, found);
        }
        input = rest;
    }
}

/// Splits the value at the start of `input` into its first identifier
/// octet, its contents and what follows it.
fn split(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, mut rest) = input.split_first()?;
    if tag & 0x1F == 0x1F {
        let end = rest.iter().position(|octet| octet & 0x80 == 0)?;
        rest = rest.get(end + 1..)?;
    }
    let (&first, mut rest) = rest.split_first()?;
    let len = if first < 0x80 {
        usize::from(first)
    } else {
        let count = usize::from(first & 0x7F);
        let octets = rest.get(..count)?;
        rest = rest.get(count..)?;
        octets
            .iter()
            .fold(0usize, |len, &octet| (len << 8) | usize::from(octet))
    };
    let contents = rest.get(..len)?;
    Some((tag, contents, rest.get(len..)?))
}

/// Parses contents octets that the decoder accepted with `const-oid`,
/// then formats the identifier and iterates its arcs, each of which must
/// be the matching component of the dotted form, which the dotted parser
/// of `const-oid` reads back to the same arcs.
fn format_and_iterate(contents: &[u8]) {
    let Ok(oid) = ConstOid::from_bytes(contents) else {
        return;
    };
    let text = oid.to_string();
    let arcs: Vec<u32> = oid.arcs().collect();
    assert_eq!(text.split('.').count(), arcs.len());
    for (arc, part) in arcs.iter().zip(text.split('.')) {
        assert_eq!(part, arc.to_string(), "{text}");
    }
    let reparsed = ConstOid::new(&text).unwrap_or_else(|error| panic!("{text}: {error}"));
    assert_eq!(reparsed.arcs().collect::<Vec<u32>>(), arcs, "{text}");
}
