//! Fuzz target for the DER length walk of `sigillum-pki` (ADR-0024,
//! rules 2, 4.4 and 7): the walk, then the decoding with `der` 0.8 of
//! what it accepts, with every object identifier formatted and iterated.

#![no_main]

use const_oid::ObjectIdentifier as ConstOid;
use der::asn1::Any;
use der::{Decode, Reader, SliceReader, Tag, Tagged};
use libfuzzer_sys::fuzz_target;
use sigillum_pki::der_walk::{check, check_object_identifier, leading_value_len};
use sigillum_pki::{EncodingKind, Error, ErrorKind, Limits, Location, ObjectIdentifier};
use x509_cert::Certificate;
use x509_cert::certificate::Rfc5280;
use x509_cert::crl::CertificateList;

fuzz_target!(|data: &[u8]| {
    let limits = Limits::new();
    let whole = check(data, &limits);
    let leading = leading_value_len(data, &limits);

    // The two modes walk the leading value alike, and only the whole-input
    // mode refuses what follows it.
    match (&whole, &leading) {
        (Ok(()), Ok(len)) => assert_eq!(*len, data.len()),
        (Err(error), Ok(len)) => {
            assert!(*len < data.len());
            let offset = u64::try_from(*len).unwrap_or(u64::MAX);
            let trailing = Error::new(ErrorKind::Malformed, "bytes follow the outermost DER value")
                .at(Location::Offset(offset));
            assert_eq!(error, &trailing);
            assert!(check(&data[..*len], &limits).is_ok());
        }
        (Err(whole), Err(leading)) => assert_eq!(whole, leading),
        (Ok(()), Err(_)) => panic!("the whole input passes, but not its leading value"),
    }

    // A lower depth limit refuses at least what a higher one refuses.
    let levels = u32::try_from(data.len() % 65).unwrap_or(0);
    if let Ok(lower) = Limits::new().with_depth(EncodingKind::Der, levels) {
        let highest = Limits::new()
            .with_depth(EncodingKind::Der, EncodingKind::Der.maximum_depth())
            .unwrap_or_default();
        if check(data, &lower).is_ok() {
            assert!(check(data, &highest).is_ok());
        }
    }

    // The type refuses more than 39 contents octets before any check. It
    // otherwise refuses what the helper refuses, with the same error, and
    // may refuse what the helper accepts only as not supported, when
    // const-oid does not parse it or the round trip fails.
    let helper = check_object_identifier(data);
    let made = ObjectIdentifier::from_contents(data);
    if data.len() > ObjectIdentifier::MAXIMUM_CONTENTS {
        assert_eq!(
            made.as_ref().err().map(Error::kind),
            Some(ErrorKind::NotSupported)
        );
    } else if let Err(error) = &helper {
        assert_eq!(made.as_ref().err(), Some(error));
    } else if let Err(error) = &made {
        assert_eq!(error.kind(), ErrorKind::NotSupported);
    }
    if let Ok(oid) = made {
        assert_eq!(oid.as_contents(), data);
        format_and_iterate(data);
    }

    if let Ok(len) = leading {
        decode(&data[..len]);
    }
});

/// Decodes a value that the walk accepted, as the library decoders will:
/// as a tree of values, a certificate and a CRL.
fn decode(value: &[u8]) {
    if let Ok(any) = Any::from_der(value) {
        visit(&any);
    }
    if let Ok(certificate) = Certificate::from_der(value) {
        // Each extnValue is a value of its own, walked before it is decoded
        // (ADR-0024, rule 2).
        let extensions = certificate.tbs_certificate().extensions();
        for extension in extensions.map(Vec::as_slice).unwrap_or_default() {
            let inner = extension.extn_value.as_bytes();
            if check(inner, &Limits::new()).is_ok()
                && let Ok(any) = Any::from_der(inner)
            {
                visit(&any);
            }
        }
    }
    let _ = CertificateList::<Rfc5280>::from_der(value);
}

/// Visits every value inside `any`, and formats and iterates every object
/// identifier among them. The walk bounded the nesting, so the recursion
/// is bounded too.
fn visit(any: &Any) {
    if any.tag() == Tag::ObjectIdentifier {
        // The walk checked every value with the universal tag 6.
        assert!(check_object_identifier(any.value()).is_ok());
        format_and_iterate(any.value());
        return;
    }
    if !any.tag().is_constructed() {
        return;
    }
    let Ok(mut reader) = SliceReader::new(any.value()) else {
        return;
    };
    while !reader.is_finished() {
        match Any::decode(&mut reader) {
            Ok(child) => visit(&child),
            Err(_) => return,
        }
    }
}

/// Parses checked contents octets with `const-oid`, then formats the
/// identifier and iterates its arcs (ADR-0024, rule 4.7). Every arc is
/// the matching component of the dotted form, which the dotted parser
/// of `const-oid` reads back to the same arcs.
fn format_and_iterate(contents: &[u8]) {
    let Ok(oid) = ConstOid::from_bytes(contents) else {
        return;
    };
    assert_eq!(oid.as_bytes(), contents);
    let text = oid.to_string();
    let arcs: Vec<u32> = oid.arcs().collect();
    assert!(arcs.len() >= 2);
    assert_eq!(text.split('.').count(), arcs.len());
    for (arc, part) in arcs.iter().zip(text.split('.')) {
        assert_eq!(part, arc.to_string(), "{text}");
    }
    // The dotted parser of `const-oid`, independent of the decoder of
    // contents, reads the same arcs back.
    let reparsed = ConstOid::new(&text).unwrap_or_else(|error| panic!("{text}: {error}"));
    assert_eq!(reparsed.arcs().collect::<Vec<u32>>(), arcs, "{text}");
}
