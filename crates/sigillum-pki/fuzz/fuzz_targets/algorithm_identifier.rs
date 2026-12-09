//! Fuzz target for the decoding of algorithm identifiers (ADR-0024,
//! rules 1, 2, 4.7 and 5): the size limit, the length walk, the object
//! identifier and the parameters of each algorithm, including the
//! RSASSA-PSS parameters, with every object identifier of the input
//! formatted and iterated.

#![no_main]

use const_oid::ObjectIdentifier as ConstOid;
use der::asn1::Any;
use der::{Decode, Tag, Tagged};
use libfuzzer_sys::fuzz_target;
use sigillum_pki::der_walk::{self, check_object_identifier};
use sigillum_pki::{
    DigestAlgorithm, EllipticCurve, Error, ErrorKind, InputKind, Limits, SignatureAlgorithm,
};

/// A size limit of 256 octets, below the default, so that inputs at and
/// above the limit are reached quickly.
const LIMIT: usize = 256;

fuzz_target!(|data: &[u8]| {
    let Ok(limits) = Limits::new().with_input_size(InputKind::AlgorithmIdentifier, LIMIT as u64)
    else {
        return;
    };
    let digest = DigestAlgorithm::from_der(data, &limits);
    let signature = SignatureAlgorithm::from_der(data, &limits);
    // The size limit is checked before the walk and any decoding.
    if data.len() > LIMIT {
        for result in [digest.map(|_| ()), signature.map(|_| ())] {
            let error = result.err();
            assert_eq!(
                error.as_ref().map(Error::kind),
                Some(ErrorKind::LimitExceeded)
            );
            assert!(error.is_some_and(|e| e.location().is_none()));
        }
        return;
    }
    // Both decoders run the walk first, so a refusal of the walk is the
    // refusal of both.
    if let Err(error) = der_walk::check(data, &Limits::new()) {
        if error.kind() == ErrorKind::Malformed {
            assert_eq!(
                digest.as_ref().map_err(Error::kind).err(),
                Some(ErrorKind::Malformed)
            );
            assert_eq!(
                signature.as_ref().map_err(Error::kind).err(),
                Some(ErrorKind::Malformed)
            );
        }
    } else {
        visit_identifiers(data);
    }
    match digest {
        Ok(algorithm) => check_digest(algorithm),
        Err(error) => check_refusal(&error),
    }
    match signature {
        Ok(algorithm) => check_signature(algorithm),
        Err(error) => check_refusal(&error),
    }
});

/// Every refusal has one of three kinds and no location.
fn check_refusal(error: &Error) {
    assert!(matches!(
        error.kind(),
        ErrorKind::Malformed | ErrorKind::NotSupported | ErrorKind::LimitExceeded
    ));
    assert!(error.location().is_none());
}

/// A decoded digest algorithm encodes to an identifier that decodes to it,
/// unless it is excluded, and then every operation refuses it.
fn check_digest(algorithm: DigestAlgorithm) {
    match algorithm.to_der() {
        Ok(der) => {
            assert!(algorithm.is_supported() || algorithm.is_lookup_only());
            assert_eq!(
                DigestAlgorithm::from_der(&der, &Limits::new()).as_ref(),
                Ok(&algorithm)
            );
            assert!(der_walk::check(&der, &Limits::new()).is_ok());
            let len = algorithm.output_len().unwrap_or_default();
            let digest = algorithm.lookup_digest(b"abc").unwrap_or_default();
            assert_eq!(digest.len(), len);
        }
        Err(error) => {
            assert_eq!(error.kind(), ErrorKind::NotSupported);
            assert!(!algorithm.is_supported());
            assert!(algorithm.digest(b"abc").is_err());
            assert!(algorithm.hasher().is_err());
            assert!(algorithm.lookup_digest(b"abc").is_err());
        }
    }
}

/// A decoded signature algorithm encodes to an identifier that decodes to
/// it, unless it is excluded, and then every operation refuses it.
fn check_signature(algorithm: SignatureAlgorithm) {
    match algorithm.to_der() {
        Ok(der) => {
            assert!(algorithm.is_supported());
            assert_eq!(
                SignatureAlgorithm::from_der(&der, &Limits::new()).as_ref(),
                Ok(&algorithm)
            );
            assert!(der_walk::check(&der, &Limits::new()).is_ok());
            // The digest of a supported signature algorithm is computed,
            // and Ed25519 has none.
            match algorithm.digest_algorithm() {
                Ok(Some(digest)) => {
                    let value = digest.digest(b"abc").unwrap_or_default();
                    assert_eq!(Ok(value.len()), digest.output_len());
                }
                Ok(None) => assert_eq!(algorithm, SignatureAlgorithm::Ed25519),
                Err(_) => panic!("a supported signature algorithm has no digest"),
            }
            // Its JOSE name, with each curve and without one, is a name or
            // a refusal of a known kind.
            let curves = [
                None,
                Some(EllipticCurve::P256),
                Some(EllipticCurve::P384),
                Some(EllipticCurve::P521),
            ];
            for curve in curves {
                match algorithm.jose_alg(curve) {
                    Ok(name) => assert!(!name.is_empty()),
                    Err(error) => assert!(matches!(
                        error.kind(),
                        ErrorKind::NotSupported | ErrorKind::InvalidInput
                    )),
                }
            }
        }
        Err(error) => {
            assert_eq!(error.kind(), ErrorKind::NotSupported);
            assert!(!algorithm.is_supported());
            assert!(algorithm.digest_algorithm().is_err());
            for curve in [None, Some(EllipticCurve::P256)] {
                let refusal = algorithm.jose_alg(curve).err().map(|e| e.kind());
                assert_eq!(refusal, Some(ErrorKind::NotSupported));
            }
        }
    }
}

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
/// matching component of the dotted form, which the dotted parser of
/// `const-oid` reads back to the same arcs.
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
    // The dotted parser of `const-oid`, independent of the decoder of
    // contents, reads the same arcs back.
    let reparsed = ConstOid::new(&text).unwrap_or_else(|error| panic!("{text}: {error}"));
    assert_eq!(reparsed.arcs().collect::<Vec<u32>>(), arcs, "{text}");
}
