//! Fuzz target for the signature values (ADR-0024, rules 1, 2, 4.7 and 5;
//! ADR-0026, decision 5): the size limit, the length walk and the decoding
//! of `Ecdsa-Sig-Value` on each curve, the conversion between the DER and
//! raw forms, and the check of the stated encoding against the signature
//! algorithm, with every object identifier of the input formatted and
//! iterated.

#![no_main]

use const_oid::ObjectIdentifier as ConstOid;
use der::asn1::Any;
use der::{Decode, Tag, Tagged};
use libfuzzer_sys::fuzz_target;
use sigillum_pki::der_walk::{self, check_object_identifier};
use sigillum_pki::{
    DigestAlgorithm, EllipticCurve, Error, ErrorKind, InputKind, Limits, SignatureAlgorithm,
    SignatureEncoding, SignatureValue,
};

/// A size limit of 256 octets, below the default and above the longest
/// ECDSA value, so that inputs at and above the limit are reached quickly.
const LIMIT: usize = 256;

/// Each curve with the length of r and of s in the raw form (RFC 7518,
/// section 3.4).
const CURVES: [(EllipticCurve, usize); 3] = [
    (EllipticCurve::P256, 32),
    (EllipticCurve::P384, 48),
    (EllipticCurve::P521, 66),
];

const ENCODINGS: [SignatureEncoding; 4] = [
    SignatureEncoding::Der,
    SignatureEncoding::Raw,
    SignatureEncoding::Rsa,
    SignatureEncoding::Ed25519,
];

const ALGORITHMS: [SignatureAlgorithm; 5] = [
    SignatureAlgorithm::Ecdsa(DigestAlgorithm::Sha256),
    SignatureAlgorithm::RsaPss(DigestAlgorithm::Sha384),
    SignatureAlgorithm::RsaPkcs1v15(DigestAlgorithm::Sha3_256),
    SignatureAlgorithm::Ed25519,
    SignatureAlgorithm::Ecdsa(DigestAlgorithm::Sha1),
];

fuzz_target!(|data: &[u8]| {
    let Ok(limits) = Limits::new().with_input_size(InputKind::SignatureValue, LIMIT as u64) else {
        return;
    };
    let der = SignatureValue::new(data.to_vec(), SignatureEncoding::Der);
    let raw = SignatureValue::new(data.to_vec(), SignatureEncoding::Raw);
    // The size limit is checked before anything else.
    if data.len() > LIMIT {
        for (curve, _) in CURVES {
            for value in [&der, &raw] {
                for result in [
                    value.to_ecdsa_der(curve, &limits),
                    value.to_ecdsa_raw(curve, &limits),
                ] {
                    assert_eq!(
                        result.err().map(|e| e.kind()),
                        Some(ErrorKind::LimitExceeded)
                    );
                }
            }
        }
        for encoding in ENCODINGS {
            let value = SignatureValue::new(data.to_vec(), encoding);
            for algorithm in ALGORITHMS {
                let kind = value
                    .check_algorithm(algorithm, &limits)
                    .err()
                    .map(|e| e.kind());
                assert_eq!(kind, Some(ErrorKind::LimitExceeded));
            }
        }
        return;
    }
    let walk = der_walk::check(data, &limits);
    for (curve, len) in CURVES {
        // Stated as DER: accepted only in canonical DER, so the conversion
        // to raw and back gives the same bytes.
        match der.to_ecdsa_raw(curve, &limits) {
            Ok(raw_form) => {
                assert!(walk.is_ok());
                assert_eq!(raw_form.len(), 2 * len);
                let back = SignatureValue::new(raw_form, SignatureEncoding::Raw);
                assert_eq!(back.to_ecdsa_der(curve, &limits).as_deref(), Ok(data));
                assert_eq!(der.to_ecdsa_der(curve, &limits).as_deref(), Ok(data));
            }
            Err(error) => {
                check_refusal(&error);
                assert_eq!(der.to_ecdsa_der(curve, &limits).err(), Some(error));
            }
        }
        // Stated as raw: accepted at the length of the curve only, never
        // read as DER.
        match raw.to_ecdsa_der(curve, &limits) {
            Ok(der_form) => {
                assert_eq!(data.len(), 2 * len);
                let back = SignatureValue::new(der_form.clone(), SignatureEncoding::Der);
                assert_eq!(back.to_ecdsa_raw(curve, &limits).as_deref(), Ok(data));
                assert_eq!(back.to_ecdsa_der(curve, &limits), Ok(der_form));
                assert_eq!(raw.to_ecdsa_raw(curve, &limits).as_deref(), Ok(data));
            }
            Err(error) => {
                assert_ne!(data.len(), 2 * len);
                assert_eq!(error.kind(), ErrorKind::Malformed);
            }
        }
    }
    // The stated encoding is checked against the algorithm, never guessed.
    for encoding in ENCODINGS {
        let value = SignatureValue::new(data.to_vec(), encoding);
        for algorithm in ALGORITHMS {
            match value.check_algorithm(algorithm, &limits) {
                Ok(()) => assert!(algorithm.is_supported()),
                Err(error) => assert!(matches!(
                    error.kind(),
                    ErrorKind::NotSupported | ErrorKind::InvalidInput | ErrorKind::Malformed
                )),
            }
        }
    }
    if walk.is_ok() {
        visit_identifiers(data);
    }
});

/// A refusal of a value stated as DER is malformed, or a limit exceeded
/// for the depth.
fn check_refusal(error: &Error) {
    assert!(matches!(
        error.kind(),
        ErrorKind::Malformed | ErrorKind::LimitExceeded
    ));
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
