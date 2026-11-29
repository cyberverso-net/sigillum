use proptest::prelude::*;

use super::{
    ED25519_LENGTH, ENCODING_MISMATCH, EXCLUDED_SIGNATURE, INTEGER_TOO_LONG, NOT_CANONICAL,
    NOT_ECDSA, NOT_SIG_VALUE, RAW_LENGTH, SignatureEncoding, SignatureValue, WALK_UNSUPPORTED,
};
use crate::{
    DigestAlgorithm, EllipticCurve, EncodingKind, Error, ErrorKind, ExcludedSignature, InputKind,
    Limits, SignatureAlgorithm,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

use SignatureEncoding as E;

const CURVES: [EllipticCurve; 3] = [
    EllipticCurve::P256,
    EllipticCurve::P384,
    EllipticCurve::P521,
];

/// The length of r and of s in the raw form (RFC 7518, section 3.4).
const fn scalar_len(curve: EllipticCurve) -> usize {
    match curve {
        EllipticCurve::P256 => 32,
        EllipticCurve::P384 => 48,
        EllipticCurve::P521 => 66,
    }
}

fn der(bytes: &[u8]) -> SignatureValue {
    SignatureValue::new(bytes.to_vec(), E::Der)
}

fn raw(bytes: &[u8]) -> SignatureValue {
    SignatureValue::new(bytes.to_vec(), E::Raw)
}

/// A value with its length in the fewest octets, for the tests only.
fn tlv(tag: u8, contents: &[u8]) -> Vec<u8> {
    let mut value = vec![tag];
    let len = contents.len();
    if len < 0x80 {
        value.push(len as u8);
    } else if len < 0x100 {
        value.extend([0x81, len as u8]);
    } else {
        value.extend([0x82, (len >> 8) as u8, len as u8]);
    }
    value.extend_from_slice(contents);
    value
}

fn sequence(parts: &[Vec<u8>]) -> Vec<u8> {
    tlv(0x30, &parts.concat())
}

fn integer(contents: &[u8]) -> Vec<u8> {
    tlv(0x02, contents)
}

/// The fixed-length big-endian form of a magnitude, padded with zeros on
/// the left.
fn padded(magnitude: &[u8], len: usize) -> Vec<u8> {
    let mut value = vec![0; len - magnitude.len()];
    value.extend_from_slice(magnitude);
    value
}

fn refusal<T>(result: Result<T, Error>) -> Option<(ErrorKind, &'static str)> {
    result.err().map(|error| (error.kind(), error.message()))
}

/// R and S of the example of RFC 7515, Appendix A.3 (ECDSA P-256 with
/// SHA-256). S has bit 8 of its first octet set.
const A3_R: [u8; 32] = [
    14, 209, 33, 83, 121, 99, 108, 72, 60, 47, 127, 21, 88, 7, 212, 2, 163, 178, 40, 3, 58, 249,
    124, 126, 23, 129, 154, 195, 22, 158, 166, 101,
];
const A3_S: [u8; 32] = [
    197, 10, 7, 211, 140, 60, 112, 229, 216, 241, 45, 175, 8, 74, 84, 128, 166, 101, 144, 197, 242,
    147, 80, 154, 143, 63, 127, 138, 131, 163, 84, 213,
];

/// R and S of the example of RFC 7515, Appendix A.4 (ECDSA P-521 with
/// SHA-512). S starts with a zero octet.
const A4_R: [u8; 66] = [
    1, 220, 12, 129, 231, 171, 194, 209, 232, 135, 233, 117, 247, 105, 122, 210, 26, 125, 192, 1,
    217, 21, 82, 91, 45, 240, 255, 83, 19, 34, 239, 71, 48, 157, 147, 152, 105, 18, 53, 108, 163,
    214, 68, 231, 62, 153, 150, 106, 194, 164, 246, 72, 143, 138, 24, 50, 129, 223, 133, 206, 209,
    172, 63, 237, 119, 109,
];
const A4_S: [u8; 66] = [
    0, 111, 6, 105, 44, 5, 41, 208, 128, 61, 152, 40, 92, 61, 152, 4, 150, 66, 60, 69, 247, 196,
    170, 81, 193, 199, 78, 59, 194, 169, 16, 124, 9, 143, 42, 142, 131, 48, 206, 238, 34, 175, 83,
    203, 220, 159, 3, 107, 155, 22, 27, 73, 111, 68, 68, 21, 238, 144, 229, 232, 148, 188, 222, 59,
    242, 103,
];

#[test]
fn the_value_keeps_its_bytes_and_stated_encoding() {
    let value = SignatureValue::new(vec![1, 2, 3], E::Rsa);
    assert_eq!(value.bytes(), [1, 2, 3]);
    assert_eq!(value.encoding(), E::Rsa);
    assert_eq!(value.into_bytes(), vec![1, 2, 3]);
}

#[test]
fn the_p256_example_of_rfc_7515_converts_exactly() -> TestResult {
    let limits = Limits::new();
    let raw_form = [A3_R, A3_S].concat();
    // R starts below 0x80 and keeps its 32 octets; S starts at 0xC5 and
    // takes a leading zero octet, so that the INTEGER stays positive
    // (ITU-T X.690 (02/2021), clause 8.3.3).
    let mut expected = vec![0x30, 0x45, 0x02, 0x20];
    expected.extend(A3_R);
    expected.extend([0x02, 0x21, 0x00]);
    expected.extend(A3_S);
    let der_form = raw(&raw_form).to_ecdsa_der(EllipticCurve::P256, &limits)?;
    assert_eq!(der_form, expected);
    assert_eq!(
        der(&der_form).to_ecdsa_raw(EllipticCurve::P256, &limits)?,
        raw_form
    );
    assert_eq!(
        der(&der_form).to_ecdsa_der(EllipticCurve::P256, &limits)?,
        der_form
    );
    assert_eq!(
        raw(&raw_form).to_ecdsa_raw(EllipticCurve::P256, &limits)?,
        raw_form
    );
    Ok(())
}

#[test]
fn the_p521_example_of_rfc_7515_converts_exactly() -> TestResult {
    let limits = Limits::new();
    let raw_form = [A4_R, A4_S].concat();
    // R keeps its 66 octets; S loses its leading zero octet, since the
    // next octet is below 0x80 (clause 8.3.2). The contents of the
    // SEQUENCE take 135 octets, so its length takes the long form.
    let mut expected = vec![0x30, 0x81, 0x87, 0x02, 0x42];
    expected.extend(A4_R);
    expected.extend([0x02, 0x41]);
    expected.extend(&A4_S[1..]);
    let der_form = raw(&raw_form).to_ecdsa_der(EllipticCurve::P521, &limits)?;
    assert_eq!(der_form, expected);
    assert_eq!(
        der(&der_form).to_ecdsa_raw(EllipticCurve::P521, &limits)?,
        raw_form
    );
    Ok(())
}

/// r and s in the raw form, then the contents octets of their INTEGERs.
type Edge = (Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>);

#[test]
fn values_at_the_edges_convert_exactly_on_each_curve() -> TestResult {
    let limits = Limits::new();
    for curve in CURVES {
        let len = scalar_len(curve);
        let cases: [Edge; 4] = [
            // r = 1 and s = 0: the shortest INTEGERs.
            (padded(&[1], len), padded(&[0], len), vec![1], vec![0]),
            // Every octet 0xFF: each INTEGER needs a leading zero octet.
            (
                vec![0xff; len],
                vec![0xff; len],
                [&[0][..], &vec![0xff; len]].concat(),
                [&[0][..], &vec![0xff; len]].concat(),
            ),
            // Leading zero octets are dropped, down to the first octet
            // below 0x80, or the last zero before an octet from 0x80.
            (
                padded(&[0x7f, 1], len),
                padded(&[0x80, 1], len),
                vec![0x7f, 1],
                vec![0, 0x80, 1],
            ),
            // Full length, below 0x80.
            (
                [&[0x7f][..], &vec![0x11; len - 1]].concat(),
                [&[0x01][..], &vec![0; len - 1]].concat(),
                [&[0x7f][..], &vec![0x11; len - 1]].concat(),
                [&[0x01][..], &vec![0; len - 1]].concat(),
            ),
        ];
        for (r, s, r_contents, s_contents) in cases {
            let raw_form = [r, s].concat();
            let expected = sequence(&[integer(&r_contents), integer(&s_contents)]);
            let der_form = raw(&raw_form).to_ecdsa_der(curve, &limits)?;
            assert_eq!(der_form, expected, "{curve:?}");
            assert_eq!(
                der(&der_form).to_ecdsa_raw(curve, &limits)?,
                raw_form,
                "{curve:?}"
            );
            assert_eq!(
                der(&der_form).to_ecdsa_der(curve, &limits)?,
                der_form,
                "{curve:?}"
            );
        }
    }
    Ok(())
}

#[test]
fn a_raw_value_of_another_length_is_malformed() {
    let limits = Limits::new();
    for curve in CURVES {
        let len = scalar_len(curve);
        for wrong in [0, 1, 2 * len - 1, 2 * len + 1, 4 * len] {
            let value = raw(&vec![0x42; wrong]);
            for result in [
                value.to_ecdsa_der(curve, &limits),
                value.to_ecdsa_raw(curve, &limits),
            ] {
                assert_eq!(
                    refusal(result),
                    Some((ErrorKind::Malformed, RAW_LENGTH)),
                    "{curve:?} {wrong}"
                );
            }
        }
    }
    // The raw form of one curve is the wrong length on the others.
    let p384 = raw(&[0x42; 96]);
    for curve in [EllipticCurve::P256, EllipticCurve::P521] {
        assert_eq!(
            refusal(p384.to_ecdsa_der(curve, &limits)),
            Some((ErrorKind::Malformed, RAW_LENGTH))
        );
    }
}

#[test]
fn non_minimal_and_negative_integers_are_malformed() {
    let limits = Limits::new();
    let one = integer(&[1]);
    let cases = [
        // A leading zero octet before an octet below 0x80 (X.690,
        // clause 8.3.2).
        sequence(&[integer(&[0, 1]), one.clone()]),
        sequence(&[one.clone(), integer(&[0, 0x7f])]),
        sequence(&[integer(&[0, 0, 0x80]), one.clone()]),
        // A negative integer: bit 8 of the first octet set.
        sequence(&[integer(&[0x80]), one.clone()]),
        sequence(&[one.clone(), integer(&[0xff])]),
        sequence(&[integer(&[0xff, 0x80]), one.clone()]),
        sequence(&[integer(&A3_S), one.clone()]),
        // An INTEGER with no contents octets (clause 8.3.1).
        sequence(&[integer(&[]), one.clone()]),
        sequence(&[one.clone(), integer(&[])]),
    ];
    for curve in CURVES {
        for case in &cases {
            let value = der(case);
            for result in [
                value.to_ecdsa_raw(curve, &limits),
                value.to_ecdsa_der(curve, &limits),
            ] {
                assert_eq!(
                    refusal(result),
                    Some((ErrorKind::Malformed, NOT_CANONICAL)),
                    "{curve:?} {case:02x?}"
                );
            }
        }
    }
}

#[test]
fn an_integer_longer_than_the_curve_order_is_malformed() -> TestResult {
    let limits = Limits::new();
    for curve in CURVES {
        let len = scalar_len(curve);
        let one = integer(&[1]);
        // The longest magnitude, with its leading zero octet, is accepted.
        let longest = [&[0][..], &vec![0xff; len]].concat();
        let accepted = sequence(&[integer(&longest), one.clone()]);
        assert_eq!(
            der(&accepted).to_ecdsa_raw(curve, &limits)?,
            [vec![0xff; len], padded(&[1], len)].concat()
        );
        // One octet more is too long, positive or not.
        for contents in [
            [&[1][..], &vec![0; len]].concat(),
            [&[0][..], &[0x80][..], &vec![0; len]].concat(),
        ] {
            for case in [
                sequence(&[integer(&contents), one.clone()]),
                sequence(&[one.clone(), integer(&contents)]),
            ] {
                let value = der(&case);
                for result in [
                    value.to_ecdsa_raw(curve, &limits),
                    value.to_ecdsa_der(curve, &limits),
                ] {
                    assert_eq!(
                        refusal(result),
                        Some((ErrorKind::Malformed, INTEGER_TOO_LONG)),
                        "{curve:?}"
                    );
                }
            }
        }
    }
    // A P-521 value is too long for P-256 and P-384.
    let p521 = raw(&[A4_R, A4_S].concat()).to_ecdsa_der(EllipticCurve::P521, &limits)?;
    for curve in [EllipticCurve::P256, EllipticCurve::P384] {
        assert_eq!(
            refusal(der(&p521).to_ecdsa_raw(curve, &limits)),
            Some((ErrorKind::Malformed, INTEGER_TOO_LONG))
        );
    }
    Ok(())
}

#[test]
fn other_structures_are_not_an_ecdsa_sig_value() {
    let limits = Limits::new();
    let one = integer(&[1]);
    let cases = [
        // A SET in place of the SEQUENCE.
        tlv(0x31, &[one.clone(), one.clone()].concat()),
        // One INTEGER, three INTEGERs, none.
        sequence(std::slice::from_ref(&one)),
        sequence(&[one.clone(), one.clone(), one.clone()]),
        sequence(&[]),
        // Another type in place of an INTEGER.
        sequence(&[tlv(0x04, &[1]), one.clone()]),
        sequence(&[one.clone(), tlv(0x0a, &[1])]),
        // An INTEGER on its own.
        one.clone(),
        // A length in more octets than needed, which DER forbids
        // (clause 10.1).
        [&[0x30, 0x81, 0x06][..], &one, &one].concat(),
        sequence(&[[&[0x02, 0x81, 0x01, 0x01][..]].concat(), one.clone()]),
    ];
    for case in cases {
        assert_eq!(
            refusal(der(&case).to_ecdsa_raw(EllipticCurve::P256, &limits)),
            Some((ErrorKind::Malformed, NOT_SIG_VALUE)),
            "{case:02x?}"
        );
    }
}

#[test]
fn the_length_walk_runs_first() -> TestResult {
    let limits = Limits::new();
    let valid = raw(&[A3_R, A3_S].concat()).to_ecdsa_der(EllipticCurve::P256, &limits)?;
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
            [&[0x30, 0x80][..], &valid[2..], &[0, 0]].concat(),
            "a DER length has the indefinite form",
        ),
        (
            valid[..valid.len() - 1].to_vec(),
            "a DER length runs past the input",
        ),
    ];
    for (case, message) in cases {
        let refused = der(&case).to_ecdsa_raw(EllipticCurve::P256, &limits).err();
        assert_eq!(
            refused.as_ref().map(Error::kind),
            Some(ErrorKind::Malformed)
        );
        assert_eq!(refused.as_ref().map(Error::message), Some(message));
        assert!(refused.is_some_and(|error| error.location().is_some()));
    }
    // A tag number of more than four subsequent octets, which the walk
    // does not support, is not an Ecdsa-Sig-Value either (ADR-0026,
    // decision 5).
    let high = [0x1f, 0x81, 0x81, 0x81, 0x81, 0x01, 0x00];
    let refused = der(&high).to_ecdsa_raw(EllipticCurve::P256, &limits).err();
    assert_eq!(
        refused.as_ref().map(|e| (e.kind(), e.message())),
        Some((ErrorKind::Malformed, WALK_UNSUPPORTED))
    );
    assert!(refused.is_some_and(|error| error.location().is_some()));
    // The DER depth limit applies.
    let flat = limits.with_depth(EncodingKind::Der, 0)?;
    assert_eq!(
        der(&valid)
            .to_ecdsa_raw(EllipticCurve::P256, &flat)
            .err()
            .map(|e| e.kind()),
        Some(ErrorKind::LimitExceeded)
    );
    Ok(())
}

#[test]
fn the_encoding_is_never_inferred_from_the_bytes() -> TestResult {
    let limits = Limits::new();
    // A 64-octet Ecdsa-Sig-Value: with 30 and 28 contents octets.
    let ambiguous = sequence(&[integer(&[0x11; 30]), integer(&[0x22; 28])]);
    assert_eq!(ambiguous.len(), 64);
    // Stated as raw, the bytes are r || s, whatever they look like.
    let as_raw = raw(&ambiguous);
    assert_eq!(
        as_raw.to_ecdsa_raw(EllipticCurve::P256, &limits)?,
        ambiguous
    );
    let converted = as_raw.to_ecdsa_der(EllipticCurve::P256, &limits)?;
    assert_ne!(converted, ambiguous);
    assert_eq!(
        der(&converted).to_ecdsa_raw(EllipticCurve::P256, &limits)?,
        ambiguous
    );
    // Stated as DER, they are the Ecdsa-Sig-Value.
    let as_der = der(&ambiguous);
    assert_eq!(
        as_der.to_ecdsa_der(EllipticCurve::P256, &limits)?,
        ambiguous
    );
    assert_eq!(
        as_der.to_ecdsa_raw(EllipticCurve::P256, &limits)?,
        [padded(&[0x11; 30], 32), padded(&[0x22; 28], 32)].concat()
    );
    // Raw bytes stated as DER are malformed, and are not taken as raw.
    let raw_form = [A3_R, A3_S].concat();
    assert_eq!(
        der(&raw_form)
            .to_ecdsa_raw(EllipticCurve::P256, &limits)
            .err()
            .map(|e| e.kind()),
        Some(ErrorKind::Malformed)
    );
    // DER bytes of another length stated as raw are the wrong length.
    let der_form = raw(&raw_form).to_ecdsa_der(EllipticCurve::P256, &limits)?;
    assert_eq!(
        refusal(raw(&der_form).to_ecdsa_raw(EllipticCurve::P256, &limits)),
        Some((ErrorKind::Malformed, RAW_LENGTH))
    );
    Ok(())
}

#[test]
fn only_an_ecdsa_encoding_converts() {
    let limits = Limits::new();
    for encoding in [E::Rsa, E::Ed25519] {
        let value = SignatureValue::new(vec![0x42; 64], encoding);
        for curve in CURVES {
            assert_eq!(
                refusal(value.to_ecdsa_der(curve, &limits)),
                Some((ErrorKind::InvalidInput, NOT_ECDSA))
            );
            assert_eq!(
                refusal(value.to_ecdsa_raw(curve, &limits)),
                Some((ErrorKind::InvalidInput, NOT_ECDSA))
            );
        }
    }
}

#[test]
fn the_stated_encoding_must_match_the_signature_algorithm() -> TestResult {
    let limits = Limits::new();
    let digests = [
        DigestAlgorithm::Sha256,
        DigestAlgorithm::Sha384,
        DigestAlgorithm::Sha512,
        DigestAlgorithm::Sha3_256,
        DigestAlgorithm::Sha3_384,
        DigestAlgorithm::Sha3_512,
    ];
    let mut algorithms = vec![SignatureAlgorithm::Ed25519];
    for digest in digests {
        algorithms.extend([
            SignatureAlgorithm::RsaPkcs1v15(digest),
            SignatureAlgorithm::RsaPss(digest),
            SignatureAlgorithm::Ecdsa(digest),
        ]);
    }
    for algorithm in algorithms {
        for encoding in [E::Der, E::Raw, E::Rsa, E::Ed25519] {
            let value = SignatureValue::new(vec![0x42; 64], encoding);
            let fits = matches!(
                (algorithm, encoding),
                (SignatureAlgorithm::Ecdsa(_), E::Der | E::Raw)
                    | (
                        SignatureAlgorithm::RsaPkcs1v15(_) | SignatureAlgorithm::RsaPss(_),
                        E::Rsa
                    )
                    | (SignatureAlgorithm::Ed25519, E::Ed25519)
            );
            let result = value.check_algorithm(algorithm, &limits);
            if fits {
                assert_eq!(result, Ok(()), "{algorithm:?} {encoding:?}");
            } else {
                assert_eq!(
                    refusal(result),
                    Some((ErrorKind::InvalidInput, ENCODING_MISMATCH)),
                    "{algorithm:?} {encoding:?}"
                );
            }
        }
    }
    Ok(())
}

#[test]
fn an_excluded_algorithm_is_not_supported_whatever_the_encoding() {
    let limits = Limits::new();
    let excluded = [
        SignatureAlgorithm::Ecdsa(DigestAlgorithm::Sha1),
        SignatureAlgorithm::RsaPkcs1v15(DigestAlgorithm::Sha1),
        SignatureAlgorithm::RsaPss(DigestAlgorithm::Sha1),
        SignatureAlgorithm::Excluded(ExcludedSignature::Dsa),
        SignatureAlgorithm::Excluded(ExcludedSignature::Ed448),
    ];
    for algorithm in excluded {
        for encoding in [E::Der, E::Raw, E::Rsa, E::Ed25519] {
            let value = SignatureValue::new(vec![0x42; 64], encoding);
            assert_eq!(
                refusal(value.check_algorithm(algorithm, &limits)),
                Some((ErrorKind::NotSupported, EXCLUDED_SIGNATURE)),
                "{algorithm:?} {encoding:?}"
            );
        }
    }
}

#[test]
fn an_ed25519_value_has_64_octets() {
    let limits = Limits::new();
    for len in [0, 32, 63, 65, 128] {
        let value = SignatureValue::new(vec![0x42; len], E::Ed25519);
        assert_eq!(
            refusal(value.check_algorithm(SignatureAlgorithm::Ed25519, &limits)),
            Some((ErrorKind::Malformed, ED25519_LENGTH)),
            "{len}"
        );
    }
    let value = SignatureValue::new(vec![0x42; 64], E::Ed25519);
    assert_eq!(
        value.check_algorithm(SignatureAlgorithm::Ed25519, &limits),
        Ok(())
    );
}

#[test]
fn the_size_limit_is_checked_first() -> TestResult {
    let limits = Limits::new().with_input_size(InputKind::SignatureValue, 63)?;
    let rsa = SignatureAlgorithm::RsaPkcs1v15(DigestAlgorithm::Sha256);
    let ecdsa = SignatureAlgorithm::Ecdsa(DigestAlgorithm::Sha256);
    // 64 octets, one above the limit, refused before anything else: a
    // valid raw value, a value of the wrong encoding and an excluded
    // algorithm alike.
    let value = raw(&[A3_R, A3_S].concat());
    let limit = Some(ErrorKind::LimitExceeded);
    assert_eq!(
        value
            .to_ecdsa_der(EllipticCurve::P256, &limits)
            .err()
            .map(|e| e.kind()),
        limit
    );
    assert_eq!(
        value
            .to_ecdsa_raw(EllipticCurve::P256, &limits)
            .err()
            .map(|e| e.kind()),
        limit
    );
    assert_eq!(
        value
            .check_algorithm(ecdsa, &limits)
            .err()
            .map(|e| e.kind()),
        limit
    );
    assert_eq!(
        value.check_algorithm(rsa, &limits).err().map(|e| e.kind()),
        limit
    );
    let sha1 = SignatureAlgorithm::Ecdsa(DigestAlgorithm::Sha1);
    assert_eq!(
        value.check_algorithm(sha1, &limits).err().map(|e| e.kind()),
        limit
    );
    let ed25519 = SignatureValue::new(vec![0x42; 64], E::Ed25519);
    assert_eq!(
        ed25519
            .check_algorithm(SignatureAlgorithm::Ed25519, &limits)
            .err()
            .map(|e| e.kind()),
        limit
    );
    let rsa_value = SignatureValue::new(vec![0x42; 64], E::Rsa);
    assert_eq!(
        rsa_value
            .to_ecdsa_der(EllipticCurve::P256, &limits)
            .err()
            .map(|e| e.kind()),
        limit
    );
    // A DER value at the limit is decoded.
    let short = sequence(&[integer(&[1]), integer(&[2])]);
    let at_limit = Limits::new().with_input_size(InputKind::SignatureValue, short.len() as u64)?;
    assert_eq!(
        der(&short).to_ecdsa_raw(EllipticCurve::P256, &at_limit)?,
        [padded(&[1], 32), padded(&[2], 32)].concat()
    );
    let below = Limits::new().with_input_size(InputKind::SignatureValue, short.len() as u64 - 1)?;
    assert_eq!(
        der(&short)
            .to_ecdsa_raw(EllipticCurve::P256, &below)
            .err()
            .map(|e| e.kind()),
        limit
    );
    Ok(())
}

fn curve_strategy() -> impl Strategy<Value = EllipticCurve> {
    prop::sample::select(CURVES.to_vec())
}

/// A raw value of the right length for its curve, with runs of zero
/// octets at the start of r and s more often than chance gives.
fn raw_strategy() -> impl Strategy<Value = (EllipticCurve, Vec<u8>)> {
    curve_strategy().prop_flat_map(|curve| {
        let len = scalar_len(curve);
        let half =
            (0..=len, prop::collection::vec(any::<u8>(), len)).prop_map(|(zeros, mut bytes)| {
                bytes
                    .iter_mut()
                    .take(zeros / 2)
                    .for_each(|octet| *octet = 0);
                bytes
            });
        (Just(curve), half.clone(), half).prop_map(|(curve, r, s)| (curve, [r, s].concat()))
    })
}

proptest! {
    #[test]
    fn raw_values_convert_to_der_and_back_exactly((curve, raw_form) in raw_strategy()) {
        let limits = Limits::new();
        let der_form = raw(&raw_form).to_ecdsa_der(curve, &limits);
        prop_assert!(der_form.is_ok(), "{:?}", der_form);
        let der_form = der_form.unwrap_or_default();
        prop_assert_eq!(der(&der_form).to_ecdsa_raw(curve, &limits), Ok(raw_form.clone()));
        prop_assert_eq!(der(&der_form).to_ecdsa_der(curve, &limits), Ok(der_form.clone()));
        prop_assert_eq!(raw(&raw_form).to_ecdsa_raw(curve, &limits), Ok(raw_form));
    }

    #[test]
    fn any_bytes_stated_as_der_convert_exactly_or_are_refused(
        curve in curve_strategy(),
        bytes in prop::collection::vec(any::<u8>(), 0..160),
    ) {
        let limits = Limits::new();
        let value = der(&bytes);
        match value.to_ecdsa_raw(curve, &limits) {
            Ok(raw_form) => {
                prop_assert_eq!(raw_form.len(), 2 * scalar_len(curve));
                // Only canonical DER is accepted, so the conversion back
                // gives the same bytes.
                prop_assert_eq!(raw(&raw_form).to_ecdsa_der(curve, &limits), Ok(bytes.clone()));
                prop_assert_eq!(value.to_ecdsa_der(curve, &limits), Ok(bytes));
            }
            Err(error) => {
                prop_assert!(matches!(error.kind(), ErrorKind::Malformed | ErrorKind::LimitExceeded));
                prop_assert_eq!(value.to_ecdsa_der(curve, &limits).err(), Some(error));
            }
        }
    }

    #[test]
    fn any_bytes_stated_as_raw_convert_only_at_the_length_of_the_curve(
        curve in curve_strategy(),
        bytes in prop::collection::vec(any::<u8>(), 0..160),
    ) {
        let limits = Limits::new();
        let converted = raw(&bytes).to_ecdsa_der(curve, &limits);
        prop_assert_eq!(converted.is_ok(), bytes.len() == 2 * scalar_len(curve));
    }

    #[test]
    fn a_wrong_octet_in_a_der_value_is_refused_or_gives_another_value(
        (curve, raw_form) in raw_strategy(),
        position in any::<prop::sample::Index>(),
        flip in 1..=255u8,
    ) {
        let limits = Limits::new();
        let der_form = raw(&raw_form).to_ecdsa_der(curve, &limits).unwrap_or_default();
        let mut altered = der_form.clone();
        let index = position.index(altered.len());
        if let Some(octet) = altered.get_mut(index) {
            *octet ^= flip;
        }
        match der(&altered).to_ecdsa_raw(curve, &limits) {
            Ok(other) => {
                prop_assert_ne!(&other, &raw_form);
                prop_assert_eq!(raw(&other).to_ecdsa_der(curve, &limits), Ok(altered));
            }
            Err(error) => prop_assert!(matches!(error.kind(), ErrorKind::Malformed | ErrorKind::LimitExceeded)),
        }
    }
}
