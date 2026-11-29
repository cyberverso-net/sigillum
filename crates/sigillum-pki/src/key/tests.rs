use proptest::prelude::*;
use signature::hazmat::PrehashSigner;

use super::*;
use crate::algorithm::DigestAlgorithm;

type TestResult = Result<(), Box<dyn std::error::Error>>;

use DigestAlgorithm as D;
use SignatureAlgorithm as S;

const DIGESTS: [DigestAlgorithm; 6] = [
    D::Sha256,
    D::Sha384,
    D::Sha512,
    D::Sha3_256,
    D::Sha3_384,
    D::Sha3_512,
];

fn hex(text: &str) -> Vec<u8> {
    let digits: Vec<u8> = text
        .bytes()
        .filter(u8::is_ascii_hexdigit)
        .map(|c| match c {
            b'0'..=b'9' => c - b'0',
            b'a'..=b'f' => c - b'a' + 10,
            _ => c - b'A' + 10,
        })
        .collect();
    digits
        .chunks(2)
        .map(|pair| pair[0] << 4 | pair[1])
        .collect()
}

/// A DER value with its length in the short or long form.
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

fn oid(contents: &str) -> Vec<u8> {
    tlv(0x06, &hex(contents))
}

/// A `SubjectPublicKeyInfo` of an algorithm identifier and the octets of
/// its BIT STRING, with no unused bits.
fn spki(identifier: &[u8], key: &[u8]) -> Vec<u8> {
    let mut bits = vec![0];
    bits.extend_from_slice(key);
    let mut contents = identifier.to_vec();
    contents.extend(tlv(0x03, &bits));
    tlv(0x30, &contents)
}

const ED25519_OID: &str = "2b6570";
const EC_PUBLIC_KEY_OID: &str = "2a8648ce3d0201";
const P256_OID: &str = "2a8648ce3d030107";
const P384_OID: &str = "2b81040022";
const P521_OID: &str = "2b81040023";
const RSA_OID: &str = "2a864886f70d010101";

fn ed25519_spki(key: &[u8]) -> Vec<u8> {
    spki(&tlv(0x30, &oid(ED25519_OID)), key)
}

fn ec_spki(curve: &str, point: &[u8]) -> Vec<u8> {
    let mut identifier = oid(EC_PUBLIC_KEY_OID);
    identifier.extend(oid(curve));
    spki(&tlv(0x30, &identifier), point)
}

fn rsa_spki(modulus: &[u8], exponent: &[u8]) -> Vec<u8> {
    let mut identifier = oid(RSA_OID);
    identifier.extend([0x05, 0x00]);
    let mut key = tlv(0x02, modulus);
    key.extend(tlv(0x02, exponent));
    spki(&tlv(0x30, &identifier), &tlv(0x30, &key))
}

fn kind<T>(result: Result<T, Error>) -> Option<ErrorKind> {
    result.err().map(|error| error.kind())
}

fn verify(
    algorithm: SignatureAlgorithm,
    key: &[u8],
    data: &[u8],
    signature: &[u8],
) -> Option<ErrorKind> {
    kind(algorithm.verify(key, data, signature, &Limits::new()))
}

// RFC 8032, section 7.1, TEST 1 to TEST 3.
const RFC_8032: [(&str, &str, &str); 3] = [
    (
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
        "",
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
    ),
    (
        "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
        "72",
        "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
    ),
    (
        "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
        "af82",
        "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
    ),
];

/// The order of the group, L (RFC 8032, section 5.1), little-endian.
const ED25519_L: &str = "edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010";

/// The encodings of the eight points of small order, those of order 1, 2,
/// 4 and 8, each with the sign bit that its x-coordinate takes.
const SMALL_ORDER: [&str; 8] = [
    "0100000000000000000000000000000000000000000000000000000000000000",
    "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000080",
    "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
    "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
    "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
    "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
];

#[test]
fn ed25519_gives_the_known_answers_of_rfc_8032() {
    for (key, message, signature) in RFC_8032 {
        let key = ed25519_spki(&hex(key));
        assert_eq!(
            verify(S::Ed25519, &key, &hex(message), &hex(signature)),
            None
        );
        let mut other = hex(message);
        other.push(0);
        assert_eq!(
            verify(S::Ed25519, &key, &other, &hex(signature)),
            Some(ErrorKind::SignatureMismatch)
        );
    }
}

#[test]
fn ed25519_refuses_s_out_of_range_and_other_lengths() {
    let (key, message, signature) = RFC_8032[0];
    let key = ed25519_spki(&hex(key));
    let signature = hex(signature);
    // S + L is the same scalar, not reduced: RFC 8032, section 5.1.7,
    // step 1, requires 0 <= S < L.
    let mut unreduced = signature.clone();
    let mut carry = 0u16;
    for (octet, l) in unreduced[32..].iter_mut().zip(hex(ED25519_L)) {
        let sum = u16::from(*octet) + u16::from(l) + carry;
        *octet = sum as u8;
        carry = sum >> 8;
    }
    assert_eq!(carry, 0);
    assert_eq!(
        verify(S::Ed25519, &key, &hex(message), &unreduced),
        Some(ErrorKind::SignatureMismatch)
    );
    // S = L exactly, and the highest bits set.
    let mut at_l = signature[..32].to_vec();
    at_l.extend(hex(ED25519_L));
    assert_eq!(
        verify(S::Ed25519, &key, &hex(message), &at_l),
        Some(ErrorKind::SignatureMismatch)
    );
    let mut high = signature.clone();
    high[63] |= 0xe0;
    assert_eq!(
        verify(S::Ed25519, &key, &hex(message), &high),
        Some(ErrorKind::SignatureMismatch)
    );
    for len in [0, 63, 65] {
        let mut other = signature.clone();
        other.resize(len, 0);
        assert_eq!(
            verify(S::Ed25519, &key, &hex(message), &other),
            Some(ErrorKind::SignatureMismatch),
            "{len}"
        );
    }
}

#[test]
fn ed25519_refuses_a_non_canonical_or_small_order_r() {
    let (key, message, signature) = RFC_8032[0];
    let key = ed25519_spki(&hex(key));
    let s_half = hex(signature)[32..].to_vec();
    // The identity written with y = p + 1, which is not canonical, and
    // canonical points of small order, which strict verification refuses.
    let r_values = [
        "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        SMALL_ORDER[0],
        SMALL_ORDER[4],
    ];
    for r in r_values {
        let mut value = hex(r);
        value.extend(&s_half);
        assert_eq!(
            verify(S::Ed25519, &key, &hex(message), &value),
            Some(ErrorKind::SignatureMismatch),
            "{r}"
        );
    }
}

/// p = 2^255 - 19, little-endian.
const ED25519_P: &str = "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f";

#[test]
fn ed25519_keys_of_small_order_are_not_supported() -> TestResult {
    for key in SMALL_ORDER {
        let spki = ed25519_spki(&hex(key));
        let decoded = PublicKey::from_der(&spki, &Limits::new())?;
        assert_eq!(decoded.key_type(), PublicKeyType::Ed25519, "{key}");
        // R the identity and S zero satisfy the equation for any message
        // under a key of order 1, and are still refused.
        let mut signature = hex(SMALL_ORDER[0]);
        signature.extend([0; 32]);
        for message in [&b""[..], b"any message"] {
            assert_eq!(
                verify(S::Ed25519, &spki, message, &signature),
                Some(ErrorKind::NotSupported),
                "{key}"
            );
        }
    }
    Ok(())
}

#[test]
fn ed25519_keys_that_do_not_decode_are_malformed() {
    let keys = [
        // y = p, and y = p + 1, the identity written with y >= p.
        ED25519_P.to_owned(),
        "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f".to_owned(),
        // x = 0 with the sign bit set (RFC 8032, section 5.1.3, step 4).
        "0100000000000000000000000000000000000000000000000000000000000080".to_owned(),
        // y = 2 is not the y-coordinate of a point.
        "0200000000000000000000000000000000000000000000000000000000000000".to_owned(),
    ];
    for key in &keys {
        assert_eq!(
            kind(PublicKey::from_der(
                &ed25519_spki(&hex(key)),
                &Limits::new()
            )),
            Some(ErrorKind::Malformed),
            "{key}"
        );
    }
    let good = hex(RFC_8032[0].0);
    for len in [0, 31, 33] {
        let mut key = good.clone();
        key.resize(len, 0);
        assert_eq!(
            kind(PublicKey::from_der(&ed25519_spki(&key), &Limits::new())),
            Some(ErrorKind::Malformed)
        );
    }
    // Parameters present: RFC 8410, section 3, "MUST be absent".
    let mut identifier = oid(ED25519_OID);
    identifier.extend([0x05, 0x00]);
    assert_eq!(
        kind(PublicKey::from_der(
            &spki(&tlv(0x30, &identifier), &good),
            &Limits::new()
        )),
        Some(ErrorKind::Malformed)
    );
    // Unused bits in the BIT STRING.
    let mut spki = ed25519_spki(&good);
    spki[11] = 1;
    assert_eq!(
        kind(PublicKey::from_der(&spki, &Limits::new())),
        Some(ErrorKind::Malformed)
    );
}

/// Signs a digest with an ECDSA test key, giving the DER of the value.
type Signer = Box<dyn Fn(&[u8]) -> Vec<u8>>;

/// A fixed ECDSA signing key on each curve, its public key in SEC1 form,
/// uncompressed or compressed, and a signer over a digest.
fn ecdsa_key(curve: EllipticCurve, compressed: bool) -> (Vec<u8>, Signer) {
    match curve {
        EllipticCurve::P256 => {
            let key =
                p256::ecdsa::SigningKey::from_slice(&[0x11; 32]).unwrap_or_else(|_| unreachable!());
            let point = key
                .verifying_key()
                .to_sec1_point(compressed)
                .as_bytes()
                .to_vec();
            (
                ec_spki(P256_OID, &point),
                Box::new(move |digest| {
                    let signature: p256::ecdsa::Signature =
                        key.sign_prehash(digest).unwrap_or_else(|_| unreachable!());
                    signature.to_der().as_bytes().to_vec()
                }),
            )
        }
        EllipticCurve::P384 => {
            let key =
                p384::ecdsa::SigningKey::from_slice(&[0x22; 48]).unwrap_or_else(|_| unreachable!());
            let point = key
                .verifying_key()
                .to_sec1_point(compressed)
                .as_bytes()
                .to_vec();
            (
                ec_spki(P384_OID, &point),
                Box::new(move |digest| {
                    let signature: p384::ecdsa::Signature =
                        key.sign_prehash(digest).unwrap_or_else(|_| unreachable!());
                    signature.to_der().as_bytes().to_vec()
                }),
            )
        }
        _ => {
            let mut scalar = [0x33; 66];
            scalar[0] = 0;
            let key =
                p521::ecdsa::SigningKey::from_slice(&scalar).unwrap_or_else(|_| unreachable!());
            let point = p521::ecdsa::VerifyingKey::from(&key)
                .to_sec1_point(compressed)
                .as_bytes()
                .to_vec();
            (
                ec_spki(P521_OID, &point),
                Box::new(move |digest| {
                    let signature: p521::ecdsa::Signature =
                        key.sign_prehash(digest).unwrap_or_else(|_| unreachable!());
                    signature.to_der().as_bytes().to_vec()
                }),
            )
        }
    }
}

const CURVES: [EllipticCurve; 3] = [
    EllipticCurve::P256,
    EllipticCurve::P384,
    EllipticCurve::P521,
];

#[test]
fn ecdsa_verifies_every_digest_on_every_curve_in_both_point_forms() -> TestResult {
    for curve in CURVES {
        for compressed in [false, true] {
            let (key, sign) = ecdsa_key(curve, compressed);
            assert_eq!(
                PublicKey::from_der(&key, &Limits::new())?.key_type(),
                PublicKeyType::Ec(curve)
            );
            for digest in DIGESTS {
                let data = b"data to be signed";
                let signature = sign(&digest.digest(data)?);
                assert_eq!(
                    verify(S::Ecdsa(digest), &key, data, &signature),
                    None,
                    "{curve:?} {digest:?}"
                );
                assert_eq!(
                    verify(S::Ecdsa(digest), &key, b"other data", &signature),
                    Some(ErrorKind::SignatureMismatch),
                    "{curve:?} {digest:?}"
                );
                // Another digest of the same data gives another value.
                let other = if digest == D::Sha256 {
                    D::Sha384
                } else {
                    D::Sha256
                };
                assert_eq!(
                    verify(S::Ecdsa(other), &key, data, &signature),
                    Some(ErrorKind::SignatureMismatch)
                );
            }
        }
    }
    Ok(())
}

/// The DER of an `Ecdsa-Sig-Value` from the contents of its two INTEGERs.
fn ecdsa_value(r: &[u8], s: &[u8]) -> Vec<u8> {
    let mut contents = tlv(0x02, r);
    contents.extend(tlv(0x02, s));
    tlv(0x30, &contents)
}

#[test]
fn ecdsa_values_out_of_range_do_not_verify() -> TestResult {
    let (key, sign) = ecdsa_key(EllipticCurve::P256, false);
    let data = b"data";
    let good = sign(&D::Sha256.digest(data)?);
    // The two INTEGERs of the good value.
    let r_len = usize::from(good[3]);
    let r = good[4..4 + r_len].to_vec();
    let s = good[6 + r_len..].to_vec();
    assert_eq!(
        verify(S::Ecdsa(D::Sha256), &key, data, &ecdsa_value(&r, &s)),
        None
    );
    // The order n of P-256, as the curve implementation gives it.
    let n = <p256::NistP256 as elliptic_curve::Curve>::ORDER
        .to_be_bytes()
        .as_ref()
        .to_vec();
    assert_eq!(n.len(), 32);
    let mut n_with_zero = vec![0];
    n_with_zero.extend(&n);
    let mut long = vec![0x01];
    long.extend([0; 32]);
    let cases: [(&str, Vec<u8>); 8] = [
        ("r zero", ecdsa_value(&[0], &s)),
        ("s zero", ecdsa_value(&r, &[0])),
        ("r equal to n", ecdsa_value(&n_with_zero, &s)),
        ("s equal to n", ecdsa_value(&r, &n_with_zero)),
        ("r negative", ecdsa_value(&[0xff], &s)),
        ("r negative in two octets", ecdsa_value(&[0xff, 0x01], &s)),
        ("s negative", ecdsa_value(&r, &[0x80, 0x01])),
        ("r longer than the order", ecdsa_value(&long, &s)),
    ];
    for (name, value) in cases {
        assert_eq!(
            verify(S::Ecdsa(D::Sha256), &key, data, &value),
            Some(ErrorKind::SignatureMismatch),
            "{name}"
        );
    }
    // n - s verifies too, as ADR-0026, decision 6, point 2, records.
    let value = p256::ecdsa::Signature::from_der(&good)?;
    let (r_scalar, s_scalar) = value.split_scalars();
    let negated =
        p256::ecdsa::Signature::from_scalars(r_scalar.to_bytes(), (-*s_scalar).to_bytes())?;
    assert_ne!(negated, value);
    assert_eq!(
        verify(S::Ecdsa(D::Sha256), &key, data, negated.to_der().as_bytes()),
        None
    );
    Ok(())
}

#[test]
fn ecdsa_values_that_are_not_der_are_malformed() -> TestResult {
    let (key, sign) = ecdsa_key(EllipticCurve::P256, false);
    let data = b"data";
    let good = sign(&D::Sha256.digest(data)?);
    let r_len = usize::from(good[3]);
    let r = good[4..4 + r_len].to_vec();
    let s = good[6 + r_len..].to_vec();
    let mut trailing = good.clone();
    trailing.push(0);
    let mut long_length = vec![0x30, 0x81, good[1]];
    long_length.extend(&good[2..]);
    let mut padded_r = vec![0];
    padded_r.extend(&r);
    if padded_r[1] & 0x80 != 0 {
        padded_r.insert(0, 0);
    }
    let mut set = good.clone();
    set[0] = 0x31;
    let mut three = good[2..].to_vec();
    three.extend(tlv(0x02, &[1]));
    let cases: [(&str, Vec<u8>); 8] = [
        ("empty", Vec::new()),
        ("trailing octet", trailing),
        ("long form of a short length", long_length),
        ("r not in the fewest octets", ecdsa_value(&padded_r, &s)),
        ("a SET", set),
        ("three integers", tlv(0x30, &three)),
        ("one integer", tlv(0x30, &tlv(0x02, &r))),
        ("raw r and s", {
            let mut raw = vec![0; 64];
            raw[32 - r.len().min(32)..32].copy_from_slice(&r[r.len().saturating_sub(32)..]);
            raw
        }),
    ];
    for (name, value) in cases {
        assert_eq!(
            verify(S::Ecdsa(D::Sha256), &key, data, &value),
            Some(ErrorKind::Malformed),
            "{name}"
        );
    }
    // A negative r not in the fewest octets.
    assert_eq!(
        verify(
            S::Ecdsa(D::Sha256),
            &key,
            data,
            &ecdsa_value(&[0xff, 0x80], &s)
        ),
        Some(ErrorKind::Malformed)
    );
    // An empty INTEGER.
    assert_eq!(
        verify(S::Ecdsa(D::Sha256), &key, data, &ecdsa_value(&[], &s)),
        Some(ErrorKind::Malformed)
    );
    Ok(())
}

#[test]
fn elliptic_curve_keys_that_are_not_points_are_malformed() {
    let (key, _) = ecdsa_key(EllipticCurve::P256, false);
    let point = key[key.len() - 65..].to_vec();
    let mut off_curve = point.clone();
    off_curve[64] ^= 1;
    let mut hybrid = point.clone();
    hybrid[0] = 0x06;
    let cases: [(&str, Vec<u8>); 6] = [
        ("off the curve", off_curve),
        ("hybrid form", hybrid),
        ("point at infinity", vec![0x00]),
        ("empty", Vec::new()),
        ("truncated", point[..64].to_vec()),
        ("x of P-384 size", {
            let mut long = point.clone();
            long.extend([0; 32]);
            long
        }),
    ];
    for (name, point) in cases {
        assert_eq!(
            kind(PublicKey::from_der(
                &ec_spki(P256_OID, &point),
                &Limits::new()
            )),
            Some(ErrorKind::Malformed),
            "{name}"
        );
    }
    // The P-256 point given as a P-384 key.
    assert_eq!(
        kind(PublicKey::from_der(
            &ec_spki(P384_OID, &point),
            &Limits::new()
        )),
        Some(ErrorKind::Malformed)
    );
    // Parameters absent: RFC 5480, section 2.1.1, "MUST always be present".
    let identifier = tlv(0x30, &oid(EC_PUBLIC_KEY_OID));
    assert_eq!(
        kind(PublicKey::from_der(
            &spki(&identifier, &point),
            &Limits::new()
        )),
        Some(ErrorKind::Malformed)
    );
}

#[test]
fn other_curves_and_forms_of_parameters_are_not_supported() {
    let (key, _) = ecdsa_key(EllipticCurve::P256, false);
    let point = key[key.len() - 65..].to_vec();
    let with_parameters = |parameters: &[u8]| {
        let mut identifier = oid(EC_PUBLIC_KEY_OID);
        identifier.extend_from_slice(parameters);
        spki(&tlv(0x30, &identifier), &point)
    };
    let cases: [(&str, Vec<u8>); 4] = [
        ("secp256k1", with_parameters(&oid("2b8104000a"))),
        (
            "brainpoolP256r1",
            with_parameters(&oid("2b2403030208010107")),
        ),
        ("implicitCurve", with_parameters(&[0x05, 0x00])),
        (
            "specifiedCurve",
            with_parameters(&tlv(0x30, &tlv(0x02, &[1]))),
        ),
    ];
    for (name, spki) in cases {
        assert_eq!(
            kind(PublicKey::from_der(&spki, &Limits::new())),
            Some(ErrorKind::NotSupported),
            "{name}"
        );
    }
}

#[test]
fn other_key_algorithms_are_not_supported() {
    let key = [0x42; 32];
    let cases = [
        ("Ed448", "2b6571"),
        ("X25519", "2b656e"),
        ("DSA", "2a8648ce380401"),
        ("id-RSASSA-PSS", "2a864886f70d01010a"),
        ("id-ecDH", "2b8104010c"),
    ];
    for (name, algorithm) in cases {
        let spki = spki(&tlv(0x30, &oid(algorithm)), &key);
        assert_eq!(
            kind(PublicKey::from_der(&spki, &Limits::new())),
            Some(ErrorKind::NotSupported),
            "{name}"
        );
    }
}

/// The 2047-bit RSA key and the RSA PKCS#1 v1.5 signature with SHA-256 of
/// `sigillum` below were made with OpenSSL for these tests.
const RSA_2047: &str = "30820121300d06092a864886f70d01010105000382010e0030820109028201005fcea82034c11c7d0025192b1e939fc48d25653ee1157043adf72fdba41e766cc9ddc7fc1279311e41c7819e476d28fe30eca72100aaa4a3ce5688f40d8708bf805c935cf287112015687dfe8644b28c7634345383fad3b6dfd3048c4342c3cdec145e94fdbb2a7074723362e37c941d55ddf7ae72a9863fab05e35aea2ff6b19411676e1c276046485b53ac0544dc8fee813a0177ecda19423bd5e85ef18c10e5e77c96d8475388d963283f69158364687c0b83f2a6a5cc5e730d7b2ac46a2467479bf2c4c8c137f5af53a9941a3126a1989c475c53fbfd751cf042bfec799933b74cc24ddbf71f2573a44458470e05098e0d4ef7341107d675712e5c35d8d50203010001";
const RSA_2047_SIGNATURE: &str = "0ca51cdd3478a9b4a0bc084ff4d9c5b5e438f1a230c12f4577eb2fac35c6e2b2032c9c0bd14e0d414e8013879305afefd05e9c304600d23d4f7fffb20bfb2ce1ac8e2563cff5b73cc61005c89976204a1501cbdda9ccd5d00354fd5f38be4959409b9aaafc564e7e9f94f3c0e78c921e9fbd0172a5bf06ce8661f40cc245938f3d81a150aa95fdcfb5e491503e33d68074b3a07013817352fd371eacf16a3c8ae9194a16f6ce8008b67c6e67358bf6281a024bd432b5069c17fb64cefc1796888d900c30a2b3ee78e71572240071f7d30bae23500c229c9412135676faf85bf89599ed984135ec660a703fa701f9e7c3aa5352b562c09130ec56ed90c49e3233";

#[test]
fn rsa_keys_below_2048_bits_are_not_supported() -> TestResult {
    assert_eq!(PublicKey::MINIMUM_RSA_MODULUS_BITS, 2048);
    let key = hex(RSA_2047);
    assert_eq!(
        PublicKey::from_der(&key, &Limits::new())?.key_type(),
        PublicKeyType::Rsa { modulus_bits: 2047 }
    );
    let signature = hex(RSA_2047_SIGNATURE);
    for algorithm in [S::RsaPkcs1v15(D::Sha256), S::RsaPss(D::Sha256)] {
        assert_eq!(
            verify(algorithm, &key, b"sigillum", &signature),
            Some(ErrorKind::NotSupported)
        );
    }
    Ok(())
}

/// The contents of the INTEGER of an odd modulus of `bits` bits.
fn modulus(bits: usize) -> Vec<u8> {
    let len = bits.div_ceil(8);
    let mut n = vec![0xc5; len];
    n[0] = 0xff >> (8 * len - bits);
    // The INTEGER takes a leading zero octet when its top bit is set.
    if n[0] & 0x80 != 0 {
        n.insert(0, 0);
    }
    n
}

#[test]
fn rsa_keys_have_their_modulus_length_and_limits() -> TestResult {
    assert_eq!(PublicKey::MAXIMUM_RSA_MODULUS_BITS, 8192);
    for bits in [2048, 3072, 4095, 8192] {
        let key = rsa_spki(&modulus(bits), &[0x01, 0x00, 0x01]);
        assert_eq!(
            PublicKey::from_der(&key, &Limits::new())?.key_type(),
            PublicKeyType::Rsa {
                modulus_bits: bits as u32
            }
        );
    }
    assert_eq!(
        kind(PublicKey::from_der(
            &rsa_spki(&modulus(8193), &[0x01, 0x00, 0x01]),
            &Limits::new()
        )),
        Some(ErrorKind::NotSupported)
    );
    // A public exponent above 2^33 - 1.
    assert_eq!(
        kind(PublicKey::from_der(
            &rsa_spki(&modulus(2048), &[0x02, 0x00, 0x00, 0x00, 0x01]),
            &Limits::new()
        )),
        Some(ErrorKind::NotSupported)
    );
    assert!(
        PublicKey::from_der(
            &rsa_spki(&modulus(2048), &[0x01, 0xff, 0xff, 0xff, 0xff]),
            &Limits::new()
        )
        .is_ok()
    );
    Ok(())
}

#[test]
fn rsa_keys_in_other_forms_are_malformed() {
    let n = modulus(2048);
    let mut even = n.clone();
    if let Some(last) = even.last_mut() {
        *last &= 0xfe;
    }
    let mut padded = vec![0];
    padded.extend(&n);
    let mut negative = n.clone();
    negative.remove(0);
    let cases: [(&str, Vec<u8>); 7] = [
        ("even modulus", rsa_spki(&even, &[0x01, 0x00, 0x01])),
        ("even exponent", rsa_spki(&n, &[0x01, 0x00, 0x00])),
        ("exponent of one", rsa_spki(&n, &[0x01])),
        ("negative modulus", rsa_spki(&negative, &[0x01, 0x00, 0x01])),
        (
            "modulus not in the fewest octets",
            rsa_spki(&padded, &[0x01, 0x00, 0x01]),
        ),
        ("negative exponent", rsa_spki(&n, &[0x81, 0x00, 0x01])),
        ("empty exponent", rsa_spki(&n, &[])),
    ];
    for (name, key) in cases {
        assert_eq!(
            kind(PublicKey::from_der(&key, &Limits::new())),
            Some(ErrorKind::Malformed),
            "{name}"
        );
    }
    // Parameters absent: RFC 3279, section 2.3.1, "MUST have ASN.1 type
    // NULL".
    let mut key = tlv(0x02, &n);
    key.extend(tlv(0x02, &[0x01, 0x00, 0x01]));
    let absent = spki(&tlv(0x30, &oid(RSA_OID)), &tlv(0x30, &key));
    assert_eq!(
        kind(PublicKey::from_der(&absent, &Limits::new())),
        Some(ErrorKind::Malformed)
    );
    // The BIT STRING does not hold an RSAPublicKey, or holds more.
    let mut identifier = oid(RSA_OID);
    identifier.extend([0x05, 0x00]);
    let identifier = tlv(0x30, &identifier);
    let mut trailing = tlv(0x30, &key);
    trailing.push(0);
    for bits in [
        tlv(0x04, &n),
        trailing,
        Vec::new(),
        tlv(0x30, &tlv(0x02, &n)),
    ] {
        assert_eq!(
            kind(PublicKey::from_der(
                &spki(&identifier, &bits),
                &Limits::new()
            )),
            Some(ErrorKind::Malformed)
        );
    }
}

#[test]
fn rsa_values_of_the_wrong_length_do_not_verify() {
    let key = rsa_spki(&modulus(2048), &[0x01, 0x00, 0x01]);
    for len in [0, 255, 257] {
        for algorithm in [S::RsaPkcs1v15(D::Sha256), S::RsaPss(D::Sha256)] {
            assert_eq!(
                verify(algorithm, &key, b"data", &vec![1; len]),
                Some(ErrorKind::SignatureMismatch),
                "{len}"
            );
        }
    }
    // k octets, but not a signature, and one at least the modulus.
    for algorithm in [S::RsaPkcs1v15(D::Sha3_512), S::RsaPss(D::Sha512)] {
        assert_eq!(
            verify(algorithm, &key, b"data", &[1; 256]),
            Some(ErrorKind::SignatureMismatch)
        );
        assert_eq!(
            verify(algorithm, &key, b"data", &[0xff; 256]),
            Some(ErrorKind::SignatureMismatch)
        );
    }
}

#[test]
fn a_key_of_another_type_than_the_algorithm_is_invalid_input() {
    let ed25519 = ed25519_spki(&hex(RFC_8032[0].0));
    let (ec, _) = ecdsa_key(EllipticCurve::P384, false);
    let rsa = rsa_spki(&modulus(2048), &[0x01, 0x00, 0x01]);
    let rsa_short = hex(RSA_2047);
    let small_order = ed25519_spki(&hex(SMALL_ORDER[4]));
    let cases: [(SignatureAlgorithm, &[u8]); 10] = [
        (S::Ed25519, &ec),
        (S::Ed25519, &rsa),
        (S::Ecdsa(D::Sha256), &ed25519),
        (S::Ecdsa(D::Sha384), &rsa),
        (S::RsaPkcs1v15(D::Sha256), &ec),
        (S::RsaPss(D::Sha256), &ed25519),
        // The type is checked before the restrictions of the key.
        (S::Ecdsa(D::Sha256), &rsa_short),
        (S::RsaPss(D::Sha256), &small_order),
        (S::RsaPkcs1v15(D::Sha512), &small_order),
        (S::Ecdsa(D::Sha512), &small_order),
    ];
    for (algorithm, key) in cases {
        assert_eq!(
            verify(algorithm, key, b"data", &[0; 64]),
            Some(ErrorKind::InvalidInput),
            "{algorithm:?}"
        );
    }
}

#[test]
fn excluded_algorithms_are_not_supported_before_the_key_is_read() {
    for algorithm in [
        S::RsaPkcs1v15(D::Sha1),
        S::RsaPss(D::Excluded(crate::ExcludedDigest::Md5)),
        S::Ecdsa(D::Sha1),
        S::Excluded(crate::ExcludedSignature::Dsa),
        S::Excluded(crate::ExcludedSignature::Ed448),
    ] {
        assert_eq!(
            verify(algorithm, b"not a key", b"data", b""),
            Some(ErrorKind::NotSupported),
            "{algorithm:?}"
        );
    }
}

#[test]
fn encodings_that_are_not_a_subject_public_key_info_are_malformed() {
    let good = ed25519_spki(&hex(RFC_8032[0].0));
    let mut trailing = good.clone();
    trailing.push(0);
    let mut set = good.clone();
    set[0] = 0x31;
    let mut octet_string = good.clone();
    octet_string[11 - 2] = 0x04;
    let identifier = tlv(0x30, &oid(ED25519_OID));
    let mut three = identifier.clone();
    three.extend(tlv(0x03, &[0; 33]));
    three.extend([0x05, 0x00]);
    let cases: [(&str, Vec<u8>); 8] = [
        ("empty", Vec::new()),
        ("trailing octet", trailing),
        ("a SET", set),
        ("an OCTET STRING for the key", octet_string),
        ("no key", tlv(0x30, &identifier)),
        ("a third value", tlv(0x30, &three)),
        ("an empty BIT STRING", {
            let mut contents = identifier.clone();
            contents.extend([0x03, 0x00]);
            tlv(0x30, &contents)
        }),
        ("truncated", good[..good.len() - 1].to_vec()),
    ];
    for (name, value) in cases {
        assert_eq!(
            kind(PublicKey::from_der(&value, &Limits::new())),
            Some(ErrorKind::Malformed),
            "{name}"
        );
    }
}

#[test]
fn a_key_at_the_size_limit_is_decoded_and_a_longer_one_is_refused() -> TestResult {
    let key = ed25519_spki(&hex(RFC_8032[0].0));
    let limits =
        Limits::new().with_input_size(InputKind::SubjectPublicKeyInfo, key.len() as u64)?;
    assert!(PublicKey::from_der(&key, &limits).is_ok());
    let mut longer = key.clone();
    longer.push(0);
    assert_eq!(
        kind(PublicKey::from_der(&longer, &limits)),
        Some(ErrorKind::LimitExceeded)
    );
    let limits =
        Limits::new().with_input_size(InputKind::SubjectPublicKeyInfo, key.len() as u64 - 1)?;
    assert_eq!(
        kind(PublicKey::from_der(&key, &limits)),
        Some(ErrorKind::LimitExceeded)
    );
    assert_eq!(
        kind(S::Ed25519.verify(&key, b"", &hex(RFC_8032[0].2), &limits)),
        Some(ErrorKind::LimitExceeded)
    );
    // The default is 16 KiB.
    let mut identifier = oid("2a8648ce380401");
    identifier.extend(tlv(0x04, &[0; 100]));
    let mut large = tlv(0x30, &identifier);
    large.extend(tlv(0x03, &vec![0; 16 * 1024 - 200]));
    let large = tlv(0x30, &large[..]);
    assert!(large.len() <= 16 * 1024);
    assert_eq!(
        kind(PublicKey::from_der(&large, &Limits::new())),
        Some(ErrorKind::NotSupported)
    );
    let mut too_large = large[..].to_vec();
    too_large.resize(16 * 1024 + 1, 0);
    assert_eq!(
        kind(PublicKey::from_der(&too_large, &Limits::new())),
        Some(ErrorKind::LimitExceeded)
    );
    Ok(())
}

#[test]
fn the_walk_runs_at_the_der_depth_of_the_limits() -> TestResult {
    let rsa = rsa_spki(&modulus(2048), &[0x01, 0x00, 0x01]);
    // SubjectPublicKeyInfo, AlgorithmIdentifier: two levels, and the
    // RSAPublicKey inside the BIT STRING one more of its own.
    let shallow = Limits::new().with_depth(crate::EncodingKind::Der, 1)?;
    assert_eq!(
        kind(PublicKey::from_der(&rsa, &shallow)),
        Some(ErrorKind::LimitExceeded)
    );
    let enough = Limits::new().with_depth(crate::EncodingKind::Der, 2)?;
    assert!(PublicKey::from_der(&rsa, &enough).is_ok());
    // Deep parameters of an unrecognised algorithm are walked too.
    let mut nested = vec![0x05, 0x00];
    for _ in 0..40 {
        nested = tlv(0x30, &nested);
    }
    let mut identifier = oid("2a8648ce380401");
    identifier.extend(nested);
    let deep = spki(&tlv(0x30, &identifier), &[0; 4]);
    assert_eq!(
        kind(PublicKey::from_der(&deep, &Limits::new())),
        Some(ErrorKind::LimitExceeded)
    );
    Ok(())
}

#[test]
fn errors_carry_no_location_and_the_debug_form_shows_the_type_only() -> TestResult {
    for value in [Vec::new(), vec![0x30, 0x05, 0x00], ed25519_spki(&[0; 31])] {
        let error = PublicKey::from_der(&value, &Limits::new())
            .err()
            .ok_or("decoded")?;
        assert!(error.location().is_none());
    }
    let key = PublicKey::from_der(&ed25519_spki(&hex(RFC_8032[0].0)), &Limits::new())?;
    let text = format!("{key:?}");
    assert_eq!(text, "PublicKey { key_type: Ed25519, .. }");
    Ok(())
}

proptest! {
    #[test]
    fn any_input_is_decoded_or_refused(bytes in proptest::collection::vec(any::<u8>(), 0..200)) {
        if let Err(error) = PublicKey::from_der(&bytes, &Limits::new()) {
            prop_assert!(matches!(
                error.kind(),
                ErrorKind::Malformed | ErrorKind::NotSupported | ErrorKind::LimitExceeded
            ));
            prop_assert!(error.location().is_none());
        }
    }

    #[test]
    fn an_ed25519_signature_verifies_only_over_its_data(
        seed in any::<[u8; 32]>(),
        data in proptest::collection::vec(any::<u8>(), 0..64),
        flip in any::<(usize, u8)>(),
    ) {
        let signer = ed25519_dalek::SigningKey::from_bytes(&seed);
        let key = ed25519_spki(signer.verifying_key().as_bytes());
        let signature = ed25519_dalek::Signer::sign(&signer, &data).to_bytes();
        prop_assert_eq!(verify(S::Ed25519, &key, &data, &signature), None);
        let mut altered = signature;
        let bit = flip.1 % 8;
        altered[flip.0 % 64] ^= 1 << bit;
        prop_assert_ne!(verify(S::Ed25519, &key, &data, &altered), None);
        let mut other = data.clone();
        other.push(flip.1);
        prop_assert_eq!(verify(S::Ed25519, &key, &other, &signature), Some(ErrorKind::SignatureMismatch));
    }

    #[test]
    fn an_ecdsa_signature_verifies_only_over_its_data(
        data in proptest::collection::vec(any::<u8>(), 0..64),
        digest in 0..6usize,
        curve in 0..3usize,
        last in any::<u8>(),
    ) {
        let digest = DIGESTS[digest];
        let (key, sign) = ecdsa_key(CURVES[curve], curve == 1);
        let signature = sign(&digest.digest(&data).unwrap_or_default());
        prop_assert_eq!(verify(S::Ecdsa(digest), &key, &data, &signature), None);
        let mut other = data.clone();
        other.push(last);
        prop_assert_eq!(verify(S::Ecdsa(digest), &key, &other, &signature), Some(ErrorKind::SignatureMismatch));
    }
}
