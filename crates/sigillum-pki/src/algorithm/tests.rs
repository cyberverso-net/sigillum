use proptest::prelude::*;

use super::identifier::{DIGESTS, SIGNATURES};
use super::{
    DigestAlgorithm, EllipticCurve, ExcludedDigest, ExcludedSignature, SignatureAlgorithm,
};
use crate::{EncodingKind, Error, ErrorKind, InputKind, Limits, ObjectIdentifier};

type TestResult = Result<(), Box<dyn std::error::Error>>;

/// The result of a helper of the tests.
type Made<T> = Result<T, Box<dyn std::error::Error>>;

use DigestAlgorithm as D;
use SignatureAlgorithm as S;

/// The six supported digests.
const SUPPORTED: [DigestAlgorithm; 6] = [
    D::Sha256,
    D::Sha384,
    D::Sha512,
    D::Sha3_256,
    D::Sha3_384,
    D::Sha3_512,
];

/// The excluded digests.
const EXCLUDED: [ExcludedDigest; 9] = [
    ExcludedDigest::Md2,
    ExcludedDigest::Md5,
    ExcludedDigest::Sha224,
    ExcludedDigest::Sha512_224,
    ExcludedDigest::Sha512_256,
    ExcludedDigest::Sha3_224,
    ExcludedDigest::Shake128,
    ExcludedDigest::Shake256,
    ExcludedDigest::Ripemd160,
];

/// The excluded signature algorithms of their own.
const EXCLUDED_SIGNATURES: [ExcludedSignature; 5] = [
    ExcludedSignature::Dsa,
    ExcludedSignature::Ed448,
    ExcludedSignature::MlDsa,
    ExcludedSignature::SlhDsa,
    ExcludedSignature::RsaPssParameters,
];

/// Every supported signature algorithm: 6 digests for each of the three
/// families, and Ed25519.
fn supported_signatures() -> Vec<SignatureAlgorithm> {
    let mut all = Vec::new();
    for digest in SUPPORTED {
        all.extend([S::RsaPkcs1v15(digest), S::RsaPss(digest), S::Ecdsa(digest)]);
    }
    all.push(S::Ed25519);
    all
}

/// The DER of an object identifier, from its dotted text through
/// `const-oid`, an encoder independent of sigillum's own.
fn oid(text: &str) -> Made<Vec<u8>> {
    let parsed = const_oid::ObjectIdentifier::new(text).map_err(|e| e.to_string())?;
    Ok(tlv(0x06, parsed.as_bytes()))
}

/// A value with its length in the fewest octets (ITU-T X.690 (02/2021),
/// clauses 8.1.3 and 10.1), for contents of fewer than 2^16 octets.
fn tlv(tag: u8, contents: &[u8]) -> Vec<u8> {
    let len = contents.len();
    let mut value = vec![tag];
    if len < 0x80 {
        value.push(len as u8);
    } else if len < 0x100 {
        value.extend_from_slice(&[0x81, len as u8]);
    } else {
        value.extend_from_slice(&[0x82, (len >> 8) as u8, len as u8]);
    }
    value.extend_from_slice(contents);
    value
}

/// A SEQUENCE of `parts`.
fn seq(parts: &[&[u8]]) -> Vec<u8> {
    tlv(0x30, &parts.concat())
}

const NULL: [u8; 2] = [0x05, 0x00];

/// An `AlgorithmIdentifier` of `text` with `parameters`, if any.
fn identifier(text: &str, parameters: Option<&[u8]>) -> Made<Vec<u8>> {
    let oid = oid(text)?;
    Ok(match parameters {
        Some(parameters) => seq(&[&oid, parameters]),
        None => seq(&[&oid]),
    })
}

fn kind<T>(result: &Result<T, Error>) -> Option<ErrorKind> {
    result.as_ref().err().map(Error::kind)
}

fn message<T>(result: &Result<T, Error>) -> Option<&'static str> {
    result.as_ref().err().map(Error::message)
}

fn hex(text: &str) -> Made<Vec<u8>> {
    let digits: String = text.chars().filter(|c| !c.is_whitespace()).collect();
    let mut bytes = Vec::new();
    for pair in digits.as_bytes().chunks(2) {
        bytes.push(u8::from_str_radix(std::str::from_utf8(pair)?, 16)?);
    }
    Ok(bytes)
}

// Known answers from the examples that NIST publishes for FIPS 180-4 and
// FIPS 202 (csrc.nist.gov, Cryptographic Standards and Guidelines,
// Examples with Intermediate Values): SHA1.pdf, SHA256.pdf, SHA384.pdf,
// SHA512.pdf, and SHA3-256, SHA3-384 and SHA3-512 for the empty message
// (Msg0) and for the 1600-bit message (1600) of 200 octets 0xA3.

const ABC: &[u8] = b"abc";
const TWO_BLOCKS_448: &[u8] = b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
const TWO_BLOCKS_896: &[u8] = b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu";

fn known_answers() -> Vec<(DigestAlgorithm, Vec<u8>, &'static str)> {
    let a3 = vec![0xa3; 200];
    vec![
        (
            D::Sha256,
            ABC.to_vec(),
            "BA7816BF 8F01CFEA 414140DE 5DAE2223 B00361A3 96177A9C B410FF61 F20015AD",
        ),
        (
            D::Sha256,
            TWO_BLOCKS_448.to_vec(),
            "248D6A61 D20638B8 E5C02693 0C3E6039 A33CE459 64FF2167 F6ECEDD4 19DB06C1",
        ),
        (
            D::Sha384,
            ABC.to_vec(),
            "CB00753F 45A35E8B B5A03D69 9AC65007 272C32AB 0EDED163 1A8B605A 43FF5BED 8086072B A1E7CC23 58BAECA1 34C825A7",
        ),
        (
            D::Sha384,
            TWO_BLOCKS_896.to_vec(),
            "09330C33 F71147E8 3D192FC7 82CD1B47 53111B17 3B3B05D2 2FA08086 E3B0F712 FCC7C71A 557E2DB9 66C3E9FA 91746039",
        ),
        (
            D::Sha512,
            ABC.to_vec(),
            "DDAF35A1 93617ABA CC417349 AE204131 12E6FA4E 89A97EA2 0A9EEEE6 4B55D39A 2192992A 274FC1A8 36BA3C23 A3FEEBBD 454D4423 643CE80E 2A9AC94F A54CA49F",
        ),
        (
            D::Sha512,
            TWO_BLOCKS_896.to_vec(),
            "8E959B75 DAE313DA 8CF4F728 14FC143F 8F7779C6 EB9F7FA1 7299AEAD B6889018 501D289E 4900F7E4 331B99DE C4B5433A C7D329EE B6DD2654 5E96E55B 874BE909",
        ),
        (
            D::Sha3_256,
            Vec::new(),
            "A7 FF C6 F8 BF 1E D7 66 51 C1 47 56 A0 61 D6 62 F5 80 FF 4D E4 3B 49 FA 82 D8 0A 4B 80 F8 43 4A",
        ),
        (
            D::Sha3_256,
            a3.clone(),
            "79 F3 8A DE C5 C2 03 07 A9 8E F7 6E 83 24 AF BF D4 6C FD 81 B2 2E 39 73 C6 5F A1 BD 9D E3 17 87",
        ),
        (
            D::Sha3_384,
            Vec::new(),
            "0C 63 A7 5B 84 5E 4F 7D 01 10 7D 85 2E 4C 24 85 C5 1A 50 AA AA 94 FC 61 99 5E 71 BB EE 98 3A 2A C3 71 38 31 26 4A DB 47 FB 6B D1 E0 58 D5 F0 04",
        ),
        (
            D::Sha3_384,
            a3.clone(),
            "18 81 DE 2C A7 E4 1E F9 5D C4 73 2B 8F 5F 00 2B 18 9C C1 E4 2B 74 16 8E D1 73 26 49 CE 1D BC DD 76 19 7A 31 FD 55 EE 98 9F 2D 70 50 DD 47 3E 8F",
        ),
        (
            D::Sha3_512,
            Vec::new(),
            "A6 9F 73 CC A2 3A 9A C5 C8 B5 67 DC 18 5A 75 6E 97 C9 82 16 4F E2 58 59 E0 D1 DC C1 47 5C 80 A6 15 B2 12 3A F1 F5 F9 4C 11 E3 E9 40 2C 3A C5 58 F5 00 19 9D 95 B6 D3 E3 01 75 85 86 28 1D CD 26",
        ),
        (
            D::Sha3_512,
            a3,
            "E7 6D FA D2 20 84 A8 B1 46 7F CF 2F FA 58 36 1B EC 76 28 ED F5 F3 FD C0 E4 80 5D C4 8C AE EC A8 1B 7C 13 C3 0A DF 52 A3 65 95 84 73 9A 2D F4 6B E5 89 C5 1C A1 A4 A8 41 6D F6 54 5A 1C E8 BA 00",
        ),
    ]
}

#[test]
fn each_digest_gives_the_nist_examples() -> TestResult {
    for (algorithm, message, expected) in known_answers() {
        let expected = hex(expected)?;
        assert_eq!(algorithm.digest(&message)?, expected, "{algorithm:?}");
        assert_eq!(
            algorithm.lookup_digest(&message)?,
            expected,
            "{algorithm:?}"
        );
        assert_eq!(algorithm.output_len()?, expected.len(), "{algorithm:?}");
        // Incrementally, one octet at a time and in two pieces.
        let mut hasher = algorithm.hasher()?;
        for octet in &message {
            hasher.update(std::slice::from_ref(octet));
        }
        assert_eq!(hasher.finalize(), expected, "{algorithm:?}");
        let (first, second) = message.split_at(message.len() / 3);
        let mut hasher = algorithm.hasher()?;
        hasher.update(first);
        hasher.update(&[]);
        hasher.update(second);
        assert_eq!(hasher.algorithm(), algorithm);
        assert_eq!(hasher.finalize(), expected, "{algorithm:?}");
    }
    Ok(())
}

#[test]
fn every_supported_digest_has_its_known_answers() {
    let covered: Vec<DigestAlgorithm> = known_answers().into_iter().map(|(a, _, _)| a).collect();
    for algorithm in SUPPORTED {
        assert_eq!(covered.iter().filter(|a| **a == algorithm).count(), 2);
    }
}

#[test]
fn sha1_gives_the_nist_examples_for_lookup_identifiers() -> TestResult {
    let abc = hex("A9993E36 4706816A BA3E2571 7850C26C 9CD0D89D")?;
    let two_blocks = hex("84983E44 1C3BD26E BAAE4AA1 F95129E5 E54670F1")?;
    assert_eq!(D::Sha1.lookup_digest(ABC)?, abc);
    assert_eq!(D::Sha1.lookup_digest(TWO_BLOCKS_448)?, two_blocks);
    assert_eq!(D::Sha1.output_len()?, 20);
    Ok(())
}

#[test]
fn sha1_is_computed_for_lookup_identifiers_only() {
    const LOOKUP_ONLY: Option<&str> = Some("SHA-1 is computed for lookup identifiers only");
    let digest = D::Sha1.digest(ABC);
    assert_eq!(kind(&digest), Some(ErrorKind::NotSupported));
    assert_eq!(message(&digest), LOOKUP_ONLY);
    let hasher = D::Sha1.hasher();
    assert_eq!(kind(&hasher), Some(ErrorKind::NotSupported));
    assert_eq!(message(&hasher), LOOKUP_ONLY);
    assert!(D::Sha1.is_lookup_only());
    assert!(!D::Sha1.is_supported());
    for algorithm in SUPPORTED {
        assert!(algorithm.is_supported());
        assert!(!algorithm.is_lookup_only());
    }
}

#[test]
fn every_operation_refuses_an_excluded_digest() {
    const EXCLUDED_DIGEST: Option<&str> = Some("the digest algorithm is recognised and excluded");
    for excluded in EXCLUDED {
        let algorithm = D::Excluded(excluded);
        assert!(!algorithm.is_supported());
        assert!(!algorithm.is_lookup_only());
        let results = [
            kind(&algorithm.digest(ABC)),
            kind(&algorithm.hasher()),
            kind(&algorithm.lookup_digest(ABC)),
            kind(&algorithm.output_len()),
            kind(&algorithm.to_der()),
        ];
        assert_eq!(results, [Some(ErrorKind::NotSupported); 5], "{excluded:?}");
        assert_eq!(message(&algorithm.digest(ABC)), EXCLUDED_DIGEST);
        assert_eq!(message(&algorithm.hasher()), EXCLUDED_DIGEST);
        assert_eq!(message(&algorithm.lookup_digest(ABC)), EXCLUDED_DIGEST);
        assert_eq!(message(&algorithm.output_len()), EXCLUDED_DIGEST);
        assert_eq!(message(&algorithm.to_der()), EXCLUDED_DIGEST);
        for signature in [
            S::RsaPkcs1v15(algorithm),
            S::RsaPss(algorithm),
            S::Ecdsa(algorithm),
        ] {
            assert_excluded_signature(signature);
        }
    }
    for signature in [
        S::RsaPkcs1v15(D::Sha1),
        S::RsaPss(D::Sha1),
        S::Ecdsa(D::Sha1),
    ] {
        assert_excluded_signature(signature);
    }
}

fn assert_excluded_signature(signature: SignatureAlgorithm) {
    const EXCLUDED_SIGNATURE: Option<&str> =
        Some("the signature algorithm is recognised and excluded");
    assert!(!signature.is_supported(), "{signature:?}");
    assert_eq!(kind(&signature.to_der()), Some(ErrorKind::NotSupported));
    assert_eq!(message(&signature.to_der()), EXCLUDED_SIGNATURE);
    assert_eq!(
        kind(&signature.digest_algorithm()),
        Some(ErrorKind::NotSupported)
    );
    assert_eq!(message(&signature.digest_algorithm()), EXCLUDED_SIGNATURE);
    for curve in [None, Some(EllipticCurve::P256)] {
        let name = signature.jose_alg(curve);
        assert_eq!(kind(&name), Some(ErrorKind::NotSupported), "{signature:?}");
        assert_eq!(message(&name), EXCLUDED_SIGNATURE, "{signature:?}");
    }
}

#[test]
fn every_operation_refuses_an_excluded_signature_algorithm() {
    for excluded in EXCLUDED_SIGNATURES {
        assert_excluded_signature(S::Excluded(excluded));
    }
}

#[test]
fn a_hasher_can_be_cloned_and_does_not_show_its_state() -> TestResult {
    let mut hasher = D::Sha256.hasher()?;
    hasher.update(b"ab");
    let mut copy = hasher.clone();
    hasher.update(b"c");
    copy.update(b"x");
    assert_eq!(hasher.finalize(), D::Sha256.digest(ABC)?);
    assert_eq!(copy.finalize(), D::Sha256.digest(b"abx")?);
    let shown = format!("{:?}", D::Sha3_512.hasher()?);
    assert_eq!(shown, "Hasher { algorithm: Sha3_512, .. }");
    Ok(())
}

// Digest identifiers.

/// The DER of each digest identifier with absent parameters: those of
/// RFC 5754, sections 2.2 to 2.4, and the others from their object
/// identifiers.
fn digest_identifiers() -> Made<Vec<(DigestAlgorithm, Vec<u8>)>> {
    Ok(vec![
        (D::Sha256, hex("30 0b 06 09 60 86 48 01 65 03 04 02 01")?),
        (D::Sha384, hex("30 0b 06 09 60 86 48 01 65 03 04 02 02")?),
        (D::Sha512, hex("30 0b 06 09 60 86 48 01 65 03 04 02 03")?),
        (D::Sha3_256, identifier("2.16.840.1.101.3.4.2.8", None)?),
        (D::Sha3_384, identifier("2.16.840.1.101.3.4.2.9", None)?),
        (D::Sha3_512, identifier("2.16.840.1.101.3.4.2.10", None)?),
        (D::Sha1, identifier("1.3.14.3.2.26", None)?),
    ])
}

fn excluded_digest_identifiers() -> Vec<(&'static str, ExcludedDigest)> {
    vec![
        ("1.2.840.113549.2.2", ExcludedDigest::Md2),
        ("1.2.840.113549.2.5", ExcludedDigest::Md5),
        ("2.16.840.1.101.3.4.2.4", ExcludedDigest::Sha224),
        ("2.16.840.1.101.3.4.2.5", ExcludedDigest::Sha512_224),
        ("2.16.840.1.101.3.4.2.6", ExcludedDigest::Sha512_256),
        ("2.16.840.1.101.3.4.2.7", ExcludedDigest::Sha3_224),
        ("2.16.840.1.101.3.4.2.11", ExcludedDigest::Shake128),
        ("2.16.840.1.101.3.4.2.12", ExcludedDigest::Shake256),
        // The TeleTrusT and ISO/IEC 10118-3 identifiers of RIPEMD-160.
        ("1.3.36.3.2.1", ExcludedDigest::Ripemd160),
        ("1.0.10118.3.0.49", ExcludedDigest::Ripemd160),
    ]
}

#[test]
fn digest_identifiers_have_their_known_encodings() -> TestResult {
    for (algorithm, der) in digest_identifiers()? {
        assert_eq!(algorithm.to_der()?, der, "{algorithm:?}");
        assert_eq!(D::from_der(&der, &Limits::new())?, algorithm);
    }
    Ok(())
}

#[test]
fn sha1_and_sha2_identifiers_accept_null_parameters() -> TestResult {
    for (algorithm, text) in [
        (D::Sha1, "1.3.14.3.2.26"),
        (D::Sha256, "2.16.840.1.101.3.4.2.1"),
        (D::Sha384, "2.16.840.1.101.3.4.2.2"),
        (D::Sha512, "2.16.840.1.101.3.4.2.3"),
    ] {
        assert_eq!(
            D::from_der(&identifier(text, Some(&NULL))?, &Limits::new())?,
            algorithm
        );
    }
    Ok(())
}

#[test]
fn sha3_identifiers_refuse_null_parameters() -> TestResult {
    for text in [
        "2.16.840.1.101.3.4.2.8",
        "2.16.840.1.101.3.4.2.9",
        "2.16.840.1.101.3.4.2.10",
    ] {
        let result = D::from_der(&identifier(text, Some(&NULL))?, &Limits::new());
        assert_eq!(kind(&result), Some(ErrorKind::Malformed), "{text}");
        assert_eq!(
            message(&result),
            Some("the parameters of the algorithm must be absent")
        );
    }
    Ok(())
}

/// Parameters that no supported algorithm takes.
fn wrong_parameters() -> Made<Vec<Vec<u8>>> {
    Ok(vec![
        // INTEGER 0, an empty SEQUENCE, an OCTET STRING, a NULL with
        // contents, a BOOLEAN, and an object identifier.
        vec![0x02, 0x01, 0x00],
        vec![0x30, 0x00],
        vec![0x04, 0x00],
        vec![0x05, 0x01, 0x00],
        vec![0x01, 0x01, 0xff],
        oid("2.16.840.1.101.3.4.2.1")?,
    ])
}

#[test]
fn digest_identifiers_refuse_other_parameters() -> TestResult {
    for (algorithm, der) in digest_identifiers()? {
        let oid = &der[2..];
        for parameters in wrong_parameters()? {
            let result = D::from_der(&seq(&[oid, &parameters]), &Limits::new());
            assert_eq!(
                kind(&result),
                Some(ErrorKind::Malformed),
                "{algorithm:?} {parameters:02x?}"
            );
        }
    }
    Ok(())
}

#[test]
fn excluded_digests_are_recognised_whatever_their_parameters() -> TestResult {
    for (text, excluded) in excluded_digest_identifiers() {
        assert_eq!(
            D::from_der(&identifier(text, None)?, &Limits::new())?,
            D::Excluded(excluded)
        );
        assert_eq!(
            D::from_der(&identifier(text, Some(&NULL))?, &Limits::new())?,
            D::Excluded(excluded)
        );
        let integer = [0x02, 0x01, 0x05];
        assert_eq!(
            D::from_der(&identifier(text, Some(&integer))?, &Limits::new())?,
            D::Excluded(excluded)
        );
    }
    Ok(())
}

#[test]
fn an_unrecognised_digest_is_not_supported() -> TestResult {
    for text in [
        // The test arc, a signature algorithm and RSASSA-PSS.
        "1.3.6.1.4.1.32473.1",
        "1.2.840.113549.1.1.11",
        "1.2.840.113549.1.1.10",
        // id-shake128-len, which carries parameters.
        "2.16.840.1.101.3.4.2.17",
    ] {
        let result = D::from_der(&identifier(text, None)?, &Limits::new());
        assert_eq!(kind(&result), Some(ErrorKind::NotSupported), "{text}");
        assert_eq!(
            message(&result),
            Some("the digest algorithm is not recognised")
        );
    }
    Ok(())
}

/// Encodings that are not an `AlgorithmIdentifier`, each with the kind of
/// its refusal.
fn not_identifiers() -> Made<Vec<(Vec<u8>, ErrorKind)>> {
    let sha256 = oid("2.16.840.1.101.3.4.2.1")?;
    let good = seq(&[&sha256]);
    let mut trailing = good.clone();
    trailing.push(0x00);
    let mut long_length = vec![0x30, 0x81, 0x0b];
    long_length.extend_from_slice(&sha256);
    Ok(vec![
        (Vec::new(), ErrorKind::Malformed),
        (vec![0x30], ErrorKind::Malformed),
        (vec![0x30, 0x00], ErrorKind::Malformed),
        (vec![0x30, 0x80, 0x00, 0x00], ErrorKind::Malformed),
        (trailing, ErrorKind::Malformed),
        (good[..good.len() - 1].to_vec(), ErrorKind::Malformed),
        // A length in more octets than the minimum, which DER forbids.
        (long_length, ErrorKind::Malformed),
        // A SET, the object identifier alone, a SEQUENCE in the
        // primitive form.
        (tlv(0x31, &sha256), ErrorKind::Malformed),
        (sha256.clone(), ErrorKind::Malformed),
        (tlv(0x10, &sha256), ErrorKind::Malformed),
        // An INTEGER, a NULL or a SEQUENCE in place of the object
        // identifier.
        (seq(&[&[0x02, 0x01, 0x00]]), ErrorKind::Malformed),
        (seq(&[&NULL, &sha256]), ErrorKind::Malformed),
        (seq(&[&seq(&[&sha256])]), ErrorKind::Malformed),
        // Three components.
        (seq(&[&sha256, &NULL, &NULL]), ErrorKind::Malformed),
        // Object identifiers that the walk refuses: a leading 0x80 octet,
        // and a subidentifier of five octets.
        (
            seq(&[&[0x06, 0x03, 0x2a, 0x80, 0x01]]),
            ErrorKind::Malformed,
        ),
        (
            seq(&[&[0x06, 0x06, 0x2a, 0x81, 0x80, 0x80, 0x80, 0x00]]),
            ErrorKind::NotSupported,
        ),
        // One that const-oid does not parse.
        (seq(&[&[0x06, 0x01, 0x78]]), ErrorKind::NotSupported),
    ])
}

#[test]
fn encodings_that_are_not_an_identifier_are_refused() -> TestResult {
    for (der, expected) in not_identifiers()? {
        let digest = D::from_der(&der, &Limits::new());
        let signature = S::from_der(&der, &Limits::new());
        assert_eq!(kind(&digest), Some(expected), "{der:02x?}");
        assert_eq!(kind(&signature), Some(expected), "{der:02x?}");
        assert_eq!(digest.err(), signature.err());
    }
    Ok(())
}

#[test]
fn errors_carry_no_location() -> TestResult {
    let mut inputs: Vec<Vec<u8>> = not_identifiers()?.into_iter().map(|(der, _)| der).collect();
    inputs.push(identifier("1.3.6.1.4.1.32473.1", None)?);
    inputs.push(identifier("2.16.840.1.101.3.4.2.8", Some(&NULL))?);
    inputs.push(identifier("1.2.840.113549.1.1.10", None)?);
    for der in inputs {
        assert!(D::from_der(&der, &Limits::new()).is_err_and(|e| e.location().is_none()));
        assert!(S::from_der(&der, &Limits::new()).is_err_and(|e| e.location().is_none()));
    }
    Ok(())
}

#[test]
fn the_walk_runs_at_the_der_depth_of_the_limits() -> TestResult {
    // An unknown algorithm whose parameters nest SEQUENCEs: the identifier
    // with `inner` of them holds inner + 1 constructed values. The walk
    // admits as many as the DER depth of the limits, 32 by default, and
    // refuses one more.
    fn nested(depth: usize) -> Vec<u8> {
        let mut value = NULL.to_vec();
        for _ in 0..depth {
            value = tlv(0x30, &value);
        }
        value
    }
    let unknown = oid("1.3.6.1.4.1.32473.1")?;
    let identifier = |inner: usize| tlv(0x30, &[unknown.clone(), nested(inner)].concat());
    let maximum = Limits::new().with_depth(EncodingKind::Der, EncodingKind::Der.maximum_depth())?;
    for (limits, depth) in [(Limits::new(), 32), (maximum, 64)] {
        let within = identifier(depth - 1);
        let beyond = identifier(depth);
        assert_eq!(
            kind(&S::from_der(&within, &limits)),
            Some(ErrorKind::NotSupported)
        );
        assert_eq!(
            kind(&D::from_der(&within, &limits)),
            Some(ErrorKind::NotSupported)
        );
        assert_eq!(
            kind(&S::from_der(&beyond, &limits)),
            Some(ErrorKind::LimitExceeded)
        );
        assert_eq!(
            kind(&D::from_der(&beyond, &limits)),
            Some(ErrorKind::LimitExceeded)
        );
    }
    // A lowered depth applies to supported identifiers too: SHA-256 is one
    // constructed value, and RSASSA-PSS with SHA-256 is five.
    let sha256 = D::Sha256.to_der()?;
    let one = Limits::new().with_depth(EncodingKind::Der, 1)?;
    let none = Limits::new().with_depth(EncodingKind::Der, 0)?;
    assert_eq!(D::from_der(&sha256, &one)?, D::Sha256);
    assert_eq!(
        kind(&D::from_der(&sha256, &none)),
        Some(ErrorKind::LimitExceeded)
    );
    let pss = S::RsaPss(D::Sha256).to_der()?;
    let five = Limits::new().with_depth(EncodingKind::Der, 5)?;
    let four = Limits::new().with_depth(EncodingKind::Der, 4)?;
    assert_eq!(S::from_der(&pss, &five)?, S::RsaPss(D::Sha256));
    assert_eq!(
        kind(&S::from_der(&pss, &four)),
        Some(ErrorKind::LimitExceeded)
    );
    Ok(())
}

#[test]
fn an_identifier_at_the_size_limit_is_decoded_and_a_longer_one_is_refused() -> TestResult {
    // DSA with SHA-256 and MD5, whose parameters are not interpreted, with
    // an OCTET STRING of parameters that makes the identifier exactly
    // `limit` octets long.
    fn padded(text: &str, limit: usize) -> Made<Vec<u8>> {
        let oid = oid(text)?;
        // The outer header and the OCTET STRING header each take four
        // octets at these sizes (0x82 and two length octets).
        let padding = vec![0x00; limit - oid.len() - 8];
        let der = tlv(0x30, &[oid, tlv(0x04, &padding)].concat());
        assert_eq!(der.len(), limit);
        Ok(der)
    }
    let default = Limits::new();
    let limit = usize::try_from(InputKind::AlgorithmIdentifier.default_size())?;
    assert_eq!(limit, 4096);
    let lower = Limits::new().with_input_size(InputKind::AlgorithmIdentifier, 1000)?;
    for (limits, limit) in [(&default, limit), (&lower, 1000)] {
        let signature = padded("2.16.840.1.101.3.4.3.2", limit)?;
        assert_eq!(
            S::from_der(&signature, limits)?,
            S::Excluded(ExcludedSignature::Dsa)
        );
        let digest = padded("1.2.840.113549.2.5", limit)?;
        assert_eq!(
            D::from_der(&digest, limits)?,
            D::Excluded(ExcludedDigest::Md5)
        );
        // One octet more is refused before any decoding, whatever it holds.
        for longer in [
            padded("2.16.840.1.101.3.4.3.2", limit + 1)?,
            vec![0xff; limit + 1],
        ] {
            for result in [
                S::from_der(&longer, limits).map(|_| ()),
                D::from_der(&longer, limits).map(|_| ()),
            ] {
                assert_eq!(kind(&result), Some(ErrorKind::LimitExceeded));
                assert_eq!(
                    message(&result),
                    Some("the input is larger than its size limit")
                );
                assert!(result.is_err_and(|e| e.location().is_none()));
            }
        }
    }
    Ok(())
}

// Signature identifiers.

/// The object identifier of each supported signature algorithm other than
/// RSASSA-PSS, and whether it takes NULL parameters. Of those, the SHA-3
/// forms of RSA PKCS#1 v1.5 take NULL only ([`accepts_absent`]).
fn signature_identifiers() -> Vec<(SignatureAlgorithm, &'static str, bool)> {
    vec![
        (S::RsaPkcs1v15(D::Sha256), "1.2.840.113549.1.1.11", true),
        (S::RsaPkcs1v15(D::Sha384), "1.2.840.113549.1.1.12", true),
        (S::RsaPkcs1v15(D::Sha512), "1.2.840.113549.1.1.13", true),
        (S::RsaPkcs1v15(D::Sha3_256), "2.16.840.1.101.3.4.3.14", true),
        (S::RsaPkcs1v15(D::Sha3_384), "2.16.840.1.101.3.4.3.15", true),
        (S::RsaPkcs1v15(D::Sha3_512), "2.16.840.1.101.3.4.3.16", true),
        (S::Ecdsa(D::Sha256), "1.2.840.10045.4.3.2", false),
        (S::Ecdsa(D::Sha384), "1.2.840.10045.4.3.3", false),
        (S::Ecdsa(D::Sha512), "1.2.840.10045.4.3.4", false),
        (S::Ecdsa(D::Sha3_256), "2.16.840.1.101.3.4.3.10", false),
        (S::Ecdsa(D::Sha3_384), "2.16.840.1.101.3.4.3.11", false),
        (S::Ecdsa(D::Sha3_512), "2.16.840.1.101.3.4.3.12", false),
        (S::Ed25519, "1.3.101.112", false),
    ]
}

fn excluded_signature_identifiers() -> Vec<(&'static str, SignatureAlgorithm)> {
    let mut all = vec![
        // rsaSignatureWithripemd160 of TeleTrusT.
        (
            "1.3.36.3.3.1.2",
            S::RsaPkcs1v15(D::Excluded(ExcludedDigest::Ripemd160)),
        ),
        // RFC 8692, section 3: RSASSA-PSS and ECDSA with SHAKE128 and
        // SHAKE256.
        (
            "1.3.6.1.5.5.7.6.30",
            S::RsaPss(D::Excluded(ExcludedDigest::Shake128)),
        ),
        (
            "1.3.6.1.5.5.7.6.31",
            S::RsaPss(D::Excluded(ExcludedDigest::Shake256)),
        ),
        (
            "1.3.6.1.5.5.7.6.32",
            S::Ecdsa(D::Excluded(ExcludedDigest::Shake128)),
        ),
        (
            "1.3.6.1.5.5.7.6.33",
            S::Ecdsa(D::Excluded(ExcludedDigest::Shake256)),
        ),
        (
            "1.2.840.113549.1.1.2",
            S::RsaPkcs1v15(D::Excluded(ExcludedDigest::Md2)),
        ),
        (
            "1.2.840.113549.1.1.4",
            S::RsaPkcs1v15(D::Excluded(ExcludedDigest::Md5)),
        ),
        ("1.2.840.113549.1.1.5", S::RsaPkcs1v15(D::Sha1)),
        (
            "1.2.840.113549.1.1.14",
            S::RsaPkcs1v15(D::Excluded(ExcludedDigest::Sha224)),
        ),
        (
            "1.2.840.113549.1.1.15",
            S::RsaPkcs1v15(D::Excluded(ExcludedDigest::Sha512_224)),
        ),
        (
            "1.2.840.113549.1.1.16",
            S::RsaPkcs1v15(D::Excluded(ExcludedDigest::Sha512_256)),
        ),
        (
            "2.16.840.1.101.3.4.3.13",
            S::RsaPkcs1v15(D::Excluded(ExcludedDigest::Sha3_224)),
        ),
        ("1.2.840.10045.4.1", S::Ecdsa(D::Sha1)),
        (
            "1.2.840.10045.4.3.1",
            S::Ecdsa(D::Excluded(ExcludedDigest::Sha224)),
        ),
        (
            "2.16.840.1.101.3.4.3.9",
            S::Ecdsa(D::Excluded(ExcludedDigest::Sha3_224)),
        ),
        ("1.2.840.10040.4.3", S::Excluded(ExcludedSignature::Dsa)),
        ("1.3.101.113", S::Excluded(ExcludedSignature::Ed448)),
    ];
    let arc = |n: u32| -> &'static str {
        Box::leak(format!("2.16.840.1.101.3.4.3.{n}").into_boxed_str())
    };
    for n in 1..=8 {
        all.push((arc(n), S::Excluded(ExcludedSignature::Dsa)));
    }
    for n in (17..=19).chain(32..=34) {
        all.push((arc(n), S::Excluded(ExcludedSignature::MlDsa)));
    }
    for n in (20..=31).chain(35..=46) {
        all.push((arc(n), S::Excluded(ExcludedSignature::SlhDsa)));
    }
    all
}

#[test]
fn signature_identifiers_have_their_known_encodings() -> TestResult {
    // RFC 5754, sections 3.2 and 3.3, give these encodings.
    let known = [
        (
            S::RsaPkcs1v15(D::Sha256),
            "30 0d 06 09 2a 86 48 86 f7 0d 01 01 0b 05 00",
        ),
        (
            S::RsaPkcs1v15(D::Sha384),
            "30 0d 06 09 2a 86 48 86 f7 0d 01 01 0c 05 00",
        ),
        (
            S::RsaPkcs1v15(D::Sha512),
            "30 0d 06 09 2a 86 48 86 f7 0d 01 01 0d 05 00",
        ),
        (S::Ecdsa(D::Sha256), "30 0a 06 08 2a 86 48 ce 3d 04 03 02"),
        (S::Ecdsa(D::Sha384), "30 0a 06 08 2a 86 48 ce 3d 04 03 03"),
        (S::Ecdsa(D::Sha512), "30 0a 06 08 2a 86 48 ce 3d 04 03 04"),
    ];
    for (algorithm, der) in known {
        let der = hex(der)?;
        assert_eq!(algorithm.to_der()?, der, "{algorithm:?}");
        assert_eq!(S::from_der(&der, &Limits::new())?, algorithm);
    }
    for (algorithm, text, null) in signature_identifiers() {
        let der = identifier(text, null.then_some(&NULL[..]))?;
        assert_eq!(algorithm.to_der()?, der, "{algorithm:?}");
        assert_eq!(
            S::from_der(&der, &Limits::new())?,
            algorithm,
            "{algorithm:?}"
        );
    }
    Ok(())
}

#[test]
fn rsa_pkcs1_with_sha2_identifiers_accept_absent_parameters() -> TestResult {
    for (algorithm, text, null) in signature_identifiers() {
        if null && accepts_absent(algorithm) {
            assert_eq!(
                S::from_der(&identifier(text, None)?, &Limits::new())?,
                algorithm,
                "{algorithm:?}"
            );
        }
    }
    Ok(())
}

#[test]
fn ecdsa_and_ed25519_identifiers_refuse_null_parameters() -> TestResult {
    for (algorithm, text, null) in signature_identifiers() {
        if !null {
            let result = S::from_der(&identifier(text, Some(&NULL))?, &Limits::new());
            assert_eq!(kind(&result), Some(ErrorKind::Malformed), "{algorithm:?}");
            assert_eq!(
                message(&result),
                Some("the parameters of the algorithm must be absent")
            );
        }
    }
    Ok(())
}

#[test]
fn signature_identifiers_refuse_other_parameters() -> TestResult {
    for (algorithm, text, _) in signature_identifiers() {
        for parameters in wrong_parameters()? {
            let result = S::from_der(&identifier(text, Some(&parameters))?, &Limits::new());
            assert_eq!(
                kind(&result),
                Some(ErrorKind::Malformed),
                "{algorithm:?} {parameters:02x?}"
            );
        }
    }
    Ok(())
}

#[test]
fn excluded_signature_algorithms_are_recognised() -> TestResult {
    for (text, algorithm) in excluded_signature_identifiers() {
        assert_eq!(
            S::from_der(&identifier(text, None)?, &Limits::new())?,
            algorithm,
            "{text}"
        );
        assert_eq!(
            S::from_der(&identifier(text, Some(&NULL))?, &Limits::new())?,
            algorithm,
            "{text}"
        );
        assert!(!algorithm.is_supported());
    }
    Ok(())
}

#[test]
fn an_unrecognised_signature_algorithm_is_not_supported() -> TestResult {
    for text in [
        "1.3.6.1.4.1.32473.1",
        // rsaEncryption, id-ecPublicKey, id-sha256 and id-mgf1.
        "1.2.840.113549.1.1.1",
        "1.2.840.10045.2.1",
        "2.16.840.1.101.3.4.2.1",
        "1.2.840.113549.1.1.8",
    ] {
        let result = S::from_der(&identifier(text, None)?, &Limits::new());
        assert_eq!(kind(&result), Some(ErrorKind::NotSupported), "{text}");
        assert_eq!(
            message(&result),
            Some("the signature algorithm is not recognised")
        );
    }
    Ok(())
}

/// Whether a supported signature algorithm other than RSASSA-PSS accepts
/// absent parameters: all but RSA PKCS#1 v1.5 with SHA-3, whose parameters
/// MUST contain NULL (RFC 9688, section 3.1).
fn accepts_absent(algorithm: SignatureAlgorithm) -> bool {
    !matches!(
        algorithm,
        S::RsaPkcs1v15(D::Sha3_256 | D::Sha3_384 | D::Sha3_512)
    )
}

#[test]
fn rsa_pkcs1_with_sha3_refuses_absent_parameters() -> TestResult {
    let mut refused = 0;
    for (algorithm, text, _) in signature_identifiers() {
        if !accepts_absent(algorithm) {
            let result = S::from_der(&identifier(text, None)?, &Limits::new());
            assert_eq!(kind(&result), Some(ErrorKind::Malformed), "{algorithm:?}");
            assert_eq!(
                message(&result),
                Some("the parameters of the algorithm must be NULL")
            );
            assert_eq!(
                S::from_der(&identifier(text, Some(&NULL))?, &Limits::new())?,
                algorithm
            );
            refused += 1;
        }
    }
    assert_eq!(refused, 3);
    Ok(())
}

// RSASSA-PSS parameters (RFC 4055, section 3.1; RFC 8017, Appendix A.2.3).

const PSS: &str = "1.2.840.113549.1.1.10";
const MGF1: &str = "1.2.840.113549.1.1.8";

/// The text of the object identifier of a supported digest.
fn digest_text(digest: DigestAlgorithm) -> &'static str {
    match digest {
        D::Sha256 => "2.16.840.1.101.3.4.2.1",
        D::Sha384 => "2.16.840.1.101.3.4.2.2",
        D::Sha512 => "2.16.840.1.101.3.4.2.3",
        D::Sha3_256 => "2.16.840.1.101.3.4.2.8",
        D::Sha3_384 => "2.16.840.1.101.3.4.2.9",
        D::Sha3_512 => "2.16.840.1.101.3.4.2.10",
        _ => "1.3.14.3.2.26",
    }
}

/// The hash identifier of `digest` in RSASSA-PSS parameters, with NULL
/// parameters: RFC 4055, section 2.1, for SHA-1 and SHA-2, and the same
/// form for SHA-3.
fn pss_hash(digest: DigestAlgorithm) -> Made<Vec<u8>> {
    identifier(digest_text(digest), Some(&NULL))
}

/// Explicit tag `[n]` around `inner`.
fn explicit(n: u8, inner: &[u8]) -> Vec<u8> {
    tlv(0xa0 | n, inner)
}

fn integer(value: u8) -> Vec<u8> {
    if value < 0x80 {
        vec![0x02, 0x01, value]
    } else {
        vec![0x02, 0x02, 0x00, value]
    }
}

/// The parameters that sigillum writes for `digest`.
fn pss_parameters(digest: DigestAlgorithm) -> Made<Vec<u8>> {
    let hash = pss_hash(digest)?;
    let mgf = identifier(MGF1, Some(&hash))?;
    let salt = integer(u8::try_from(digest.output_len()?)?);
    Ok(seq(&[
        &explicit(0, &hash),
        &explicit(1, &mgf),
        &explicit(2, &salt),
    ]))
}

fn pss(parameters: &[u8]) -> Made<Vec<u8>> {
    identifier(PSS, Some(parameters))
}

#[test]
fn rsassa_pss_identifiers_have_their_known_encodings() -> TestResult {
    for digest in SUPPORTED {
        let der = pss(&pss_parameters(digest)?)?;
        assert_eq!(S::RsaPss(digest).to_der()?, der, "{digest:?}");
        assert_eq!(
            S::from_der(&der, &Limits::new())?,
            S::RsaPss(digest),
            "{digest:?}"
        );
    }
    Ok(())
}

#[test]
fn rsassa_pss_with_sha256_has_the_encoding_of_the_corpus() -> TestResult {
    // The signatureAlgorithm of testdata/pki/signer-rsa-pss-sha256.pem.
    let der = hex(
        "30 41 06 09 2a 86 48 86 f7 0d 01 01 0a 30 34 a0 0f 30 0d 06 09 60 86 48 01 65 03 04
         02 01 05 00 a1 1c 30 1a 06 09 2a 86 48 86 f7 0d 01 01 08 30 0d 06 09 60 86 48 01 65
         03 04 02 01 05 00 a2 03 02 01 20",
    )?;
    assert_eq!(S::RsaPss(D::Sha256).to_der()?, der);
    assert_eq!(S::from_der(&der, &Limits::new())?, S::RsaPss(D::Sha256));
    Ok(())
}

#[test]
fn rsassa_pss_accepts_the_forms_that_rfc_4055_allows() -> TestResult {
    // SHA-3 inside RSASSA-PSS parameters takes the SHA-2 rule.
    for digest in SUPPORTED {
        let salt = explicit(2, &integer(u8::try_from(digest.output_len()?)?));
        // Absent parameters of the hash identifiers, here and in MGF1.
        let bare = identifier(digest_text(digest), None)?;
        let mgf = identifier(MGF1, Some(&bare))?;
        let params = seq(&[&explicit(0, &bare), &explicit(1, &mgf), &salt]);
        assert_eq!(
            S::from_der(&pss(&params)?, &Limits::new())?,
            S::RsaPss(digest)
        );
        // The trailer field 1 written out.
        let hash = pss_hash(digest)?;
        let mgf = identifier(MGF1, Some(&hash))?;
        let trailer = explicit(3, &integer(1));
        let params = seq(&[&explicit(0, &hash), &explicit(1, &mgf), &salt, &trailer]);
        assert_eq!(
            S::from_der(&pss(&params)?, &Limits::new())?,
            S::RsaPss(digest)
        );
    }
    Ok(())
}

#[test]
fn rsassa_pss_with_sha1_or_an_excluded_digest_is_recognised() -> TestResult {
    let sha1 = pss_hash(D::Sha1)?;
    let mgf_sha1 = identifier(MGF1, Some(&sha1))?;
    let cases = [
        // The default parameters, empty and written out (RFC 4055,
        // section 3.1, rSASSA-PSS-Default-Params).
        seq(&[]),
        seq(&[
            &explicit(0, &sha1),
            &explicit(1, &mgf_sha1),
            &explicit(2, &integer(20)),
            &explicit(3, &integer(1)),
        ]),
        // SHA-1 named with absent parameters, and the salt only.
        seq(&[&explicit(0, &identifier("1.3.14.3.2.26", None)?)]),
        seq(&[&explicit(2, &integer(32))]),
    ];
    for params in cases {
        assert_eq!(
            S::from_der(&pss(&params)?, &Limits::new())?,
            S::RsaPss(D::Sha1),
            "{params:02x?}"
        );
    }
    let sha224 = identifier("2.16.840.1.101.3.4.2.4", Some(&NULL))?;
    let params = seq(&[
        &explicit(0, &sha224),
        &explicit(1, &identifier(MGF1, Some(&sha224))?),
        &explicit(2, &integer(28)),
    ]);
    assert_eq!(
        S::from_der(&pss(&params)?, &Limits::new())?,
        S::RsaPss(D::Excluded(ExcludedDigest::Sha224))
    );
    Ok(())
}

#[test]
fn rsassa_pss_outside_the_closed_list_is_not_supported() -> TestResult {
    let hash = pss_hash(D::Sha256)?;
    let mgf = identifier(MGF1, Some(&hash))?;
    let mgf_sha384 = identifier(MGF1, Some(&pss_hash(D::Sha384)?))?;
    let salt = explicit(2, &integer(32));
    let unknown = identifier("1.3.6.1.4.1.32473.1", None)?;
    let cases = [
        // Another digest for MGF1, MGF1 with SHA-1 by default, and an
        // unknown mask generation function.
        (
            seq(&[&explicit(0, &hash), &explicit(1, &mgf_sha384), &salt]),
            "the RSASSA-PSS parameters are outside the closed list",
        ),
        (
            seq(&[&explicit(0, &hash), &salt]),
            "the RSASSA-PSS parameters are outside the closed list",
        ),
        (
            seq(&[&explicit(0, &hash), &explicit(1, &unknown), &salt]),
            "the mask generation function is not recognised",
        ),
        // A salt of 20 octets by default, of 0, of 64, and larger than
        // any length that sigillum reads.
        (
            seq(&[&explicit(0, &hash), &explicit(1, &mgf)]),
            "the RSASSA-PSS parameters are outside the closed list",
        ),
        (
            seq(&[
                &explicit(0, &hash),
                &explicit(1, &mgf),
                &explicit(2, &integer(0)),
            ]),
            "the RSASSA-PSS parameters are outside the closed list",
        ),
        (
            seq(&[
                &explicit(0, &hash),
                &explicit(1, &mgf),
                &explicit(2, &integer(64)),
            ]),
            "the RSASSA-PSS parameters are outside the closed list",
        ),
        (
            seq(&[
                &explicit(0, &hash),
                &explicit(1, &mgf),
                &explicit(2, &[0x02, 0x05, 0x01, 0x00, 0x00, 0x00, 0x20]),
            ]),
            "the RSASSA-PSS parameters are outside the closed list",
        ),
        // An unknown digest.
        (
            seq(&[
                &explicit(0, &unknown),
                &explicit(1, &identifier(MGF1, Some(&unknown))?),
                &salt,
            ]),
            "the digest algorithm is not recognised",
        ),
    ];
    for (params, expected) in cases {
        let result = S::from_der(&pss(&params)?, &Limits::new());
        assert_eq!(
            kind(&result),
            Some(ErrorKind::NotSupported),
            "{params:02x?}"
        );
        assert_eq!(message(&result), Some(expected), "{params:02x?}");
        // In a certificate, valid parameters outside the closed list decode
        // to an excluded value; an unrecognised algorithm within them is
        // still not supported.
        let certificate = S::from_certificate_der(&pss(&params)?, &Limits::new(), false);
        if expected == "the RSASSA-PSS parameters are outside the closed list" {
            assert_eq!(
                certificate.ok(),
                Some((S::Excluded(ExcludedSignature::RsaPssParameters), false)),
                "{params:02x?}"
            );
        } else {
            assert_eq!(
                certificate.err().map(|error| error.message()),
                Some(expected),
                "{params:02x?}"
            );
        }
    }
    Ok(())
}

#[test]
fn the_certificate_path_differs_only_on_its_two_deviations() -> TestResult {
    let null = [0x05, 0x00];
    for (text, algorithm, form) in SIGNATURES {
        for parameters in [None, Some(&null[..])] {
            let der = identifier(text, parameters)?;
            let general = S::from_der(&der, &Limits::new());
            let certificate = S::from_certificate_der(&der, &Limits::new(), false);
            let ecdsa_sha2 = matches!(algorithm, S::Ecdsa(D::Sha256 | D::Sha384 | D::Sha512));
            if ecdsa_sha2 && parameters.is_some() {
                // RFC 5758, section 3.2: NULL is accepted with a record.
                assert_eq!(kind(&general), Some(ErrorKind::Malformed));
                assert_eq!(certificate.ok(), Some((*algorithm, true)), "{text}");
            } else if *form == super::identifier::Parameters::Pss {
                assert_eq!(kind(&general), kind(&certificate), "{text}");
            } else {
                let certificate = certificate.map(|(found, _)| found);
                assert_eq!(kind(&general), kind(&certificate));
                assert_eq!(general.ok(), certificate.ok());
            }
        }
    }
    // The size limit holds, except for a substituted value.
    let limits = Limits::new().with_input_size(InputKind::AlgorithmIdentifier, 8)?;
    let der = identifier("1.2.840.10045.4.3.3", None)?;
    assert_eq!(
        kind(&S::from_certificate_der(&der, &limits, false)),
        Some(ErrorKind::LimitExceeded)
    );
    assert!(S::from_certificate_der(&der, &limits, true).is_ok());
    Ok(())
}

#[test]
fn malformed_rsassa_pss_parameters_are_refused() -> TestResult {
    let hash = pss_hash(D::Sha256)?;
    let mgf = identifier(MGF1, Some(&hash))?;
    let salt = explicit(2, &integer(32));
    let sha3 = identifier(digest_text(D::Sha3_256), Some(&[0x02, 0x01, 0x00]))?;
    let cases: Vec<Vec<u8>> = vec![
        // Absent, NULL, or not a SEQUENCE (RFC 4055, section 3.1: the
        // parameters must be present with a signature value).
        identifier(PSS, None)?,
        pss(&NULL)?,
        pss(&integer(1))?,
        // Fields out of order, repeated, or with an unknown tag.
        pss(&seq(&[&explicit(1, &mgf), &explicit(0, &hash), &salt]))?,
        pss(&seq(&[
            &explicit(0, &hash),
            &explicit(0, &hash),
            &explicit(1, &mgf),
            &salt,
        ]))?,
        pss(&seq(&[
            &explicit(0, &hash),
            &explicit(1, &mgf),
            &salt,
            &explicit(4, &integer(1)),
        ]))?,
        pss(&seq(&[
            &explicit(0, &hash),
            &explicit(1, &mgf),
            &salt,
            &NULL,
        ]))?,
        // A tag in the primitive form, empty, or with two values.
        pss(&seq(&[&tlv(0x80, &hash), &explicit(1, &mgf), &salt]))?,
        pss(&seq(&[&explicit(0, &[]), &explicit(1, &mgf), &salt]))?,
        pss(&seq(&[
            &explicit(0, &[hash.clone(), hash.clone()].concat()),
            &explicit(1, &mgf),
            &salt,
        ]))?,
        // A hash identifier that is not one.
        pss(&seq(&[
            &explicit(0, &integer(1)),
            &explicit(1, &mgf),
            &salt,
        ]))?,
        // SHA3-256 with parameters other than absent or NULL, in the hash
        // and in MGF1.
        pss(&seq(&[
            &explicit(0, &sha3),
            &explicit(1, &identifier(MGF1, Some(&pss_hash(D::Sha3_256)?))?),
            &salt,
        ]))?,
        pss(&seq(&[
            &explicit(0, &pss_hash(D::Sha3_256)?),
            &explicit(1, &identifier(MGF1, Some(&sha3))?),
            &salt,
        ]))?,
        // A trailer field of 2: RFC 4055, section 3.1, "The value MUST be
        // 1".
        pss(&seq(&[
            &explicit(0, &hash),
            &explicit(1, &mgf),
            &salt,
            &explicit(3, &integer(2)),
        ]))?,
        // MGF1 without parameters, with NULL, or with something else.
        pss(&seq(&[
            &explicit(0, &hash),
            &explicit(1, &identifier(MGF1, None)?),
            &salt,
        ]))?,
        pss(&seq(&[
            &explicit(0, &hash),
            &explicit(1, &identifier(MGF1, Some(&NULL))?),
            &salt,
        ]))?,
        pss(&seq(&[
            &explicit(0, &hash),
            &explicit(1, &identifier(MGF1, Some(&integer(1)))?),
            &salt,
        ]))?,
        // A salt length that is negative, not minimal, empty or not an
        // INTEGER.
        pss(&seq(&[
            &explicit(0, &hash),
            &explicit(1, &mgf),
            &explicit(2, &[0x02, 0x01, 0xe0]),
        ]))?,
        pss(&seq(&[
            &explicit(0, &hash),
            &explicit(1, &mgf),
            &explicit(2, &[0x02, 0x02, 0x00, 0x20]),
        ]))?,
        pss(&seq(&[
            &explicit(0, &hash),
            &explicit(1, &mgf),
            &explicit(2, &[0x02, 0x00]),
        ]))?,
        pss(&seq(&[
            &explicit(0, &hash),
            &explicit(1, &mgf),
            &explicit(2, &NULL),
        ]))?,
        // A trailer field that is negative or not an INTEGER.
        pss(&seq(&[
            &explicit(0, &hash),
            &explicit(1, &mgf),
            &salt,
            &explicit(3, &[0x02, 0x01, 0xff]),
        ]))?,
        pss(&seq(&[
            &explicit(0, &hash),
            &explicit(1, &mgf),
            &salt,
            &explicit(3, &NULL),
        ]))?,
    ];
    for der in cases {
        let result = S::from_der(&der, &Limits::new());
        assert_eq!(kind(&result), Some(ErrorKind::Malformed), "{der:02x?}");
        assert!(result.is_err_and(|e| e.location().is_none()));
    }
    Ok(())
}

// Round trips and the JOSE names.

#[test]
fn every_supported_value_survives_the_round_trip() -> TestResult {
    for algorithm in SUPPORTED.into_iter().chain([D::Sha1]) {
        assert_eq!(
            D::from_der(&algorithm.to_der()?, &Limits::new())?,
            algorithm
        );
    }
    let all = supported_signatures();
    assert_eq!(all.len(), 19);
    for algorithm in all {
        assert!(algorithm.is_supported());
        assert_eq!(
            S::from_der(&algorithm.to_der()?, &Limits::new())?,
            algorithm,
            "{algorithm:?}"
        );
        let expected = match algorithm {
            S::RsaPkcs1v15(d) | S::RsaPss(d) | S::Ecdsa(d) => Some(d),
            _ => None,
        };
        assert_eq!(algorithm.digest_algorithm()?, expected);
    }
    Ok(())
}

#[test]
fn jose_names_follow_rfc_7518_and_rfc_8037() -> TestResult {
    use EllipticCurve::{P256, P384, P521};
    let names = [
        (S::RsaPkcs1v15(D::Sha256), None, "RS256"),
        (S::RsaPkcs1v15(D::Sha384), None, "RS384"),
        (S::RsaPkcs1v15(D::Sha512), None, "RS512"),
        (S::RsaPss(D::Sha256), None, "PS256"),
        (S::RsaPss(D::Sha384), None, "PS384"),
        (S::RsaPss(D::Sha512), None, "PS512"),
        (S::Ecdsa(D::Sha256), Some(P256), "ES256"),
        (S::Ecdsa(D::Sha384), Some(P384), "ES384"),
        (S::Ecdsa(D::Sha512), Some(P521), "ES512"),
        (S::Ed25519, None, "EdDSA"),
    ];
    for (algorithm, curve, name) in names {
        assert_eq!(algorithm.jose_alg(curve)?, name);
    }
    // Every other supported combination has no name.
    for algorithm in supported_signatures() {
        let curves: &[Option<EllipticCurve>] = match algorithm {
            S::Ecdsa(_) => &[Some(P256), Some(P384), Some(P521)],
            _ => &[None],
        };
        for &curve in curves {
            if names.iter().any(|(a, c, _)| *a == algorithm && *c == curve) {
                continue;
            }
            let result = algorithm.jose_alg(curve);
            assert_eq!(
                kind(&result),
                Some(ErrorKind::NotSupported),
                "{algorithm:?} {curve:?}"
            );
            assert_eq!(
                message(&result),
                Some("the signature algorithm has no JOSE name")
            );
        }
    }
    Ok(())
}

#[test]
fn the_curve_is_given_for_ecdsa_only() {
    let missing = S::Ecdsa(D::Sha256).jose_alg(None);
    assert_eq!(kind(&missing), Some(ErrorKind::InvalidInput));
    assert_eq!(
        message(&missing),
        Some("the JOSE name of ECDSA needs the curve of the key")
    );
    for algorithm in [S::RsaPkcs1v15(D::Sha256), S::RsaPss(D::Sha256), S::Ed25519] {
        let extra = algorithm.jose_alg(Some(EllipticCurve::P256));
        assert_eq!(kind(&extra), Some(ErrorKind::InvalidInput), "{algorithm:?}");
        assert_eq!(
            message(&extra),
            Some("only ECDSA takes a curve for its JOSE name")
        );
    }
}

// The tables of object identifiers.

#[test]
fn every_identifier_of_the_tables_is_a_known_identifier() -> TestResult {
    let texts = DIGESTS
        .iter()
        .map(|(text, _)| *text)
        .chain(SIGNATURES.iter().map(|(text, _, _)| *text))
        .chain([MGF1]);
    let mut seen = Vec::new();
    for text in texts {
        let known = ObjectIdentifier::known(text).ok_or("not a known identifier")?;
        assert_eq!(ObjectIdentifier::from_dotted(text)?, known, "{text}");
        assert!(!seen.contains(&known), "{text} is listed twice");
        seen.push(known);
    }
    assert_eq!(seen.len(), 17 + 69 + 1);
    Ok(())
}

// Property tests.

proptest! {
    #[test]
    fn decoding_never_panics_and_refuses_with_three_kinds(bytes in proptest::collection::vec(any::<u8>(), 0..96)) {
        for result in [D::from_der(&bytes, &Limits::new()).map(|_| ()), S::from_der(&bytes, &Limits::new()).map(|_| ())] {
            if let Err(error) = result {
                prop_assert!(matches!(
                    error.kind(),
                    ErrorKind::Malformed | ErrorKind::NotSupported | ErrorKind::LimitExceeded
                ));
                prop_assert!(error.location().is_none());
            }
        }
    }

    #[test]
    fn decoded_supported_values_encode_to_the_same_value(bytes in proptest::collection::vec(any::<u8>(), 0..96)) {
        if let Ok(algorithm) = D::from_der(&bytes, &Limits::new()) {
            match algorithm.to_der() {
                Ok(der) => prop_assert_eq!(D::from_der(&der, &Limits::new()), Ok(algorithm)),
                Err(error) => prop_assert!(matches!(algorithm, D::Excluded(_)) && error.kind() == ErrorKind::NotSupported),
            }
        }
        if let Ok(algorithm) = S::from_der(&bytes, &Limits::new()) {
            match algorithm.to_der() {
                Ok(der) => prop_assert_eq!(S::from_der(&der, &Limits::new()), Ok(algorithm)),
                Err(error) => prop_assert!(!algorithm.is_supported() && error.kind() == ErrorKind::NotSupported),
            }
        }
    }

    #[test]
    fn any_parameters_of_a_supported_identifier_decode_or_are_refused(
        index in 0usize..13,
        parameters in proptest::collection::vec(any::<u8>(), 0..24),
    ) {
        let (algorithm, text, null) = signature_identifiers()[index];
        let der = identifier(text, Some(&parameters)).map_err(|e| TestCaseError::fail(e.to_string()))?;
        match S::from_der(&der, &Limits::new()) {
            Ok(decoded) => {
                prop_assert_eq!(decoded, algorithm);
                prop_assert!(
                    (parameters.is_empty() && accepts_absent(algorithm)) || (null && parameters == NULL)
                );
            }
            Err(error) => prop_assert!(matches!(error.kind(), ErrorKind::Malformed | ErrorKind::NotSupported)),
        }
    }

    #[test]
    fn a_digest_is_the_same_in_any_number_of_pieces(
        index in 0usize..6,
        data in proptest::collection::vec(any::<u8>(), 0..300),
        cuts in proptest::collection::vec(any::<prop::sample::Index>(), 0..5),
    ) {
        let algorithm = SUPPORTED[index];
        let whole = algorithm.digest(&data).map_err(|e| TestCaseError::fail(e.to_string()))?;
        let mut points: Vec<usize> = cuts.iter().map(|c| c.index(data.len() + 1)).collect();
        points.sort_unstable();
        let mut hasher = algorithm.hasher().map_err(|e| TestCaseError::fail(e.to_string()))?;
        let mut start = 0;
        for point in points {
            hasher.update(&data[start..point]);
            start = point;
        }
        hasher.update(&data[start..]);
        prop_assert_eq!(hasher.finalize(), whole);
    }
}
