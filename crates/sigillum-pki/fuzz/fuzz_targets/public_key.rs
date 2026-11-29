//! Fuzz target for the decoding of public keys and the verification of
//! signature values (ADR-0024, rules 1, 2 and 5; threat K9): the size
//! limit, the length walk, the `SubjectPublicKeyInfo` with the
//! `RSAPublicKey` inside it, the points of the curves, and the
//! verification of any value with any signature algorithm.
//!
//! The input is one octet that selects the algorithm, two octets that give
//! the length of the key, big-endian, the key, one octet that gives the
//! length of the data, the data, and the signature value, the rest.

#![no_main]

use libfuzzer_sys::fuzz_target;
use sigillum_pki::{
    DigestAlgorithm, Error, ErrorKind, InputKind, Limits, PublicKey, PublicKeyType,
    SignatureAlgorithm,
};

/// A size limit of 2048 octets, enough for an RSA key of 8192 bits and
/// below the default, so that inputs at and above the limit are reached.
const LIMIT: usize = 2048;

const DIGESTS: [DigestAlgorithm; 7] = [
    DigestAlgorithm::Sha256,
    DigestAlgorithm::Sha384,
    DigestAlgorithm::Sha512,
    DigestAlgorithm::Sha3_256,
    DigestAlgorithm::Sha3_384,
    DigestAlgorithm::Sha3_512,
    DigestAlgorithm::Sha1,
];

/// The public key of TEST 1 of RFC 8032, section 7.1, as a
/// `SubjectPublicKeyInfo` (RFC 8410, section 4): an ordinary key, never
/// refused as not supported.
const RFC_8032_KEY: [u8; 44] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00, 0xd7, 0x5a, 0x98, 0x01,
    0x82, 0xb1, 0x0a, 0xb7, 0xd5, 0x4b, 0xfe, 0xd3, 0xc9, 0x64, 0x07, 0x3a, 0x0e, 0xe1, 0x72, 0xf3,
    0xda, 0xa6, 0x23, 0x25, 0xaf, 0x02, 0x1a, 0x68, 0xf7, 0x07, 0x51, 0x1a,
];

fn algorithm(selector: u8) -> SignatureAlgorithm {
    let digest = DIGESTS[usize::from(selector >> 2) % DIGESTS.len()];
    match selector & 3 {
        0 => SignatureAlgorithm::RsaPkcs1v15(digest),
        1 => SignatureAlgorithm::RsaPss(digest),
        2 => SignatureAlgorithm::Ecdsa(digest),
        _ => SignatureAlgorithm::Ed25519,
    }
}

/// Whether a key of `key_type` is the key of `algorithm`.
fn matches(key_type: PublicKeyType, algorithm: SignatureAlgorithm) -> bool {
    matches!(
        (key_type, algorithm),
        (
            PublicKeyType::Rsa { .. },
            SignatureAlgorithm::RsaPkcs1v15(_) | SignatureAlgorithm::RsaPss(_)
        ) | (PublicKeyType::Ec(_), SignatureAlgorithm::Ecdsa(_))
            | (PublicKeyType::Ed25519, SignatureAlgorithm::Ed25519)
    )
}

fuzz_target!(|input: &[u8]| {
    let [selector, high, low, rest @ ..] = input else {
        return;
    };
    let key_len = usize::from(u16::from_be_bytes([*high, *low]));
    let Some((key, rest)) = rest.split_at_checked(key_len) else {
        return;
    };
    let [data_len, rest @ ..] = rest else {
        return;
    };
    let Some((data, signature)) = rest.split_at_checked(usize::from(*data_len)) else {
        return;
    };
    let Ok(limits) = Limits::new().with_input_size(InputKind::SubjectPublicKeyInfo, LIMIT as u64)
    else {
        return;
    };
    let algorithm = algorithm(*selector);
    let decoded = PublicKey::from_der(key, &limits);
    let verified = algorithm.verify(key, data, signature, &limits);
    let kind = verified.as_ref().err().map(Error::kind);
    assert!(
        verified
            .as_ref()
            .err()
            .is_none_or(|e| e.location().is_none())
    );
    // An excluded algorithm is refused before the key is read.
    if !algorithm.is_supported() {
        assert_eq!(kind, Some(ErrorKind::NotSupported));
        return;
    }
    if key.len() > LIMIT {
        let error = decoded.err();
        assert_eq!(
            error.as_ref().map(Error::kind),
            Some(ErrorKind::LimitExceeded)
        );
        assert_eq!(kind, Some(ErrorKind::LimitExceeded));
        return;
    }
    match decoded {
        Err(error) => {
            assert!(matches!(
                error.kind(),
                ErrorKind::Malformed | ErrorKind::NotSupported | ErrorKind::LimitExceeded
            ));
            assert!(error.location().is_none());
            // verify decodes the key the same way.
            assert_eq!(kind, Some(error.kind()));
        }
        Ok(public_key) => {
            let key_type = public_key.key_type();
            // The Debug form shows the type only.
            assert!(format!("{public_key:?}").starts_with("PublicKey { key_type: "));
            if let PublicKeyType::Rsa { modulus_bits } = key_type {
                assert!(modulus_bits <= PublicKey::MAXIMUM_RSA_MODULUS_BITS);
            }
            if !matches(key_type, algorithm) {
                assert_eq!(kind, Some(ErrorKind::InvalidInput));
                return;
            }
            let short_rsa = matches!(
                key_type,
                PublicKeyType::Rsa { modulus_bits } if modulus_bits < PublicKey::MINIMUM_RSA_MODULUS_BITS
            );
            if short_rsa {
                assert_eq!(kind, Some(ErrorKind::NotSupported));
                return;
            }
            // RSASSA-PSS with a modulus of 8n + 1 bits is not supported.
            let pss_8n_plus_1 = matches!(algorithm, SignatureAlgorithm::RsaPss(_))
                && matches!(key_type, PublicKeyType::Rsa { modulus_bits } if modulus_bits % 8 == 1);
            if pss_8n_plus_1 {
                assert_eq!(kind, Some(ErrorKind::NotSupported));
                return;
            }
            // Ed25519 keys of small order are not supported; any other
            // result is a verification or a mismatch, or for ECDSA a value
            // that is malformed or too deep.
            let allowed = match algorithm {
                SignatureAlgorithm::Ecdsa(_) => {
                    // The value is walked at the depth of the limits.
                    matches!(
                        kind,
                        None | Some(
                            ErrorKind::SignatureMismatch
                                | ErrorKind::Malformed
                                | ErrorKind::LimitExceeded
                        )
                    )
                }
                SignatureAlgorithm::Ed25519 => matches!(
                    kind,
                    None | Some(ErrorKind::SignatureMismatch | ErrorKind::NotSupported)
                ),
                _ => matches!(kind, None | Some(ErrorKind::SignatureMismatch)),
            };
            assert!(allowed, "{kind:?}");
            // An ordinary Ed25519 key is never refused as not supported.
            if key == RFC_8032_KEY {
                assert_eq!(key_type, PublicKeyType::Ed25519);
                assert_ne!(kind, Some(ErrorKind::NotSupported));
            }
        }
    }
});
