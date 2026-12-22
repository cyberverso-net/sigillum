//! The internal cryptographic provider (ADR-0010).
//!
//! Every cryptographic call of sigillum goes through this module, so that
//! a second provider can be added later without changing the format
//! crates. It is built on the RustCrypto crates of the `der` 0.8
//! generation (ADR-0025, rule 1): `sha2` 0.11 and `sha3` 0.12 for the
//! digests of FIPS 180-4 and FIPS 202, and `sha1` 0.11 for SHA-1.
//!
//! SHA-1 is offered only by [`sha1_for_lookup`], which only
//! [`DigestAlgorithm::lookup_digest`](crate::DigestAlgorithm::lookup_digest)
//! calls: a lookup identifier is the one use that `docs/project/scope.md`
//! allows. [`HashState`] has no SHA-1 state, so no incremental SHA-1 is
//! possible.
//!
//! The module is private. Its types never appear in the public API
//! (ADR-0026, decision 7).

use sha2::Digest as _;

use crate::algorithm::{DigestAlgorithm, EllipticCurve, SignatureAlgorithm};
use crate::error::{Error, ErrorKind};
use crate::key::{PublicKey, PublicKeyType};

/// The running state of an incremental digest of SHA-2 or SHA-3.
#[derive(Clone)]
pub(crate) enum HashState {
    /// SHA-256 (FIPS 180-4, section 6.2).
    Sha256(sha2::Sha256),
    /// SHA-384 (FIPS 180-4, section 6.5).
    Sha384(sha2::Sha384),
    /// SHA-512 (FIPS 180-4, section 6.4).
    Sha512(sha2::Sha512),
    /// SHA3-256 (FIPS 202, section 6.1).
    Sha3_256(sha3::Sha3_256),
    /// SHA3-384 (FIPS 202, section 6.1).
    Sha3_384(sha3::Sha3_384),
    /// SHA3-512 (FIPS 202, section 6.1).
    Sha3_512(sha3::Sha3_512),
}

impl HashState {
    /// Starts a digest of `algorithm`, or returns `None` for SHA-1 and the
    /// excluded algorithms, which have no state here.
    pub(crate) fn start(algorithm: DigestAlgorithm) -> Option<Self> {
        Some(match algorithm {
            DigestAlgorithm::Sha256 => Self::Sha256(sha2::Sha256::new()),
            DigestAlgorithm::Sha384 => Self::Sha384(sha2::Sha384::new()),
            DigestAlgorithm::Sha512 => Self::Sha512(sha2::Sha512::new()),
            DigestAlgorithm::Sha3_256 => Self::Sha3_256(sha3::Sha3_256::new()),
            DigestAlgorithm::Sha3_384 => Self::Sha3_384(sha3::Sha3_384::new()),
            DigestAlgorithm::Sha3_512 => Self::Sha3_512(sha3::Sha3_512::new()),
            DigestAlgorithm::Sha1 | DigestAlgorithm::Excluded(_) => return None,
        })
    }

    /// Adds `data` to the digest.
    pub(crate) fn update(&mut self, data: &[u8]) {
        match self {
            Self::Sha256(state) => state.update(data),
            Self::Sha384(state) => state.update(data),
            Self::Sha512(state) => state.update(data),
            Self::Sha3_256(state) => state.update(data),
            Self::Sha3_384(state) => state.update(data),
            Self::Sha3_512(state) => state.update(data),
        }
    }

    /// Returns the digest of everything added.
    pub(crate) fn finalize(self) -> Vec<u8> {
        match self {
            Self::Sha256(state) => state.finalize().to_vec(),
            Self::Sha384(state) => state.finalize().to_vec(),
            Self::Sha512(state) => state.finalize().to_vec(),
            Self::Sha3_256(state) => state.finalize().to_vec(),
            Self::Sha3_384(state) => state.finalize().to_vec(),
            Self::Sha3_512(state) => state.finalize().to_vec(),
        }
    }
}

/// Returns the SHA-1 digest of `data` (FIPS 180-4, section 6.1), for a
/// lookup identifier only.
// clippy.toml disallows the SHA-1 types everywhere else: scope.md allows
// SHA-1 for lookup identifiers only, and this is the one function that
// computes them.
#[allow(clippy::disallowed_types)]
pub(crate) fn sha1_for_lookup(data: &[u8]) -> Vec<u8> {
    sha1::Sha1::digest(data).to_vec()
}

/// A public key of the provider, decoded by [`crate::key`].
#[derive(Clone)]
pub(crate) enum ProviderKey {
    /// An RSA key, with the length of its modulus in bits.
    Rsa(Box<rsa::PublicKey>, u32),
    /// An ECDSA key on P-256.
    P256(p256::ecdsa::VerifyingKey),
    /// An ECDSA key on P-384.
    P384(p384::ecdsa::VerifyingKey),
    /// An ECDSA key on P-521.
    P521(p521::ecdsa::VerifyingKey),
    /// An Ed25519 key.
    Ed25519(ed25519_dalek::VerifyingKey),
}

impl ProviderKey {
    /// The type of the key.
    pub(crate) const fn key_type(&self) -> PublicKeyType {
        match self {
            Self::Rsa(_, modulus_bits) => PublicKeyType::Rsa {
                modulus_bits: *modulus_bits,
            },
            Self::P256(_) => PublicKeyType::Ec(EllipticCurve::P256),
            Self::P384(_) => PublicKeyType::Ec(EllipticCurve::P384),
            Self::P521(_) => PublicKeyType::Ec(EllipticCurve::P521),
            Self::Ed25519(_) => PublicKeyType::Ed25519,
        }
    }
}

const RSA_FORM: &str = "the RSA public key is not a valid key";
const RSA_SIZE: &str = "the RSA modulus or public exponent is larger than supported";
const EC_POINT: &str = "the public key is not a point of its curve";
const ED25519_POINT: &str = "the Ed25519 public key is not a canonical encoding of a point";

impl ProviderKey {
    /// Whether the key is an Ed25519 key of small order (RFC 8032 does not
    /// address them; ADR-0019).
    pub(crate) fn is_small_order(&self) -> bool {
        matches!(self, Self::Ed25519(key) if key.is_weak())
    }
}

/// Makes an RSA key from the octets of its modulus and public exponent,
/// positive and without a leading zero.
///
/// A modulus longer than [`PublicKey::MAXIMUM_RSA_MODULUS_BITS`] bits and a
/// public exponent above 2^33 - 1, the largest that the `rsa` crate
/// accepts, are not supported. An even modulus, an exponent below 3 or
/// even, or one not below the modulus, is not an RSA key (RFC 8017,
/// section 3.1).
pub(crate) fn rsa_key(modulus: &[u8], exponent: &[u8]) -> Result<ProviderKey, Error> {
    use rsa::traits::PublicKeyParts as _;
    let n = rsa::BoxedUint::from_be_slice_vartime(modulus);
    let e = rsa::BoxedUint::from_be_slice_vartime(exponent);
    let maximum = PublicKey::MAXIMUM_RSA_MODULUS_BITS;
    // The size of the modulus and of the exponent are checked before any
    // arithmetic, so that the work stays bounded. The range sets no
    // minimum: a shorter key decodes, and verification refuses it.
    let key =
        rsa::PublicKey::new_with_size_limits(n, e, 0..=maximum as usize).map_err(|error| {
            match error {
                rsa::Error::ModulusTooLarge | rsa::Error::PublicExponentTooLarge => {
                    Error::new(ErrorKind::NotSupported, RSA_SIZE)
                }
                _ => Error::new(ErrorKind::Malformed, RSA_FORM),
            }
        })?;
    let bits = key.n().bit_width();
    Ok(ProviderKey::Rsa(Box::new(key), bits))
}

/// Makes an ECDSA key on `curve` from its point, uncompressed or
/// compressed (RFC 5480, section 2.2). The point must be on the curve and
/// not the identity.
pub(crate) fn ec_key(curve: EllipticCurve, point: &[u8]) -> Result<ProviderKey, Error> {
    let refused = |_| Error::new(ErrorKind::Malformed, EC_POINT);
    // RFC 5480, section 2.2: only 0x02, 0x03 and 0x04 open a point, and the
    // hybrid form "MUST NOT be used".
    if !matches!(point.first(), Some(0x02..=0x04)) {
        return Err(Error::new(ErrorKind::Malformed, EC_POINT));
    }
    Ok(match curve {
        EllipticCurve::P256 => {
            ProviderKey::P256(p256::ecdsa::VerifyingKey::from_sec1_bytes(point).map_err(refused)?)
        }
        EllipticCurve::P384 => {
            ProviderKey::P384(p384::ecdsa::VerifyingKey::from_sec1_bytes(point).map_err(refused)?)
        }
        EllipticCurve::P521 => {
            ProviderKey::P521(p521::ecdsa::VerifyingKey::from_sec1_bytes(point).map_err(refused)?)
        }
    })
}

/// Makes an Ed25519 key from its 32 octets, which must decode as RFC 8032,
/// section 5.1.3, requires: a y-coordinate below p, a square root, and no
/// sign bit set on x = 0. The decoding of `ed25519-dalek` accepts some
/// encodings that fail these steps, so the point is encoded again and
/// must give the same octets: every point has one canonical encoding.
pub(crate) fn ed25519_key(octets: &[u8]) -> Result<ProviderKey, Error> {
    let refused = || Error::new(ErrorKind::Malformed, ED25519_POINT);
    let octets: &[u8; 32] = octets.try_into().map_err(|_| refused())?;
    let key = ed25519_dalek::VerifyingKey::from_bytes(octets).map_err(|_| refused())?;
    if key.to_edwards().compress().as_bytes() != octets {
        return Err(refused());
    }
    Ok(ProviderKey::Ed25519(key))
}

/// Verifies an RSA or Ed25519 signature value, and returns whether it
/// verifies. The caller has checked that the key matches the algorithm.
pub(crate) fn verify(
    key: &ProviderKey,
    algorithm: SignatureAlgorithm,
    data: &[u8],
    signature: &[u8],
) -> Result<bool, Error> {
    match (key, algorithm) {
        (ProviderKey::Rsa(key, _), SignatureAlgorithm::RsaPkcs1v15(digest)) => {
            rsa_verify(key, digest, data, signature, Rsa::Pkcs1v15)
        }
        (ProviderKey::Rsa(key, _), SignatureAlgorithm::RsaPss(digest)) => {
            rsa_verify(key, digest, data, signature, Rsa::Pss)
        }
        (ProviderKey::Ed25519(key), SignatureAlgorithm::Ed25519) => {
            // RFC 8032, section 5.1.7, step 1: a value that is not two
            // halves of 32 octets does not decode.
            let Ok(octets) = <&[u8; 64]>::try_from(signature) else {
                return Ok(false);
            };
            let signature = ed25519_dalek::Signature::from_bytes(octets);
            Ok(key.verify_strict(data, &signature).is_ok())
        }
        _ => Err(Error::new(ErrorKind::InvalidInput, KEY_MISMATCH)),
    }
}

const KEY_MISMATCH: &str = "the public key does not match the signature algorithm";

/// The RSA signature schemes.
#[derive(Clone, Copy)]
enum Rsa {
    Pkcs1v15,
    Pss,
}

/// Verifies an RSA signature value with the digest: RSASSA-PKCS1-v1_5
/// (RFC 8017, section 8.2.2) or RSASSA-PSS with MGF1 over the digest and a
/// salt as long as its output (RFC 8017, section 8.1.2).
fn rsa_verify(
    key: &rsa::PublicKey,
    digest: DigestAlgorithm,
    data: &[u8],
    signature: &[u8],
    scheme: Rsa,
) -> Result<bool, Error> {
    use rsa::traits::PublicKeyParts as _;
    // RFC 8017, sections 8.1.2 and 8.2.2, step 1: the value has k octets.
    if signature.len() != key.size() {
        return Ok(false);
    }
    // RFC 8017, sections 8.1.2 and 8.2.2, step 2b: RSAVP1 refuses a
    // signature representative of n or more (section 5.2.2, step 1).
    // `rsa` 0.10.0-rc.19 reduced it modulo n for RSASSA-PSS instead, so
    // the check is made here for both schemes, whatever the release of
    // `rsa`. Both are k octets, big-endian, so comparing the octets
    // compares the integers.
    let modulus = key.n().to_be_bytes();
    let modulus = &modulus[modulus.len().saturating_sub(signature.len())..];
    if signature >= modulus {
        return Ok(false);
    }
    let hashed = digest.digest(data)?;
    let result = match (scheme, digest) {
        (Rsa::Pkcs1v15, DigestAlgorithm::Sha256) => {
            key.verify(rsa::Pkcs1v15Sign::new::<sha2::Sha256>(), &hashed, signature)
        }
        (Rsa::Pkcs1v15, DigestAlgorithm::Sha384) => {
            key.verify(rsa::Pkcs1v15Sign::new::<sha2::Sha384>(), &hashed, signature)
        }
        (Rsa::Pkcs1v15, DigestAlgorithm::Sha512) => {
            key.verify(rsa::Pkcs1v15Sign::new::<sha2::Sha512>(), &hashed, signature)
        }
        (Rsa::Pkcs1v15, DigestAlgorithm::Sha3_256) => key.verify(
            rsa::Pkcs1v15Sign::new::<sha3::Sha3_256>(),
            &hashed,
            signature,
        ),
        (Rsa::Pkcs1v15, DigestAlgorithm::Sha3_384) => key.verify(
            rsa::Pkcs1v15Sign::new::<sha3::Sha3_384>(),
            &hashed,
            signature,
        ),
        (Rsa::Pkcs1v15, DigestAlgorithm::Sha3_512) => key.verify(
            rsa::Pkcs1v15Sign::new::<sha3::Sha3_512>(),
            &hashed,
            signature,
        ),
        (Rsa::Pss, DigestAlgorithm::Sha256) => {
            key.verify(rsa::Pss::<sha2::Sha256>::new(), &hashed, signature)
        }
        (Rsa::Pss, DigestAlgorithm::Sha384) => {
            key.verify(rsa::Pss::<sha2::Sha384>::new(), &hashed, signature)
        }
        (Rsa::Pss, DigestAlgorithm::Sha512) => {
            key.verify(rsa::Pss::<sha2::Sha512>::new(), &hashed, signature)
        }
        (Rsa::Pss, DigestAlgorithm::Sha3_256) => {
            key.verify(rsa::Pss::<sha3::Sha3_256>::new(), &hashed, signature)
        }
        (Rsa::Pss, DigestAlgorithm::Sha3_384) => {
            key.verify(rsa::Pss::<sha3::Sha3_384>::new(), &hashed, signature)
        }
        (Rsa::Pss, DigestAlgorithm::Sha3_512) => {
            key.verify(rsa::Pss::<sha3::Sha3_512>::new(), &hashed, signature)
        }
        // digest() above refused every other digest.
        _ => {
            return Err(Error::new(
                ErrorKind::NotSupported,
                "the digest algorithm is not supported",
            ));
        }
    };
    Ok(result.is_ok())
}

/// Verifies an ECDSA signature value, given as the octets of r and s
/// without the leading zero of their sign (FIPS 186-5, section 6.4.2).
/// r or s empty, zero, or not below the order of the curve does not
/// verify (step 1). The digest is cut to the bit length of the order where
/// it is longer (step 3), by the `ecdsa` crate.
pub(crate) fn verify_ecdsa(
    key: &ProviderKey,
    digest: DigestAlgorithm,
    data: &[u8],
    r: &[u8],
    s: &[u8],
) -> Result<bool, Error> {
    use signature::hazmat::PrehashVerifier as _;
    let hashed = ecdsa_prehash(digest, data)?;
    Ok(match key {
        ProviderKey::P256(key) => scalars::<32>(r, s)
            .and_then(|(r, s)| p256::ecdsa::Signature::from_scalars(r, s).ok())
            .is_some_and(|signature| key.verify_prehash(&hashed, &signature).is_ok()),
        ProviderKey::P384(key) => scalars::<48>(r, s)
            .and_then(|(r, s)| p384::ecdsa::Signature::from_scalars(r, s).ok())
            .is_some_and(|signature| key.verify_prehash(&hashed, &signature).is_ok()),
        ProviderKey::P521(key) => scalars::<66>(r, s)
            .and_then(|(r, s)| p521::ecdsa::Signature::from_scalars(r, s).ok())
            .is_some_and(|signature| key.verify_prehash(&hashed, &signature).is_ok()),
        _ => return Err(Error::new(ErrorKind::InvalidInput, KEY_MISMATCH)),
    })
}

/// The digest of `data` that [`verify_ecdsa`] gives to the verification of
/// the `ecdsa` crate, computed before any arithmetic, so that a digest
/// that sigillum refuses never reaches it.
///
/// Every digest admitted has 64 octets at most, fewer than the 66 octets
/// from which `ecdsa` 0.17.0 and `p521` 0.14.0 converted a P-521 prehash
/// from its low bits instead of its leftmost bits (RUSTSEC-2026-0662;
/// FIPS 186-5, section 6.4.2, step 3; RFC 6979, section 2.3.2). The tests
/// of `crate::key` hold this bound for every digest that
/// [`SignatureAlgorithm::Ecdsa`] admits.
///
/// # Errors
///
/// [`ErrorKind::NotSupported`] for SHA-1 and an excluded digest, as
/// [`DigestAlgorithm::digest`] refuses them.
pub(crate) fn ecdsa_prehash(digest: DigestAlgorithm, data: &[u8]) -> Result<Vec<u8>, Error> {
    digest.digest(data)
}

/// r and s as `N` octets each, big-endian, or `None` if one is longer. An
/// empty one gives zero, which is out of range.
fn scalars<const N: usize>(r: &[u8], s: &[u8]) -> Option<([u8; N], [u8; N])> {
    Some((pad::<N>(r)?, pad::<N>(s)?))
}

fn pad<const N: usize>(octets: &[u8]) -> Option<[u8; N]> {
    if octets.len() > N {
        return None;
    }
    let mut padded = [0; N];
    padded[N - octets.len()..].copy_from_slice(octets);
    Some(padded)
}
