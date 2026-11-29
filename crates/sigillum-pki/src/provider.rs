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

use crate::algorithm::DigestAlgorithm;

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
