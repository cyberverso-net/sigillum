//! Binary-size harness for the post-quantum backend assessment.
//!
//! The baseline computes SHA-512 and SHA3-512 with the crates that
//! `sigillum-pki` already depends on. Each feature adds the public-key
//! operations that sigillum would need from one candidate crate: ML-DSA
//! verification for the three parameter sets of FIPS 204, ML-KEM
//! encapsulation for the three parameter sets of FIPS 203, or SLH-DSA
//! verification for the twelve parameter sets of FIPS 205. Signing, key
//! generation and decapsulation are never called, so the linker can drop
//! them, as it would in a library crate that never calls them.
//!
//! The inputs come from `std::hint::black_box`, so the compiler cannot
//! evaluate the operations at build time. The program is built, not run:
//! its only purpose is the size of the result.

use std::hint::black_box;

/// Accumulates the results so that no call is removed as unused, and
/// counts the parameter sets whose inputs decoded, so that a test can
/// check that every operation is reached.
#[derive(Default)]
struct Sink {
    state: u64,
    reached: usize,
}

impl Sink {
    #[allow(dead_code, reason = "not called in the baseline build")]
    fn reached(&mut self) {
        self.reached += 1;
    }

    #[allow(dead_code, reason = "not called in the baseline build")]
    fn bool(&mut self, value: bool) {
        self.state = self.state.wrapping_mul(31).wrapping_add(u64::from(value));
    }

    fn bytes(&mut self, value: &[u8]) {
        for byte in value {
            self.state = self.state.wrapping_mul(31).wrapping_add(u64::from(*byte));
        }
    }
}

/// Returns the first `len` octets of the opaque input.
#[allow(dead_code, reason = "not called in the baseline build")]
fn take(input: &[u8], len: usize) -> &[u8] {
    input.get(..len).unwrap_or_default()
}

fn baseline(input: &[u8], sink: &mut Sink) {
    use sha2::Digest;

    sink.bytes(&sha2::Sha512::digest(input));
    sink.bytes(&sha3::Sha3_512::digest(input));
}

#[cfg(feature = "ml-dsa")]
mod rustcrypto_ml_dsa {
    use super::{Sink, take};
    use ml_dsa::{
        EncodedSignature, EncodedVerifyingKey, MlDsa44, MlDsa65, MlDsa87, MlDsaParams, Signature,
        VerifyingKey,
    };

    pub fn verify<P: MlDsaParams>(input: &[u8], sink: &mut Sink) {
        let vk_len = core::mem::size_of::<EncodedVerifyingKey<P>>();
        let sig_len = core::mem::size_of::<EncodedSignature<P>>();
        let (Ok(vk), Ok(sig)) = (
            EncodedVerifyingKey::<P>::try_from(take(input, vk_len)),
            EncodedSignature::<P>::try_from(take(input, sig_len)),
        ) else {
            return;
        };
        let vk = VerifyingKey::<P>::decode(&vk);
        // Counted only once the signature has decoded, that is when
        // verify_with_context is called.
        let Some(sig) = Signature::<P>::decode(&sig) else {
            return;
        };
        sink.reached();
        sink.bool(vk.verify_with_context(input, &[], &sig));
    }

    pub fn run(input: &[u8], sink: &mut Sink) {
        verify::<MlDsa44>(input, sink);
        verify::<MlDsa65>(input, sink);
        verify::<MlDsa87>(input, sink);
    }
}

#[cfg(feature = "ml-kem")]
mod rustcrypto_ml_kem {
    use super::{Sink, take};
    use ml_kem::{B32, EncapsulationKey, MlKem512, MlKem768, MlKem1024};

    macro_rules! encapsulate {
        ($params:ty, $input:expr, $sink:expr) => {{
            let len = core::mem::size_of::<ml_kem::kem::Key<EncapsulationKey<$params>>>();
            if let Ok(key) = take($input, len).try_into() {
                if let Ok(ek) = EncapsulationKey::<$params>::new(&key) {
                    $sink.reached();
                    let m = B32::try_from(take($input, 32)).unwrap_or_default();
                    let (ct, k) = ek.encapsulate_deterministic(&m);
                    $sink.bytes(&ct);
                    $sink.bytes(&k);
                }
            }
        }};
    }

    pub fn run(input: &[u8], sink: &mut Sink) {
        encapsulate!(MlKem512, input, sink);
        encapsulate!(MlKem768, input, sink);
        encapsulate!(MlKem1024, input, sink);
    }
}

#[cfg(feature = "slh-dsa")]
mod rustcrypto_slh_dsa {
    use super::{Sink, take};
    use slh_dsa::{
        ParameterSet, Sha2_128f, Sha2_128s, Sha2_192f, Sha2_192s, Sha2_256f, Sha2_256s, Shake128f,
        Shake128s, Shake192f, Shake192s, Shake256f, Shake256s, Signature, VerifyingKey,
    };

    /// Size of the value that a function returns, here the fixed-size
    /// encoding of a key or a signature of the parameter set.
    fn returned_size<A, R>(_: impl Fn(A) -> R) -> usize {
        core::mem::size_of::<R>()
    }

    /// Encoded lengths of the verifying key and the signature of `P`.
    pub fn lengths<P: ParameterSet>() -> (usize, usize) {
        (
            returned_size(VerifyingKey::<P>::to_bytes),
            returned_size(Signature::<P>::to_bytes),
        )
    }

    fn verify<P: ParameterSet>(input: &[u8], sink: &mut Sink) {
        let (vk_len, sig_len) = lengths::<P>();
        let (Ok(vk), Ok(sig)) = (
            VerifyingKey::<P>::try_from(take(input, vk_len)),
            Signature::<P>::try_from(take(input, sig_len)),
        ) else {
            return;
        };
        sink.reached();
        sink.bool(vk.try_verify_with_context(input, &[], &sig).is_ok());
    }

    pub fn run(input: &[u8], sink: &mut Sink) {
        verify::<Sha2_128s>(input, sink);
        verify::<Sha2_128f>(input, sink);
        verify::<Sha2_192s>(input, sink);
        verify::<Sha2_192f>(input, sink);
        verify::<Sha2_256s>(input, sink);
        verify::<Sha2_256f>(input, sink);
        verify::<Shake128s>(input, sink);
        verify::<Shake128f>(input, sink);
        verify::<Shake192s>(input, sink);
        verify::<Shake192f>(input, sink);
        verify::<Shake256s>(input, sink);
        verify::<Shake256f>(input, sink);
    }
}

#[cfg(feature = "fips204")]
mod integritychain_fips204 {
    use super::{Sink, take};
    use fips204::traits::{SerDes, Verifier};

    macro_rules! verify {
        ($module:ident, $input:expr, $sink:expr) => {{
            use fips204::$module::{PK_LEN, PublicKey, SIG_LEN};
            let pk: Result<[u8; PK_LEN], _> = take($input, PK_LEN).try_into();
            let sig: Result<[u8; SIG_LEN], _> = take($input, SIG_LEN).try_into();
            if let (Ok(pk), Ok(sig)) = (pk, sig) {
                if let Ok(pk) = PublicKey::try_from_bytes(pk) {
                    $sink.reached();
                    $sink.bool(pk.verify($input, &sig, &[]));
                }
            }
        }};
    }

    pub fn run(input: &[u8], sink: &mut Sink) {
        verify!(ml_dsa_44, input, sink);
        verify!(ml_dsa_65, input, sink);
        verify!(ml_dsa_87, input, sink);
    }
}

#[cfg(feature = "fips203")]
mod integritychain_fips203 {
    use super::{Sink, take};
    use fips203::traits::{Encaps, SerDes};

    macro_rules! encapsulate {
        ($module:ident, $input:expr, $sink:expr) => {{
            use fips203::$module::{EK_LEN, EncapsKey};
            let ek: Result<[u8; EK_LEN], _> = take($input, EK_LEN).try_into();
            let seed: [u8; 32] = take($input, 32).try_into().unwrap_or_default();
            if let Ok(ek) = ek {
                if let Ok(ek) = EncapsKey::try_from_bytes(ek) {
                    $sink.reached();
                    let (k, ct) = ek.encaps_from_seed(&seed);
                    $sink.bytes(&k.into_bytes());
                    $sink.bytes(&ct.into_bytes());
                }
            }
        }};
    }

    pub fn run(input: &[u8], sink: &mut Sink) {
        encapsulate!(ml_kem_512, input, sink);
        encapsulate!(ml_kem_768, input, sink);
        encapsulate!(ml_kem_1024, input, sink);
    }
}

#[cfg(feature = "fips205")]
mod integritychain_fips205 {
    use super::{Sink, take};
    use fips205::traits::{SerDes, Verifier};

    macro_rules! verify {
        ($module:ident, $input:expr, $sink:expr) => {{
            use fips205::$module::{PK_LEN, PublicKey, SIG_LEN};
            let pk: Result<[u8; PK_LEN], _> = take($input, PK_LEN).try_into();
            let sig: Result<[u8; SIG_LEN], _> = take($input, SIG_LEN).try_into();
            if let (Ok(pk), Ok(sig)) = (pk, sig) {
                if let Ok(pk) = PublicKey::try_from_bytes(pk) {
                    $sink.reached();
                    $sink.bool(pk.verify($input, &sig, &[]));
                }
            }
        }};
    }

    pub fn run(input: &[u8], sink: &mut Sink) {
        verify!(slh_dsa_sha2_128s, input, sink);
        verify!(slh_dsa_sha2_128f, input, sink);
        verify!(slh_dsa_sha2_192s, input, sink);
        verify!(slh_dsa_sha2_192f, input, sink);
        verify!(slh_dsa_sha2_256s, input, sink);
        verify!(slh_dsa_sha2_256f, input, sink);
        verify!(slh_dsa_shake_128s, input, sink);
        verify!(slh_dsa_shake_128f, input, sink);
        verify!(slh_dsa_shake_192s, input, sink);
        verify!(slh_dsa_shake_192f, input, sink);
        verify!(slh_dsa_shake_256s, input, sink);
        verify!(slh_dsa_shake_256f, input, sink);
    }
}

#[cfg(feature = "libcrux-ml-dsa")]
mod cryspen_ml_dsa {
    use super::{Sink, take};

    macro_rules! verify {
        ($module:ident, $vk:ident, $sig:ident, $input:expr, $sink:expr) => {{
            use libcrux_ml_dsa::$module::{verify, $sig, $vk};
            if let (Ok(vk), Ok(sig)) = (
                take($input, $vk::len()).try_into(),
                take($input, $sig::len()).try_into(),
            ) {
                let (vk, sig) = ($vk::new(vk), $sig::new(sig));
                $sink.reached();
                $sink.bool(verify(&vk, $input, &[], &sig).is_ok());
            }
        }};
    }

    pub fn run(input: &[u8], sink: &mut Sink) {
        verify!(
            ml_dsa_44,
            MLDSA44VerificationKey,
            MLDSA44Signature,
            input,
            sink
        );
        verify!(
            ml_dsa_65,
            MLDSA65VerificationKey,
            MLDSA65Signature,
            input,
            sink
        );
        verify!(
            ml_dsa_87,
            MLDSA87VerificationKey,
            MLDSA87Signature,
            input,
            sink
        );
    }
}

#[cfg(feature = "libcrux-ml-kem")]
mod cryspen_ml_kem {
    use super::{Sink, take};

    macro_rules! encapsulate {
        ($module:ident, $pk:ident, $input:expr, $sink:expr) => {{
            use libcrux_ml_kem::$module::{encapsulate, validate_public_key, $pk};
            let randomness: [u8; 32] = take($input, 32).try_into().unwrap_or_default();
            if let Ok(pk) = $pk::try_from(take($input, $pk::len())) {
                if validate_public_key(&pk) {
                    $sink.reached();
                    let (ct, k) = encapsulate(&pk, randomness);
                    $sink.bytes(ct.as_ref());
                    $sink.bytes(&k);
                }
            }
        }};
    }

    pub fn run(input: &[u8], sink: &mut Sink) {
        encapsulate!(mlkem512, MlKem512PublicKey, input, sink);
        encapsulate!(mlkem768, MlKem768PublicKey, input, sink);
        encapsulate!(mlkem1024, MlKem1024PublicKey, input, sink);
    }
}

/// Longer than the largest signature, 49,856 octets for SLH-DSA-*-256f.
const INPUT_LEN: usize = 50_000;

fn main() {
    let input = black_box(vec![0u8; INPUT_LEN]);
    let mut sink = Sink::default();
    baseline(&input, &mut sink);
    #[cfg(feature = "ml-dsa")]
    rustcrypto_ml_dsa::run(&input, &mut sink);
    #[cfg(feature = "ml-kem")]
    rustcrypto_ml_kem::run(&input, &mut sink);
    #[cfg(feature = "slh-dsa")]
    rustcrypto_slh_dsa::run(&input, &mut sink);
    #[cfg(feature = "fips204")]
    integritychain_fips204::run(&input, &mut sink);
    #[cfg(feature = "fips203")]
    integritychain_fips203::run(&input, &mut sink);
    #[cfg(feature = "fips205")]
    integritychain_fips205::run(&input, &mut sink);
    #[cfg(feature = "libcrux-ml-dsa")]
    cryspen_ml_dsa::run(&input, &mut sink);
    #[cfg(feature = "libcrux-ml-kem")]
    cryspen_ml_kem::run(&input, &mut sink);
    println!("{}", black_box(sink.state));
}

/// Checks that every parameter set of every enabled candidate reaches its
/// operation: the inputs that the harness decodes itself decode, from an
/// input of the length the parameter set requires, and the operation is
/// called. A harness that sliced the input to a wrong length would skip the
/// operation, and the linker would then drop the code whose size is being
/// measured. `ml-dsa` and `slh-dsa` have the signature decoded by the
/// harness, so the count follows that decoding; `fips204`, `fips205` and
/// `libcrux-ml-dsa` decode the signature inside their verification
/// function, and the count is taken when it is called.
#[cfg(test)]
mod tests {
    use super::{INPUT_LEN, Sink};

    #[allow(dead_code, reason = "not called when no candidate feature is on")]
    fn reached(run: fn(&[u8], &mut Sink)) -> usize {
        let input = vec![0u8; INPUT_LEN];
        let mut sink = Sink::default();
        run(&input, &mut sink);
        sink.reached
    }

    /// The all-zero input does not decode as an ML-DSA signature, so each
    /// parameter set gets an input that starts with a signature of its own,
    /// made with a test key. The verifying key, cut from the same input,
    /// decodes from any octets; the signature does not verify, but the
    /// operation is reached.
    #[cfg(feature = "ml-dsa")]
    fn ml_dsa_reached<P: ml_dsa::MlDsaParams>() -> usize {
        #[allow(clippy::disallowed_methods, reason = "a test key")]
        let key = ml_dsa::ExpandedSigningKey::<P>::from_seed(&[1; 32].into());
        let sig = key
            .sign_deterministic(b"test", &[])
            .expect("signature")
            .encode();
        let mut input = vec![0u8; INPUT_LEN];
        input[..sig.len()].copy_from_slice(&sig);
        let mut sink = Sink::default();
        super::rustcrypto_ml_dsa::verify::<P>(&input, &mut sink);
        sink.reached
    }

    #[cfg(feature = "ml-dsa")]
    #[test]
    fn ml_dsa() {
        assert_eq!(reached(super::rustcrypto_ml_dsa::run), 0);
        assert_eq!(ml_dsa_reached::<ml_dsa::MlDsa44>(), 1);
        assert_eq!(ml_dsa_reached::<ml_dsa::MlDsa65>(), 1);
        assert_eq!(ml_dsa_reached::<ml_dsa::MlDsa87>(), 1);
    }

    #[cfg(feature = "ml-kem")]
    #[test]
    fn ml_kem() {
        assert_eq!(reached(super::rustcrypto_ml_kem::run), 3);
    }

    #[cfg(feature = "slh-dsa")]
    #[test]
    fn slh_dsa() {
        use super::rustcrypto_slh_dsa::lengths;
        use slh_dsa::{
            Sha2_128f, Sha2_128s, Sha2_192f, Sha2_192s, Sha2_256f, Sha2_256s, Shake128f, Shake128s,
            Shake192f, Shake192s, Shake256f, Shake256s,
        };
        // FIPS 205, Table 2: pk = 2n, sig as listed.
        assert_eq!(lengths::<Sha2_128s>(), (32, 7_856));
        assert_eq!(lengths::<Sha2_128f>(), (32, 17_088));
        assert_eq!(lengths::<Sha2_192s>(), (48, 16_224));
        assert_eq!(lengths::<Sha2_192f>(), (48, 35_664));
        assert_eq!(lengths::<Sha2_256s>(), (64, 29_792));
        assert_eq!(lengths::<Sha2_256f>(), (64, 49_856));
        assert_eq!(lengths::<Shake128s>(), (32, 7_856));
        assert_eq!(lengths::<Shake128f>(), (32, 17_088));
        assert_eq!(lengths::<Shake192s>(), (48, 16_224));
        assert_eq!(lengths::<Shake192f>(), (48, 35_664));
        assert_eq!(lengths::<Shake256s>(), (64, 29_792));
        assert_eq!(lengths::<Shake256f>(), (64, 49_856));
        assert_eq!(reached(super::rustcrypto_slh_dsa::run), 12);
    }

    #[cfg(feature = "fips204")]
    #[test]
    fn fips204() {
        assert_eq!(reached(super::integritychain_fips204::run), 3);
    }

    #[cfg(feature = "fips203")]
    #[test]
    fn fips203() {
        assert_eq!(reached(super::integritychain_fips203::run), 3);
    }

    #[cfg(feature = "fips205")]
    #[test]
    fn fips205() {
        assert_eq!(reached(super::integritychain_fips205::run), 12);
    }

    #[cfg(feature = "libcrux-ml-dsa")]
    #[test]
    fn libcrux_ml_dsa() {
        assert_eq!(reached(super::cryspen_ml_dsa::run), 3);
    }

    #[cfg(feature = "libcrux-ml-kem")]
    #[test]
    fn libcrux_ml_kem() {
        assert_eq!(reached(super::cryspen_ml_kem::run), 3);
    }
}
