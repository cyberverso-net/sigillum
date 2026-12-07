//! Checks that every parameter set of every enabled candidate reaches its
//! operation: the inputs that the harness decodes itself decode, from an
//! input of the length the parameter set requires, and the operation is
//! called. A harness that sliced the input to a wrong length would skip the
//! operation, and the linker would then drop the code whose size is being
//! measured. `ml-dsa` and `slh-dsa` have the signature decoded by the
//! harness, so the count follows that decoding; `fips204`, `fips205` and
//! `libcrux-ml-dsa` decode the signature inside their verification
//! function, and the count is taken when it is called.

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
