//! Uses of the private-key operations of the RustCrypto post-quantum
//! crates. `cargo clippy` must report a use in each function below,
//! through a type entry or a method entry of `clippy.toml`, except in the
//! functions whose names end in `_expected_miss`, which document a use that
//! the entries cannot report; `check.sh` fails otherwise.
//!
//! The functions whose names end in `_inferred` never write the type of
//! the private key, so only a method entry can report them.

#![allow(dead_code, unused_variables, deprecated)]

use ml_dsa::MlDsa65;
use ml_kem::kem::common::rand_core::CryptoRng;
use ml_kem::kem::{Decapsulate, FromSeed, Kem, TryDecapsulate};
use ml_kem::{MlKem768, MlKem1024};
use slh_dsa::Sha2_128s;

fn kem_generate_inferred() {
    let (dk, ek) = MlKem768::generate_keypair();
}

fn kem_generate_from_rng_inferred<R: CryptoRng>(rng: &mut R) {
    let (dk, ek) = MlKem768::generate_keypair_from_rng(rng);
}

fn kem_from_seed_inferred(seed: &ml_kem::Seed) {
    let (dk, ek) = <MlKem1024 as FromSeed>::from_seed(seed);
}

fn kem_decapsulate_inferred(
    dk: &impl Decapsulate<Kem = MlKem768>,
    ct: &ml_kem::ml_kem_768::Ciphertext,
) {
    let k = dk.decapsulate(ct);
}

fn kem_decapsulate_slice_inferred(dk: &impl Decapsulate<Kem = MlKem768>, ct: &[u8]) {
    let k = dk.decapsulate_slice(ct);
}

fn kem_try_decapsulate_inferred(
    dk: &impl TryDecapsulate<Kem = MlKem768>,
    ct: &ml_kem::ml_kem_768::Ciphertext,
) {
    let k = dk.try_decapsulate(ct);
}

fn kem_try_decapsulate_slice_inferred<D>(dk: &D, ct: &[u8])
where
    D: TryDecapsulate<Kem = MlKem768>,
    D::Error: From<core::array::TryFromSliceError>,
{
    let k = dk.try_decapsulate_slice(ct);
}

// A decapsulation key created through the associated type of `Kem` and a
// generic constructor of `crypto-common` is not reported: the path names
// neither the type nor a method listed in clippy.toml. The decapsulation
// method entries are the guard, as the next function shows.
fn kem_key_init_associated_expected_miss(seed: &ml_kem::Seed) {
    let dk = <<MlKem768 as Kem>::DecapsulationKey as ml_kem::KeyInit>::new(seed);
}

fn kem_key_init_associated_then_decapsulate(
    seed: &ml_kem::Seed,
    ct: &ml_kem::ml_kem_768::Ciphertext,
) {
    let dk = <<MlKem768 as Kem>::DecapsulationKey as ml_kem::KeyInit>::new(seed);
    let k = dk.decapsulate(ct);
}

fn kem_generic_alias(dk: &ml_kem::kem::DecapsulationKey<MlKem768>) {}

fn kem_struct(seed: ml_kem::Seed) {
    let dk = ml_kem::DecapsulationKey::<MlKem768>::from_seed(seed);
}

fn kem_alias_top(dk: &ml_kem::DecapsulationKey768) {}

fn kem_alias_module(dk: &ml_kem::ml_kem_768::DecapsulationKey) {}

fn kem_expanded(enc: &ml_kem::ml_kem_1024::ExpandedDecapsulationKey) {}

fn kem_from_seed_into(seed: ml_kem::Seed) {
    let dk: ml_kem::DecapsulationKey<MlKem768> = seed.into();
}

fn kem_encapsulate_deterministic(ek: &ml_kem::EncapsulationKey1024, m: &ml_kem::B32) {
    let (ct, k) = ek.encapsulate_deterministic(m);
}

fn dsa_from_seed(seed: &ml_dsa::Seed) {
    let sk = ml_dsa::SigningKey::<MlDsa65>::from_seed(seed);
}

fn dsa_generate() {
    let sk = <ml_dsa::SigningKey<MlDsa65> as ml_dsa::Generate>::generate();
}

fn dsa_expanded_from_seed(seed: &ml_dsa::Seed) {
    let sk = ml_dsa::ExpandedSigningKey::<MlDsa65>::from_seed(seed);
}

fn dsa_sign_deterministic(sk: &ml_dsa::SigningKey<MlDsa65>) {
    let sig = sk.expanded_key().sign_deterministic(b"m", b"");
}

fn dsa_sign_mu(esk: &ml_dsa::ExpandedSigningKey<MlDsa65>) {
    let sig = esk.sign_mu_deterministic(&Default::default());
}

fn dsa_verify_internal(vk: &ml_dsa::VerifyingKey<MlDsa65>, sig: &ml_dsa::Signature<MlDsa65>) {
    let ok = vk.verify_internal(b"m", sig);
}

fn slh_new<R: CryptoRng>(rng: &mut R) {
    let sk = slh_dsa::SigningKey::<Sha2_128s>::new(rng);
}

fn slh_keygen_internal(a: &[u8]) {
    let sk = slh_dsa::SigningKey::<Sha2_128s>::slh_keygen_internal(a, a, a);
}

fn slh_try_from(a: &[u8]) {
    let sk: Result<slh_dsa::SigningKey<Sha2_128s>, _> = a.try_into();
}

fn slh_verify_internal(vk: &slh_dsa::VerifyingKey<Sha2_128s>, sig: &slh_dsa::Signature<Sha2_128s>) {
    let ok = vk.slh_verify_internal(&[b"m"], sig);
}
