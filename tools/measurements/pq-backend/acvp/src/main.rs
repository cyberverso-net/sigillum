//! Runs the NIST ACVP vectors for the public-key operations that sigillum
//! needs against each candidate crate.
//!
//! - ML-DSA (FIPS 204), `sigVer`: the groups of the external interface with
//!   pure ML-DSA and a context string, and the groups of the internal
//!   interface, with the message or with the message representative µ.
//!   The HashML-DSA groups are skipped, because sigillum refuses HashML-DSA
//!   (ADR-0029, decision 4).
//! - ML-KEM (FIPS 203), `encapDecap`: the `encapsulation` groups, which
//!   check the ciphertext and the shared key for a given randomness, and
//!   the `encapsulationKeyCheck` groups, which check the input check of
//!   FIPS 203, section 7.2. The decapsulation groups are skipped.
//! - SLH-DSA (FIPS 205), `sigVer`: as for ML-DSA, without µ, which SLH-DSA
//!   does not have.
//!
//! A test passes when the crate gives the expected result. Interfaces that
//! a crate does not offer are not run for it. Run `fetch.sh` first.

use serde_json::Value;
use std::collections::BTreeMap;

/// Passed tests and failed test identifiers, per crate and test kind.
#[derive(Default)]
struct Tally {
    passed: usize,
    failed: Vec<String>,
}

type Results = BTreeMap<String, Tally>;

fn record(results: &mut Results, key: &str, ok: bool, id: &str) {
    let tally = results.entry(key.to_owned()).or_default();
    if ok {
        tally.passed += 1;
    } else {
        tally.failed.push(id.to_owned());
    }
}

fn hex(value: &Value) -> Vec<u8> {
    hex::decode(value.as_str().unwrap_or_default()).expect("hexadecimal field")
}

fn load(name: &str) -> Value {
    let path = format!("{}/vectors/{name}", env!("CARGO_MANIFEST_DIR"));
    let text = std::fs::read_to_string(&path).expect("vector file; run fetch.sh first");
    serde_json::from_str(&text).expect("JSON vector file")
}

fn groups(file: &Value) -> &Vec<Value> {
    file["testGroups"].as_array().expect("testGroups")
}

fn tests(group: &Value) -> &Vec<Value> {
    group["tests"].as_array().expect("tests")
}

fn id(group: &Value, test: &Value) -> String {
    format!("tg{}/tc{}", group["tgId"], test["tcId"])
}

/// How a signature verification test calls the verifier.
#[derive(Clone, Copy)]
enum Interface<'a> {
    /// The external interface, pure, with a context string.
    Pure(&'a [u8]),
    /// The internal interface, with the message.
    Internal,
    /// The internal interface, with the message representative µ.
    Mu(&'a [u8]),
}

impl Interface<'_> {
    fn label(self) -> &'static str {
        match self {
            Interface::Pure(_) => "pure",
            Interface::Internal => "internal",
            Interface::Mu(_) => "internal with mu",
        }
    }
}

mod ml_dsa_rustcrypto {
    use super::Interface;
    use ml_dsa::signature::digest::array::Array;
    use ml_dsa::{EncodedSignature, EncodedVerifyingKey, MlDsaParams, Signature, VerifyingKey};

    pub fn verify<P: MlDsaParams>(pk: &[u8], msg: &[u8], how: Interface, sig: &[u8]) -> bool {
        let (Ok(vk), Ok(sig)) = (
            EncodedVerifyingKey::<P>::try_from(pk),
            EncodedSignature::<P>::try_from(sig),
        ) else {
            return false;
        };
        let vk = VerifyingKey::<P>::decode(&vk);
        let Some(sig) = Signature::<P>::decode(&sig) else {
            return false;
        };
        match how {
            Interface::Pure(ctx) => vk.verify_with_context(msg, ctx, &sig),
            Interface::Internal => vk.verify_internal(msg, &sig),
            Interface::Mu(mu) => Array::try_from(mu).is_ok_and(|mu| vk.verify_mu(&mu, &sig)),
        }
    }
}

macro_rules! ml_dsa_fips204 {
    ($module:ident, $pk:expr, $msg:expr, $how:expr, $sig:expr) => {{
        use fips204::traits::{SerDes, Verifier};
        use fips204::$module::{PK_LEN, PublicKey, SIG_LEN};
        let pk = <[u8; PK_LEN]>::try_from($pk)
            .ok()
            .and_then(|pk| PublicKey::try_from_bytes(pk).ok());
        match (pk, <[u8; SIG_LEN]>::try_from($sig)) {
            (Some(pk), Ok(sig)) => match $how {
                Interface::Pure(ctx) => pk.verify($msg, &sig, ctx),
                #[allow(
                    deprecated,
                    reason = "the internal interface is what the ACVP group tests"
                )]
                Interface::Internal => pk.verify_internal($msg, &sig),
                #[allow(
                    deprecated,
                    reason = "the internal interface is what the ACVP group tests"
                )]
                Interface::Mu(mu) => {
                    <[u8; 64]>::try_from(mu).is_ok_and(|mu| pk.verify_mu(&mu, &sig))
                }
            },
            _ => false,
        }
    }};
}

macro_rules! ml_dsa_libcrux {
    ($module:ident, $vk:ident, $sig_type:ident, $pk:expr, $msg:expr, $ctx:expr, $sig:expr) => {{
        use libcrux_ml_dsa::$module::{verify, $sig_type, $vk};
        match (
            <[u8; $vk::len()]>::try_from($pk),
            <[u8; $sig_type::len()]>::try_from($sig),
        ) {
            (Ok(pk), Ok(sig)) => verify(&$vk::new(pk), $msg, $ctx, &$sig_type::new(sig)).is_ok(),
            _ => false,
        }
    }};
}

fn ml_dsa(results: &mut Results) {
    use ml_dsa::{MlDsa44, MlDsa65, MlDsa87};
    let file = load("ml-dsa-sigver.json");
    for group in groups(&file) {
        if group["preHash"] == "preHash" {
            continue;
        }
        let set = group["parameterSet"].as_str().expect("parameterSet");
        let external = group["signatureInterface"] == "external";
        let external_mu = group["externalMu"].as_bool().unwrap_or(false);
        for test in tests(group) {
            let id = id(group, test);
            let expected = test["testPassed"].as_bool().expect("testPassed");
            let (pk, sig) = (hex(&test["pk"]), hex(&test["signature"]));
            let msg = if external_mu {
                Vec::new()
            } else {
                hex(&test["message"])
            };
            let (ctx, mu) = (hex(&test["context"]), hex(&test["mu"]));
            let how = if external {
                Interface::Pure(&ctx)
            } else if external_mu {
                Interface::Mu(&mu)
            } else {
                Interface::Internal
            };
            let kind = how.label();

            let got = match set {
                "ML-DSA-44" => ml_dsa_rustcrypto::verify::<MlDsa44>(&pk, &msg, how, &sig),
                "ML-DSA-65" => ml_dsa_rustcrypto::verify::<MlDsa65>(&pk, &msg, how, &sig),
                "ML-DSA-87" => ml_dsa_rustcrypto::verify::<MlDsa87>(&pk, &msg, how, &sig),
                other => unknown(other),
            };
            record(
                results,
                &format!("ml-dsa 0.1.2, ML-DSA {kind}"),
                got == expected,
                &id,
            );

            let got = match set {
                "ML-DSA-44" => ml_dsa_fips204!(ml_dsa_44, &pk[..], &msg, how, &sig[..]),
                "ML-DSA-65" => ml_dsa_fips204!(ml_dsa_65, &pk[..], &msg, how, &sig[..]),
                "ML-DSA-87" => ml_dsa_fips204!(ml_dsa_87, &pk[..], &msg, how, &sig[..]),
                other => unknown(other),
            };
            record(
                results,
                &format!("fips204 0.5.0, ML-DSA {kind}"),
                got == expected,
                &id,
            );

            // libcrux-ml-dsa has its internal interface behind its `acvp` feature,
            // and none for µ, so only its external interface is run.
            if let Interface::Pure(ctx) = how {
                let got = match set {
                    "ML-DSA-44" => ml_dsa_libcrux!(
                        ml_dsa_44,
                        MLDSA44VerificationKey,
                        MLDSA44Signature,
                        &pk[..],
                        &msg,
                        ctx,
                        &sig[..]
                    ),
                    "ML-DSA-65" => ml_dsa_libcrux!(
                        ml_dsa_65,
                        MLDSA65VerificationKey,
                        MLDSA65Signature,
                        &pk[..],
                        &msg,
                        ctx,
                        &sig[..]
                    ),
                    "ML-DSA-87" => ml_dsa_libcrux!(
                        ml_dsa_87,
                        MLDSA87VerificationKey,
                        MLDSA87Signature,
                        &pk[..],
                        &msg,
                        ctx,
                        &sig[..]
                    ),
                    other => unknown(other),
                };
                record(
                    results,
                    &format!("libcrux-ml-dsa 0.0.12, ML-DSA {kind}"),
                    got == expected,
                    &id,
                );
            }
        }
    }
}

/// The ciphertext and the shared key, or `None` when the key is refused.
type Encapsulation = Option<(Vec<u8>, Vec<u8>)>;

macro_rules! ml_kem_rustcrypto {
    ($params:ty, $ek:expr, $m:expr) => {{
        use ml_kem::{B32, EncapsulationKey};
        let ek = $ek
            .try_into()
            .ok()
            .and_then(|key| EncapsulationKey::<$params>::new(&key).ok());
        ek.map(|ek| {
            let m = B32::try_from($m).expect("32 octets");
            let (c, k) = ek.encapsulate_deterministic(&m);
            (c.to_vec(), k.to_vec())
        })
    }};
}

macro_rules! ml_kem_fips203 {
    ($module:ident, $ek:expr, $m:expr) => {{
        use fips203::traits::{Encaps, SerDes};
        use fips203::$module::{EK_LEN, EncapsKey};
        let ek = <[u8; EK_LEN]>::try_from($ek)
            .ok()
            .and_then(|ek| EncapsKey::try_from_bytes(ek).ok());
        ek.map(|ek| {
            let (k, c) = ek.encaps_from_seed(&<[u8; 32]>::try_from($m).expect("32 octets"));
            (c.into_bytes().to_vec(), k.into_bytes().to_vec())
        })
    }};
}

macro_rules! ml_kem_libcrux {
    ($module:ident, $pk:ident, $ek:expr, $m:expr) => {{
        use libcrux_ml_kem::$module::{encapsulate, validate_public_key, $pk};
        let ek = <[u8; $pk::len()]>::try_from($ek).ok().map($pk::from);
        ek.filter(validate_public_key).map(|ek| {
            let (c, k) = encapsulate(&ek, <[u8; 32]>::try_from($m).expect("32 octets"));
            (c.as_ref().to_vec(), k.to_vec())
        })
    }};
}

fn ml_kem(results: &mut Results) {
    use ml_kem::{MlKem512, MlKem768, MlKem1024};
    let file = load("ml-kem-encapdecap.json");
    for group in groups(&file) {
        let function = group["function"].as_str().expect("function");
        if function != "encapsulation" && function != "encapsulationKeyCheck" {
            continue;
        }
        let set = group["parameterSet"].as_str().expect("parameterSet");
        for test in tests(group) {
            let id = id(group, test);
            let ek = hex(&test["ek"]);
            let m = if function == "encapsulation" {
                hex(&test["m"])
            } else {
                vec![0; 32]
            };
            let outcomes: [(&str, Encapsulation); 3] = [
                (
                    "ml-kem 0.3.4",
                    match set {
                        "ML-KEM-512" => ml_kem_rustcrypto!(MlKem512, &ek[..], &m[..]),
                        "ML-KEM-768" => ml_kem_rustcrypto!(MlKem768, &ek[..], &m[..]),
                        "ML-KEM-1024" => ml_kem_rustcrypto!(MlKem1024, &ek[..], &m[..]),
                        other => unknown(other),
                    },
                ),
                (
                    "fips203 0.5.0",
                    match set {
                        "ML-KEM-512" => ml_kem_fips203!(ml_kem_512, &ek[..], &m[..]),
                        "ML-KEM-768" => ml_kem_fips203!(ml_kem_768, &ek[..], &m[..]),
                        "ML-KEM-1024" => ml_kem_fips203!(ml_kem_1024, &ek[..], &m[..]),
                        other => unknown(other),
                    },
                ),
                (
                    "libcrux-ml-kem 0.0.12",
                    match set {
                        "ML-KEM-512" => {
                            ml_kem_libcrux!(mlkem512, MlKem512PublicKey, &ek[..], &m[..])
                        }
                        "ML-KEM-768" => {
                            ml_kem_libcrux!(mlkem768, MlKem768PublicKey, &ek[..], &m[..])
                        }
                        "ML-KEM-1024" => {
                            ml_kem_libcrux!(mlkem1024, MlKem1024PublicKey, &ek[..], &m[..])
                        }
                        other => unknown(other),
                    },
                ),
            ];
            for (name, outcome) in outcomes {
                let ok = if function == "encapsulation" {
                    outcome.is_some_and(|(c, k)| c == hex(&test["c"]) && k == hex(&test["k"]))
                } else {
                    outcome.is_some() == test["testPassed"].as_bool().expect("testPassed")
                };
                record(results, &format!("{name}, ML-KEM {function}"), ok, &id);
            }
        }
    }
}

fn slh_dsa_rustcrypto<P: slh_dsa::ParameterSet>(
    pk: &[u8],
    msg: &[u8],
    how: Interface,
    sig: &[u8],
) -> bool {
    use slh_dsa::{Signature, VerifyingKey};
    let (Ok(vk), Ok(sig)) = (
        VerifyingKey::<P>::try_from(pk),
        Signature::<P>::try_from(sig),
    ) else {
        return false;
    };
    match how {
        Interface::Pure(ctx) => vk.try_verify_with_context(msg, ctx, &sig).is_ok(),
        Interface::Internal => vk.slh_verify_internal(&[msg], &sig).is_ok(),
        Interface::Mu(_) => false,
    }
}

macro_rules! slh_dsa_fips205 {
    ($module:ident, $pk:expr, $msg:expr, $how:expr, $sig:expr) => {{
        use fips205::traits::{SerDes, Verifier};
        use fips205::$module::{PK_LEN, PublicKey, SIG_LEN};
        let pk = <[u8; PK_LEN]>::try_from($pk)
            .ok()
            .and_then(|pk| PublicKey::try_from_bytes(pk).ok());
        match (pk, <[u8; SIG_LEN]>::try_from($sig)) {
            (Some(pk), Ok(sig)) => match $how {
                Interface::Pure(ctx) => pk.verify($msg, &sig, ctx),
                #[allow(
                    deprecated,
                    reason = "the internal interface is what the ACVP group tests"
                )]
                Interface::Internal => pk.verify_internal($msg, &sig),
                Interface::Mu(_) => false,
            },
            _ => false,
        }
    }};
}

fn slh_dsa(results: &mut Results) {
    use slh_dsa::{
        Sha2_128f, Sha2_128s, Sha2_192f, Sha2_192s, Sha2_256f, Sha2_256s, Shake128f, Shake128s,
        Shake192f, Shake192s, Shake256f, Shake256s,
    };
    let file = load("slh-dsa-sigver.json");
    for group in groups(&file) {
        if group["preHash"] == "preHash" {
            continue;
        }
        let set = group["parameterSet"].as_str().expect("parameterSet");
        let external = group["signatureInterface"] == "external";
        for test in tests(group) {
            let id = id(group, test);
            let expected = test["testPassed"].as_bool().expect("testPassed");
            let (pk, sig, msg) = (
                hex(&test["pk"]),
                hex(&test["signature"]),
                hex(&test["message"]),
            );
            let ctx = hex(&test["context"]);
            let how = if external {
                Interface::Pure(&ctx)
            } else {
                Interface::Internal
            };
            let kind = how.label();
            let (p, s, m) = (&pk[..], &sig[..], &msg[..]);

            let got = match set {
                "SLH-DSA-SHA2-128s" => slh_dsa_rustcrypto::<Sha2_128s>(p, m, how, s),
                "SLH-DSA-SHA2-128f" => slh_dsa_rustcrypto::<Sha2_128f>(p, m, how, s),
                "SLH-DSA-SHA2-192s" => slh_dsa_rustcrypto::<Sha2_192s>(p, m, how, s),
                "SLH-DSA-SHA2-192f" => slh_dsa_rustcrypto::<Sha2_192f>(p, m, how, s),
                "SLH-DSA-SHA2-256s" => slh_dsa_rustcrypto::<Sha2_256s>(p, m, how, s),
                "SLH-DSA-SHA2-256f" => slh_dsa_rustcrypto::<Sha2_256f>(p, m, how, s),
                "SLH-DSA-SHAKE-128s" => slh_dsa_rustcrypto::<Shake128s>(p, m, how, s),
                "SLH-DSA-SHAKE-128f" => slh_dsa_rustcrypto::<Shake128f>(p, m, how, s),
                "SLH-DSA-SHAKE-192s" => slh_dsa_rustcrypto::<Shake192s>(p, m, how, s),
                "SLH-DSA-SHAKE-192f" => slh_dsa_rustcrypto::<Shake192f>(p, m, how, s),
                "SLH-DSA-SHAKE-256s" => slh_dsa_rustcrypto::<Shake256s>(p, m, how, s),
                "SLH-DSA-SHAKE-256f" => slh_dsa_rustcrypto::<Shake256f>(p, m, how, s),
                other => unknown(other),
            };
            record(
                results,
                &format!("slh-dsa 0.2.0, SLH-DSA {kind}"),
                got == expected,
                &id,
            );

            let got = match set {
                "SLH-DSA-SHA2-128s" => slh_dsa_fips205!(slh_dsa_sha2_128s, p, m, how, s),
                "SLH-DSA-SHA2-128f" => slh_dsa_fips205!(slh_dsa_sha2_128f, p, m, how, s),
                "SLH-DSA-SHA2-192s" => slh_dsa_fips205!(slh_dsa_sha2_192s, p, m, how, s),
                "SLH-DSA-SHA2-192f" => slh_dsa_fips205!(slh_dsa_sha2_192f, p, m, how, s),
                "SLH-DSA-SHA2-256s" => slh_dsa_fips205!(slh_dsa_sha2_256s, p, m, how, s),
                "SLH-DSA-SHA2-256f" => slh_dsa_fips205!(slh_dsa_sha2_256f, p, m, how, s),
                "SLH-DSA-SHAKE-128s" => slh_dsa_fips205!(slh_dsa_shake_128s, p, m, how, s),
                "SLH-DSA-SHAKE-128f" => slh_dsa_fips205!(slh_dsa_shake_128f, p, m, how, s),
                "SLH-DSA-SHAKE-192s" => slh_dsa_fips205!(slh_dsa_shake_192s, p, m, how, s),
                "SLH-DSA-SHAKE-192f" => slh_dsa_fips205!(slh_dsa_shake_192f, p, m, how, s),
                "SLH-DSA-SHAKE-256s" => slh_dsa_fips205!(slh_dsa_shake_256s, p, m, how, s),
                "SLH-DSA-SHAKE-256f" => slh_dsa_fips205!(slh_dsa_shake_256f, p, m, how, s),
                other => unknown(other),
            };
            record(
                results,
                &format!("fips205 0.5.0, SLH-DSA {kind}"),
                got == expected,
                &id,
            );
        }
    }
}

/// Stops the run on a parameter set that the runner does not know, so that
/// a new set in the vector files cannot be tested against another set.
fn unknown(set: &str) -> ! {
    panic!("unknown parameter set {set}");
}

/// The ACVP-Server commit that `fetch.sh` downloads from.
const ACVP_COMMIT: &str = "c719d09ba78c58c8a2083f0967c23fafb2e088bc";

fn main() {
    // Set by build.rs.
    println!("rustc: {}", env!("PQ_ACVP_RUSTC_VERSION"));
    println!("target: {}", env!("PQ_ACVP_TARGET"));
    println!("ACVP-Server commit: {ACVP_COMMIT}");
    let mut results = Results::new();
    ml_dsa(&mut results);
    ml_kem(&mut results);
    slh_dsa(&mut results);
    let mut failures = 0;
    for (key, tally) in &results {
        println!(
            "{key}: {} passed, {} failed {:?}",
            tally.passed,
            tally.failed.len(),
            tally.failed
        );
        failures += tally.failed.len();
    }
    std::process::exit(i32::from(failures > 0));
}
