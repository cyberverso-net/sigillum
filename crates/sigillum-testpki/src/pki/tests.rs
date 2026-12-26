// Test code signs and verifies with RSA test keys, which ADR-0010 allows.
#![allow(clippy::disallowed_types)]

use std::collections::{HashMap, HashSet};
use std::sync::OnceLock;

use const_oid::db::{rfc4519, rfc5280, rfc5912, rfc6960, rfc8410};
use der::asn1::{ObjectIdentifier, OctetString};
use der::{Decode, Encode};
use rand_core::RngCore;
use sha2::{Digest, Sha256, Sha384};
use signature::Verifier;
use spki::{DecodePublicKey, SubjectPublicKeyInfoOwned};
use time::OffsetDateTime;
use time::macros::datetime;
use x509_cert::Certificate;
use x509_cert::ext::Extension;
use x509_cert::ext::pkix::crl::dp::DistributionPoint;
use x509_cert::ext::pkix::name::{DistributionPointName, GeneralName};
use x509_cert::ext::pkix::{
    AuthorityInfoAccessSyntax, AuthorityKeyIdentifier, BasicConstraints, CrlDistributionPoints,
    ExtendedKeyUsage, KeyUsage, KeyUsages, NameConstraints, SubjectKeyIdentifier,
};

use super::hierarchy::{
    CERTIFICATES, CertSpec, CommonNameType, Offset, Role, ca, chain, find, revoked, signer,
};
use super::issue::{
    LARGE_ARC_POLICIES, LARGEST_ARC_PURPOSES, ORGANISATION, TEST_ARC, TOO_LARGE_ARC_PURPOSES,
    UNKNOWN_CRITICAL_EXTENSION, URI_BASE, issue,
};
use super::keys::{KeyPair, KeyType, RSA_PKCS1_SHA3_256, SMALL_ORDER_ED25519, SignatureAlgorithm};
use super::rng::TestRng;
use super::*;
use crate::manifest::{Indication, Manifest, OpensslResult};

pub(super) type TestResult = Result<(), Box<dyn std::error::Error>>;

pub(super) const VALIDATION_TIME: OffsetDateTime = datetime!(2030-01-15 10:00:00 UTC);

pub(super) fn generated() -> Result<&'static [GeneratedFile], PkiError> {
    static FILES: OnceLock<Result<Vec<GeneratedFile>, PkiError>> = OnceLock::new();
    FILES
        .get_or_init(|| generate(VALIDATION_TIME))
        .as_deref()
        .map_err(Clone::clone)
}

fn file(id: &str) -> Result<&'static GeneratedFile, Box<dyn std::error::Error>> {
    generated()?
        .iter()
        .find(|f| f.artefact.id == id)
        .ok_or_else(|| format!("no artefact {id}").into())
}

pub(super) fn certificate(name: &str) -> Result<Certificate, Box<dyn std::error::Error>> {
    decode_certificate(&file(&certificate_id(name))?.contents)
}

/// Decodes a certificate from PEM. The PEM block is decoded in full
/// before its content is read as DER, because `Certificate::from_pem` of
/// `der` 0.7.10 reads the block as it goes and does not end when a read
/// goes past the end of the block, for example a block holding only the
/// octet 0x01, a tag with no length (issue #164).
pub(super) fn decode_certificate(pem: &[u8]) -> Result<Certificate, Box<dyn std::error::Error>> {
    let (label, der) = der::pem::decode_vec(pem).map_err(der::Error::from)?;
    if label != "CERTIFICATE" {
        return Err(format!("a PEM block labelled {label}").into());
    }
    Ok(Certificate::from_der(&der)?)
}

fn spec(name: &str) -> Result<&'static CertSpec, Box<dyn std::error::Error>> {
    find(name).ok_or_else(|| format!("no specification {name}").into())
}

pub(super) fn extension(certificate: &Certificate, oid: ObjectIdentifier) -> Option<&Extension> {
    certificate
        .tbs_certificate
        .extensions
        .as_ref()?
        .iter()
        .find(|e| e.extn_id == oid)
}

fn key_usage(certificate: &Certificate) -> Result<KeyUsage, Box<dyn std::error::Error>> {
    let ext = extension(certificate, rfc5280::ID_CE_KEY_USAGE).ok_or("no key usage")?;
    assert!(ext.critical);
    Ok(KeyUsage::from_der(ext.extn_value.as_bytes())?)
}

pub(super) fn to_time(
    time: &x509_cert::time::Time,
) -> Result<OffsetDateTime, Box<dyn std::error::Error>> {
    let seconds = time.to_unix_duration().as_secs();
    Ok(OffsetDateTime::from_unix_timestamp(i64::try_from(
        seconds,
    )?)?)
}

/// Verifies a signature with the RustCrypto verifiers, independently of
/// the signing code.
pub(super) fn verifies(
    algorithm: SignatureAlgorithm,
    spki: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<bool, Box<dyn std::error::Error>> {
    use SignatureAlgorithm as A;
    Ok(match algorithm {
        A::RsaPkcs1Sha256 => rsa::pkcs1v15::VerifyingKey::<Sha256>::new(
            rsa::RsaPublicKey::from_public_key_der(spki)?,
        )
        .verify(message, &rsa::pkcs1v15::Signature::try_from(signature)?)
        .is_ok(),
        A::RsaPkcs1Sha3_256 => rsa::pkcs1v15::VerifyingKey::<sha3::Sha3_256>::new(
            rsa::RsaPublicKey::from_public_key_der(spki)?,
        )
        .verify(message, &rsa::pkcs1v15::Signature::try_from(signature)?)
        .is_ok(),
        A::RsaPssSha256 => {
            rsa::pss::VerifyingKey::<Sha256>::new(rsa::RsaPublicKey::from_public_key_der(spki)?)
                .verify(message, &rsa::pss::Signature::try_from(signature)?)
                .is_ok()
        }
        A::RsaPssSha384 => {
            rsa::pss::VerifyingKey::<Sha384>::new(rsa::RsaPublicKey::from_public_key_der(spki)?)
                .verify(message, &rsa::pss::Signature::try_from(signature)?)
                .is_ok()
        }
        A::EcdsaSha256 => p256::ecdsa::VerifyingKey::from_public_key_der(spki)?
            .verify(message, &p256::ecdsa::DerSignature::try_from(signature)?)
            .is_ok(),
        A::EcdsaSha512 => {
            use p521::elliptic_curve::sec1::ToEncodedPoint;
            let point = p521::PublicKey::from_public_key_der(spki)?.to_encoded_point(false);
            p521::ecdsa::VerifyingKey::from_sec1_bytes(point.as_bytes())?
                .verify(message, &p521::ecdsa::Signature::from_der(signature)?)
                .is_ok()
        }
        A::EcdsaSha384 => p384::ecdsa::VerifyingKey::from_public_key_der(spki)?
            .verify(message, &p384::ecdsa::DerSignature::try_from(signature)?)
            .is_ok(),
        A::Ed25519 => ed25519_dalek::VerifyingKey::from_public_key_der(spki)?
            .verify(message, &ed25519_dalek::Signature::from_slice(signature)?)
            .is_ok(),
    })
}

/// A PEM block whose content is not a certificate is refused at once, so
/// that a generator that writes such a block makes the tests fail rather
/// than hang (issue #164). The block holds the single octet 0x01, a tag
/// with no length.
#[test]
fn a_pem_block_that_is_not_a_certificate_is_refused() -> TestResult {
    let pem = der::pem::encode_string("CERTIFICATE", der::pem::LineEnding::LF, &[1])
        .map_err(der::Error::from)?;
    assert!(decode_certificate(pem.as_bytes()).is_err());
    assert!(decode_certificate(b"no PEM").is_err());
    Ok(())
}

#[test]
fn the_generator_is_reproducible_from_its_label() {
    let mut first = [0; 100];
    let mut second = [0; 100];
    TestRng::new(b"a").fill_bytes(&mut first);
    TestRng::new(b"a").fill_bytes(&mut second);
    assert_eq!(first, second);
    let mut other = [0; 100];
    TestRng::new(b"b").fill_bytes(&mut other);
    assert_ne!(first, other);
}

#[test]
fn the_generator_is_sha256_in_counter_mode() -> TestResult {
    let seed = Sha256::digest(b"sigillum-testpkilabel");
    let block = |counter: u64| {
        let mut hash = Sha256::new();
        hash.update(seed);
        hash.update(counter.to_be_bytes());
        hash.finalize()
    };
    let mut expected = block(0).to_vec();
    expected.extend_from_slice(&block(1));
    let mut rng = TestRng::new(b"label");
    let mut bytes = [0; 64];
    rng.try_fill_bytes(&mut bytes[..5])?;
    rng.fill_bytes(&mut bytes[5..]);
    assert_eq!(bytes.as_slice(), expected.as_slice());
    let mut rng = TestRng::new(b"label");
    assert_eq!(rng.next_u32().to_be_bytes(), expected[..4]);
    assert_eq!(rng.next_u64().to_be_bytes(), expected[4..12]);
    Ok(())
}

#[test]
fn offsets_count_calendar_years_then_days() -> TestResult {
    assert_eq!(
        Offset::years(-2).from(VALIDATION_TIME)?,
        datetime!(2028-01-15 10:00:00 UTC)
    );
    assert_eq!(
        Offset::days(-1).from(VALIDATION_TIME)?,
        datetime!(2030-01-14 10:00:00 UTC)
    );
    assert_eq!(
        Offset { years: 1, days: 1 }.from(VALIDATION_TIME)?,
        datetime!(2031-01-16 10:00:00 UTC)
    );
    assert_eq!(
        Offset::years(1_000_000).from(VALIDATION_TIME),
        Err(PkiError::Time)
    );
    assert_eq!(
        Offset::years(i32::MAX).from(VALIDATION_TIME),
        Err(PkiError::Time)
    );
    assert_eq!(
        Offset::days(i64::MAX / 100_000).from(VALIDATION_TIME),
        Err(PkiError::Time)
    );
    // Day counts whose seconds overflow an i64 are reported, not panicked on.
    for days in [
        i64::MAX,
        i64::MIN,
        i64::MAX / 86_400 + 1,
        i64::MIN / 86_400 - 1,
    ] {
        assert_eq!(
            Offset::days(days).from(VALIDATION_TIME),
            Err(PkiError::Time),
            "{days}"
        );
    }
    assert_eq!(
        Offset::days(-36_500).from(VALIDATION_TIME)?,
        VALIDATION_TIME - time::Duration::days(36_500)
    );
    Ok(())
}

#[test]
fn the_hierarchy_is_consistent() -> TestResult {
    let mut names = HashSet::new();
    let mut serials = HashSet::new();
    for (index, spec) in CERTIFICATES.iter().enumerate() {
        assert!(names.insert(spec.name), "{}", spec.name);
        assert!(serials.insert(spec.serial), "{}", spec.name);
        match spec.issuer {
            None => assert_eq!(spec.role, Role::Root, "{}", spec.name),
            Some(issuer) => {
                let position = CERTIFICATES.iter().position(|s| s.name == issuer);
                assert!(position.is_some_and(|p| p < index), "{}", spec.name);
            }
        }
    }
    assert_eq!(
        CERTIFICATES.iter().filter(|s| s.role == Role::Root).count(),
        1
    );
    assert_eq!(chain(spec("signer-p256")?)?.len(), 2);
    assert!(chain(spec("root-ca")?)?.is_empty());
    let orphan = CertSpec {
        issuer: Some("nobody"),
        ..*spec("signer-p256")?
    };
    assert_eq!(
        chain(&orphan),
        Err(PkiError::UnknownIssuer("nobody".to_owned()))
    );
    Ok(())
}

/// A chain holds at most as many certificates as the list it is built
/// from: issuers that form a cycle are refused instead of followed for
/// ever (#207).
#[test]
fn issuers_that_form_a_cycle_are_refused() -> TestResult {
    let base = *spec("signer-p256")?;
    let a = CertSpec {
        name: "a",
        issuer: Some("b"),
        ..base
    };
    let b = CertSpec {
        name: "b",
        issuer: Some("a"),
        ..base
    };
    let own = CertSpec {
        name: "own",
        issuer: Some("own"),
        ..base
    };
    let cycle: &'static [CertSpec] = Box::leak(Box::new([a, b, own]));
    assert_eq!(
        hierarchy::chain_in(&cycle[0], cycle),
        Err(PkiError::IssuerCycle("a".to_owned()))
    );
    assert_eq!(
        hierarchy::chain_in(&cycle[2], cycle),
        Err(PkiError::IssuerCycle("own".to_owned()))
    );
    // A chain as long as the list is still built: e, outside the list, is
    // issued by c, which d, the root, issues, so the chain of e holds both
    // certificates of the list, which takes the last step of the bound.
    let root = *spec("root-ca")?;
    let c = CertSpec {
        name: "c",
        issuer: Some("d"),
        ..base
    };
    let d = CertSpec { name: "d", ..root };
    let e = CertSpec {
        name: "e",
        issuer: Some("c"),
        ..base
    };
    let line: &'static [CertSpec] = Box::leak(Box::new([d, c]));
    assert_eq!(hierarchy::chain_in(&e, line).map(|c| c.len()), Ok(2));
    assert_eq!(hierarchy::chain_in(&line[1], line).map(|c| c.len()), Ok(1));
    Ok(())
}

/// Acceptance criterion 1: one root CA, one issuing CA per signature
/// family, and the end-entity certificates of every algorithm in scope.
#[test]
fn every_algorithm_in_scope_has_a_signing_certificate() -> TestResult {
    use SignatureAlgorithm as A;
    let families: HashSet<_> = CERTIFICATES
        .iter()
        .filter(|s| s.role == Role::IssuingCa && s.not_after.years > 0)
        .map(|s| {
            CERTIFICATES
                .iter()
                .filter(|ee| ee.issuer == Some(s.name) && ee.role == Role::Signer)
                .map(|ee| match ee.algorithm {
                    A::RsaPkcs1Sha256 | A::RsaPkcs1Sha3_256 => "rsa-pkcs1",
                    A::RsaPssSha256 | A::RsaPssSha384 => "rsa-pss",
                    A::EcdsaSha256 | A::EcdsaSha384 | A::EcdsaSha512 => "ecdsa",
                    A::Ed25519 => "ed25519",
                })
                .collect::<HashSet<_>>()
        })
        .filter(|families| families.len() == 1)
        .flatten()
        .collect();
    assert_eq!(
        families,
        HashSet::from(["rsa-pkcs1", "rsa-pss", "ecdsa", "ed25519"])
    );
    let signers: Vec<(KeyType, SignatureAlgorithm)> = CERTIFICATES
        .iter()
        .filter(|s| s.role == Role::Signer)
        .map(|s| (s.key, s.algorithm))
        .collect();
    for wanted in [
        (KeyType::Rsa(2048), A::RsaPkcs1Sha256),
        (KeyType::Rsa(3072), A::RsaPkcs1Sha256),
        (KeyType::Rsa(3072), A::RsaPssSha256),
        (KeyType::Rsa(3072), A::RsaPssSha384),
        (KeyType::Ed25519, A::Ed25519),
    ] {
        assert!(signers.contains(&wanted), "{wanted:?}");
    }
    for curve in [KeyType::P256, KeyType::P384, KeyType::P521] {
        assert!(signers.iter().any(|(key, _)| *key == curve), "{curve:?}");
    }
    assert!(signers.contains(&(KeyType::P521, A::EcdsaSha512)));
    assert_eq!(spec("ca-ecdsa-p521")?.key, KeyType::P521);
    assert!(signers.iter().any(|(_, a)| *a == A::RsaPkcs1Sha3_256));
    Ok(())
}

#[test]
fn algorithm_identifiers_have_the_specified_encoding() -> TestResult {
    use SignatureAlgorithm as A;
    let der = |a: A| a.identifier().and_then(|i| keys::to_der(&i));
    assert_eq!(
        der(A::RsaPkcs1Sha256)?,
        [
            0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b, 0x05,
            0x00
        ]
    );
    assert_eq!(
        der(A::RsaPkcs1Sha3_256)?,
        [
            0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x0e, 0x05,
            0x00
        ]
    );
    assert_eq!(
        der(A::EcdsaSha256)?,
        [
            0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02
        ]
    );
    assert_eq!(
        der(A::EcdsaSha384)?,
        [
            0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x03
        ]
    );
    assert_eq!(
        der(A::EcdsaSha512)?,
        [
            0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x04
        ]
    );
    assert_eq!(der(A::Ed25519)?, [0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70]);
    // RFC 4055, sections 2.1, 2.2 and 3.1: SHA-2 identifiers with NULL
    // parameters, MGF1 with the same hash, a salt as long as the hash, and
    // the default trailer field omitted.
    for (algorithm, hash, salt) in [
        (A::RsaPssSha256, rfc5912::ID_SHA_256, 32),
        (A::RsaPssSha384, rfc5912::ID_SHA_384, 48),
    ] {
        let identifier = algorithm.identifier()?;
        assert_eq!(identifier.oid, rfc5912::ID_RSASSA_PSS);
        let parameters = identifier.parameters.ok_or("no parameters")?;
        let encoded = parameters.to_der()?;
        let params = rsa::pkcs1::RsaPssParams::from_der(&encoded)?;
        assert_eq!(params.hash.oid, hash);
        assert_eq!(params.hash.parameters, Some(der::asn1::AnyRef::NULL));
        assert_eq!(params.mask_gen.oid, rfc5912::ID_MGF_1);
        let mgf_hash = params.mask_gen.parameters.ok_or("no MGF1 hash")?;
        assert_eq!(mgf_hash.oid, hash);
        assert_eq!(params.salt_len, salt);
        assert_eq!(params.trailer_field, rsa::pkcs1::TrailerField::BC);
        // The trailer field is the last element; with its default it is absent.
        assert!(
            !parameters
                .value()
                .ends_with(&[0xa3, 0x03, 0x02, 0x01, 0x01])
        );
    }
    Ok(())
}

#[test]
fn a_key_signs_only_with_its_own_algorithms() -> TestResult {
    let p256 = KeyPair::derive(KeyType::P256, "test/p256")?;
    for algorithm in [
        SignatureAlgorithm::RsaPkcs1Sha256,
        SignatureAlgorithm::RsaPssSha256,
        SignatureAlgorithm::EcdsaSha384,
        SignatureAlgorithm::Ed25519,
    ] {
        assert_eq!(p256.sign(algorithm, b"m"), Err(PkiError::KeyMismatch));
    }
    let p521 = KeyPair::derive(KeyType::P521, "test/p521")?;
    assert_eq!(
        p521.sign(SignatureAlgorithm::EcdsaSha384, b"m"),
        Err(PkiError::KeyMismatch)
    );
    let ed25519 = KeyPair::derive(KeyType::Ed25519, "test/ed25519")?;
    assert_eq!(
        ed25519.sign(SignatureAlgorithm::EcdsaSha256, b"m"),
        Err(PkiError::KeyMismatch)
    );
    Ok(())
}

#[test]
fn keys_are_derived_from_their_label() -> TestResult {
    for key_type in [
        KeyType::P256,
        KeyType::P384,
        KeyType::P521,
        KeyType::Ed25519,
        KeyType::Rsa(1024),
    ] {
        let a = KeyPair::derive(key_type, "test/a")?;
        let b = KeyPair::derive(key_type, "test/a")?;
        let c = KeyPair::derive(key_type, "test/c")?;
        assert_eq!(a.pkcs8_pem()?, b.pkcs8_pem()?, "{key_type:?}");
        assert_ne!(a.pkcs8_pem()?, c.pkcs8_pem()?, "{key_type:?}");
        assert_eq!(a.key_type(), key_type);
    }
    assert_eq!(
        KeyPair::derive(KeyType::Rsa(8), "test/tiny").err(),
        Some(PkiError::KeyGeneration)
    );
    Ok(())
}

#[test]
fn signatures_are_reproducible() -> TestResult {
    let rsa = KeyPair::derive(KeyType::Rsa(1024), "test/rsa")?;
    for algorithm in [
        SignatureAlgorithm::RsaPkcs1Sha256,
        SignatureAlgorithm::RsaPkcs1Sha3_256,
        SignatureAlgorithm::RsaPssSha256,
        SignatureAlgorithm::RsaPssSha384,
    ] {
        let first = rsa.sign(algorithm, b"message")?;
        assert_eq!(first, rsa.sign(algorithm, b"message")?);
        assert!(verifies(algorithm, &rsa.spki_der()?, b"message", &first)?);
        assert!(!verifies(algorithm, &rsa.spki_der()?, b"other", &first)?);
    }
    // RSASSA-PSS salts differ between messages.
    let a = rsa.sign(SignatureAlgorithm::RsaPssSha256, b"a")?;
    let b = rsa.sign(SignatureAlgorithm::RsaPssSha256, b"b")?;
    let spki = rsa.spki_der()?;
    assert!(!verifies(
        SignatureAlgorithm::RsaPssSha256,
        &spki,
        b"b",
        &a
    )?);
    assert!(verifies(SignatureAlgorithm::RsaPssSha256, &spki, b"b", &b)?);
    // ECDSA on P-521: the nonce comes from the message, so signatures of
    // one message repeat and signatures of two messages differ.
    let p521 = KeyPair::derive(KeyType::P521, "test/p521-sign")?;
    let spki = p521.spki_der()?;
    let first = p521.sign(SignatureAlgorithm::EcdsaSha512, b"message")?;
    assert_eq!(
        first,
        p521.sign(SignatureAlgorithm::EcdsaSha512, b"message")?
    );
    assert!(verifies(
        SignatureAlgorithm::EcdsaSha512,
        &spki,
        b"message",
        &first
    )?);
    assert!(!verifies(
        SignatureAlgorithm::EcdsaSha512,
        &spki,
        b"other",
        &first
    )?);
    let other = p521.sign(SignatureAlgorithm::EcdsaSha512, b"other")?;
    assert_ne!(first.get(..40), other.get(..40));
    Ok(())
}

/// Private keys are PKCS#8 (RFC 5958) in PEM with LF line endings.
#[test]
fn private_keys_are_pkcs8_pem() -> TestResult {
    for spec in CERTIFICATES
        .iter()
        .filter(|spec| spec.fixed_public_key.is_none())
    {
        let file = file(&key_id(spec.name))?;
        let text = std::str::from_utf8(&file.contents)?;
        assert!(
            text.starts_with("-----BEGIN PRIVATE KEY-----\n"),
            "{}",
            spec.name
        );
        assert!(
            text.ends_with("-----END PRIVATE KEY-----\n"),
            "{}",
            spec.name
        );
        assert!(!text.contains('\r'));
        let (label, der) =
            der::pem::decode_vec(&file.contents).map_err(|e| format!("{}: {e}", spec.name))?;
        assert_eq!(label, "PRIVATE KEY");
        let info = pkcs8::PrivateKeyInfo::from_der(&der)?;
        let certificate = certificate(spec.name)?;
        let spki = &certificate.tbs_certificate.subject_public_key_info;
        assert_eq!(info.algorithm.oid, spki.algorithm.oid, "{}", spec.name);
        // RFC 8410, section 7: the version 1 structure, without public key.
        if spec.key == KeyType::Ed25519 {
            assert!(info.public_key.is_none());
        }
        let matches = match spec.key {
            KeyType::Rsa(_) => {
                use pkcs8::DecodePrivateKey;
                rsa::RsaPrivateKey::from_pkcs8_der(&der)?.to_public_key()
                    == rsa::RsaPublicKey::from_public_key_der(&spki.to_der()?)?
            }
            KeyType::P256 => {
                use pkcs8::DecodePrivateKey;
                p256::SecretKey::from_pkcs8_der(&der)?.public_key()
                    == p256::PublicKey::from_public_key_der(&spki.to_der()?)?
            }
            KeyType::P384 => {
                use pkcs8::DecodePrivateKey;
                p384::SecretKey::from_pkcs8_der(&der)?.public_key()
                    == p384::PublicKey::from_public_key_der(&spki.to_der()?)?
            }
            KeyType::P521 => {
                use pkcs8::DecodePrivateKey;
                p521::SecretKey::from_pkcs8_der(&der)?.public_key()
                    == p521::PublicKey::from_public_key_der(&spki.to_der()?)?
            }
            KeyType::Ed25519 => {
                use pkcs8::DecodePrivateKey;
                ed25519_dalek::SigningKey::from_pkcs8_der(&der)?.verifying_key()
                    == ed25519_dalek::VerifyingKey::from_public_key_der(&spki.to_der()?)?
            }
        };
        assert!(matches, "{}", spec.name);
    }
    Ok(())
}

/// Acceptance criteria 1 to 5: every certificate is parsed and its fields
/// are checked against its specification, RFC 5280, sections 4.1 and 4.2.
#[test]
fn every_certificate_matches_its_specification() -> TestResult {
    let mut subject_key_ids: HashMap<&str, Vec<u8>> = HashMap::new();
    for spec in &CERTIFICATES {
        let cert = certificate(spec.name)?;
        let tbs = &cert.tbs_certificate;
        let name = spec.name;
        assert_eq!(tbs.version, x509_cert::Version::V3, "{name}");
        let serial = u64::from_str_radix(&format!("{}", tbs.serial_number).replace(':', ""), 16)?;
        assert_eq!(serial, u64::from(spec.serial), "{name}");
        let identifier = spec.algorithm.identifier()?;
        assert_eq!(tbs.signature, identifier, "{name}");
        assert_eq!(cert.signature_algorithm, identifier, "{name}");

        // Validity, from the fixed validation time, as UTCTime.
        let validity = &tbs.validity;
        assert_eq!(
            to_time(&validity.not_before)?,
            spec.not_before.from(VALIDATION_TIME)?,
            "{name}"
        );
        assert_eq!(
            to_time(&validity.not_after)?,
            spec.not_after.from(VALIDATION_TIME)?,
            "{name}"
        );
        assert!(matches!(
            validity.not_before,
            x509_cert::time::Time::UtcTime(_)
        ));
        assert!(matches!(
            validity.not_after,
            x509_cert::time::Time::UtcTime(_)
        ));

        // Subject: the organisation, as UTF8String, then the common name,
        // in the string type of the specification.
        let common_name_tag = match spec.common_name_type {
            CommonNameType::Utf8String => der::Tag::Utf8String,
            CommonNameType::PrintableString => der::Tag::PrintableString,
        };
        assert_eq!(
            attribute_values(&tbs.subject)?,
            [
                (rfc4519::O, der::Tag::Utf8String, ORGANISATION.to_owned()),
                (rfc4519::CN, common_name_tag, spec.common_name.to_owned())
            ],
            "{name}"
        );

        // Subject public key: the fixed one where the specification gives
        // one.
        let key = KeyPair::derive(spec.key, spec.name)?;
        let expected = match &spec.fixed_public_key {
            Some(octets) => super::keys::ed25519_spki_der(octets)?,
            None => key.spki_der()?,
        };
        assert_eq!(tbs.subject_public_key_info.to_der()?, expected, "{name}");

        // Issuer name and signature.
        let issuer = match spec.issuer {
            Some(issuer) => certificate(issuer)?,
            None => cert.clone(),
        };
        // The issuer name is the subject of the issuer's certificate, octet
        // for octet, unless the specification gives another.
        match spec.issuer_common_name {
            Some(common_name) => {
                assert_eq!(tbs.issuer, super::issue::name(common_name)?, "{name}");
                assert_ne!(tbs.issuer, issuer.tbs_certificate.subject, "{name}");
            }
            None => assert_eq!(
                tbs.issuer.to_der()?,
                issuer.tbs_certificate.subject.to_der()?,
                "{name}"
            ),
        }
        assert!(
            verifies(
                spec.algorithm,
                &issuer.tbs_certificate.subject_public_key_info.to_der()?,
                &tbs.to_der()?,
                cert.signature.raw_bytes(),
            )?,
            "{name}"
        );
        assert!(tbs.issuer_unique_id.is_none() && tbs.subject_unique_id.is_none());

        check_extensions(spec, &cert, &issuer, &mut subject_key_ids)?;
    }
    Ok(())
}

fn check_extensions(
    spec: &CertSpec,
    certificate: &Certificate,
    issuer: &Certificate,
    subject_key_ids: &mut HashMap<&str, Vec<u8>>,
) -> TestResult {
    let name = spec.name;
    let extensions = certificate
        .tbs_certificate
        .extensions
        .as_ref()
        .ok_or("no extensions")?;
    let oids: Vec<ObjectIdentifier> = extensions.iter().map(|e| e.extn_id).collect();
    let mut expected = vec![rfc5280::ID_CE_SUBJECT_KEY_IDENTIFIER];
    if spec.issuer.is_some() {
        expected.push(rfc5280::ID_CE_AUTHORITY_KEY_IDENTIFIER);
    }
    expected.push(rfc5280::ID_CE_KEY_USAGE);
    if matches!(
        spec.role,
        Role::Root | Role::IssuingCa | Role::CaWithoutCaFlag | Role::NameConstrainedCa
    ) {
        expected.push(rfc5280::ID_CE_BASIC_CONSTRAINTS);
    }
    if matches!(
        spec.role,
        Role::TimeStamping
            | Role::OcspSigning
            | Role::SignerWithLargestPurposeArc
            | Role::SignerWithTooLargePurposeArc
    ) {
        expected.push(rfc5280::ID_CE_EXT_KEY_USAGE);
    }
    if spec.issuer.is_some() {
        expected.push(rfc5280::ID_CE_CRL_DISTRIBUTION_POINTS);
        expected.push(rfc5280::ID_PE_AUTHORITY_INFO_ACCESS);
    }
    if spec.role == Role::OcspSigning {
        expected.push(rfc6960::ID_PKIX_OCSP_NOCHECK);
    }
    if spec.role == Role::SignerWithUnknownCriticalExtension {
        expected.push(UNKNOWN_CRITICAL_EXTENSION);
    }
    if spec.role == Role::SignerWithLargePolicyArc {
        expected.push(rfc5280::ID_CE_CERTIFICATE_POLICIES);
    }
    if spec.role == Role::NameConstrainedCa {
        expected.push(rfc5280::ID_CE_NAME_CONSTRAINTS);
    }
    if matches!(
        spec.role,
        Role::SignerWithinNameConstraints | Role::SignerOutsideNameConstraints
    ) {
        expected.push(rfc5280::ID_CE_SUBJECT_ALT_NAME);
    }
    assert_eq!(oids, expected, "{name}");

    // RFC 5280, section 4.2.1.2, and RFC 7093, section 2, method 1.
    let ski = extension(certificate, rfc5280::ID_CE_SUBJECT_KEY_IDENTIFIER).ok_or("no SKI")?;
    assert!(!ski.critical);
    let ski = SubjectKeyIdentifier::from_der(ski.extn_value.as_bytes())?;
    let spki = &certificate.tbs_certificate.subject_public_key_info;
    let hash = Sha256::digest(spki.subject_public_key.raw_bytes());
    assert_eq!(ski.0.as_bytes(), &hash[..20], "{name}");
    subject_key_ids.insert(name, ski.0.as_bytes().to_vec());

    // RFC 5280, section 4.2.1.1: the issuer's subject key identifier.
    if let Some(issuer_name) = spec.issuer {
        let aki =
            extension(certificate, rfc5280::ID_CE_AUTHORITY_KEY_IDENTIFIER).ok_or("no AKI")?;
        assert!(!aki.critical);
        let aki = AuthorityKeyIdentifier::from_der(aki.extn_value.as_bytes())?;
        let issuer_ski = subject_key_ids.get(issuer_name).ok_or("issuer not seen")?;
        assert_eq!(
            aki.key_identifier.as_ref().map(OctetString::as_bytes),
            Some(issuer_ski.as_slice()),
            "{name}"
        );
        assert!(aki.authority_cert_issuer.is_none() && aki.authority_cert_serial_number.is_none());
    }

    // RFC 5280, section 4.2.1.3.
    let usage = key_usage(certificate)?;
    let expected_usage = match spec.role {
        Role::Root
        | Role::IssuingCa
        | Role::CaWithoutCaFlag
        | Role::CaWithoutBasicConstraints
        | Role::NameConstrainedCa => KeyUsages::KeyCertSign | KeyUsages::CRLSign,
        Role::Signer
        | Role::SignerWithUnknownCriticalExtension
        | Role::SignerWithLargePolicyArc
        | Role::SignerWithLargestPurposeArc
        | Role::SignerWithTooLargePurposeArc
        | Role::SignerWithinNameConstraints
        | Role::SignerOutsideNameConstraints => {
            KeyUsages::DigitalSignature | KeyUsages::NonRepudiation
        }
        _ => KeyUsages::DigitalSignature.into(),
    };
    assert_eq!(usage.0, expected_usage, "{name}");

    // RFC 5280, section 4.2.1.9.
    if let Some(bc) = extension(certificate, rfc5280::ID_CE_BASIC_CONSTRAINTS) {
        assert!(bc.critical);
        let bc = BasicConstraints::from_der(bc.extn_value.as_bytes())?;
        let expected = match spec.role {
            Role::Root => (true, None),
            Role::IssuingCa | Role::NameConstrainedCa => (true, Some(0)),
            _ => (false, None),
        };
        assert_eq!((bc.ca, bc.path_len_constraint), expected, "{name}");
    }

    // RFC 5280, section 4.2.1.12; RFC 3161, section 2.3; RFC 6960, section 4.2.2.2.
    if let Some(eku) = extension(certificate, rfc5280::ID_CE_EXT_KEY_USAGE) {
        // The large arcs of the cases of DIV-2 are compared as octets:
        // const-oid 0.9.6 does not decode them.
        let large = match spec.role {
            Role::SignerWithLargestPurposeArc => Some(&LARGEST_ARC_PURPOSES),
            Role::SignerWithTooLargePurposeArc => Some(&TOO_LARGE_ARC_PURPOSES),
            _ => None,
        };
        if let Some(value) = large {
            assert!(!eku.critical);
            assert_eq!(eku.extn_value.as_bytes(), value, "{name}");
        } else {
            let purposes = ExtendedKeyUsage::from_der(eku.extn_value.as_bytes())?.0;
            match spec.role {
                Role::TimeStamping => {
                    assert!(eku.critical);
                    assert_eq!(purposes, [rfc5280::ID_KP_TIME_STAMPING]);
                }
                _ => {
                    assert!(!eku.critical);
                    assert_eq!(purposes, [rfc5280::ID_KP_OCSP_SIGNING]);
                }
            }
        }
    }

    // RFC 6960, section 4.2.2.2.1: a NULL value, non-critical.
    if let Some(nocheck) = extension(certificate, rfc6960::ID_PKIX_OCSP_NOCHECK) {
        assert!(!nocheck.critical);
        assert_eq!(nocheck.extn_value.as_bytes(), [0x05, 0x00]);
    }

    // RFC 5280, sections 4.2.1.13 and 4.2.2.1: URIs under example.invalid.
    if let Some(issuer_name) = spec.issuer {
        let dp = extension(certificate, rfc5280::ID_CE_CRL_DISTRIBUTION_POINTS)
            .ok_or("no CRL distribution points")?;
        assert!(!dp.critical);
        let points = CrlDistributionPoints::from_der(dp.extn_value.as_bytes())?.0;
        let crl_uri = format!("{URI_BASE}/crl/{issuer_name}.crl");
        assert_eq!(
            points,
            [DistributionPoint {
                distribution_point: Some(DistributionPointName::FullName(vec![
                    GeneralName::UniformResourceIdentifier(der::asn1::Ia5String::new(&crl_uri)?)
                ])),
                reasons: None,
                crl_issuer: None,
            }]
        );
        let aia = extension(certificate, rfc5280::ID_PE_AUTHORITY_INFO_ACCESS).ok_or("no AIA")?;
        assert!(!aia.critical);
        let access: Vec<(ObjectIdentifier, String)> =
            AuthorityInfoAccessSyntax::from_der(aia.extn_value.as_bytes())?
                .0
                .into_iter()
                .map(|d| match d.access_location {
                    GeneralName::UniformResourceIdentifier(uri) => {
                        (d.access_method, uri.to_string())
                    }
                    _ => (d.access_method, String::new()),
                })
                .collect();
        let mut expected = vec![(
            rfc5280::ID_AD_CA_ISSUERS,
            format!("{URI_BASE}/ca/{issuer_name}.cer"),
        )];
        if matches!(
            spec.role,
            Role::Signer
                | Role::SignerWithoutNonRepudiation
                | Role::SignerWithUnknownCriticalExtension
                | Role::SignerWithLargePolicyArc
                | Role::SignerWithLargestPurposeArc
                | Role::SignerWithTooLargePurposeArc
                | Role::SignerWithinNameConstraints
                | Role::SignerOutsideNameConstraints
                | Role::TimeStamping
        ) {
            expected.push((
                rfc5280::ID_AD_OCSP,
                format!("{URI_BASE}/ocsp/{issuer_name}"),
            ));
        }
        assert_eq!(access, expected, "{name}");
        for (_, uri) in &access {
            assert!(uri.starts_with("http://example.invalid/"), "{uri}");
        }
    }
    // The issuer certificate is only used for its subject key identifier above.
    let _ = issuer;
    Ok(())
}

/// Acceptance criterion 3.
#[test]
fn validity_cases_are_tied_to_the_validation_time() -> TestResult {
    let window =
        |name: &str| -> Result<(OffsetDateTime, OffsetDateTime), Box<dyn std::error::Error>> {
            let certificate = certificate(name)?;
            let validity = &certificate.tbs_certificate.validity;
            Ok((
                to_time(&validity.not_before)?,
                to_time(&validity.not_after)?,
            ))
        };
    let valid =
        |w: (OffsetDateTime, OffsetDateTime)| w.0 <= VALIDATION_TIME && VALIDATION_TIME <= w.1;
    let one_day = time::Duration::days(1);
    for spec in CERTIFICATES.iter().filter(|s| {
        !matches!(
            s.name,
            "signer-expired" | "signer-not-yet-valid" | "ca-expired"
        )
    }) {
        assert!(valid(window(spec.name)?), "{}", spec.name);
    }
    assert_eq!(window("signer-expired")?.1, VALIDATION_TIME - one_day);
    assert_eq!(window("signer-not-yet-valid")?.0, VALIDATION_TIME + one_day);
    assert_eq!(window("ca-expired")?.1, VALIDATION_TIME - one_day);
    assert_eq!(spec("signer-under-expired-ca")?.issuer, Some("ca-expired"));
    // The end entity was issued while its CA was valid.
    assert!(window("signer-under-expired-ca")?.0 > window("ca-expired")?.0);
    Ok(())
}

/// The predictions of the validity cases, from ETSI EN 319 102-1 V1.4.1,
/// clause 5.2.6.4 (issue #75). The revocation data that each certificate
/// links is issued one day before the validation time: at the `notAfter`
/// of the expired certificates, which shows them not revoked over their
/// whole validity (step 7), and before the `notBefore` of the certificate
/// not yet valid, which it cannot cover (step 4 e)).
#[test]
fn validity_cases_have_the_predictions_of_the_standard() -> TestResult {
    let result = |name: &str| -> Result<(Indication, Option<&str>), Box<dyn std::error::Error>> {
        let spec = spec(name)?;
        Ok((
            spec.expected_dss.indication,
            spec.expected_dss.sub_indication,
        ))
    };
    // Step 7 and its NOTE 8: the revocation data of the expired
    // certificates were issued at their notAfter, so they show no status
    // after expiry.
    for name in ["signer-expired", "ca-expired"] {
        assert_eq!(
            result(name)?,
            (Indication::Indeterminate, Some("OUT_OF_BOUNDS_NO_POE")),
            "{name}"
        );
        assert!(
            spec(name)?
                .notes
                .is_some_and(|notes| notes.contains("NOTE 8") && notes.contains("DIV-5")),
            "{name}"
        );
    }
    let response = ocsp::responses(VALIDATION_TIME)?
        .into_iter()
        .find(|spec| spec.name == "signer-expired")
        .and_then(|spec| spec.notes)
        .ok_or("no notes for ocsp/signer-expired")?;
    assert!(
        response.contains("NOTE 8") && response.contains("DIV-5"),
        "{response}"
    );
    // Step 4 excludes the validity of the issuer of the revocation data,
    // which NOTE 6 defers to step 8.
    assert_eq!(
        result("signer-under-expired-ca")?,
        (
            Indication::Indeterminate,
            Some("REVOCATION_OUT_OF_BOUNDS_NO_POE")
        )
    );
    assert!(
        spec("signer-under-expired-ca")?
            .notes
            .is_some_and(|notes| notes.contains("NOTE 6") && notes.contains("step 8"))
    );
    assert_eq!(
        result("signer-not-yet-valid")?,
        (
            Indication::Indeterminate,
            Some("CERTIFICATE_CHAIN_GENERAL_FAILURE")
        )
    );
    assert!(
        spec("signer-not-yet-valid")?
            .notes
            .is_some_and(|notes| notes.contains("step 4 e)")
                && notes.contains("known to contain revocation status information")
                && notes.contains("RevocationAfterCertificateIssuance"))
    );
    Ok(())
}

/// No note of a CRL or an OCSP response guesses a DSS result: each states
/// what DSS 6.5.1 gives under the aligned policy of ADR-0023 (issue #75).
#[test]
fn notes_state_the_results_of_dss_rather_than_guess_them() -> TestResult {
    let mut notes: Vec<String> = crl::CRLS
        .iter()
        .filter_map(|spec| spec.notes.map(str::to_owned))
        .collect();
    notes.extend(
        ocsp::responses(VALIDATION_TIME)?
            .into_iter()
            .filter_map(|spec| spec.notes),
    );
    assert!(notes.len() > 10);
    for note in &notes {
        assert!(!note.contains("likely to report"), "{note}");
        assert!(!note.contains("ignores it instead"), "{note}");
    }
    for name in ["try-later", "unauthorized"] {
        let note = ocsp::responses(VALIDATION_TIME)?
            .into_iter()
            .find(|spec| spec.name == name)
            .and_then(|spec| spec.notes)
            .ok_or("no notes")?;
        assert!(note.contains("the oracle gives rejected"), "{note}");
    }
    let responder = ocsp::responses(VALIDATION_TIME)?
        .into_iter()
        .find(|spec| spec.name == "responder-without-ocsp-signing")
        .and_then(|spec| spec.notes)
        .ok_or("no notes for responder-without-ocsp-signing")?;
    assert!(responder.contains("DIV-3"), "{responder}");
    assert!(responder.contains("crl/ca-ecdsa"), "{responder}");
    Ok(())
}

/// Acceptance criterion 4.
#[test]
fn misconfiguration_cases_have_their_defect() -> TestResult {
    let usage = key_usage(&certificate("signer-without-non-repudiation")?)?;
    assert!(!usage.0.contains(KeyUsages::NonRepudiation));
    assert!(usage.0.contains(KeyUsages::DigitalSignature));
    let ca = certificate("ca-without-ca-flag")?;
    assert!(key_usage(&ca)?.0.contains(KeyUsages::KeyCertSign));
    let bc = extension(&ca, rfc5280::ID_CE_BASIC_CONSTRAINTS).ok_or("no basic constraints")?;
    assert!(!BasicConstraints::from_der(bc.extn_value.as_bytes())?.ca);
    // DER omits a cA that has its default value, FALSE.
    assert_eq!(bc.extn_value.as_bytes(), [0x30, 0x00]);
    assert_eq!(
        spec("signer-under-ca-without-ca-flag")?.issuer,
        Some("ca-without-ca-flag")
    );
    // RFC 5280, section 4.2.1.9: the extension is absent altogether.
    let ca = certificate("ca-without-basic-constraints")?;
    assert!(key_usage(&ca)?.0.contains(KeyUsages::KeyCertSign));
    assert!(extension(&ca, rfc5280::ID_CE_BASIC_CONSTRAINTS).is_none());
    assert_eq!(
        spec("signer-under-ca-without-basic-constraints")?.issuer,
        Some("ca-without-basic-constraints")
    );
    // An unknown extension, critical, with a DER NULL value.
    let unknown = certificate("signer-unknown-critical-extension")?;
    let ext = extension(&unknown, UNKNOWN_CRITICAL_EXTENSION).ok_or("no unknown extension")?;
    assert!(ext.critical);
    assert_eq!(ext.extn_value.as_bytes(), [0x05, 0x00]);
    Ok(())
}

/// Splits the contents octets of an object identifier into its
/// subidentifiers, with plain integer arithmetic, as ITU-T X.690
/// (02/2021), clause 8.19.2, defines them: bits 7 to 1 of each octet, most
/// significant first, bit 8 set on every octet but the last. Each
/// subidentifier is returned with its number of octets.
fn subidentifiers(contents: &[u8]) -> Result<Vec<(u64, usize)>, Box<dyn std::error::Error>> {
    let mut result = Vec::new();
    let mut value: u64 = 0;
    let mut octets = 0;
    for &octet in contents {
        if octets == 0 && octet == 0x80 {
            return Err("a subidentifier does not use the fewest octets".into());
        }
        value =
            value.checked_mul(128).ok_or("a subidentifier overflows")? | u64::from(octet & 0x7f);
        octets += 1;
        if octet & 0x80 == 0 {
            result.push((value, octets));
            value = 0;
            octets = 0;
        }
    }
    if octets != 0 {
        return Err("the last subidentifier is not terminated".into());
    }
    Ok(result)
}

/// Acceptance criterion 5 of #129: the DIV-2 fixture carries one policy
/// whose last arc is 2^28, encoded by hand, never through `const-oid`.
#[test]
fn the_large_policy_arc_case_has_its_policy() -> TestResult {
    let fixture = certificate("signer-large-policy-arc")?;
    let policies = extension(&fixture, rfc5280::ID_CE_CERTIFICATE_POLICIES)
        .ok_or("no certificate policies")?;
    assert!(!policies.critical);
    assert_eq!(policies.extn_value.as_bytes(), LARGE_ARC_POLICIES);
    // RFC 5280, section 4.2.1.4: certificatePolicies, a SEQUENCE of one
    // PolicyInformation, a SEQUENCE that holds only the policyIdentifier.
    let bytes = LARGE_ARC_POLICIES;
    assert_eq!(bytes.len(), 21);
    assert_eq!(bytes[..6], [0x30, 0x13, 0x30, 0x11, 0x06, 0x0f]);
    let contents = &bytes[6..];
    assert_eq!(contents.len(), 0x0f);
    let arcs = subidentifiers(contents)?;
    // X.690, clause 8.19.4: the first subidentifier is 40 * 1 + 3.
    let values: Vec<u64> = arcs.iter().map(|&(value, _)| value).collect();
    assert_eq!(values, [43, 6, 1, 4, 1, 32_473, 1, 3, 268_435_456]);
    // The arc 2^28 takes five octets, the shortest subidentifier of five
    // octets, which the walk of sigillum-pki accepts since #270 (ADR-0024,
    // note of 2026-12-07).
    assert_eq!(arcs.last(), Some(&(1 << 28, 5)));
    assert!(
        arcs[..arcs.len() - 1]
            .iter()
            .all(|&(_, octets)| octets <= 3)
    );
    // The policy sits under the sigillum test arc, at 1.3.6.1.4.1.32473.1.3.
    let arc = TEST_ARC.as_bytes();
    assert_eq!(&contents[..arc.len()], arc);
    assert_eq!(contents[arc.len()], 0x03);
    Ok(())
}

#[test]
fn the_subidentifiers_are_split_as_clause_8_19_2_defines() -> TestResult {
    assert_eq!(subidentifiers(&[0x2a, 0x03])?, [(42, 1), (3, 1)]);
    assert_eq!(subidentifiers(&[0x81, 0x00])?, [(128, 2)]);
    assert_eq!(subidentifiers(&[0x81, 0xfd, 0x59])?, [(32_473, 3)]);
    assert!(subidentifiers(&[0x80, 0x01]).is_err());
    assert!(subidentifiers(&[0x2a, 0x81]).is_err());
    Ok(())
}

/// The fixture with the policy arc 2^28 no longer shows DIV-2: sigillum
/// supports the arc since #270, and keeps the value of the certificate
/// policies as octets in any case. DSS 6.5.1 gives PASSED, as run
/// 48281573691 of the fixture verification with DSS showed, and sigillum
/// is to give PASSED too.
#[test]
fn the_large_policy_arc_case_no_longer_names_div_2() -> TestResult {
    let fixture = spec("signer-large-policy-arc")?;
    assert_eq!(fixture.role, Role::SignerWithLargePolicyArc);
    assert_eq!(fixture.issuer, Some("ca-ecdsa"));
    assert_eq!(fixture.expected_dss.indication, Indication::Passed);
    assert_eq!(fixture.expected_dss.sub_indication, None);
    assert_eq!(fixture.dss_divergence, None);
    let notes = fixture.notes.ok_or("no notes")?;
    assert!(!notes.contains("DIV-2"), "{notes}");
    assert!(notes.contains("ADR-0028, decision 2"), "{notes}");
    assert!(notes.contains("1.3.6.1.4.1.32473.1.3.268435456"), "{notes}");
    // Only this certificate carries the policy.
    let carriers: Vec<&str> = CERTIFICATES
        .iter()
        .filter(|spec| spec.role == Role::SignerWithLargePolicyArc)
        .map(|spec| spec.name)
        .collect();
    assert_eq!(carriers, ["signer-large-policy-arc"]);
    Ok(())
}

/// Acceptance criterion 6 of #270: the key purposes of the cases at and
/// above the bound of DIV-2 carry the arcs 2^32 - 1 and 2^32, encoded by
/// hand, never through `const-oid`, in the order of the arcs and octets of
/// ITU-T X.690 (02/2021), clause 8.19.
#[test]
fn the_large_purpose_arc_cases_have_their_purpose() -> TestResult {
    for (name, value, arc, first) in [
        (
            "signer-largest-purpose-arc",
            LARGEST_ARC_PURPOSES,
            u64::from(u32::MAX),
            0x8f,
        ),
        (
            "signer-too-large-purpose-arc",
            TOO_LARGE_ARC_PURPOSES,
            1 << 32,
            0x90,
        ),
    ] {
        let fixture = certificate(name)?;
        let eku =
            extension(&fixture, rfc5280::ID_CE_EXT_KEY_USAGE).ok_or("no extended key usage")?;
        assert!(!eku.critical, "{name}");
        assert_eq!(eku.extn_value.as_bytes(), value, "{name}");
        // RFC 5280, section 4.2.1.12: ExtKeyUsageSyntax, a SEQUENCE of one
        // KeyPurposeId.
        assert_eq!(value[..4], [0x30, 0x11, 0x06, 0x0f], "{name}");
        let contents = &value[4..];
        assert_eq!(contents.len(), 0x0f, "{name}");
        let arcs = subidentifiers(contents)?;
        let values: Vec<u64> = arcs.iter().map(|&(value, _)| value).collect();
        assert_eq!(values, [43, 6, 1, 4, 1, 32_473, 1, 4, arc], "{name}");
        // Five octets: the first is at most 0x8f below 2^32, and above it
        // from 2^32, which the walk of sigillum-pki does not support
        // (ADR-0024, rule 4.4, and its note of 2026-12-07).
        assert_eq!(arcs.last(), Some(&(arc, 5)), "{name}");
        assert_eq!(contents[contents.len() - 5], first, "{name}");
        // Under the sigillum test arc, at 1.3.6.1.4.1.32473.1.4.
        let test_arc = TEST_ARC.as_bytes();
        assert_eq!(&contents[..test_arc.len()], test_arc, "{name}");
        assert_eq!(contents[test_arc.len()], 0x04, "{name}");
    }
    Ok(())
}

/// The fixture above the bound follows the convention of DIV-7:
/// `expected-dss` holds what DSS 6.5.1 gives, PASSED, with no
/// `dss-divergence`, and the notes name DIV-2 and give the result of
/// sigillum. The fixture at the bound is supported by both and names no
/// divergence of its own.
#[test]
fn the_large_purpose_arc_cases_name_the_divergence_div_2() -> TestResult {
    let above = spec("signer-too-large-purpose-arc")?;
    let at = spec("signer-largest-purpose-arc")?;
    assert_eq!(above.role, Role::SignerWithTooLargePurposeArc);
    assert_eq!(at.role, Role::SignerWithLargestPurposeArc);
    for fixture in [&above, &at] {
        assert_eq!(fixture.issuer, Some("ca-ecdsa"));
        assert_eq!(fixture.expected_dss.indication, Indication::Passed);
        assert_eq!(fixture.expected_dss.sub_indication, None);
        assert_eq!(fixture.dss_divergence, None);
    }
    let notes = above.notes.ok_or("no notes")?;
    assert!(notes.contains("DIV-2"), "{notes}");
    assert!(
        notes.contains("INDETERMINATE with \"not supported\""),
        "{notes}"
    );
    assert!(
        notes.contains("1.3.6.1.4.1.32473.1.4.4294967296"),
        "{notes}"
    );
    let notes = at.notes.ok_or("no notes")?;
    assert!(
        notes.contains("1.3.6.1.4.1.32473.1.4.4294967295"),
        "{notes}"
    );
    assert!(notes.contains("boundary of DIV-2"), "{notes}");
    assert!(!notes.contains("not supported"), "{notes}");
    // Only these certificates carry the purposes.
    let carriers: Vec<&str> = CERTIFICATES
        .iter()
        .filter(|spec| {
            matches!(
                spec.role,
                Role::SignerWithLargestPurposeArc | Role::SignerWithTooLargePurposeArc
            )
        })
        .map(|spec| spec.name)
        .collect();
    assert_eq!(
        carriers,
        ["signer-largest-purpose-arc", "signer-too-large-purpose-arc"]
    );
    Ok(())
}

/// The small-order fixture of DIV-8 (ADR-0019): its subject key is a point
/// of order 8, which no private key matches.
#[test]
fn the_small_order_case_has_a_key_of_order_8() -> TestResult {
    let fixture = spec("signer-ed25519-small-order")?;
    assert_eq!(fixture.fixed_public_key, Some(SMALL_ORDER_ED25519));
    assert_eq!(
        (fixture.issuer, fixture.algorithm),
        (Some("ca-ed25519"), SignatureAlgorithm::Ed25519)
    );
    let key = ed25519_dalek::VerifyingKey::from_bytes(&SMALL_ORDER_ED25519)?;
    // Of small order, and none of the points of order 1, 2 and 4: the
    // identity (y = 1), y = -1, and y = 0 with either sign of x. The eight
    // points of small order that remain have order 8.
    assert!(key.is_weak());
    let low_orders = [
        "0100000000000000000000000000000000000000000000000000000000000000",
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "0000000000000000000000000000000000000000000000000000000000000000",
        "0000000000000000000000000000000000000000000000000000000000000080",
    ];
    let encoding: String = SMALL_ORDER_ED25519
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert!(!low_orders.contains(&encoding.as_str()));
    // The certificate holds that key, no key file is written for it, and
    // it is signed by its CA.
    let certificate = certificate("signer-ed25519-small-order")?;
    let spki = &certificate.tbs_certificate.subject_public_key_info;
    assert_eq!(spki.algorithm.oid, rfc8410::ID_ED_25519);
    assert_eq!(spki.subject_public_key.raw_bytes(), SMALL_ORDER_ED25519);
    assert!(file(&key_id("signer-ed25519-small-order")).is_err());
    let ca = KeyPair::derive(KeyType::Ed25519, "ca-ed25519")?;
    assert!(verifies(
        SignatureAlgorithm::Ed25519,
        &ca.spki_der()?,
        &certificate.tbs_certificate.to_der()?,
        certificate.signature.raw_bytes()
    )?);
    Ok(())
}

/// As for DIV-2, `expected-dss` holds what DSS 6.5.1 gives, here
/// a rejection, with no `dss-divergence`, and the notes give the result of
/// sigillum and name DIV-8.
#[test]
fn the_small_order_case_names_the_divergence_div_8() -> TestResult {
    let fixture = spec("signer-ed25519-small-order")?;
    assert!(fixture.dss_rejects);
    assert_eq!(fixture.dss_divergence, None);
    let notes = fixture.notes.ok_or("no notes")?;
    assert!(notes.contains("DIV-8"), "{notes}");
    assert!(
        notes.contains("INDETERMINATE with \"not supported\""),
        "{notes}"
    );
    let artefact = &file(&certificate_id("signer-ed25519-small-order"))?.artefact;
    assert_eq!(artefact.expected_dss, DssResult::Rejected);
    assert_eq!(artefact.expected_openssl, OpensslResult::Verified);
    // Only this certificate has a fixed key or is rejected by DSS.
    let fixed: Vec<&str> = CERTIFICATES
        .iter()
        .filter(|spec| spec.fixed_public_key.is_some() || spec.dss_rejects)
        .map(|spec| spec.name)
        .collect();
    assert_eq!(fixed, ["signer-ed25519-small-order"]);
    Ok(())
}

/// An attribute value of a name: its type, its tag and its text.
type AttributeValue = (ObjectIdentifier, der::Tag, String);

/// The attribute values of a name, in order, each read as a UTF8String.
fn attribute_values(
    name: &x509_cert::name::Name,
) -> Result<Vec<AttributeValue>, Box<dyn std::error::Error>> {
    name.0
        .iter()
        .flat_map(|rdn| rdn.0.iter())
        .map(|atv| {
            let tag = der::Tagged::tag(&atv.value);
            let text = match tag {
                der::Tag::PrintableString => der::asn1::PrintableStringRef::try_from(&atv.value)?
                    .as_str()
                    .to_owned(),
                _ => der::asn1::Utf8StringRef::try_from(&atv.value)?
                    .as_str()
                    .to_owned(),
            };
            Ok((atv.oid, tag, text))
        })
        .collect()
}

/// The issuer name of the certificate `name` and the subject name of its
/// issuer's certificate.
fn issuer_and_ca_subject(
    name: &str,
) -> Result<(x509_cert::name::Name, x509_cert::name::Name), Box<dyn std::error::Error>> {
    let issuer = spec(name)?.issuer.ok_or("no issuer")?;
    Ok((
        certificate(name)?.tbs_certificate.issuer,
        certificate(issuer)?.tbs_certificate.subject,
    ))
}

/// The fixture of case (a) of DIV-19 (ADR-0032, decision 4): the issuer
/// name of `pki/signer-under-ca-non-ascii-case` differs from the subject
/// of its CA, `pki/ca-non-ascii-case`, only in the case of one non-ASCII
/// letter, U+00E4 against U+00C4, in a UTF8String common name. RFC 3454,
/// table B.2, maps U+00C4 to U+00E4, so the preparation of RFC 4518 makes
/// the two names equal, as RFC 5280, section 7.1, compares them.
#[test]
fn the_non_ascii_case_fixture_differs_from_its_ca_only_in_case() -> TestResult {
    let fixture = spec("signer-under-ca-non-ascii-case")?;
    assert_eq!(fixture.issuer, Some("ca-non-ascii-case"));
    assert_eq!(fixture.role, Role::Signer);
    let (issuer, subject) = issuer_and_ca_subject(fixture.name)?;
    assert_ne!(issuer.to_der()?, subject.to_der()?);
    let issuer = attribute_values(&issuer)?;
    let subject = attribute_values(&subject)?;
    assert_eq!(issuer.len(), subject.len());
    let mut differences = Vec::new();
    for ((oid, tag, text), (ca_oid, ca_tag, ca_text)) in issuer.iter().zip(&subject) {
        assert_eq!((oid, tag), (ca_oid, ca_tag));
        assert_eq!(*tag, der::Tag::Utf8String);
        assert_eq!(text.chars().count(), ca_text.chars().count());
        differences.extend(
            text.chars()
                .zip(ca_text.chars())
                .filter(|(a, b)| a != b)
                .map(|pair| (*oid, pair)),
        );
    }
    let (capital, small) = TABLE_B_2_A_DIAERESIS;
    assert_eq!(differences, [(rfc4519::CN, (small, capital))]);
    assert_eq!(
        subject.last().map(|(_, _, text)| text.as_str()),
        Some(spec("ca-non-ascii-case")?.common_name)
    );
    // The certificate is signed by the CA whose subject differs.
    let cert = certificate(fixture.name)?;
    let ca = certificate("ca-non-ascii-case")?;
    assert!(verifies(
        fixture.algorithm,
        &ca.tbs_certificate.subject_public_key_info.to_der()?,
        &cert.tbs_certificate.to_der()?,
        cert.signature.raw_bytes()
    )?);
    // Section 7.1 makes the names equal, so a valid path is predicted.
    // OpenSSL folds the case of ASCII letters only, and DSS 6.5.1 looks
    // up the issuer by the encoding of its name.
    assert_eq!(fixture.expected_openssl, OpensslResult::Rejected);
    assert_eq!(
        (
            fixture.expected_dss.indication,
            fixture.expected_dss.sub_indication
        ),
        (Indication::Passed, None)
    );
    let divergence = fixture.dss_divergence.ok_or("no divergence")?;
    assert_eq!(divergence.entry, "DIV-19");
    assert_eq!(
        (
            divergence.result.indication,
            divergence.result.sub_indication
        ),
        (
            Indication::Indeterminate,
            Some("NO_CERTIFICATE_CHAIN_FOUND")
        )
    );
    // Only this certificate and the fixture of DIV-20 name their issuer
    // otherwise than by a copy of the subject of their issuer.
    let renamed: Vec<&str> = CERTIFICATES
        .iter()
        .filter(|spec| spec.issuer_common_name.is_some())
        .map(|spec| spec.name)
        .collect();
    assert_eq!(renamed, [fixture.name, "signer-under-ca-string-type"]);
    let notes = fixture.notes.ok_or("no notes")?;
    for named in ["DIV-19", "ADR-0032", "U+00C4", "U+00E4"] {
        assert!(notes.contains(named), "{notes}");
    }
    Ok(())
}

/// The fixture of DIV-20 (ADR-0032, decision 3; issue #277): the issuer
/// name of `pki/signer-under-ca-string-type` differs from the subject of
/// its CA, `pki/ca-string-type`, only in the string type of the common
/// name, a UTF8String in the issuer name and a PrintableString in the
/// subject, with the same value made only of the characters U+0020 to
/// U+007E. RFC 5280, section 7.1, compares such values without regard to
/// the string type, so the two names are equal.
#[test]
fn the_string_type_fixture_differs_from_its_ca_only_in_string_type() -> TestResult {
    let fixture = spec("signer-under-ca-string-type")?;
    assert_eq!(fixture.issuer, Some("ca-string-type"));
    assert_eq!(fixture.role, Role::Signer);
    let (issuer, subject) = issuer_and_ca_subject(fixture.name)?;
    // The encodings differ.
    assert_ne!(issuer.to_der()?, subject.to_der()?);
    let issuer = attribute_values(&issuer)?;
    let subject = attribute_values(&subject)?;
    // The same attributes with the same values, in the same order, each
    // made only of the characters U+0020 to U+007E.
    let without_tags = |values: &[AttributeValue]| -> Vec<(ObjectIdentifier, String)> {
        values
            .iter()
            .map(|(oid, _, text)| (*oid, text.clone()))
            .collect()
    };
    assert_eq!(without_tags(&issuer), without_tags(&subject));
    assert!(
        issuer
            .iter()
            .flat_map(|(_, _, text)| text.chars())
            .all(|c| (' '..='~').contains(&c))
    );
    assert_eq!(
        subject.last().map(|(_, _, text)| text.as_str()),
        Some(spec("ca-string-type")?.common_name)
    );
    // Only the string type of the common name differs.
    let tags = |values: &[AttributeValue]| -> Vec<(ObjectIdentifier, der::Tag)> {
        values.iter().map(|(oid, tag, _)| (*oid, *tag)).collect()
    };
    assert_eq!(
        tags(&issuer),
        [
            (rfc4519::O, der::Tag::Utf8String),
            (rfc4519::CN, der::Tag::Utf8String)
        ]
    );
    assert_eq!(
        tags(&subject),
        [
            (rfc4519::O, der::Tag::Utf8String),
            (rfc4519::CN, der::Tag::PrintableString)
        ]
    );
    // The certificate is signed by the CA whose subject differs.
    let cert = certificate(fixture.name)?;
    let ca = certificate("ca-string-type")?;
    assert!(verifies(
        fixture.algorithm,
        &ca.tbs_certificate.subject_public_key_info.to_der()?,
        &cert.tbs_certificate.to_der()?,
        cert.signature.raw_bytes()
    )?);
    // Section 7.1 makes the names equal, so a valid path is predicted.
    // OpenSSL compares names in a canonical form that ignores the string
    // type, and DSS 6.5.1 is predicted to look up the issuer by the
    // encoding of its name.
    assert_eq!(fixture.expected_openssl, OpensslResult::Verified);
    assert_eq!(
        (
            fixture.expected_dss.indication,
            fixture.expected_dss.sub_indication
        ),
        (Indication::Passed, None)
    );
    let divergence = fixture.dss_divergence.ok_or("no divergence")?;
    assert_eq!(divergence.entry, "DIV-20");
    assert_eq!(
        (
            divergence.result.indication,
            divergence.result.sub_indication
        ),
        (
            Indication::Indeterminate,
            Some("NO_CERTIFICATE_CHAIN_FOUND")
        )
    );
    // Its CA is the only certificate whose common name is a
    // PrintableString.
    let printable: Vec<&str> = CERTIFICATES
        .iter()
        .filter(|spec| spec.common_name_type == CommonNameType::PrintableString)
        .map(|spec| spec.name)
        .collect();
    assert_eq!(printable, ["ca-string-type"]);
    let notes = fixture.notes.ok_or("no notes")?;
    for named in ["DIV-20", "ADR-0032", "PrintableString", "UTF8String"] {
        assert!(notes.contains(named), "{notes}");
    }
    Ok(())
}

/// The line `00C4; 00E4; Case map` of table B.2 of RFC 3454: U+00C4
/// LATIN CAPITAL LETTER A WITH DIAERESIS is mapped to U+00E4 LATIN SMALL
/// LETTER A WITH DIAERESIS.
const TABLE_B_2_A_DIAERESIS: (char, char) = ('\u{c4}', '\u{e4}');

/// U+20B9 INDIAN RUPEE SIGN, assigned in Unicode 6.0 (`DerivedAge.txt` of
/// the Unicode Character Database).
const AFTER_UNICODE_3_2: char = '\u{20B9}';

/// The range of table A.1 of RFC 3454, the code points unassigned in
/// Unicode 3.2, that holds [`AFTER_UNICODE_3_2`].
const TABLE_A_1_RANGE: std::ops::RangeInclusive<u32> = 0x20B2..=0x20CF;

/// The fixture of case (b) of DIV-19 (ADR-0032, decisions 2 and 4): the
/// issuer name of `pki/signer-under-ca-after-unicode-3-2` and the subject
/// of its CA, `pki/ca-after-unicode-3-2`, are identical and hold U+20B9,
/// a code point of table A.1 of RFC 3454, which RFC 4518, section 2.4,
/// prohibits. Every other character is in U+0020 to U+007E.
#[test]
fn the_late_unicode_fixture_has_the_same_name_in_issuer_and_ca() -> TestResult {
    let fixture = spec("signer-under-ca-after-unicode-3-2")?;
    assert_eq!(fixture.issuer, Some("ca-after-unicode-3-2"));
    assert_eq!(fixture.role, Role::Signer);
    assert!(TABLE_A_1_RANGE.contains(&u32::from(AFTER_UNICODE_3_2)));
    let (issuer, subject) = issuer_and_ca_subject(fixture.name)?;
    assert_eq!(issuer.to_der()?, subject.to_der()?);
    let values = attribute_values(&subject)?;
    assert!(
        values
            .iter()
            .all(|(_, tag, _)| *tag == der::Tag::Utf8String)
    );
    let common_name = values
        .iter()
        .find(|(oid, _, _)| *oid == rfc4519::CN)
        .map(|(_, _, text)| text.as_str())
        .ok_or("no common name")?;
    assert_eq!(common_name, spec("ca-after-unicode-3-2")?.common_name);
    let late: Vec<char> = values
        .iter()
        .flat_map(|(_, _, text)| text.chars())
        .filter(|c| !(' '..='~').contains(c))
        .collect();
    assert_eq!(late, [AFTER_UNICODE_3_2]);
    // UTF-8 of U+20B9 (RFC 3629, section 3).
    let der = subject.to_der()?;
    assert!(der.windows(3).any(|w| w == [0xe2, 0x82, 0xb9]));
    // The preparation fails, so no prospective chain is built (ETSI EN
    // 319 102-1 V1.4.1, clause 5.2.6.4, step 2 a)). OpenSSL and DSS 6.5.1
    // find the issuer by its identical name.
    assert_eq!(fixture.expected_openssl, OpensslResult::Verified);
    assert_eq!(
        (
            fixture.expected_dss.indication,
            fixture.expected_dss.sub_indication
        ),
        (
            Indication::Indeterminate,
            Some("NO_CERTIFICATE_CHAIN_FOUND")
        )
    );
    let divergence = fixture.dss_divergence.ok_or("no divergence")?;
    assert_eq!(divergence.entry, "DIV-19");
    assert_eq!(
        (
            divergence.result.indication,
            divergence.result.sub_indication
        ),
        (Indication::Passed, None)
    );
    let notes = fixture.notes.ok_or("no notes")?;
    for named in ["DIV-19", "ADR-0032", "U+20B9", "A.1 of RFC 3454"] {
        assert!(notes.contains(named), "{notes}");
    }
    Ok(())
}

/// The organisation of every subject, as the directory name of a subtree.
fn organisation_subtree() -> Result<GeneralName, Box<dyn std::error::Error>> {
    let mut name = super::issue::name("unused")?;
    name.0.truncate(1);
    Ok(GeneralName::DirectoryName(name))
}

/// An IA5String general name of the form `form`.
fn ia5(
    form: fn(der::asn1::Ia5String) -> GeneralName,
    text: &str,
) -> Result<GeneralName, Box<dyn std::error::Error>> {
    Ok(form(der::asn1::Ia5String::new(text)?))
}

/// The host of a URI with an authority component: what follows `://`, up
/// to the first `/`, `:`, `?` or `#` (RFC 3986, section 3.2.2).
fn uri_host(uri: &str) -> Option<&str> {
    let (_, rest) = uri.split_once("://")?;
    rest.split(['/', ':', '?', '#']).next()
}

/// Whether `host` is the host `base` or, when `base` begins with a period,
/// within the domain `base`, ignoring ASCII case.
fn host_within(host: &str, base: &str) -> bool {
    let host = host.to_ascii_lowercase();
    let base = base.to_ascii_lowercase();
    if base.starts_with('.') {
        host.ends_with(&base)
    } else {
        host == base
    }
}

/// Whether `name` is within the subtree whose base is `subtree`, by the
/// rules of RFC 5280, section 4.2.1.10, for the four forms of the
/// name-constrained CA, or `None` when the two are not of the same form.
///
/// Directory names are compared by the encodings of their leading
/// relative distinguished names. Every value of the test PKI is an ASCII
/// UTF8String written the same way, so identical encodings are what the
/// comparison of section 7.1 finds equal here.
fn within_subtree(
    name: &GeneralName,
    subtree: &GeneralName,
) -> Result<Option<bool>, Box<dyn std::error::Error>> {
    Ok(Some(match (name, subtree) {
        (GeneralName::DirectoryName(name), GeneralName::DirectoryName(base)) => {
            base.0.len() <= name.0.len()
                && name
                    .0
                    .iter()
                    .zip(&base.0)
                    .map(|(a, b)| Ok::<_, der::Error>(a.to_der()? == b.to_der()?))
                    .collect::<Result<Vec<bool>, _>>()?
                    .into_iter()
                    .all(|equal| equal)
        }
        // A mailbox, all mailboxes at a host, or with a leading period,
        // all mailboxes in a domain.
        (GeneralName::Rfc822Name(name), GeneralName::Rfc822Name(base)) => {
            let (name, base) = (name.as_str(), base.as_str());
            if base.contains('@') {
                name.eq_ignore_ascii_case(base)
            } else {
                let (_, host) = name.rsplit_once('@').ok_or("not a mailbox")?;
                host_within(host, base)
            }
        }
        // Zero or more labels added to the left of the constraint.
        (GeneralName::DnsName(name), GeneralName::DnsName(base)) => {
            let (name, base) = (
                name.as_str().to_ascii_lowercase(),
                base.as_str().to_ascii_lowercase(),
            );
            name == base || name.ends_with(&format!(".{base}"))
        }
        // The host part of the URI.
        (
            GeneralName::UniformResourceIdentifier(name),
            GeneralName::UniformResourceIdentifier(base),
        ) => host_within(uri_host(name.as_str()).ok_or("no host")?, base.as_str()),
        _ => return Ok(None),
    }))
}

/// The verdict on one name of a certificate under name constraints.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Verdict {
    /// Within a permitted subtree of its form, or no permitted subtree has
    /// its form, and within no excluded subtree.
    Within,
    /// Not within any of the permitted subtrees of its form (RFC 5280,
    /// section 6.1.3, step (b)).
    NotPermitted,
    /// Within an excluded subtree (section 6.1.3, step (c)), whatever the
    /// permitted subtrees.
    Excluded,
}

/// The subject name and the subject alternative names of `certificate`,
/// each as a general name, the subject first.
fn subject_names(
    certificate: &Certificate,
) -> Result<Vec<GeneralName>, Box<dyn std::error::Error>> {
    let mut names = vec![GeneralName::DirectoryName(
        certificate.tbs_certificate.subject.clone(),
    )];
    if let Some(san) = extension(certificate, rfc5280::ID_CE_SUBJECT_ALT_NAME) {
        names.extend(x509_cert::ext::pkix::SubjectAltName::from_der(san.extn_value.as_bytes())?.0);
    }
    Ok(names)
}

/// The verdict on each name of `certificate` under `constraints`, in the
/// order of [`subject_names`].
fn verdicts(
    certificate: &Certificate,
    constraints: &NameConstraints,
) -> Result<Vec<(GeneralName, Verdict)>, Box<dyn std::error::Error>> {
    let permitted = constraints.permitted_subtrees.clone().unwrap_or_default();
    let excluded = constraints.excluded_subtrees.clone().unwrap_or_default();
    let mut result = Vec::new();
    for name in subject_names(certificate)? {
        let mut verdict = Verdict::Within;
        let mut of_form = false;
        let mut in_permitted = false;
        for subtree in &permitted {
            if let Some(inside) = within_subtree(&name, &subtree.base)? {
                of_form = true;
                in_permitted |= inside;
            }
        }
        if of_form && !in_permitted {
            verdict = Verdict::NotPermitted;
        }
        for subtree in &excluded {
            if within_subtree(&name, &subtree.base)? == Some(true) {
                verdict = Verdict::Excluded;
            }
        }
        result.push((name, verdict));
    }
    Ok(result)
}

/// The name constraints of `pki/ca-name-constraints`, decoded.
fn name_constraints_of_the_ca() -> Result<NameConstraints, Box<dyn std::error::Error>> {
    let ca = certificate("ca-name-constraints")?;
    let ext = extension(&ca, rfc5280::ID_CE_NAME_CONSTRAINTS).ok_or("no name constraints")?;
    Ok(NameConstraints::from_der(ext.extn_value.as_bytes())?)
}

/// The name-constrained CA (issue #311): a CA issued by the root, whose
/// name constraints extension is critical (RFC 5280, section 4.2.1.10:
/// "Conforming CAs MUST mark this extension as critical") and holds
/// permitted and excluded subtrees over directory names, with permitted
/// subtrees over RFC 822 names, DNS names and URIs, and an excluded
/// subtree over DNS names. Every subtree has the minimum 0 and no maximum,
/// as the profile requires.
#[test]
fn the_name_constrained_ca_has_its_critical_constraints() -> TestResult {
    let spec = spec("ca-name-constraints")?;
    assert_eq!(spec.issuer, Some("root-ca"));
    assert_eq!(spec.expected_openssl, OpensslResult::Verified);
    assert_eq!(
        (
            spec.expected_dss.indication,
            spec.expected_dss.sub_indication
        ),
        (Indication::Passed, None)
    );
    assert!(spec.dss_divergence.is_none());
    let ca = certificate("ca-name-constraints")?;
    let ext = extension(&ca, rfc5280::ID_CE_NAME_CONSTRAINTS).ok_or("no name constraints")?;
    assert!(ext.critical);
    let bc = extension(&ca, rfc5280::ID_CE_BASIC_CONSTRAINTS).ok_or("no basic constraints")?;
    assert!(BasicConstraints::from_der(bc.extn_value.as_bytes())?.ca);
    let constraints = name_constraints_of_the_ca()?;
    let bases =
        |subtrees: &Option<Vec<x509_cert::ext::pkix::constraints::name::GeneralSubtree>>| {
            subtrees
                .iter()
                .flatten()
                .map(|subtree| {
                    assert_eq!((subtree.minimum, subtree.maximum), (0, None));
                    subtree.base.clone()
                })
                .collect::<Vec<_>>()
        };
    let mut excluded_name = super::issue::name("sigillum test signer outside name constraints")?;
    excluded_name.0.truncate(2);
    assert_eq!(
        bases(&constraints.permitted_subtrees),
        [
            organisation_subtree()?,
            ia5(GeneralName::Rfc822Name, "names.example.invalid")?,
            ia5(GeneralName::DnsName, "names.example.invalid")?,
            ia5(
                GeneralName::UniformResourceIdentifier,
                ".names.example.invalid"
            )?,
        ]
    );
    assert_eq!(
        bases(&constraints.excluded_subtrees),
        [
            GeneralName::DirectoryName(excluded_name),
            ia5(GeneralName::DnsName, "excluded.names.example.invalid")?,
        ]
    );
    // DER omits the minimum, whose value is its default.
    assert!(
        !ext.extn_value
            .as_bytes()
            .windows(3)
            .any(|w| w == [0x80, 0x01, 0x00])
    );
    // No other certificate of the test PKI constrains names.
    for other in CERTIFICATES.iter().filter(|s| s.name != spec.name) {
        assert!(
            extension(&certificate(other.name)?, rfc5280::ID_CE_NAME_CONSTRAINTS).is_none(),
            "{}",
            other.name
        );
    }
    Ok(())
}

/// The two end entities of the name-constrained CA (issue #311). Each has
/// a non-critical subject alternative name with one RFC 822 name, one DNS
/// name and one URI (RFC 5280, section 4.2.1.6). Every name of
/// `pki/signer-within-name-constraints` is within the constraints; every
/// name of `pki/signer-outside-name-constraints` violates them, each form
/// in its own way: the subject is in an excluded subtree, the RFC 822 name
/// and the URI are outside the permitted subtrees of their forms, and the
/// DNS name is within a permitted subtree and an excluded one.
#[test]
fn the_end_entities_fall_within_and_outside_the_name_constraints() -> TestResult {
    let constraints = name_constraints_of_the_ca()?;
    for name in [
        "signer-within-name-constraints",
        "signer-outside-name-constraints",
    ] {
        let spec = spec(name)?;
        assert_eq!(spec.issuer, Some("ca-name-constraints"), "{name}");
        let certificate = certificate(name)?;
        let san = extension(&certificate, rfc5280::ID_CE_SUBJECT_ALT_NAME)
            .ok_or("no subject alternative name")?;
        assert!(!san.critical, "{name}");
        // Signed by the name-constrained CA.
        let ca = super::tests::certificate("ca-name-constraints")?;
        assert!(verifies(
            spec.algorithm,
            &ca.tbs_certificate.subject_public_key_info.to_der()?,
            &certificate.tbs_certificate.to_der()?,
            certificate.signature.raw_bytes()
        )?);
    }
    let within = verdicts(
        &certificate("signer-within-name-constraints")?,
        &constraints,
    )?;
    assert_eq!(
        within,
        [
            (
                GeneralName::DirectoryName(super::issue::name(
                    "sigillum test signer within name constraints"
                )?),
                Verdict::Within
            ),
            (
                ia5(GeneralName::Rfc822Name, "signer@names.example.invalid")?,
                Verdict::Within
            ),
            (
                ia5(GeneralName::DnsName, "signer.names.example.invalid")?,
                Verdict::Within
            ),
            (
                ia5(
                    GeneralName::UniformResourceIdentifier,
                    "http://signer.names.example.invalid/"
                )?,
                Verdict::Within
            ),
        ]
    );
    let outside = verdicts(
        &certificate("signer-outside-name-constraints")?,
        &constraints,
    )?;
    assert_eq!(
        outside,
        [
            (
                GeneralName::DirectoryName(super::issue::name(
                    "sigillum test signer outside name constraints"
                )?),
                Verdict::Excluded
            ),
            (
                ia5(GeneralName::Rfc822Name, "signer@other.example.invalid")?,
                Verdict::NotPermitted
            ),
            (
                ia5(
                    GeneralName::DnsName,
                    "signer.excluded.names.example.invalid"
                )?,
                Verdict::Excluded
            ),
            (
                ia5(
                    GeneralName::UniformResourceIdentifier,
                    "http://signer.other.example.invalid/"
                )?,
                Verdict::NotPermitted
            ),
        ]
    );
    // The DNS name of the violating certificate is also within the
    // permitted subtree of its form: only the excluded subtree fails it.
    let dns = ia5(
        GeneralName::DnsName,
        "signer.excluded.names.example.invalid",
    )?;
    let permitted_dns = ia5(GeneralName::DnsName, "names.example.invalid")?;
    assert_eq!(within_subtree(&dns, &permitted_dns)?, Some(true));
    // No other certificate has a subject alternative name.
    for other in CERTIFICATES.iter().filter(|s| {
        !matches!(
            s.name,
            "signer-within-name-constraints" | "signer-outside-name-constraints"
        )
    }) {
        assert!(
            extension(&certificate(other.name)?, rfc5280::ID_CE_SUBJECT_ALT_NAME).is_none(),
            "{}",
            other.name
        );
    }
    Ok(())
}

/// The matching rules of the tests, on the examples of RFC 5280, section
/// 4.2.1.10, so that the verdicts above do not rest on an untested helper.
#[test]
fn the_subtree_rules_of_the_tests_follow_the_examples_of_rfc_5280() -> TestResult {
    let check = |form: fn(der::asn1::Ia5String) -> GeneralName,
                 name: &str,
                 base: &str|
     -> Result<Option<bool>, Box<dyn std::error::Error>> {
        within_subtree(&ia5(form, name)?, &ia5(form, base)?)
    };
    use GeneralName::{DnsName as Dns, Rfc822Name as Mail, UniformResourceIdentifier as Uri};
    // URIs: ".example.com" is satisfied by host.example.com and
    // my.host.example.com, not by example.com.
    assert_eq!(
        check(Uri, "http://host.example.com/", ".example.com")?,
        Some(true)
    );
    assert_eq!(
        check(Uri, "http://my.host.example.com:8080/a", ".example.com")?,
        Some(true)
    );
    assert_eq!(
        check(Uri, "http://example.com/", ".example.com")?,
        Some(false)
    );
    assert_eq!(
        check(Uri, "http://host.example.com/", "host.example.com")?,
        Some(true)
    );
    // Mail: a mailbox, a host, or a domain with a leading period.
    assert_eq!(
        check(Mail, "root@example.com", "root@example.com")?,
        Some(true)
    );
    assert_eq!(
        check(Mail, "other@example.com", "root@example.com")?,
        Some(false)
    );
    assert_eq!(
        check(Mail, "anyone@example.com", "example.com")?,
        Some(true)
    );
    assert_eq!(
        check(Mail, "anyone@host.example.com", "example.com")?,
        Some(false)
    );
    assert_eq!(
        check(Mail, "anyone@host.example.com", ".example.com")?,
        Some(true)
    );
    assert_eq!(
        check(Mail, "anyone@example.com", ".example.com")?,
        Some(false)
    );
    // DNS: www.host.example.com satisfies host.example.com, and
    // host1.example.com does not.
    assert_eq!(
        check(Dns, "www.host.example.com", "host.example.com")?,
        Some(true)
    );
    assert_eq!(
        check(Dns, "host.example.com", "host.example.com")?,
        Some(true)
    );
    assert_eq!(
        check(Dns, "host1.example.com", "host.example.com")?,
        Some(false)
    );
    assert_eq!(
        check(Dns, "xhost.example.com", "host.example.com")?,
        Some(false)
    );
    // Different forms are not compared.
    assert_eq!(
        within_subtree(&ia5(Dns, "example.com")?, &ia5(Mail, "example.com")?)?,
        None
    );
    // Directory names: the leading relative distinguished names.
    let organisation = organisation_subtree()?;
    let full = GeneralName::DirectoryName(super::issue::name("a")?);
    assert_eq!(within_subtree(&full, &organisation)?, Some(true));
    assert_eq!(within_subtree(&organisation, &full)?, Some(false));
    assert_eq!(
        within_subtree(&full, &GeneralName::DirectoryName(super::issue::name("b")?))?,
        Some(false)
    );
    Ok(())
}

/// The expected results of the end entities of the name-constrained CA
/// (issue #311). ETSI EN 319 102-1 V1.4.1, clause 5.2.6.4, step 4, runs the
/// path validation of RFC 5280, section 6.1, whose steps (b) and (c) of
/// section 6.1.3 fail the violating certificate, so step 4 e) gives
/// CERTIFICATE_CHAIN_GENERAL_FAILURE. DSS 6.5.1 checks name constraints
/// through the constraint NameConstraints of its policies, at the level
/// WARN in its default policies, and gave PASSED with a warning under
/// version 1 of the aligned policy of ADR-0023 (run 51444539275 of the
/// fixture verification with DSS). Delta 5 of the aligned policy sets the
/// constraint to FAIL, under which DSS gives the prediction of the
/// standard, so no divergence is recorded.
#[test]
fn the_name_constraint_cases_have_the_predictions_of_the_standard() -> TestResult {
    let within = spec("signer-within-name-constraints")?;
    assert_eq!(within.expected_openssl, OpensslResult::Verified);
    assert_eq!(
        (
            within.expected_dss.indication,
            within.expected_dss.sub_indication
        ),
        (Indication::Passed, None)
    );
    assert!(within.dss_divergence.is_none());
    assert!(within.revocation.is_none());
    // OpenSSL verifies; only DSS gives an indication.
    let within_notes = within.notes.ok_or("no notes")?;
    assert!(
        within_notes.contains("OpenSSL is expected to verify it"),
        "{within_notes}"
    );
    assert!(
        !within_notes.contains("from OpenSSL and DSS alike"),
        "{within_notes}"
    );
    let outside = spec("signer-outside-name-constraints")?;
    assert_eq!(outside.expected_openssl, OpensslResult::Rejected);
    assert_eq!(
        (
            outside.expected_dss.indication,
            outside.expected_dss.sub_indication
        ),
        (
            Indication::Indeterminate,
            Some("CERTIFICATE_CHAIN_GENERAL_FAILURE")
        )
    );
    assert!(outside.revocation.is_none());
    assert!(outside.dss_divergence.is_none());
    let notes = outside.notes.ok_or("no notes")?;
    for named in [
        "6.1.3",
        "6.1.4, step (g)",
        "step 4 e)",
        "ADR-0023",
        "ADR-0033",
        "delta 5",
        "NameConstraints",
        "level FAIL",
        "level WARN",
        "2.5.29.30",
        "run 51444539275",
    ] {
        assert!(notes.contains(named), "{notes}");
    }
    assert!(!notes.contains("DIV-"), "{notes}");
    // Apart from their names, the two are issued alike: the same key type,
    // algorithm and validity.
    assert_eq!(
        (
            within.key,
            within.algorithm,
            within.not_before,
            within.not_after
        ),
        (
            outside.key,
            outside.algorithm,
            outside.not_before,
            outside.not_after
        )
    );
    Ok(())
}

/// The test OIDs sit under the RFC 5612 documentation enterprise number.
#[test]
fn test_oids_use_the_documentation_enterprise_number() {
    assert_eq!(TEST_ARC.to_string(), "1.3.6.1.4.1.32473.1");
    assert_eq!(
        UNKNOWN_CRITICAL_EXTENSION.to_string(),
        "1.3.6.1.4.1.32473.1.1"
    );
    assert_eq!(UNKNOWN_CRITICAL_EXTENSION.parent(), Some(TEST_ARC));
}

/// Acceptance criteria 6 and 7.
#[test]
fn every_file_has_a_manifest_entry() -> TestResult {
    let files = generated()?;
    // Every certificate has its key, except the one with a fixed key.
    assert_eq!(files.len(), 2 * CERTIFICATES.len() - 1);
    let mut manifest = Manifest::parse(
        "[header]\nformat-version = 3\nvalidation-time = \"2030-01-15T10:00:00Z\"\nopenssl-version = \"3.5.9\"\ndss-version = \"6.5.1\"\n",
    )?;
    for file in files {
        let artefact = &file.artefact;
        assert_eq!(artefact.sha256, sha256_hex(&file.contents));
        let path = artefact.path.to_string_lossy().into_owned();
        match artefact.kind {
            Kind::Certificate if artefact.expected_dss == DssResult::Rejected => {
                assert_eq!(artefact.id, "pki/signer-ed25519-small-order");
                assert_eq!(artefact.expected_openssl, OpensslResult::Verified);
            }
            Kind::Certificate => {
                assert_eq!(path, format!("{}.pem", artefact.id));
                // OpenSSL verifies the certificates predicted to pass. For
                // the fixtures of DIV-19 it agrees with DSS on these names,
                // so it is compared with the result recorded for DSS instead.
                let dss = match &artefact.dss_divergence {
                    Some(divergence) if divergence.entry == "DIV-19" => divergence.indication,
                    _ => match &artefact.expected_dss {
                        DssResult::Indication { indication, .. } => *indication,
                        _ => return Err(format!("{} has no indication", artefact.id).into()),
                    },
                };
                assert_eq!(
                    artefact.expected_openssl == OpensslResult::Verified,
                    dss == Indication::Passed,
                    "{}",
                    artefact.id
                );
            }
            Kind::PrivateKey => {
                assert!(path.starts_with("pki/keys/"), "{path}");
                assert!(path.ends_with(".test-key.pem"), "{path}");
                assert_eq!(artefact.expected_openssl, OpensslResult::Parsed);
                assert_eq!(artefact.expected_dss, DssResult::NotApplicable);
            }
            other => return Err(format!("unexpected kind {other:?}").into()),
        }
        manifest.upsert(artefact.clone());
    }
    let reparsed = Manifest::parse(&manifest.to_toml())?;
    assert_eq!(reparsed, manifest);
    let leaf = reparsed
        .artefacts
        .iter()
        .find(|a| a.id == "pki/signer-rsa-pss-sha256")
        .ok_or("no leaf")?;
    assert_eq!(leaf.links.issuer.as_deref(), Some("pki/ca-rsa-pss"));
    assert_eq!(leaf.links.chain, ["pki/ca-rsa-pss", "pki/root-ca"]);
    Ok(())
}

#[test]
fn generation_is_reproducible() -> TestResult {
    let again = generate(VALIDATION_TIME)?;
    assert_eq!(again.as_slice(), generated()?);
    Ok(())
}

/// The x509-cert path also signs a self-signed certificate, and reports a
/// signing key that cannot sign with the requested algorithm.
#[test]
fn issue_handles_self_signed_and_mismatched_keys() -> TestResult {
    let key = KeyPair::derive(KeyType::Rsa(1024), "test/self-signed")?;
    let spec = CertSpec {
        issuer: None,
        algorithm: SignatureAlgorithm::RsaPssSha256,
        role: Role::Root,
        ..*super::hierarchy::find("root-ca").ok_or("no root")?
    };
    let certificate = Certificate::from_der(&issue(&spec, &key, None, VALIDATION_TIME)?)?;
    let tbs = &certificate.tbs_certificate;
    assert_eq!(tbs.issuer, tbs.subject);
    assert!(verifies(
        SignatureAlgorithm::RsaPssSha256,
        &key.spki_der()?,
        &tbs.to_der()?,
        certificate.signature.raw_bytes()
    )?);
    let p256 = KeyPair::derive(KeyType::P256, "test/mismatch")?;
    for algorithm in [
        SignatureAlgorithm::RsaPssSha256,
        SignatureAlgorithm::Ed25519,
    ] {
        let spec = CertSpec { algorithm, ..spec };
        assert!(
            issue(&spec, &p256, None, VALIDATION_TIME).is_err(),
            "{algorithm:?}"
        );
    }
    let spec = CertSpec {
        not_after: Offset::years(1_000_000),
        ..spec
    };
    assert_eq!(
        issue(&spec, &key, None, VALIDATION_TIME).err(),
        Some(PkiError::Time)
    );
    Ok(())
}

#[test]
fn errors_are_described() {
    let messages = [
        (PkiError::KeyGeneration, "a key pair cannot be generated"),
        (PkiError::Encoding, "a value cannot be encoded"),
        (PkiError::Signing, "a signature cannot be computed"),
        (
            PkiError::KeyMismatch,
            "a key cannot sign with the requested algorithm",
        ),
        (PkiError::Time, "a certificate time is out of range"),
        (
            PkiError::UnknownIssuer("x".to_owned()),
            "the issuer \"x\" is not issued before its certificates",
        ),
        (
            PkiError::IssuerCycle("x".to_owned()),
            "the issuers above \"x\" form a cycle",
        ),
    ];
    for (error, message) in messages {
        assert_eq!(error.to_string(), message);
        assert_eq!(GenerateError::Pki(error).to_string(), message);
    }
    assert_eq!(
        GenerateError::Io("x: denied".to_owned()).to_string(),
        "a file cannot be written: x: denied"
    );
    assert_eq!(
        GenerateError::Manifest(ManifestError::Io("x".to_owned())).to_string(),
        "the manifest cannot be read: x"
    );
}

#[test]
fn identifiers_and_digests_have_the_manifest_form() {
    assert_eq!(certificate_id("tsa"), "pki/tsa");
    assert_eq!(key_id("tsa"), "pki/keys/tsa");
    assert_eq!(
        sha256_hex(b""),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(RSA_PKCS1_SHA3_256.to_string(), "2.16.840.1.101.3.4.3.14");
    assert_eq!(rfc8410::ID_ED_25519.to_string(), "1.3.101.112");
}

#[test]
fn spki_of_each_key_type_parses() -> TestResult {
    for key_type in [
        KeyType::P256,
        KeyType::P384,
        KeyType::P521,
        KeyType::Ed25519,
    ] {
        let key = KeyPair::derive(key_type, "test/spki")?;
        SubjectPublicKeyInfoOwned::from_der(&key.spki_der()?)?;
    }
    Ok(())
}

#[test]
fn the_constructors_give_the_documented_defaults() -> TestResult {
    let built = signer(
        "signer-p256",
        "sigillum test signer P-256",
        KeyType::P256,
        "ca-ecdsa",
        SignatureAlgorithm::EcdsaSha384,
        0x1201,
        "End-entity signing certificate with an ECDSA P-256 key.",
    );
    assert_eq!(&built, spec("signer-p256")?);
    assert_eq!(built.not_before, Offset::years(-1));
    assert_eq!(built.not_after, Offset::years(2));
    let built = ca(
        "ca-rsa",
        "sigillum test RSA PKCS#1 v1.5 CA",
        KeyType::Rsa(3072),
        0x0101,
        "Issuing CA of the RSA PKCS#1 v1.5 family, with an RSA 3072-bit key.",
    );
    assert_eq!(&built, spec("ca-rsa")?);
    assert_eq!(
        (built.role, built.issuer, built.algorithm),
        (
            Role::IssuingCa,
            Some("root-ca"),
            SignatureAlgorithm::RsaPkcs1Sha256
        )
    );
    assert_eq!(
        (built.not_before, built.not_after),
        (Offset::years(-2), Offset::years(5))
    );
    let revocation = spec("signer-p256-revoked")?
        .revocation
        .ok_or("not revoked")?;
    let built = revoked(revocation, *spec("signer-p256")?);
    assert_eq!(built.revocation, Some(revocation));
    assert_eq!(
        (built.expected_openssl, built.expected_dss.indication),
        (OpensslResult::Rejected, Indication::Indeterminate)
    );
    assert_eq!(built.expected_dss.sub_indication, Some("REVOKED_NO_POE"));
    assert_eq!(built.name, "signer-p256");
    Ok(())
}

/// Issue #156: the RSA SHA-3 and revocation signers have 3072-bit keys,
/// which ETSI TS 119 312 V2.1.1, Table 6, still recommends at the
/// validation time, and `pki/signer-rsa-2048` is the only RSA key below
/// 3000 bits, the legacy-key fixture.
#[test]
fn rsa_keys_have_the_sizes_of_their_purpose() -> TestResult {
    let expected = [
        ("signer-rsa-2048", 2048),
        ("signer-rsa-sha3-256", 3072),
        ("signer-rsa-revoked", 3072),
        ("signer-rsa-pss-revoked", 3072),
    ];
    for (name, bits) in expected {
        assert_eq!(spec(name)?.key, KeyType::Rsa(bits), "{name}");
        let cert = certificate(name)?;
        let public = rsa::RsaPublicKey::from_public_key_der(
            &cert.tbs_certificate.subject_public_key_info.to_der()?,
        )?;
        let modulus_bits = rsa::traits::PublicKeyParts::n(&public).bits();
        assert_eq!(modulus_bits, bits, "{name}");
        let key = KeyPair::derive(spec(name)?.key, name)?;
        assert_eq!(key.key_type(), KeyType::Rsa(bits), "{name}");
    }
    let legacy: Vec<&str> = CERTIFICATES
        .iter()
        .filter(|s| matches!(s.key, KeyType::Rsa(bits) if bits < 3000))
        .map(|s| s.name)
        .collect();
    assert_eq!(legacy, ["signer-rsa-2048"]);
    Ok(())
}

/// Issue #156: the certificate of the 2048-bit key refers to the signed
/// documents of the signer rsa, which are the legacy-key-size case, and
/// keeps the predictions of a valid certificate.
#[test]
fn the_legacy_key_certificate_refers_to_its_documents() -> TestResult {
    let legacy = spec("signer-rsa-2048")?;
    assert!(
        legacy.purpose.contains("legacy-key-size documents"),
        "{}",
        legacy.purpose
    );
    let notes = legacy.notes.ok_or("no notes for signer-rsa-2048")?;
    for wanted in ["2048 bits", "signer rsa", "PASSED without"] {
        assert!(notes.contains(wanted), "{wanted}: {notes}");
    }
    assert!(!notes.contains("Table 6"), "{notes}");
    assert_eq!(legacy.expected_openssl, OpensslResult::Verified);
    assert_eq!(
        (
            legacy.expected_dss.indication,
            legacy.expected_dss.sub_indication
        ),
        (Indication::Passed, None)
    );
    assert_eq!(legacy.dss_divergence, None);
    for name in [
        "signer-rsa-sha3-256",
        "signer-rsa-revoked",
        "signer-rsa-pss-revoked",
    ] {
        let other = spec(name)?;
        assert!(!other.purpose.contains("legacy"), "{name}");
        assert!(!other.purpose.contains("2048"), "{name}");
        assert_eq!(other.dss_divergence, None, "{name}");
    }
    Ok(())
}
