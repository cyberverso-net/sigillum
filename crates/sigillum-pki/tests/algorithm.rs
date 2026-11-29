//! The algorithm identifiers of the corpus under `testdata/`, and the
//! encodings of sigillum against those of `der` and `spki` 0.8.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use base64ct::{Base64, Encoding};
use const_oid::ObjectIdentifier;
use der::asn1::{AnyRef, Null};
use der::{Decode, Encode};
use proptest::prelude::*;
use sigillum_pki::{DigestAlgorithm, Limits, SignatureAlgorithm, der_walk};
use spki::AlgorithmIdentifierRef;
use x509_cert::Certificate;

type TestResult = Result<(), Box<dyn std::error::Error>>;

/// The certificates of the corpus, each with the name of its file.
type Certificates = Vec<(String, Vec<u8>)>;

use DigestAlgorithm as D;
use SignatureAlgorithm as S;

fn testdata() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../testdata")
}

/// The DER of each PEM block in `text` (RFC 7468, section 2).
fn pem_blocks(text: &str) -> Result<Vec<Vec<u8>>, base64ct::Error> {
    let mut blocks = Vec::new();
    let mut body: Option<String> = None;
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with("-----BEGIN ") {
            body = Some(String::new());
        } else if line.starts_with("-----END ") {
            if let Some(body) = body.take() {
                blocks.push(Base64::decode_vec(&body)?);
            }
        } else if let Some(body) = body.as_mut() {
            body.push_str(line);
        }
    }
    Ok(blocks)
}

/// The certificates of `testdata/pki`, each with the name of its file.
fn certificates() -> Result<Certificates, Box<dyn std::error::Error>> {
    let mut found = Vec::new();
    let dir: &Path = &testdata().join("pki");
    for entry in std::fs::read_dir(dir)? {
        let path = entry?.path();
        if path.extension().and_then(|e| e.to_str()) != Some("pem") {
            continue;
        }
        let name = path
            .file_stem()
            .and_then(|s| s.to_str())
            .ok_or("a file name is not UTF-8")?
            .to_owned();
        for block in pem_blocks(&std::fs::read_to_string(&path)?)? {
            found.push((name.clone(), block));
        }
    }
    found.sort();
    Ok(found)
}

/// The signature algorithm with which each certificate of the corpus is
/// signed, as `sigillum-testpki` issues it.
fn expected(name: &str) -> Option<SignatureAlgorithm> {
    Some(match name {
        "root-ca"
        | "ca-ecdsa"
        | "ca-ecdsa-p521"
        | "ca-ed25519"
        | "ca-expired"
        | "ca-rsa"
        | "ca-rsa-pss"
        | "ca-without-basic-constraints"
        | "ca-without-ca-flag"
        | "signer-rsa-2048"
        | "signer-rsa-3072"
        | "signer-rsa-revoked" => S::RsaPkcs1v15(D::Sha256),
        "signer-rsa-sha3-256" => S::RsaPkcs1v15(D::Sha3_256),
        "signer-rsa-pss-sha256" | "signer-rsa-pss-revoked" => S::RsaPss(D::Sha256),
        "signer-rsa-pss-sha384" => S::RsaPss(D::Sha384),
        "signer-under-ca-without-basic-constraints"
        | "signer-under-ca-without-ca-flag"
        | "signer-under-expired-ca" => S::Ecdsa(D::Sha256),
        "ocsp-responder"
        | "tsa"
        | "signer-p256"
        | "signer-p256-revoked"
        | "signer-p256-revoked-after-signing"
        | "signer-p384"
        | "signer-expired"
        | "signer-not-yet-valid"
        | "signer-large-policy-arc"
        | "signer-unknown-critical-extension"
        | "signer-without-non-repudiation" => S::Ecdsa(D::Sha384),
        "signer-p521" => S::Ecdsa(D::Sha512),
        "signer-ed25519" | "signer-ed25519-revoked" => S::Ed25519,
        _ => return None,
    })
}

#[test]
fn the_signature_algorithms_of_the_corpus_certificates_decode() -> TestResult {
    let mut seen = BTreeSet::new();
    let mut names = BTreeSet::new();
    for (name, der) in certificates()? {
        let certificate = Certificate::from_der(&der)?;
        let outer = certificate.signature_algorithm().to_der()?;
        let inner = certificate.tbs_certificate().signature().to_der()?;
        assert_eq!(outer, inner, "{name}");
        let algorithm = S::from_der(&outer, &Limits::new())?;
        assert!(algorithm.is_supported(), "{name}");
        // The corpus writes the parameters as sigillum does, so the
        // encoding is the same, octet for octet.
        assert_eq!(algorithm.to_der()?, outer, "{name}");
        if let Some(expected) = expected(&name) {
            assert_eq!(algorithm, expected, "{name}");
            names.insert(name);
        }
        seen.insert(format!("{algorithm:?}"));
    }
    // Every certificate named above is in the corpus, which signs with
    // eight algorithms of the closed list.
    for name in [
        "root-ca",
        "signer-rsa-sha3-256",
        "signer-rsa-pss-sha256",
        "signer-rsa-pss-sha384",
        "signer-under-expired-ca",
        "signer-p384",
        "signer-p521",
        "signer-ed25519",
    ] {
        assert!(names.contains(name), "{name} is missing from the corpus");
    }
    assert_eq!(seen.len(), 8, "{seen:?}");
    Ok(())
}

#[test]
fn the_ed25519_key_identifier_of_the_corpus_is_the_signature_identifier() -> TestResult {
    // RFC 8410, section 3: the same identifier names the key and the
    // signature algorithm.
    for (name, der) in certificates()? {
        if name == "signer-ed25519" {
            let certificate = Certificate::from_der(&der)?;
            let key = certificate
                .tbs_certificate()
                .subject_public_key_info()
                .algorithm
                .to_der()?;
            assert_eq!(S::from_der(&key, &Limits::new())?, S::Ed25519);
            return Ok(());
        }
    }
    Err("signer-ed25519 is missing from the corpus".into())
}

/// The object identifiers of the supported algorithms other than
/// RSASSA-PSS, and whether sigillum writes NULL parameters.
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

fn digest_identifiers() -> Vec<(DigestAlgorithm, &'static str)> {
    vec![
        (D::Sha256, "2.16.840.1.101.3.4.2.1"),
        (D::Sha384, "2.16.840.1.101.3.4.2.2"),
        (D::Sha512, "2.16.840.1.101.3.4.2.3"),
        (D::Sha3_256, "2.16.840.1.101.3.4.2.8"),
        (D::Sha3_384, "2.16.840.1.101.3.4.2.9"),
        (D::Sha3_512, "2.16.840.1.101.3.4.2.10"),
        (D::Sha1, "1.3.14.3.2.26"),
    ]
}

/// The encoding of `spki` 0.8 of an `AlgorithmIdentifier`.
fn spki_encoding(text: &str, null: bool) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let null_der = Null.to_der()?;
    let parameters = if null {
        Some(AnyRef::try_from(null_der.as_slice())?)
    } else {
        None
    };
    let identifier = AlgorithmIdentifierRef {
        oid: ObjectIdentifier::new(text).map_err(|e| e.to_string())?,
        parameters,
    };
    Ok(identifier.to_der()?)
}

#[test]
fn the_encodings_are_those_of_spki() -> TestResult {
    for (algorithm, text, null) in signature_identifiers() {
        let expected = spki_encoding(text, null)?;
        assert_eq!(algorithm.to_der()?, expected, "{algorithm:?}");
        // The other form decodes for RSA PKCS#1 v1.5 with SHA-2, which
        // accepts absent parameters too (RFC 5754, section 3.2), and is
        // refused for the others: RSA PKCS#1 v1.5 with SHA-3 takes NULL
        // only (RFC 9688, section 3.1), ECDSA and Ed25519 absent only.
        let sha3 = matches!(
            algorithm,
            S::RsaPkcs1v15(D::Sha3_256 | D::Sha3_384 | D::Sha3_512)
        );
        assert_eq!(
            S::from_der(&spki_encoding(text, !null)?, &Limits::new()).is_ok(),
            null && !sha3,
            "{algorithm:?}"
        );
    }
    for (algorithm, text) in digest_identifiers() {
        assert_eq!(
            algorithm.to_der()?,
            spki_encoding(text, false)?,
            "{algorithm:?}"
        );
        let sha3 = matches!(algorithm, D::Sha3_256 | D::Sha3_384 | D::Sha3_512);
        assert_eq!(
            D::from_der(&spki_encoding(text, true)?, &Limits::new()).is_ok(),
            !sha3,
            "{algorithm:?}"
        );
    }
    Ok(())
}

proptest! {
    /// Any `AlgorithmIdentifier` that `spki` encodes, with a supported
    /// object identifier and parameters of any type, decodes to the
    /// algorithm or is refused as malformed, unless the length walk
    /// refuses the parameters with another kind, which the decoder then
    /// gives: a tag number of more than four subsequent octets is not
    /// supported (ADR-0024, rule 2).
    #[test]
    fn identifiers_encoded_by_spki_decode_or_are_malformed(
        index in 0usize..13,
        tag in prop::sample::select(vec![0x01u8, 0x02, 0x04, 0x05, 0x0c, 0x30]),
        contents in proptest::collection::vec(any::<u8>(), 0..16),
    ) {
        let (algorithm, text, _) = signature_identifiers()[index];
        // A value of one octet of tag, the short length and the contents,
        // if `der` decodes it.
        let mut value = vec![tag, contents.len() as u8];
        value.extend_from_slice(&contents);
        let Ok(parameters) = AnyRef::from_der(&value) else {
            return Ok(());
        };
        let oid = ObjectIdentifier::new(text).map_err(|e| TestCaseError::fail(e.to_string()))?;
        let der = AlgorithmIdentifierRef { oid, parameters: Some(parameters) }
            .to_der()
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
        match S::from_der(&der, &Limits::new()) {
            Ok(decoded) => prop_assert_eq!(decoded, algorithm),
            Err(error) => {
                let walked = der_walk::check(&der, &Limits::new()).err().map(|e| e.kind());
                let wanted = walked.unwrap_or(sigillum_pki::ErrorKind::Malformed);
                prop_assert_eq!(error.kind(), wanted);
            }
        }
    }
}

/// Parameters that hold a tag number of more than four subsequent octets
/// are refused as the length walk refuses them, not supported: a case
/// that the property test above found.
#[test]
fn parameters_with_a_long_tag_number_are_not_supported() -> Result<(), Box<dyn std::error::Error>> {
    let (_, text, _) = signature_identifiers()[0];
    let oid = ObjectIdentifier::new(text)?;
    let value = [0x30, 0x06, 0x1f, 0x81, 0x80, 0x80, 0x80, 0x00];
    let parameters = AnyRef::from_der(&value)?;
    let der = AlgorithmIdentifierRef {
        oid,
        parameters: Some(parameters),
    }
    .to_der()?;
    let error = S::from_der(&der, &Limits::new()).err();
    assert_eq!(
        error.map(|e| e.kind()),
        Some(sigillum_pki::ErrorKind::NotSupported)
    );
    Ok(())
}
