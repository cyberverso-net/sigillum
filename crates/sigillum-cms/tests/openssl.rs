//! The `SignedData` of #146 as `openssl cms -cmsout -print` reads it: an
//! enveloping signature with every attribute of the story, and a detached
//! one.
//!
//! The check runs when the environment variable `SIGILLUM_CMS_OPENSSL`
//! names the program, as the workflow `fixtures-openssl.yml` sets it, and
//! otherwise only says that it did not run. With
//! `SIGILLUM_CMS_OPENSSL_REQUIRED` set to `1`, a missing program is a
//! failure. The signature value is a stand-in: printing does not verify
//! it.

mod corpus;

use std::path::PathBuf;
use std::process::Command;

use corpus::{TestResult, certificate};
use sigillum_cms::{
    CertificateReference, ContentHints, EncapsulatedContent, OptionalAttributes, SignedAttributes,
    SignerInfo, SignerLocation, signed_data,
};
use sigillum_pki::{DigestAlgorithm, ObjectIdentifier, SignatureAlgorithm, UnixTime};

/// The variable that names the OpenSSL program.
const VARIABLE: &str = "SIGILLUM_CMS_OPENSSL";

/// The variable that, set to `1`, makes a missing program a failure.
const REQUIRED: &str = "SIGILLUM_CMS_OPENSSL_REQUIRED";

const CONTENT: &[u8] = b"The content of the document.";

/// The OpenSSL program to test with, or `None` after saying that the test
/// does not run.
fn openssl(test: &str) -> Result<Option<String>, String> {
    let required = match std::env::var(REQUIRED).ok().as_deref() {
        None | Some("0") => false,
        Some("1") => true,
        Some(other) => return Err(format!("{REQUIRED} is {other:?}, not 0 or 1")),
    };
    match std::env::var(VARIABLE).ok().filter(|p| !p.is_empty()) {
        Some(program) => Ok(Some(program)),
        None if required => Err(format!("{REQUIRED} is 1, but {VARIABLE} names no program")),
        None => {
            eprintln!("{test}: {VARIABLE} is not set, so this test does not run OpenSSL");
            Ok(None)
        }
    }
}

fn known(text: &str) -> Result<ObjectIdentifier, Box<dyn std::error::Error>> {
    Ok(ObjectIdentifier::known(text).ok_or("not a known identifier")?)
}

fn build(content: EncapsulatedContent<'_>) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let signer = certificate("signer-p256")?;
    let optional = OptionalAttributes::new()
        // id-cti-ets-proofOfOrigin (ETSI TS 119 172-1 V1.1.1, annex B).
        .with_commitment_type(known("1.2.840.113549.1.9.16.6.1")?)
        .with_content_hints(
            ContentHints::new(known("1.2.840.113549.1.7.1")?).with_description("text/plain"),
        )
        .with_signer_location(
            SignerLocation::new()
                .with_country("IT")
                .with_locality("Roma")
                .with_postal_address(["Via del Corso 1"]),
        );
    let attributes = SignedAttributes::build(
        &DigestAlgorithm::Sha256.digest(CONTENT)?,
        DigestAlgorithm::Sha256,
        Some(UnixTime::from_seconds(1_798_021_230)?),
        &signer,
        CertificateReference::new(DigestAlgorithm::Sha256),
        &optional,
    )?;
    let info = SignerInfo::new(
        &signer,
        SignatureAlgorithm::Ecdsa(DigestAlgorithm::Sha256),
        &attributes,
        &[0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01],
    )?;
    Ok(signed_data(
        content,
        std::slice::from_ref(&info),
        std::slice::from_ref(&signer),
    )?)
}

fn print(program: &str, name: &str, der: &[u8]) -> Result<String, Box<dyn std::error::Error>> {
    let path = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("{name}.p7m"));
    std::fs::write(&path, der)?;
    let output = Command::new(program)
        .args(["cms", "-cmsout", "-print", "-inform", "DER", "-in"])
        .arg(&path)
        .env("OPENSSL_CONF", "/dev/null")
        .output()?;
    if !output.status.success() {
        return Err(format!(
            "openssl cms -cmsout -print {name}: {}",
            String::from_utf8_lossy(&output.stderr)
        )
        .into());
    }
    Ok(String::from_utf8(output.stdout)?)
}

/// The lines of `text`, trimmed, for comparison independent of indentation.
fn lines(text: &str) -> Vec<&str> {
    text.lines().map(str::trim).collect()
}

#[test]
fn openssl_reads_the_signed_data_and_its_attributes() -> TestResult {
    let Some(program) = openssl("openssl_reads_the_signed_data_and_its_attributes")? else {
        return Ok(());
    };
    let enveloping = print(
        &program,
        "enveloping",
        &build(EncapsulatedContent::Enveloping(CONTENT))?,
    )?;
    let read = lines(&enveloping);
    for expected in [
        "contentType: pkcs7-signedData (1.2.840.113549.1.7.2)",
        "version: 1",
        "eContentType: pkcs7-data (1.2.840.113549.1.7.1)",
        "object: contentType (1.2.840.113549.1.9.3)",
        "object: messageDigest (1.2.840.113549.1.9.4)",
        "object: signingTime (1.2.840.113549.1.9.5)",
        "UTCTIME:Dec 23 10:20:30 2026 GMT",
        "unsignedAttrs:",
    ] {
        assert!(
            read.iter().any(|line| line.starts_with(expected)),
            "{expected} not in\n{enveloping}"
        );
    }
    for identifier in [
        "1.2.840.113549.1.9.16.2.47",
        "1.2.840.113549.1.9.16.2.16",
        "1.2.840.113549.1.9.16.2.4",
        "1.2.840.113549.1.9.16.2.17",
    ] {
        assert!(
            enveloping.contains(&format!("({identifier})")),
            "{identifier} not in\n{enveloping}"
        );
    }
    assert!(!enveloping.contains("eContent: <ABSENT>"));

    let detached = print(&program, "detached", &build(EncapsulatedContent::Detached)?)?;
    assert!(
        lines(&detached).contains(&"eContent: <ABSENT>"),
        "no absent eContent in\n{detached}"
    );
    Ok(())
}
