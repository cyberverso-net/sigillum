//! Certificates of the corpus, read from `testdata/pki`.

use std::path::PathBuf;

use base64ct::{Base64, Encoding};
use sigillum_pki::{Certificate, Limits};

pub type TestResult = Result<(), Box<dyn std::error::Error>>;

fn testdata() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../testdata")
}

/// The DER of the first certificate of `testdata/pki/<name>.pem`.
pub fn certificate_der(name: &str) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let text = std::fs::read_to_string(testdata().join("pki").join(format!("{name}.pem")))?;
    let begin = "-----BEGIN CERTIFICATE-----";
    let end = "-----END CERTIFICATE-----";
    let start = text.find(begin).ok_or("no certificate")? + begin.len();
    let stop = start + text[start..].find(end).ok_or("no end")?;
    let body: String = text[start..stop]
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    Ok(Base64::decode_vec(&body)?)
}

/// The first certificate of `testdata/pki/<name>.pem`, decoded.
pub fn certificate(name: &str) -> Result<Certificate, Box<dyn std::error::Error>> {
    Ok(Certificate::from_der(
        &certificate_der(name)?,
        &Limits::default(),
    )?)
}
