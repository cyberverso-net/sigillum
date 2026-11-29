//! Verification of signature values against published vectors and the
//! corpus: the subset of Project Wycheproof under
//! `testdata/external/wycheproof/`, and the signatures of the certificates
//! of `testdata/pki`, including the small-order Ed25519 fixture.

use std::collections::BTreeMap;
use std::path::PathBuf;

use base64ct::{Base64, Encoding};
use der::{Decode, Encode};
use sigillum_pki::{
    DigestAlgorithm, EllipticCurve, ErrorKind, Limits, PublicKey, PublicKeyType, SignatureAlgorithm,
};
use x509_cert::Certificate;

type TestResult = Result<(), Box<dyn std::error::Error>>;

use DigestAlgorithm as D;
use SignatureAlgorithm as S;

fn testdata() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../testdata")
}

/// A JSON value (RFC 8259), as much as the vector files use.
#[derive(Debug, Clone, PartialEq)]
enum Json {
    Null,
    Bool(bool),
    Number(f64),
    Text(String),
    Array(Vec<Json>),
    Object(BTreeMap<String, Json>),
}

impl Json {
    fn get(&self, name: &str) -> Option<&Json> {
        match self {
            Self::Object(members) => members.get(name),
            _ => None,
        }
    }

    fn text(&self, name: &str) -> Result<&str, String> {
        match self.get(name) {
            Some(Self::Text(text)) => Ok(text),
            _ => Err(format!("no text member {name}")),
        }
    }

    fn array(&self, name: &str) -> Result<&[Json], String> {
        match self.get(name) {
            Some(Self::Array(items)) => Ok(items),
            _ => Err(format!("no array member {name}")),
        }
    }

    fn number(&self, name: &str) -> Result<f64, String> {
        match self.get(name) {
            Some(Self::Number(number)) => Ok(*number),
            _ => Err(format!("no number member {name}")),
        }
    }
}

/// A reader of the JSON of the vector files: objects, arrays, strings with
/// the escapes of RFC 8259, section 7, numbers, booleans and null.
struct Parser<'a> {
    text: &'a [u8],
    at: usize,
}

impl Parser<'_> {
    fn parse(text: &str) -> Result<Json, String> {
        let mut parser = Parser {
            text: text.as_bytes(),
            at: 0,
        };
        let value = parser.value()?;
        parser.space();
        if parser.at == parser.text.len() {
            Ok(value)
        } else {
            Err("data after the value".into())
        }
    }

    fn space(&mut self) {
        while self
            .text
            .get(self.at)
            .is_some_and(|c| matches!(c, b' ' | b'\t' | b'\n' | b'\r'))
        {
            self.at += 1;
        }
    }

    fn next(&mut self) -> Result<u8, String> {
        let c = *self.text.get(self.at).ok_or("unexpected end")?;
        self.at += 1;
        Ok(c)
    }

    fn expect(&mut self, word: &str) -> Result<(), String> {
        if self.text[self.at..].starts_with(word.as_bytes()) {
            self.at += word.len();
            Ok(())
        } else {
            Err(format!("expected {word} at {}", self.at))
        }
    }

    fn value(&mut self) -> Result<Json, String> {
        self.space();
        match self.text.get(self.at).copied().ok_or("unexpected end")? {
            b'{' => {
                self.at += 1;
                let mut members = BTreeMap::new();
                self.space();
                if self.text.get(self.at) == Some(&b'}') {
                    self.at += 1;
                    return Ok(Json::Object(members));
                }
                loop {
                    self.space();
                    if self.next()? != b'"' {
                        return Err("expected a member name".into());
                    }
                    let name = self.string()?;
                    self.space();
                    if self.next()? != b':' {
                        return Err("expected a colon".into());
                    }
                    let value = self.value()?;
                    members.insert(name, value);
                    self.space();
                    match self.next()? {
                        b',' => {}
                        b'}' => return Ok(Json::Object(members)),
                        _ => return Err("expected , or }".into()),
                    }
                }
            }
            b'[' => {
                self.at += 1;
                let mut items = Vec::new();
                self.space();
                if self.text.get(self.at) == Some(&b']') {
                    self.at += 1;
                    return Ok(Json::Array(items));
                }
                loop {
                    items.push(self.value()?);
                    self.space();
                    match self.next()? {
                        b',' => {}
                        b']' => return Ok(Json::Array(items)),
                        _ => return Err("expected , or ]".into()),
                    }
                }
            }
            b'"' => {
                self.at += 1;
                Ok(Json::Text(self.string()?))
            }
            b't' => self.expect("true").map(|()| Json::Bool(true)),
            b'f' => self.expect("false").map(|()| Json::Bool(false)),
            b'n' => self.expect("null").map(|()| Json::Null),
            _ => {
                let start = self.at;
                while self
                    .text
                    .get(self.at)
                    .is_some_and(|c| matches!(c, b'-' | b'+' | b'.' | b'e' | b'E' | b'0'..=b'9'))
                {
                    self.at += 1;
                }
                let number =
                    std::str::from_utf8(&self.text[start..self.at]).map_err(|e| e.to_string())?;
                number
                    .parse()
                    .map(Json::Number)
                    .map_err(|_| format!("not a number at {start}"))
            }
        }
    }

    /// A string after its opening quote.
    fn string(&mut self) -> Result<String, String> {
        let mut out = Vec::new();
        loop {
            match self.next()? {
                b'"' => return String::from_utf8(out).map_err(|e| e.to_string()),
                b'\\' => match self.next()? {
                    b'"' => out.push(b'"'),
                    b'\\' => out.push(b'\\'),
                    b'/' => out.push(b'/'),
                    b'b' => out.push(8),
                    b'f' => out.push(12),
                    b'n' => out.push(b'\n'),
                    b'r' => out.push(b'\r'),
                    b't' => out.push(b'\t'),
                    b'u' => {
                        let digits = self
                            .text
                            .get(self.at..self.at + 4)
                            .ok_or("unexpected end")?;
                        self.at += 4;
                        let code = u32::from_str_radix(
                            std::str::from_utf8(digits).map_err(|e| e.to_string())?,
                            16,
                        )
                        .map_err(|e| e.to_string())?;
                        // The files escape characters of the BMP only.
                        let c = char::from_u32(code).ok_or("a surrogate escape")?;
                        out.extend(c.to_string().as_bytes());
                    }
                    _ => return Err("an unknown escape".into()),
                },
                c => out.push(c),
            }
        }
    }
}

fn hex(text: &str) -> Result<Vec<u8>, String> {
    if !text.len().is_multiple_of(2) {
        return Err("odd number of hexadecimal digits".into());
    }
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).map_err(|e| e.to_string()))
        .collect()
}

/// The counts of the results of one file.
#[derive(Debug, Default, PartialEq, Eq)]
struct Counts {
    valid: usize,
    invalid: usize,
    acceptable: usize,
}

/// Runs every vector of a Wycheproof file with `algorithm`. A valid vector
/// must verify, an invalid one must be refused as a signature mismatch or
/// a malformed value, and `acceptable` decides on the acceptable ones from
/// their flags and the result.
fn run(
    file: &str,
    algorithm: SignatureAlgorithm,
    key_type: PublicKeyType,
    acceptable: impl Fn(&[String], Option<ErrorKind>) -> bool,
) -> Result<Counts, Box<dyn std::error::Error>> {
    let text = std::fs::read_to_string(testdata().join("external/wycheproof").join(file))?;
    let json = Parser::parse(&text)?;
    let mut counts = Counts::default();
    let limits = Limits::new();
    for group in json.array("testGroups")? {
        let key = hex(group.text("publicKeyDer")?)?;
        let decoded = PublicKey::from_der(&key, &limits).map_err(|e| format!("{file}: {e}"))?;
        assert_eq!(decoded.key_type().clone(), key_type, "{file}");
        for test in group.array("tests")? {
            let id = test.number("tcId")?;
            let message = hex(test.text("msg")?)?;
            let signature = hex(test.text("sig")?)?;
            let flags: Vec<String> = test
                .array("flags")?
                .iter()
                .filter_map(|flag| match flag {
                    Json::Text(text) => Some(text.clone()),
                    _ => None,
                })
                .collect();
            let result = algorithm
                .verify(&key, &message, &signature, &limits)
                .err()
                .map(|error| error.kind());
            match test.text("result")? {
                "valid" => {
                    assert_eq!(result, None, "{file} {id} {flags:?}");
                    counts.valid += 1;
                }
                "invalid" => {
                    assert!(
                        matches!(
                            result,
                            Some(ErrorKind::SignatureMismatch | ErrorKind::Malformed)
                        ),
                        "{file} {id} {flags:?}: {result:?}"
                    );
                    counts.invalid += 1;
                }
                "acceptable" => {
                    assert!(
                        acceptable(&flags, result),
                        "{file} {id} {flags:?}: {result:?}"
                    );
                    counts.acceptable += 1;
                }
                other => return Err(format!("{file} {id}: result {other}").into()),
            }
        }
    }
    let total = counts.valid + counts.invalid + counts.acceptable;
    assert_eq!(total as f64, json.number("numberOfTests")?, "{file}");
    Ok(counts)
}

/// No acceptable vector is expected.
fn none(_: &[String], _: Option<ErrorKind>) -> bool {
    false
}

#[test]
fn rsa_pkcs1_v1_5_gives_the_wycheproof_results() -> TestResult {
    // The acceptable vector is a DigestInfo without the NULL of the
    // parameters, which RFC 8017, section 9.2, note 1, lists with NULL:
    // the encoding is computed and compared, so it is refused.
    let missing_null = |flags: &[String], result: Option<ErrorKind>| {
        flags.iter().any(|flag| flag == "MissingNull")
            && result == Some(ErrorKind::SignatureMismatch)
    };
    let counts = run(
        "rsa_signature_2048_sha256_test.json",
        S::RsaPkcs1v15(D::Sha256),
        PublicKeyType::Rsa { modulus_bits: 2048 },
        missing_null,
    )?;
    assert_eq!(
        counts,
        Counts {
            valid: 9,
            invalid: 249,
            acceptable: 1
        }
    );
    let counts = run(
        "rsa_signature_3072_sha3_256_test.json",
        S::RsaPkcs1v15(D::Sha3_256),
        PublicKeyType::Rsa { modulus_bits: 3072 },
        missing_null,
    )?;
    assert_eq!(
        counts,
        Counts {
            valid: 7,
            invalid: 250,
            acceptable: 1
        }
    );
    Ok(())
}

#[test]
fn rsassa_pss_gives_the_wycheproof_results() -> TestResult {
    let counts = run(
        "rsa_pss_2048_sha256_mgf1_32_test.json",
        S::RsaPss(D::Sha256),
        PublicKeyType::Rsa { modulus_bits: 2048 },
        none,
    )?;
    assert_eq!(
        counts,
        Counts {
            valid: 63,
            invalid: 45,
            acceptable: 0
        }
    );
    Ok(())
}

#[test]
fn ecdsa_gives_the_wycheproof_results_on_the_three_curves() -> TestResult {
    let cases = [
        (
            "ecdsa_secp256r1_sha256_test.json",
            D::Sha256,
            EllipticCurve::P256,
            174,
            310,
        ),
        (
            "ecdsa_secp384r1_sha384_test.json",
            D::Sha384,
            EllipticCurve::P384,
            194,
            310,
        ),
        (
            "ecdsa_secp521r1_sha512_test.json",
            D::Sha512,
            EllipticCurve::P521,
            232,
            310,
        ),
    ];
    for (file, digest, curve, valid, invalid) in cases {
        let counts = run(file, S::Ecdsa(digest), PublicKeyType::Ec(curve), none)?;
        assert_eq!(
            counts,
            Counts {
                valid,
                invalid,
                acceptable: 0
            },
            "{file}"
        );
    }
    Ok(())
}

#[test]
fn ed25519_gives_the_wycheproof_results() -> TestResult {
    // Keys of small order are not supported (ADR-0019). Keys of mixed
    // order, a point of large order plus one of small order, are not of
    // small order: their signatures verify or not under the cofactorless
    // equation, which RFC 8032, section 5.1.7, allows.
    let acceptable = |flags: &[String], result: Option<ErrorKind>| {
        if flags.iter().any(|flag| flag == "SmallOrderPublicKey") {
            result == Some(ErrorKind::NotSupported)
        } else {
            flags.iter().any(|flag| flag == "MixedOrderPublicKey")
                && matches!(result, None | Some(ErrorKind::SignatureMismatch))
        }
    };
    let counts = run(
        "ed25519_test.json",
        S::Ed25519,
        PublicKeyType::Ed25519,
        acceptable,
    )?;
    assert_eq!(
        counts,
        Counts {
            valid: 117,
            invalid: 64,
            acceptable: 29
        }
    );
    Ok(())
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

/// The certificates of `testdata/pki`, by the name of their file.
fn certificates() -> Result<BTreeMap<String, Certificate>, Box<dyn std::error::Error>> {
    let mut found = BTreeMap::new();
    for entry in std::fs::read_dir(testdata().join("pki"))? {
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
            found.insert(name.clone(), Certificate::from_der(&block)?);
        }
    }
    Ok(found)
}

/// The issuer of each certificate among `certificates`, by its subject.
fn issuer<'a>(
    certificate: &Certificate,
    certificates: &'a BTreeMap<String, Certificate>,
) -> Option<&'a Certificate> {
    certificates.values().find(|candidate| {
        candidate.tbs_certificate().subject() == certificate.tbs_certificate().issuer()
    })
}

#[test]
fn every_certificate_of_the_corpus_verifies_with_the_key_of_its_issuer() -> TestResult {
    let certificates = certificates()?;
    assert!(certificates.len() >= 34);
    let limits = Limits::new();
    let mut algorithms = std::collections::BTreeSet::new();
    for (name, certificate) in &certificates {
        let issuer = issuer(certificate, &certificates).ok_or(format!("no issuer of {name}"))?;
        let key = issuer
            .tbs_certificate()
            .subject_public_key_info()
            .to_der()?;
        let algorithm =
            SignatureAlgorithm::from_der(&certificate.signature_algorithm().to_der()?, &limits)?;
        algorithms.insert(format!("{algorithm:?}"));
        let tbs = certificate.tbs_certificate().to_der()?;
        let value = certificate
            .signature()
            .as_bytes()
            .ok_or("unused bits in a signature")?;
        assert_eq!(
            algorithm.verify(&key, &tbs, value, &limits),
            Ok(()),
            "{name}"
        );
        let mut altered = tbs.clone();
        let last = altered.len() - 1;
        altered[last] ^= 1;
        assert_eq!(
            algorithm
                .verify(&key, &altered, value, &limits)
                .map_err(|e| e.kind()),
            Err(ErrorKind::SignatureMismatch),
            "{name}"
        );
    }
    // RSA PKCS#1 v1.5 with SHA-256 and SHA3-256, RSASSA-PSS with SHA-256
    // and SHA-384, ECDSA with SHA-256, SHA-384 and SHA-512, and Ed25519.
    assert_eq!(algorithms.len(), 8, "{algorithms:?}");
    Ok(())
}

#[test]
fn every_key_of_the_corpus_has_its_type() -> TestResult {
    let limits = Limits::new();
    for (name, certificate) in certificates()? {
        let key = certificate
            .tbs_certificate()
            .subject_public_key_info()
            .to_der()?;
        let key_type = PublicKey::from_der(&key, &limits)?.key_type();
        let expected = match name.as_str() {
            "root-ca"
            | "ca-rsa"
            | "ca-rsa-pss"
            | "signer-rsa-3072"
            | "signer-rsa-revoked"
            | "signer-rsa-pss-sha256"
            | "signer-rsa-pss-sha384"
            | "signer-rsa-pss-revoked"
            | "signer-rsa-sha3-256" => PublicKeyType::Rsa { modulus_bits: 3072 },
            "signer-rsa-2048" => PublicKeyType::Rsa { modulus_bits: 2048 },
            "ca-ecdsa-p521" | "signer-p521" => PublicKeyType::Ec(EllipticCurve::P521),
            "ca-ed25519"
            | "signer-ed25519"
            | "signer-ed25519-revoked"
            | "signer-ed25519-small-order" => PublicKeyType::Ed25519,
            "signer-p256"
            | "signer-p256-revoked"
            | "signer-p256-revoked-after-signing"
            | "signer-large-policy-arc" => PublicKeyType::Ec(EllipticCurve::P256),
            _ => key_type,
        };
        assert_eq!(key_type, expected, "{name}");
    }
    Ok(())
}

#[test]
fn the_small_order_fixture_is_not_supported() -> TestResult {
    let certificates = certificates()?;
    let certificate = certificates
        .get("signer-ed25519-small-order")
        .ok_or("no small-order fixture")?;
    let key = certificate
        .tbs_certificate()
        .subject_public_key_info()
        .to_der()?;
    let limits = Limits::new();
    assert_eq!(
        PublicKey::from_der(&key, &limits)?.key_type(),
        PublicKeyType::Ed25519
    );
    // R the identity and S zero, and any other value: not supported.
    let mut identity = vec![1];
    identity.resize(64, 0);
    for value in [identity, vec![0; 64]] {
        for data in [&b""[..], b"any data"] {
            assert_eq!(
                S::Ed25519
                    .verify(&key, data, &value, &limits)
                    .map_err(|e| e.kind()),
                Err(ErrorKind::NotSupported)
            );
        }
    }
    Ok(())
}
