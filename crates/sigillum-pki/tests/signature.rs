//! Verification of signature values against published vectors and the
//! corpus: the subset of Project Wycheproof under
//! `testdata/external/wycheproof/`, and the signatures of the certificates
//! of `testdata/pki`, including the small-order Ed25519 fixture.

use std::collections::BTreeMap;
use std::path::PathBuf;

use base64ct::{Base64, Encoding};
use der::{Decode, Encode};
use sigillum_pki::{
    DigestAlgorithm, EllipticCurve, ErrorKind, ExcludedDigest, Limits, PublicKey, PublicKeyType,
    SignatureAlgorithm,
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
    for (file, digest, valid) in [
        ("rsa_signature_2048_sha384_test.json", D::Sha384, 7),
        ("rsa_signature_2048_sha512_test.json", D::Sha512, 8),
        ("rsa_signature_2048_sha3_384_test.json", D::Sha3_384, 7),
        ("rsa_signature_2048_sha3_512_test.json", D::Sha3_512, 7),
    ] {
        let counts = run(
            file,
            S::RsaPkcs1v15(digest),
            PublicKeyType::Rsa { modulus_bits: 2048 },
            missing_null,
        )?;
        assert_eq!(
            counts,
            Counts {
                valid,
                invalid: 250,
                acceptable: 1
            },
            "{file}"
        );
    }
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
    let counts = run(
        "rsa_pss_2048_sha384_mgf1_48_test.json",
        S::RsaPss(D::Sha384),
        PublicKeyType::Rsa { modulus_bits: 2048 },
        none,
    )?;
    assert_eq!(
        counts,
        Counts {
            valid: 95,
            invalid: 46,
            acceptable: 0
        }
    );
    let counts = run(
        "rsa_pss_4096_sha512_mgf1_64_test.json",
        S::RsaPss(D::Sha512),
        PublicKeyType::Rsa { modulus_bits: 4096 },
        none,
    )?;
    assert_eq!(
        counts,
        Counts {
            valid: 132,
            invalid: 47,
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
        (
            "ecdsa_secp521r1_sha3_512_test.json",
            D::Sha3_512,
            EllipticCurve::P521,
            232,
            302,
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
fn ecdsa_with_shake256_is_refused_for_every_wycheproof_vector_on_p521() -> TestResult {
    // SHAKE256 is not admitted for ECDSA, so every vector, valid or not,
    // is refused as not supported, whatever its key and signature.
    let file = "ecdsa_secp521r1_shake256_test.json";
    let algorithm = S::Ecdsa(D::Excluded(ExcludedDigest::Shake256));
    let text = std::fs::read_to_string(testdata().join("external/wycheproof").join(file))?;
    let json = Parser::parse(&text)?;
    let limits = Limits::new();
    let (mut valid, mut invalid) = (0_u32, 0_u32);
    for group in json.array("testGroups")? {
        let key = hex(group.text("publicKeyDer")?)?;
        let decoded = PublicKey::from_der(&key, &limits).map_err(|e| format!("{file}: {e}"))?;
        assert_eq!(
            decoded.key_type().clone(),
            PublicKeyType::Ec(EllipticCurve::P521),
            "{file}"
        );
        for test in group.array("tests")? {
            let id = test.number("tcId")?;
            let message = hex(test.text("msg")?)?;
            let signature = hex(test.text("sig")?)?;
            let result = algorithm
                .verify(&key, &message, &signature, &limits)
                .err()
                .map(|error| error.kind());
            assert_eq!(result, Some(ErrorKind::NotSupported), "{file} {id}");
            match test.text("result")? {
                "valid" => valid += 1,
                "invalid" => invalid += 1,
                other => return Err(format!("{file} {id}: result {other}").into()),
            }
        }
    }
    // Valid signatures are refused too: the refusal comes before the key
    // and the value are read.
    assert_eq!((valid, invalid), (234, 302), "{file}");
    assert_eq!(
        f64::from(valid + invalid),
        json.number("numberOfTests")?,
        "{file}"
    );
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

/// The issuer of each certificate among `certificates`, by its subject,
/// except for the fixture of case (a) of DIV-19, whose issuer name differs
/// from the subject of its CA in the case of a non-ASCII letter
/// (ADR-0032), and the fixture of DIV-20, whose issuer name differs from
/// it in string type, whose issuers are named here.
fn issuer<'a>(
    name: &str,
    certificate: &Certificate,
    certificates: &'a BTreeMap<String, Certificate>,
) -> Option<&'a Certificate> {
    if name == "signer-under-ca-non-ascii-case" {
        return certificates.get("ca-non-ascii-case");
    }
    if name == "signer-under-ca-string-type" {
        return certificates.get("ca-string-type");
    }
    certificates.values().find(|candidate| {
        candidate.tbs_certificate().subject() == certificate.tbs_certificate().issuer()
    })
}

#[test]
fn every_certificate_of_the_corpus_verifies_with_the_key_of_its_issuer() -> TestResult {
    let certificates = certificates()?;
    assert!(certificates.len() >= 38);
    let limits = Limits::new();
    let mut algorithms = std::collections::BTreeSet::new();
    for (name, certificate) in &certificates {
        let issuer =
            issuer(name, certificate, &certificates).ok_or(format!("no issuer of {name}"))?;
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
    let mut count = 0;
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
            "ca-ecdsa" | "signer-p384" => PublicKeyType::Ec(EllipticCurve::P384),
            "ca-ecdsa-p521" | "signer-p521" => PublicKeyType::Ec(EllipticCurve::P521),
            "ca-ed25519"
            | "signer-ed25519"
            | "signer-ed25519-revoked"
            | "signer-ed25519-small-order" => PublicKeyType::Ed25519,
            "ca-after-unicode-3-2"
            | "ca-expired"
            | "ca-name-constraints"
            | "ca-non-ascii-case"
            | "ca-string-type"
            | "ca-without-basic-constraints"
            | "ca-without-ca-flag"
            | "ocsp-responder"
            | "signer-expired"
            | "signer-large-policy-arc"
            | "signer-largest-purpose-arc"
            | "signer-not-yet-valid"
            | "signer-outside-name-constraints"
            | "signer-p256"
            | "signer-p256-revoked"
            | "signer-p256-revoked-after-signing"
            | "signer-too-large-purpose-arc"
            | "signer-under-ca-after-unicode-3-2"
            | "signer-under-ca-non-ascii-case"
            | "signer-under-ca-string-type"
            | "signer-under-ca-without-basic-constraints"
            | "signer-under-ca-without-ca-flag"
            | "signer-under-expired-ca"
            | "signer-unknown-critical-extension"
            | "signer-within-name-constraints"
            | "signer-without-non-repudiation"
            | "tsa" => PublicKeyType::Ec(EllipticCurve::P256),
            other => return Err(format!("a certificate not listed here: {other}").into()),
        };
        assert_eq!(key_type, expected, "{name}");
        count += 1;
    }
    assert_eq!(count, 45);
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

/// `a + b` for big-endian integers of the same length, with the carry
/// out of the top octet.
fn add(a: &[u8], b: &[u8]) -> (Vec<u8>, bool) {
    let mut sum = vec![0; a.len()];
    let mut carry = 0u16;
    for i in (0..a.len()).rev() {
        let s = u16::from(a[i]) + u16::from(b[i]) + carry;
        sum[i] = s as u8;
        carry = s >> 8;
    }
    (sum, carry != 0)
}

/// `a - 1` for a big-endian integer above zero.
fn minus_one(a: &[u8]) -> Vec<u8> {
    let mut out = a.to_vec();
    for octet in out.iter_mut().rev() {
        if *octet == 0 {
            *octet = 0xff;
        } else {
            *octet -= 1;
            break;
        }
    }
    out
}

/// RFC 8017, sections 8.1.2 and 8.2.2, step 2b: a signature
/// representative of n or more is out of range (section 5.2.2, step 1),
/// so the signature is invalid, even when s + n reduces to a valid s.
#[test]
fn rsa_values_of_n_or_more_do_not_verify() -> TestResult {
    let cases = [
        (
            "rsa_pss_2048_sha256_mgf1_32_test.json",
            S::RsaPss(D::Sha256),
        ),
        (
            "rsa_signature_2048_sha256_test.json",
            S::RsaPkcs1v15(D::Sha256),
        ),
    ];
    let limits = Limits::new();
    for (file, algorithm) in cases {
        let text = std::fs::read_to_string(testdata().join("external/wycheproof").join(file))?;
        let json = Parser::parse(&text)?;
        let mut shifted = 0;
        for group in json.array("testGroups")? {
            let key = hex(group.text("publicKeyDer")?)?;
            let modulus = hex(group
                .get("publicKey")
                .ok_or("no publicKey")?
                .text("modulus")?)?;
            // The modulus as k octets, without the zero of its sign.
            let n = modulus[modulus.len() - 256..].to_vec();
            assert_eq!(
                algorithm
                    .verify(&key, b"", &n, &limits)
                    .map_err(|e| e.kind()),
                Err(ErrorKind::SignatureMismatch),
                "{file}: s = n"
            );
            assert_eq!(
                algorithm
                    .verify(&key, b"", &minus_one(&n), &limits)
                    .map_err(|e| e.kind()),
                Err(ErrorKind::SignatureMismatch),
                "{file}: s = n - 1"
            );
            for test in group.array("tests")? {
                if test.text("result")? != "valid" {
                    continue;
                }
                let message = hex(test.text("msg")?)?;
                let signature = hex(test.text("sig")?)?;
                assert_eq!(
                    algorithm.verify(&key, &message, &signature, &limits),
                    Ok(())
                );
                // s + n, where it still fits in k octets.
                let (sum, carry) = add(&signature, &n);
                if carry {
                    continue;
                }
                shifted += 1;
                assert_eq!(
                    algorithm
                        .verify(&key, &message, &sum, &limits)
                        .map_err(|e| e.kind()),
                    Err(ErrorKind::SignatureMismatch),
                    "{file}: s + n of {}",
                    test.number("tcId")?
                );
            }
        }
        assert!(shifted > 0, "{file}: no value s + n fits in k octets");
    }
    Ok(())
}

/// RSASSA-PSS with SHA3-256, SHA3-384 and SHA3-512, MGF1 over the same
/// digest and a salt as long as its output, over the octets `sigillum`,
/// made with OpenSSL 4.1.0 and the test key of `pki/signer-rsa-3072`
/// (`openssl dgst -sha3-256 -sigopt rsa_padding_mode:pss -sigopt
/// rsa_pss_saltlen:digest -sigopt rsa_mgf1_md:sha3-256`, and the same for
/// the others). Project Wycheproof has no RSASSA-PSS vectors with SHA-3.
const PSS_SHA3: [(DigestAlgorithm, &str); 3] = [
    (
        D::Sha3_256,
        "701c41dbb78c4c80afa9c2509fcb6a9cccdf517d8553e80d8b37e182674755a4a5a5601005023aaeefa60b83963c23686813cdb220d82783a41572d5f9f5b6cf09ce4c5eac9b626557fbced3385e4251d6e0292e56ac13a92d0c7b2ca4157e590165e207d50c38f3d792b75df52631595465986d47b816b36960ee5d2f2a9b7674a1ce388abec732e4d721dc0ae0bc5d4f27f51053df1fe8ac5bcff33eadb0a145e826e21ba5d11d140a1a8bb92f87401ff14bbdc5b61f5e70d0b60d600f8544f6fe86918bf1e2774f82e0bfae4ce22ad1dfa37d6b3ad745e34489e29087e784b7f7d6f1eb3c04c8d992b8b7299dc02af9706a2464b16ada32270cefb35ccf2e57553383223445a607919958b970e7805db9befd3bbf25c04ea4be7d2406f50b350f8e33de8ab0784d424831fec5eb6ad0b666ba7a6c64077f037d82ef9999c1843a42cf42d8754f5a64bf5b3d0ff3ad5d4025b214120fc9151d4c7ad77d36450f303d83bf8aa8423184c73392a7d700215a0851cb936fe24a4fcd53dc295cf6",
    ),
    (
        D::Sha3_384,
        "057eca954aaa1351fbd3d7c491fb48d70ad9474068d05ad5efe48947a8a4ee8babf942a6bd063b90cf052d6a7cfad334a003c67e585454651c8739d21f99b1843585a9025fa880c296767bc535d00302a68ccd72d0aa4a707f39177e38d6513505823574286d20a72372aaed4a161a075d7b10885768979efaa697cd70e8b55a5c69b37e914c40445f335bd1e497cb53da7c77467cb4618fcc2073f48a0d6e328ed535e5deebf6038cd62439960310b0d83a7df70c4068c6085ca5e3d0e6dbb88980af8a07468cf77b0393ca8a4ae4e42094065ac6a3fed0fd625464172d597d71d3266745611e9656291a24c1c270db41667a809c44d10ebcad8583e60cdf1fc6d87b10f0f119ae0b935e4f791e0017a29c0d3b05050ded095e92af9fd6c26544f940f137017bee01d0b64d70fb3ce1e1d3451bc881c94ba9a6fb5df582b4e3c860d74b20dba8667eab02c87ca767506d2e6617369f3096f4c589a580619de5f553bcc652ad0785def29fe1c1cec5bf622d02273649b7fc78b7a12272cd6f7d",
    ),
    (
        D::Sha3_512,
        "08afeac7ed7932b7c8f69f998be55a1320083d88ab40ba7b8c925c766f6eef2749c6cee73c7148a73d4546bb795ff65e5339aa1a151907183dc559385d26642965a627926aafc1111f47ba4f35a364f6dff9bfda94f057f2086e5ec708b0f4d4b7d40488e41f871c1f5a0fb7c3a775e1a51046ffba7b73b3661a50aaa447004e776ea22a10ba0d17ae1798948d1695f26387ab7e5a937d499d460fc94dcd916b6fe0fb69013c65e29bffd6caa4884c36456bd7ee82cbd8dcce1a2e8e2982ed183ac313bf4c50869b0cfe10d6209b8228607a68557d5ef59645f1ff0c22d61a2b2631faf682a0d1081fb0ec459c9a7234bb3cba055acd54d4b3e9f1056e232f00c2c09f770d4775092034d426a73b21d1a46360daa43a2d5dabacffc3096bce4e78049aff7b1cf3a0ad86cc797c922e3bb92f8db7db427acd0f75b5f403c01665450c88845e8b4433923bc2d8fe68eff7eb8b2bed44fb878d3e3a4412d98870f76c752e3a56adb87c3e9af9a198977496f689c19de5928e347b4487ddfdf3e718",
    ),
];

/// A key, a message and a signature value.
type Vector = (Vec<u8>, Vec<u8>, Vec<u8>);

/// The first valid vector of a Wycheproof file: the key, the message and
/// the value.
fn first_valid(file: &str) -> Result<Vector, Box<dyn std::error::Error>> {
    let text = std::fs::read_to_string(testdata().join("external/wycheproof").join(file))?;
    let json = Parser::parse(&text)?;
    for group in json.array("testGroups")? {
        for test in group.array("tests")? {
            if test.text("result")? == "valid" {
                return Ok((
                    hex(group.text("publicKeyDer")?)?,
                    hex(test.text("msg")?)?,
                    hex(test.text("sig")?)?,
                ));
            }
        }
    }
    Err(format!("{file}: no valid vector").into())
}

/// Every RSA scheme with every supported digest verifies a valid value,
/// and refuses it over another message, altered, or with another RSA key.
#[test]
fn every_rsa_scheme_and_digest_verifies_a_valid_value() -> TestResult {
    let limits = Limits::new();
    let corpus = certificates()?;
    let signer = corpus.get("signer-rsa-3072").ok_or("no signer-rsa-3072")?;
    let signer_key = signer
        .tbs_certificate()
        .subject_public_key_info()
        .to_der()?;
    let other_key = corpus
        .get("signer-rsa-2048")
        .ok_or("no signer-rsa-2048")?
        .tbs_certificate()
        .subject_public_key_info()
        .to_der()?;
    let mut cases: Vec<(SignatureAlgorithm, Vector)> = Vec::new();
    for (file, algorithm) in [
        (
            "rsa_signature_2048_sha256_test.json",
            S::RsaPkcs1v15(D::Sha256),
        ),
        (
            "rsa_signature_2048_sha384_test.json",
            S::RsaPkcs1v15(D::Sha384),
        ),
        (
            "rsa_signature_2048_sha512_test.json",
            S::RsaPkcs1v15(D::Sha512),
        ),
        (
            "rsa_signature_3072_sha3_256_test.json",
            S::RsaPkcs1v15(D::Sha3_256),
        ),
        (
            "rsa_signature_2048_sha3_384_test.json",
            S::RsaPkcs1v15(D::Sha3_384),
        ),
        (
            "rsa_signature_2048_sha3_512_test.json",
            S::RsaPkcs1v15(D::Sha3_512),
        ),
        (
            "rsa_pss_2048_sha256_mgf1_32_test.json",
            S::RsaPss(D::Sha256),
        ),
        (
            "rsa_pss_2048_sha384_mgf1_48_test.json",
            S::RsaPss(D::Sha384),
        ),
        (
            "rsa_pss_4096_sha512_mgf1_64_test.json",
            S::RsaPss(D::Sha512),
        ),
    ] {
        let (key, message, value) = first_valid(file)?;
        cases.push((algorithm, (key, message, value)));
    }
    for (digest, value) in PSS_SHA3 {
        cases.push((
            S::RsaPss(digest),
            (signer_key.clone(), b"sigillum".to_vec(), hex(value)?),
        ));
    }
    assert_eq!(cases.len(), 12);
    for (algorithm, (key, message, value)) in &cases {
        assert_eq!(
            algorithm.verify(key, message, value, &limits),
            Ok(()),
            "{algorithm:?}"
        );
        let mismatch = |key: &[u8], message: &[u8], value: &[u8]| {
            algorithm
                .verify(key, message, value, &limits)
                .map_err(|e| e.kind())
        };
        let mut other_message = message.clone();
        other_message.push(0);
        assert_eq!(
            mismatch(key, &other_message, value),
            Err(ErrorKind::SignatureMismatch),
            "{algorithm:?}"
        );
        let mut altered = value.clone();
        let last = altered.len() - 1;
        altered[last] ^= 1;
        assert_eq!(
            mismatch(key, message, &altered),
            Err(ErrorKind::SignatureMismatch),
            "{algorithm:?}"
        );
        // Another RSA key, of the same or another length.
        let other = if *key == signer_key {
            &other_key
        } else {
            &signer_key
        };
        assert_eq!(
            mismatch(other, message, value),
            Err(ErrorKind::SignatureMismatch),
            "{algorithm:?}"
        );
    }
    Ok(())
}
