//! The certificates of the corpus under `testdata/pki`: every one decodes,
//! except the DIV-2 fixture, which is not supported, its issuer is the
//! subject of the certificate
//! that `testdata/manifest.toml` links as its issuer, and its fields are
//! those that OpenSSL reads.
//!
//! The cross-check with OpenSSL runs when the environment variable
//! `SIGILLUM_PKI_OPENSSL` names the program, as the workflow
//! `fixtures-openssl.yml` sets it, and otherwise only says that it did
//! not run. With `SIGILLUM_PKI_OPENSSL_REQUIRED` set to `1`, a missing
//! program is a failure.

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::process::Command;

use base64ct::{Base64, Encoding};
use proptest::prelude::*;
use sigillum_pki::{
    AccessDescription, Certificate, DigestAlgorithm, DistributionPointName, ErrorKind, GeneralName,
    KeyUsageBit, Limits, Name, ObjectIdentifier, SignatureAlgorithm,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

/// The variable that names the OpenSSL program.
const VARIABLE: &str = "SIGILLUM_PKI_OPENSSL";

/// The variable that, set to `1`, makes a missing program a failure.
const REQUIRED: &str = "SIGILLUM_PKI_OPENSSL_REQUIRED";

/// The fixture whose certificate policies hold an arc of 2^28, supported
/// since #270.
const LARGE_POLICY_ARC: &str = "pki/signer-large-policy-arc";

/// The DIV-2 fixture, whose extended key usage holds an arc of 2^32.
const TOO_LARGE_PURPOSE_ARC: &str = "pki/signer-too-large-purpose-arc";

/// The fixture at the bound of DIV-2, whose extended key usage holds an
/// arc of 2^32 - 1.
const LARGEST_PURPOSE_ARC: &str = "pki/signer-largest-purpose-arc";

/// The fixture of case (a) of DIV-19, whose issuer name differs from the
/// subject of its CA in the case of a non-ASCII letter.
const NON_ASCII_CASE: &str = "pki/signer-under-ca-non-ascii-case";

/// The fixture of DIV-20, whose issuer name holds as a UTF8String the
/// common name that the subject of its CA holds as a PrintableString.
const STRING_TYPE: &str = "pki/signer-under-ca-string-type";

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

/// One certificate of the manifest.
struct Entry {
    id: String,
    path: PathBuf,
    issuer: Option<String>,
}

/// The value of `key = "value"` on a line of `block`.
fn field(block: &str, key: &str) -> Option<String> {
    let prefix = format!("{key} = \"");
    block.lines().find_map(|line| {
        let rest = line.trim().strip_prefix(&prefix)?;
        Some(rest.split('"').next()?.to_owned())
    })
}

/// The certificates of `testdata/manifest.toml`, with the issuer that
/// `links` names.
fn manifest() -> Result<Vec<Entry>, Box<dyn std::error::Error>> {
    let text = std::fs::read_to_string(testdata().join("manifest.toml"))?;
    let mut entries = Vec::new();
    for block in text.split("[[artefact]]").skip(1) {
        if field(block, "kind").as_deref() != Some("certificate") {
            continue;
        }
        let id = field(block, "id").ok_or("an artefact has no id")?;
        let path = testdata().join(field(block, "path").ok_or("an artefact has no path")?);
        let issuer = block.lines().find_map(|line| {
            let rest = line.trim().strip_prefix("links = {")?;
            let rest = rest.split("issuer = \"").nth(1)?;
            Some(rest.split('"').next()?.to_owned())
        });
        entries.push(Entry { id, path, issuer });
    }
    Ok(entries)
}

fn der_of(path: &Path) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let mut blocks = pem_blocks(&std::fs::read_to_string(path)?)?;
    if blocks.len() != 1 {
        return Err(format!("{} holds {} PEM blocks", path.display(), blocks.len()).into());
    }
    blocks.pop().ok_or_else(|| "no PEM block".into())
}

/// Every certificate of the manifest, decoded, except the DIV-2 fixture.
fn decoded() -> Result<BTreeMap<String, (Entry, Certificate)>, Box<dyn std::error::Error>> {
    let mut certificates = BTreeMap::new();
    for entry in manifest()? {
        if entry.id == TOO_LARGE_PURPOSE_ARC {
            continue;
        }
        let der = der_of(&entry.path)?;
        let certificate = Certificate::from_der(&der, &Limits::new())
            .map_err(|error| format!("{}: {error}", entry.id))?;
        certificates.insert(entry.id.clone(), (entry, certificate));
    }
    Ok(certificates)
}

fn known(text: &str) -> Result<ObjectIdentifier, String> {
    ObjectIdentifier::known(text).ok_or_else(|| format!("{text} is not known"))
}

#[test]
fn every_certificate_of_the_corpus_decodes() -> TestResult {
    let entries = manifest()?;
    assert_eq!(entries.len(), 45);
    let certificates = decoded()?;
    assert_eq!(certificates.len(), 44);
    for (entry, certificate) in certificates.values() {
        let der = der_of(&entry.path)?;
        assert_eq!(certificate.as_der(), der.as_slice(), "{}", entry.id);
        let tbs = certificate.tbs_certificate();
        assert_eq!(der.get(4..4 + tbs.len()), Some(tbs), "{}", entry.id);
        assert!(!certificate.issuer().is_empty(), "{}", entry.id);
        assert!(certificate.validity().not_before() < certificate.validity().not_after());
    }
    Ok(())
}

#[test]
fn the_div_2_fixture_is_not_supported() -> TestResult {
    // Its key purpose has the arc 2^32, which the walk refuses in the
    // value of the extended key usage, an extension that sigillum reads
    // (ADR-0024, rule 4, and its note of 2026-12-07).
    let entry = manifest()?
        .into_iter()
        .find(|entry| entry.id == TOO_LARGE_PURPOSE_ARC)
        .ok_or("no DIV-2 fixture")?;
    let der = der_of(&entry.path)?;
    let error = Certificate::from_der(&der, &Limits::new())
        .err()
        .ok_or("the DIV-2 fixture is accepted")?;
    assert_eq!(error.kind(), ErrorKind::NotSupported);
    assert_eq!(
        error.message(),
        "an object identifier subidentifier is 2^32 or more"
    );
    Ok(())
}

#[test]
fn the_boundary_fixture_of_div_2_is_decoded() -> TestResult {
    // Its key purpose has the arc 2^32 - 1, the largest that sigillum
    // supports, and is decoded with it.
    let certificates = decoded()?;
    let (_, certificate) = certificates
        .get(LARGEST_PURPOSE_ARC)
        .ok_or("no boundary fixture")?;
    let purpose = known("1.3.6.1.4.1.32473.1.4.4294967295")?;
    assert_eq!(
        certificate
            .extended_key_usage()
            .map(<[ObjectIdentifier]>::to_vec),
        Some(vec![purpose])
    );
    assert!(certificate.deviations().is_empty());
    Ok(())
}

#[test]
fn the_large_policy_arc_fixture_is_accepted_with_its_policies_unread() -> TestResult {
    // Its identifier with an arc of 2^28, supported since #270, lies in
    // the certificate policies, which sigillum does not recognise: their
    // value is kept as octets, and is well-formed, so nothing is recorded.
    let entry = manifest()?
        .into_iter()
        .find(|entry| entry.id == LARGE_POLICY_ARC)
        .ok_or("no fixture with the policy arc 2^28")?;
    let der = der_of(&entry.path)?;
    let certificate = Certificate::from_der(&der, &Limits::new())?;
    assert_eq!(certificate.as_der(), der.as_slice());
    assert!(certificate.deviations().is_empty());
    assert!(certificate.unrecognised_critical_extensions().is_empty());
    Ok(())
}

#[test]
fn each_issuer_is_the_subject_of_the_linked_issuer() -> TestResult {
    let certificates = decoded()?;
    let mut linked = 0;
    for (entry, certificate) in certificates.values() {
        let issuer = match &entry.issuer {
            Some(id) => {
                linked += 1;
                &certificates
                    .get(id)
                    .ok_or_else(|| format!("{id} is not decoded"))?
                    .1
            }
            // The root, which is self-issued.
            None => certificate,
        };
        // The fixture of case (a) of DIV-19 names its issuer with U+00E4
        // where the subject of its CA has U+00C4 (ADR-0032), and the
        // fixture of DIV-20 with a UTF8String where the subject of its CA
        // has a PrintableString.
        if entry.id == NON_ASCII_CASE || entry.id == STRING_TYPE {
            assert_ne!(certificate.issuer().as_der(), issuer.subject().as_der());
            continue;
        }
        assert_eq!(
            certificate.issuer().as_der(),
            issuer.subject().as_der(),
            "{}",
            entry.id
        );
    }
    assert_eq!(linked, 43);
    // The Ed25519 key of small order of DIV-8 is refused when it is used
    // to verify, not when the certificate is decoded.
    assert!(certificates.contains_key("pki/signer-ed25519-small-order"));
    Ok(())
}

#[test]
fn the_extensions_of_the_corpus_are_those_it_was_issued_with() -> TestResult {
    let certificates = decoded()?;
    let get = |id: &str| {
        certificates
            .get(id)
            .map(|(_, certificate)| certificate)
            .ok_or_else(|| format!("{id} is not decoded"))
    };
    let unknown = get("pki/signer-unknown-critical-extension")?;
    assert_eq!(
        unknown.unrecognised_critical_extensions(),
        [known("1.3.6.1.4.1.32473.1.1")?]
    );
    let responder = get("pki/ocsp-responder")?;
    assert!(responder.ocsp_no_check());
    assert_eq!(
        responder.extended_key_usage(),
        Some([known("1.3.6.1.5.5.7.3.9")?].as_slice())
    );
    assert_eq!(
        get("pki/tsa")?.extended_key_usage(),
        Some([known("1.3.6.1.5.5.7.3.8")?].as_slice())
    );
    assert!(
        get("pki/ca-without-basic-constraints")?
            .basic_constraints()
            .is_none()
    );
    assert_eq!(
        get("pki/ca-without-ca-flag")?
            .basic_constraints()
            .map(|constraints| constraints.is_ca()),
        Some(false)
    );
    let root = get("pki/root-ca")?;
    assert_eq!(root.basic_constraints().map(|c| c.is_ca()), Some(true));
    assert!(
        root.key_usage()
            .is_some_and(|usage| usage.contains(KeyUsageBit::KeyCertSign))
    );
    assert!(
        !get("pki/signer-without-non-repudiation")?
            .key_usage()
            .is_some_and(|usage| usage.contains(KeyUsageBit::NonRepudiation))
    );
    assert_eq!(
        get("pki/signer-rsa-pss-sha256")?.signature_algorithm(),
        SignatureAlgorithm::RsaPss(DigestAlgorithm::Sha256)
    );
    // The name constraints of the name-constrained CA are critical, and
    // the decoder does not recognise the extension until name constraints
    // are applied (#137).
    assert_eq!(
        get("pki/ca-name-constraints")?.unrecognised_critical_extensions(),
        [known("2.5.29.30")?]
    );
    for (id, (_, certificate)) in &certificates {
        if id != "pki/signer-unknown-critical-extension" && id != "pki/ca-name-constraints" {
            assert!(
                certificate.unrecognised_critical_extensions().is_empty(),
                "{id}"
            );
        }
        // The signer of the issuer of every non-root certificate is named
        // by its key identifier.
        if id != "pki/root-ca" {
            assert!(
                certificate
                    .authority_key_identifier()
                    .and_then(|aki| aki.key_identifier())
                    .is_some(),
                "{id}"
            );
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------
// The cross-check with OpenSSL.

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

fn run(program: &str, args: &[&str], path: &Path) -> Result<String, Box<dyn std::error::Error>> {
    let output = Command::new(program)
        .args(args)
        .arg("-in")
        .arg(path)
        .output()?;
    if !output.status.success() {
        return Err(format!(
            "{program} {args:?} {}: {}",
            path.display(),
            String::from_utf8_lossy(&output.stderr)
        )
        .into());
    }
    Ok(String::from_utf8(output.stdout)?)
}

/// The fields that `openssl x509` prints, by name: `serial`, `notBefore`,
/// `notAfter`, `issuer`, `subject`, and each extension by its title, with
/// the lines of its value.
fn openssl_fields(text: &str) -> BTreeMap<String, Vec<String>> {
    let mut fields = BTreeMap::new();
    let mut current: Option<String> = None;
    for line in text.lines() {
        if let Some(content) = line.strip_prefix("    ") {
            if let Some(name) = &current {
                let content = content.trim();
                if !content.is_empty() {
                    fields
                        .entry(name.clone())
                        .or_insert_with(Vec::new)
                        .push(content.to_owned());
                }
            }
        } else if let Some((name, value)) = line.split_once('=').filter(|_| !line.contains(": ")) {
            fields.insert(name.to_owned(), vec![value.to_owned()]);
            current = None;
        } else if let Some((name, _)) = line.split_once(':') {
            let name = name.trim_start_matches("X509v3 ").to_owned();
            fields.entry(name.clone()).or_insert_with(Vec::new);
            current = Some(name);
        }
    }
    fields
}

fn hex(octets: &[u8], separator: &str) -> String {
    octets
        .iter()
        .map(|octet| format!("{octet:02X}"))
        .collect::<Vec<_>>()
        .join(separator)
}

/// The date and time of `seconds` from 1970, as `-dateopt iso_8601`
/// prints them, from the civil calendar of the proleptic Gregorian
/// calendar.
fn iso_8601(seconds: i64) -> String {
    let days = seconds.div_euclid(86_400);
    let time = seconds.rem_euclid(86_400);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02} {:02}:{:02}:{:02}Z",
        time / 3600,
        time / 60 % 60,
        time % 60
    )
}

/// The name as `-nameopt utf8,sep_comma_plus,sname` prints it, for the
/// attribute types and string types of the corpus.
fn name_text(name: &Name) -> Result<String, Box<dyn std::error::Error>> {
    let short: HashMap<ObjectIdentifier, &str> = [
        ("2.5.4.3", "CN"),
        ("2.5.4.6", "C"),
        ("2.5.4.10", "O"),
        ("2.5.4.11", "OU"),
    ]
    .into_iter()
    .map(|(text, short)| Ok((known(text)?, short)))
    .collect::<Result<_, String>>()?;
    let mut rdns = Vec::new();
    for rdn in name.rdns() {
        let mut attributes = Vec::new();
        for attribute in rdn.attributes() {
            let label = short
                .get(attribute.attribute_type())
                .ok_or("an attribute type outside the corpus")?;
            let value = match attribute.value_der() {
                [0x0c | 0x13, len, rest @ ..] if usize::from(*len) == rest.len() => {
                    std::str::from_utf8(rest)?
                }
                _ => return Err("a value outside the corpus".into()),
            };
            attributes.push(format!("{label}={value}"));
        }
        rdns.push(attributes.join("+"));
    }
    Ok(rdns.join(","))
}

fn uri(name: &GeneralName) -> Result<String, Box<dyn std::error::Error>> {
    match name {
        GeneralName::Uri(text) => Ok(format!("URI:{text}")),
        other => Err(format!("a general name outside the corpus: {other:?}").into()),
    }
}

/// The fields of `certificate` in the form of [`openssl_fields`].
fn own_fields(
    certificate: &Certificate,
) -> Result<BTreeMap<String, Vec<String>>, Box<dyn std::error::Error>> {
    let mut fields = BTreeMap::new();
    let serial = certificate.serial_number();
    let serial = serial.strip_prefix(&[0x00]).unwrap_or(serial);
    fields.insert("serial".to_owned(), vec![hex(serial, "")]);
    let validity = certificate.validity();
    fields.insert(
        "notBefore".to_owned(),
        vec![iso_8601(validity.not_before().unix_seconds())],
    );
    fields.insert(
        "notAfter".to_owned(),
        vec![iso_8601(validity.not_after().unix_seconds())],
    );
    fields.insert("issuer".to_owned(), vec![name_text(certificate.issuer())?]);
    fields.insert(
        "subject".to_owned(),
        vec![name_text(certificate.subject())?],
    );
    if let Some(identifier) = certificate.subject_key_identifier() {
        fields.insert(
            "Subject Key Identifier".to_owned(),
            vec![hex(identifier, ":")],
        );
    }
    if let Some(aki) = certificate.authority_key_identifier() {
        let identifier = aki.key_identifier().ok_or("an AKI outside the corpus")?;
        fields.insert(
            "Authority Key Identifier".to_owned(),
            vec![hex(identifier, ":")],
        );
    }
    if let Some(usage) = certificate.key_usage() {
        let names = [
            (KeyUsageBit::DigitalSignature, "Digital Signature"),
            (KeyUsageBit::NonRepudiation, "Non Repudiation"),
            (KeyUsageBit::KeyEncipherment, "Key Encipherment"),
            (KeyUsageBit::DataEncipherment, "Data Encipherment"),
            (KeyUsageBit::KeyAgreement, "Key Agreement"),
            (KeyUsageBit::KeyCertSign, "Certificate Sign"),
            (KeyUsageBit::CrlSign, "CRL Sign"),
            (KeyUsageBit::EncipherOnly, "Encipher Only"),
            (KeyUsageBit::DecipherOnly, "Decipher Only"),
        ];
        let set: Vec<&str> = names
            .iter()
            .filter(|(bit, _)| usage.contains(*bit))
            .map(|(_, name)| *name)
            .collect();
        fields.insert("Key Usage".to_owned(), vec![set.join(", ")]);
    }
    if let Some(constraints) = certificate.basic_constraints() {
        let mut text = format!("CA:{}", if constraints.is_ca() { "TRUE" } else { "FALSE" });
        if let Some(len) = constraints.path_len_constraint() {
            text.push_str(&format!(", pathlen:{len}"));
        }
        fields.insert("Basic Constraints".to_owned(), vec![text]);
    }
    if let Some(purposes) = certificate.extended_key_usage() {
        let names = [
            ("1.3.6.1.5.5.7.3.9", "OCSP Signing"),
            ("1.3.6.1.5.5.7.3.8", "Time Stamping"),
            (
                "1.3.6.1.4.1.32473.1.4.4294967295",
                "1.3.6.1.4.1.32473.1.4.4294967295",
            ),
        ];
        let mut text = Vec::new();
        for purpose in purposes {
            let (_, name) = names
                .iter()
                .find(|(dotted, _)| ObjectIdentifier::known(dotted).as_ref() == Some(purpose))
                .ok_or("a key purpose outside the corpus")?;
            text.push(*name);
        }
        fields.insert("Extended Key Usage".to_owned(), vec![text.join(", ")]);
    }
    if let Some(points) = certificate.crl_distribution_points() {
        let mut lines = Vec::new();
        for point in points {
            match point.distribution_point() {
                Some(DistributionPointName::FullName(names)) => {
                    lines.push("Full Name:".to_owned());
                    for name in names {
                        lines.push(uri(name)?);
                    }
                }
                _ => return Err("a distribution point outside the corpus".into()),
            }
        }
        fields.insert("CRL Distribution Points".to_owned(), lines);
    }
    if let Some(access) = certificate.authority_information_access() {
        let ocsp = known("1.3.6.1.5.5.7.48.1")?;
        let issuers = known("1.3.6.1.5.5.7.48.2")?;
        let mut lines = Vec::new();
        for description in access {
            let method = match description.access_method() {
                method if *method == ocsp => "OCSP",
                method if *method == issuers => "CA Issuers",
                _ => return Err("an access method outside the corpus".into()),
            };
            lines.push(format!(
                "{method} - {}",
                uri(AccessDescription::access_location(description))?
            ));
        }
        fields.insert("Authority Information Access".to_owned(), lines);
    }
    if certificate.ocsp_no_check() {
        fields.insert("OCSP No Check".to_owned(), Vec::new());
    }
    Ok(fields)
}

/// The signature algorithm as `openssl x509 -text` names it.
fn openssl_algorithm(text: &str) -> Option<SignatureAlgorithm> {
    let mut lines = text.lines().map(str::trim);
    let name = lines.find_map(|line| line.strip_prefix("Signature Algorithm: "))?;
    Some(match name.trim() {
        "sha256WithRSAEncryption" => SignatureAlgorithm::RsaPkcs1v15(DigestAlgorithm::Sha256),
        "RSA-SHA3-256" => SignatureAlgorithm::RsaPkcs1v15(DigestAlgorithm::Sha3_256),
        "ecdsa-with-SHA256" => SignatureAlgorithm::Ecdsa(DigestAlgorithm::Sha256),
        "ecdsa-with-SHA384" => SignatureAlgorithm::Ecdsa(DigestAlgorithm::Sha384),
        "ecdsa-with-SHA512" => SignatureAlgorithm::Ecdsa(DigestAlgorithm::Sha512),
        "ED25519" => SignatureAlgorithm::Ed25519,
        "rsassaPss" => match lines.next()?.strip_prefix("Hash Algorithm: ")? {
            "sha256" => SignatureAlgorithm::RsaPss(DigestAlgorithm::Sha256),
            "sha384" => SignatureAlgorithm::RsaPss(DigestAlgorithm::Sha384),
            _ => return None,
        },
        _ => return None,
    })
}

#[test]
fn the_fields_are_those_that_openssl_reads() -> TestResult {
    let Some(program) = openssl("the_fields_are_those_that_openssl_reads")? else {
        return Ok(());
    };
    let fields = [
        "x509",
        "-noout",
        "-serial",
        "-startdate",
        "-enddate",
        "-dateopt",
        "iso_8601",
        "-issuer",
        "-subject",
        "-nameopt",
        "utf8,sep_comma_plus,sname",
        "-ext",
        "basicConstraints,keyUsage,extendedKeyUsage,subjectKeyIdentifier,authorityKeyIdentifier,authorityInfoAccess,crlDistributionPoints,noCheck",
    ];
    let mut checked = 0;
    for (id, (entry, certificate)) in decoded()? {
        let read = openssl_fields(&run(&program, &fields, &entry.path)?);
        assert_eq!(own_fields(&certificate)?, read, "{id}");
        let key = run(&program, &["x509", "-noout", "-pubkey"], &entry.path)?;
        assert_eq!(
            pem_blocks(&key)?.as_slice(),
            [certificate.subject_public_key_info().to_vec()],
            "{id}"
        );
        let text = run(&program, &["x509", "-noout", "-text"], &entry.path)?;
        assert_eq!(
            openssl_algorithm(&text),
            Some(certificate.signature_algorithm()),
            "{id}"
        );
        checked += 1;
    }
    assert_eq!(checked, 44);
    Ok(())
}

#[test]
fn dates_are_printed_as_openssl_prints_them() {
    assert_eq!(iso_8601(0), "1970-01-01 00:00:00Z");
    assert_eq!(iso_8601(1_863_165_600), "2029-01-15 10:00:00Z");
    assert_eq!(iso_8601(-631_152_000), "1950-01-01 00:00:00Z");
    assert_eq!(iso_8601(253_402_300_799), "9999-12-31 23:59:59Z");
    assert_eq!(iso_8601(951_782_400), "2000-02-29 00:00:00Z");
}

// ---------------------------------------------------------------------
// Properties over the corpus.

fn corpus_der() -> Vec<Vec<u8>> {
    manifest()
        .ok()
        .into_iter()
        .flatten()
        .filter_map(|entry| der_of(&entry.path).ok())
        .collect()
}

proptest! {
    #[test]
    fn changing_one_octet_of_a_corpus_certificate_never_panics(
        which in 0usize..34,
        index in 0usize..2048,
        octet in any::<u8>(),
    ) {
        let corpus = corpus_der();
        let Some(original) = corpus.get(which % corpus.len().max(1)) else {
            return Err(TestCaseError::fail("no corpus"));
        };
        let decoded = Certificate::from_der(original, &Limits::new()).ok();
        let mut der = original.clone();
        let len = der.len();
        let index = index % len;
        if let Some(slot) = der.get_mut(index) {
            *slot = octet;
        }
        let changed = der != *original;
        let result = Certificate::from_der(&der, &Limits::new());
        match &result {
            Ok(certificate) => prop_assert_eq!(certificate.as_der(), der.as_slice()),
            // The walk may refuse a changed tag number as not supported.
            Err(error) => prop_assert!(matches!(
                error.kind(),
                ErrorKind::Malformed | ErrorKind::NotSupported | ErrorKind::LimitExceeded
            ), "{error}"),
        }
        let Some(decoded) = decoded else {
            return Ok(());
        };
        // The outer identifier and length octets: the input is not a
        // certificate in DER any more.
        let header = match original.get(1) {
            Some(&initial) if initial >= 0x80 => 2 + usize::from(initial & 0x7f),
            _ => 2,
        };
        if changed && index < header {
            prop_assert!(result.is_err());
            if index > 0 {
                prop_assert_eq!(result.as_ref().err().map(|e| e.kind()), Some(ErrorKind::Malformed));
            }
        }
        // The octets of the signature value, which decoding does not check.
        let signature = decoded.signature_value().len();
        if index >= len - signature {
            let certificate = result.map_err(|e| TestCaseError::fail(e.to_string()))?;
            prop_assert_eq!(certificate.signature_value(), der.get(len - signature..).unwrap_or_default());
        }
    }

    #[test]
    fn arbitrary_bytes_never_panic_and_are_refused_with_three_kinds(bytes in proptest::collection::vec(any::<u8>(), 0..256)) {
        let result = Certificate::from_der(&bytes, &Limits::new());
        if let Err(error) = &result {
            prop_assert!(matches!(
                error.kind(),
                ErrorKind::Malformed | ErrorKind::NotSupported | ErrorKind::LimitExceeded
            ));
        }
        // A DER value that is not a SEQUENCE is not a certificate.
        if bytes.first() != Some(&0x30) && sigillum_pki::der_walk::check(&bytes, &Limits::new()).is_ok() {
            prop_assert_eq!(result.err().map(|e| e.kind()), Some(ErrorKind::Malformed));
        }
    }
}
