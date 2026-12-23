//! The check of the signing certificate before signing (#138; ADR-0026,
//! decisions 1 and 8; threats G3 and G4), on the certificates of the
//! corpus under `testdata/pki` and on certificates built here, one change
//! at a time.
//!
//! The certificates built here carry a placeholder signature: the check
//! reads the key, the validity and the key usage, and never the signature
//! of the issuer, which path validation checks.

use std::path::PathBuf;

use base64ct::{Base64, Encoding};
use sigillum_pki::{
    Certificate, Context, DigestAlgorithm, ErrorKind, ExcludedSignature, FindingKind, Limits,
    ObjectIdentifier, SignatureAlgorithm, UnixTime, check_signing_certificate,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

/// 2028-12-31T23:59:59Z, the last second at which a legacy RSA key of 2048
/// to 2999 bits signs (ETSI TS 119 312 V2.1.1, clause 8.4).
const LAST_LEGACY_SECOND: u64 = 1_861_919_999;
/// 2029-01-15T10:00:00Z, `notBefore` of the signers of the corpus.
const CORPUS_NOT_BEFORE: u64 = 1_863_165_600;
/// 2030-06-01T00:00:00Z, within the validity of the signers of the corpus.
const SIGNING: u64 = 1_906_502_400;
/// 2030-01-14T10:00:00Z, `notAfter` of `pki/signer-expired`.
const EXPIRED_NOT_AFTER: u64 = 1_894_615_200;
/// 2030-01-16T10:00:00Z, `notBefore` of `pki/signer-not-yet-valid`.
const NOT_YET_VALID_NOT_BEFORE: u64 = 1_894_788_000;

/// The message of the refusal of an extended key usage without a purpose
/// that allows signing documents.
const EXTENDED_KEY_USAGE: &str =
    "the extended key usage of the signing certificate allows no document signing purpose";

/// The message of the refusal of a legacy RSA key after 2028-12-31.
const LEGACY: &str = "an RSA key of fewer than 3000 bits does not sign after 2028-12-31";

const SHA256: DigestAlgorithm = DigestAlgorithm::Sha256;
const PKCS1: SignatureAlgorithm = SignatureAlgorithm::RsaPkcs1v15(SHA256);
const PSS: SignatureAlgorithm = SignatureAlgorithm::RsaPss(SHA256);
const ECDSA: SignatureAlgorithm = SignatureAlgorithm::Ecdsa(SHA256);
const ED25519: SignatureAlgorithm = SignatureAlgorithm::Ed25519;

// ---------------------------------------------------------------------
// The corpus.

fn testdata() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../testdata")
}

/// The DER of the first PEM block of `pki/<name>.pem` (RFC 7468,
/// section 2).
fn corpus_der(name: &str) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let text = std::fs::read_to_string(testdata().join("pki").join(format!("{name}.pem")))?;
    let body: String = text
        .lines()
        .map(str::trim)
        .skip_while(|line| !line.starts_with("-----BEGIN "))
        .skip(1)
        .take_while(|line| !line.starts_with("-----END "))
        .collect();
    Ok(Base64::decode_vec(&body)?)
}

fn corpus(name: &str) -> Result<Certificate, Box<dyn std::error::Error>> {
    Ok(Certificate::from_der(&corpus_der(name)?, &Limits::new())?)
}

fn context(seconds: u64) -> Result<Context, Box<dyn std::error::Error>> {
    let time = UnixTime::from_seconds(seconds)?;
    Ok(Context::for_signing(time, time))
}

/// The kind of the error of the check, or `None` when it passes.
fn refusal(
    certificate: &Certificate,
    algorithm: SignatureAlgorithm,
    context: &Context,
) -> Option<ErrorKind> {
    check_signing_certificate(certificate, algorithm, context)
        .err()
        .map(|error| error.kind())
}

/// The fixed message of the error of the check, or `None` when it passes.
fn message(
    certificate: &Certificate,
    algorithm: SignatureAlgorithm,
    context: &Context,
) -> Option<&'static str> {
    check_signing_certificate(certificate, algorithm, context)
        .err()
        .map(|error| error.message())
}

// ---------------------------------------------------------------------
// Certificates built in the tests.

fn tlv(tag: u8, contents: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let len = contents.len();
    if len < 0x80 {
        out.push(u8::try_from(len).unwrap_or(0));
    } else if len < 0x100 {
        out.extend([0x81, u8::try_from(len).unwrap_or(0)]);
    } else {
        out.push(0x82);
        out.extend(u16::try_from(len).unwrap_or(0).to_be_bytes());
    }
    out.extend_from_slice(contents);
    out
}

fn seq(parts: &[&[u8]]) -> Vec<u8> {
    tlv(0x30, &parts.concat())
}

/// `ecdsa-with-SHA384` (RFC 5758, section 3.2), without parameters.
fn ecdsa_sha384() -> Vec<u8> {
    seq(&[&[0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x03]])
}

/// A name of one common name, as UTF8String.
fn name(common_name: &str) -> Vec<u8> {
    let attribute = seq(&[
        &[0x06, 0x03, 0x55, 0x04, 0x03],
        &tlv(0x0c, common_name.as_bytes()),
    ]);
    seq(&[&tlv(0x31, &attribute)])
}

/// A `UTCTime`, `YYMMDDHHMMSSZ`.
fn utc(text: &str) -> Vec<u8> {
    tlv(0x17, text.as_bytes())
}

/// The DER of a key usage extension value asserting `bits` (RFC 5280,
/// section 4.2.1.3), with no trailing zero bit (ITU-T X.690 (02/2021),
/// clause 11.2.2).
fn key_usage_value(bits: &[u32]) -> Vec<u8> {
    let Some(&highest) = bits.iter().max() else {
        return tlv(0x03, &[0x00]);
    };
    let octets = usize::try_from(highest / 8 + 1).unwrap_or(1);
    let mut contents = vec![0u8; octets + 1];
    contents[0] = u8::try_from(7 - highest % 8).unwrap_or(0);
    for &bit in bits {
        let index = usize::try_from(bit / 8).unwrap_or(0) + 1;
        contents[index] |= 0x80 >> (bit % 8);
    }
    tlv(0x03, &contents)
}

/// An extended key usage extension holding `purposes`, critical when
/// `critical` is set (RFC 5280, section 4.2.1.12).
struct ExtendedKeyUsage<'a> {
    critical: bool,
    purposes: &'a [&'a str],
}

/// A version 3 certificate with `spki`, valid from `not_before` through
/// `not_after`, with a critical key usage extension asserting `bits` when
/// `bits` is given, and the extended key usage extension `extended` when
/// it is given.
fn built_with(
    spki: &[u8],
    not_before: &str,
    not_after: &str,
    bits: Option<&[u32]>,
    extended: Option<&ExtendedKeyUsage<'_>>,
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let mut extensions = Vec::new();
    if let Some(bits) = bits {
        extensions.push(seq(&[
            &[0x06, 0x03, 0x55, 0x1d, 0x0f],
            &[0x01, 0x01, 0xff],
            &tlv(0x04, &key_usage_value(bits)),
        ]));
    }
    if let Some(extended) = extended {
        let mut purposes = Vec::new();
        for dotted in extended.purposes {
            let oid = ObjectIdentifier::known(dotted).ok_or("not an object identifier")?;
            purposes.extend(tlv(0x06, oid.as_contents()));
        }
        let critical: &[u8] = if extended.critical {
            &[0x01, 0x01, 0xff]
        } else {
            &[]
        };
        extensions.push(seq(&[
            &[0x06, 0x03, 0x55, 0x1d, 0x25],
            critical,
            &tlv(0x04, &tlv(0x30, &purposes)),
        ]));
    }
    let extensions = if extensions.is_empty() {
        Vec::new()
    } else {
        tlv(0xa3, &tlv(0x30, &extensions.concat()))
    };
    let tbs = seq(&[
        &tlv(0xa0, &[0x02, 0x01, 0x02]),
        &[0x02, 0x02, 0x12, 0x01],
        &ecdsa_sha384(),
        &name("Built CA"),
        &seq(&[&utc(not_before), &utc(not_after)]),
        &name("Built signer"),
        spki,
        &extensions,
    ]);
    let signature = tlv(
        0x03,
        &[0x00, 0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01],
    );
    Ok(seq(&[&tbs, &ecdsa_sha384(), &signature]))
}

/// A version 3 certificate with `spki`, valid from `not_before` through
/// `not_after`, with a critical key usage extension asserting `bits`.
fn built(spki: &[u8], not_before: &str, not_after: &str, bits: &[u32]) -> Vec<u8> {
    built_with(spki, not_before, not_after, Some(bits), None).unwrap_or_default()
}

/// The certificate of `built`, valid through the corpus period.
fn with_key_usage(spki: &[u8], bits: &[u32]) -> Result<Certificate, Box<dyn std::error::Error>> {
    Ok(Certificate::from_der(
        &built(spki, "290115100000Z", "320115100000Z", bits),
        &Limits::new(),
    )?)
}

/// An RSA `SubjectPublicKeyInfo` (RFC 3279, section 2.3.1) with an odd
/// modulus of exactly `bits` bits and the exponent 65537.
fn rsa_spki(bits: usize) -> Vec<u8> {
    let octets = bits.div_ceil(8);
    let mut modulus = vec![0xc5u8; octets];
    let top = bits - (octets - 1) * 8;
    modulus[0] = u8::try_from((1u16 << top) - 1).unwrap_or(0xff);
    if let Some(last) = modulus.last_mut() {
        *last |= 1;
    }
    let mut integer = Vec::with_capacity(octets + 1);
    if modulus[0] & 0x80 != 0 {
        integer.push(0);
    }
    integer.extend_from_slice(&modulus);
    let key = seq(&[&tlv(0x02, &integer), &[0x02, 0x03, 0x01, 0x00, 0x01]]);
    let mut bit_string = vec![0x00];
    bit_string.extend_from_slice(&key);
    seq(&[
        &seq(&[
            &[
                0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01,
            ],
            &[0x05, 0x00],
        ]),
        &tlv(0x03, &bit_string),
    ])
}

/// A `SubjectPublicKeyInfo` with the algorithm `identifier`, a DER object
/// identifier, without parameters, and 32 octets of key.
fn spki_of(identifier: &[u8]) -> Vec<u8> {
    let mut bit_string = vec![0x00];
    bit_string.extend_from_slice(&[0x42; 32]);
    seq(&[&seq(&[identifier]), &tlv(0x03, &bit_string)])
}

// ---------------------------------------------------------------------
// Criterion 1: the key matches the signature algorithm.

#[test]
fn every_signer_of_the_corpus_is_accepted_with_its_algorithm() -> TestResult {
    let context = context(SIGNING)?;
    let cases = [
        ("signer-p256", ECDSA),
        (
            "signer-p384",
            SignatureAlgorithm::Ecdsa(DigestAlgorithm::Sha384),
        ),
        (
            "signer-p521",
            SignatureAlgorithm::Ecdsa(DigestAlgorithm::Sha512),
        ),
        (
            "signer-p256",
            SignatureAlgorithm::Ecdsa(DigestAlgorithm::Sha3_256),
        ),
        ("signer-ed25519", ED25519),
        // digitalSignature and nonRepudiation, no extended key usage,
        // under a CA whose name is a PrintableString (#277).
        ("signer-under-ca-string-type", ECDSA),
        ("signer-rsa-3072", PKCS1),
        ("signer-rsa-3072", PSS),
        ("signer-rsa-pss-sha256", PSS),
        (
            "signer-rsa-pss-sha384",
            SignatureAlgorithm::RsaPss(DigestAlgorithm::Sha384),
        ),
        (
            "signer-rsa-sha3-256",
            SignatureAlgorithm::RsaPkcs1v15(DigestAlgorithm::Sha3_256),
        ),
    ];
    for (name, algorithm) in cases {
        let findings = check_signing_certificate(&corpus(name)?, algorithm, &context)?;
        assert!(findings.is_empty(), "{name}: {findings:?}");
    }
    Ok(())
}

#[test]
fn a_key_of_another_type_than_the_algorithm_is_invalid_input() -> TestResult {
    let context = context(SIGNING)?;
    let cases = [
        ("signer-p256", PKCS1),
        ("signer-p256", PSS),
        ("signer-p256", ED25519),
        ("signer-ed25519", ECDSA),
        ("signer-ed25519", PKCS1),
        ("signer-rsa-3072", ECDSA),
        ("signer-rsa-3072", ED25519),
    ];
    for (name, algorithm) in cases {
        assert_eq!(
            refusal(&corpus(name)?, algorithm, &context),
            Some(ErrorKind::InvalidInput),
            "{name} with {algorithm:?}"
        );
    }
    Ok(())
}

#[test]
fn a_key_that_cannot_serve_the_algorithm_is_invalid_input_even_when_not_supported() -> TestResult {
    let context = context(SIGNING)?;
    // id-Ed448 and id-X25519 (RFC 8410, section 3): neither serves
    // Ed25519 nor ECDSA, whether sigillum decodes it or not.
    let ed448 = with_key_usage(&spki_of(&[0x06, 0x03, 0x2b, 0x65, 0x71]), &[1])?;
    let x25519 = with_key_usage(&spki_of(&[0x06, 0x03, 0x2b, 0x65, 0x6e]), &[1])?;
    for certificate in [&ed448, &x25519] {
        for algorithm in [ED25519, ECDSA, PKCS1] {
            assert_eq!(
                refusal(certificate, algorithm, &context),
                Some(ErrorKind::InvalidInput)
            );
        }
    }
    Ok(())
}

#[test]
fn a_key_of_an_unknown_algorithm_is_not_supported() -> TestResult {
    let context = context(SIGNING)?;
    // id-ml-dsa-44, 2.16.840.1.101.3.4.3.17 (RFC 9881, section 2): a key
    // that sigillum does not decode and whose type it does not know, so
    // nothing shows that it cannot serve the algorithm.
    let ml_dsa = with_key_usage(
        &spki_of(&[
            0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x11,
        ]),
        &[1],
    )?;
    for algorithm in [ECDSA, PKCS1, PSS, ED25519] {
        assert_eq!(
            refusal(&ml_dsa, algorithm, &context),
            Some(ErrorKind::NotSupported),
            "{algorithm:?}"
        );
    }
    Ok(())
}

#[test]
fn a_key_restricted_to_rsassa_pss_is_invalid_input_with_pkcs1_and_not_supported_with_pss()
-> TestResult {
    let context = context(SIGNING)?;
    // id-RSASSA-PSS, 1.2.840.113549.1.1.10 (RFC 4055, section 1.2): a key
    // that sigillum does not decode (step 3), which provably cannot serve
    // RSA PKCS#1 v1.5, ECDSA or Ed25519, but can serve RSASSA-PSS.
    let pss_key = with_key_usage(
        &spki_of(&[
            0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0a,
        ]),
        &[1],
    )?;
    for algorithm in [PKCS1, ECDSA, ED25519] {
        assert_eq!(
            refusal(&pss_key, algorithm, &context),
            Some(ErrorKind::InvalidInput),
            "{algorithm:?}"
        );
    }
    assert_eq!(
        refusal(&pss_key, PSS, &context),
        Some(ErrorKind::NotSupported)
    );
    Ok(())
}

#[test]
fn a_context_without_a_signing_time_is_invalid_input() -> TestResult {
    let context = Context::for_validation(UnixTime::from_seconds(SIGNING)?);
    assert_eq!(
        refusal(&corpus("signer-p256")?, ECDSA, &context),
        Some(ErrorKind::InvalidInput)
    );
    Ok(())
}

// ---------------------------------------------------------------------
// Criterion 2: the key usage.

#[test]
fn a_certificate_without_non_repudiation_is_refused_by_default() -> TestResult {
    let context = context(SIGNING)?;
    let certificate = corpus("signer-without-non-repudiation")?;
    assert_eq!(
        refusal(&certificate, ECDSA, &context),
        Some(ErrorKind::InvalidInput)
    );
    Ok(())
}

#[test]
fn the_option_accepts_digital_signature_alone_with_a_finding() -> TestResult {
    let context = context(SIGNING)?.allow_signing_without_non_repudiation();
    let certificate = corpus("signer-without-non-repudiation")?;
    let findings = check_signing_certificate(&certificate, ECDSA, &context)?;
    assert_eq!(findings.len(), 1, "{findings:?}");
    let finding = &findings[0];
    assert_eq!(finding.kind(), FindingKind::KeyUsageWithoutNonRepudiation);
    assert_eq!(finding.certificate(), &certificate);
    assert_eq!(finding.certificate().as_der(), certificate.as_der());
    Ok(())
}

#[test]
fn the_option_adds_no_finding_when_non_repudiation_is_set() -> TestResult {
    let context = context(SIGNING)?.allow_signing_without_non_repudiation();
    let findings = check_signing_certificate(&corpus("signer-p256")?, ECDSA, &context)?;
    assert!(findings.is_empty(), "{findings:?}");
    Ok(())
}

#[test]
fn certificates_of_the_corpus_that_are_not_for_signing_are_refused() -> TestResult {
    let strict = context(SIGNING)?;
    let relaxed = context(SIGNING)?.allow_signing_without_non_repudiation();
    // keyCertSign and cRLSign: no signature bit of RFC 5280, and no type
    // of Table 1 of ETSI EN 319 412-2 V2.4.1, whatever the option.
    for (name, algorithm) in [
        ("ca-ecdsa", ECDSA),
        ("ca-rsa", PKCS1),
        ("root-ca", PKCS1),
        ("ca-ed25519", ED25519),
        ("ca-string-type", ECDSA),
    ] {
        let certificate = corpus(name)?;
        for context in [&strict, &relaxed] {
            assert_eq!(
                refusal(&certificate, algorithm, context),
                Some(ErrorKind::InvalidInput),
                "{name}"
            );
        }
    }
    // digitalSignature alone, type C, with an extended key usage of
    // timeStamping or OCSPSigning only: refused by default for the key
    // usage, and with the option for the extended key usage.
    for name in ["tsa", "ocsp-responder"] {
        let certificate = corpus(name)?;
        assert_eq!(
            refusal(&certificate, ECDSA, &strict),
            Some(ErrorKind::InvalidInput),
            "{name}"
        );
        assert_eq!(
            refusal(&certificate, ECDSA, &relaxed),
            Some(ErrorKind::InvalidInput),
            "{name}"
        );
        assert_eq!(
            message(&certificate, ECDSA, &relaxed),
            Some(EXTENDED_KEY_USAGE),
            "{name}"
        );
    }
    Ok(())
}

/// `pki/signer-largest-purpose-arc` tests the decoding of the largest arc
/// of a key purpose that sigillum supports, the boundary of DIV-2 in
/// `docs/design/divergences.md`. Its only key purpose,
/// 1.3.6.1.4.1.32473.1.4.4294967295, allows no document signing, so it is
/// not a signing certificate under criterion 7 of #138, and the check
/// refuses it for its extended key usage, with or without the option.
#[test]
fn the_boundary_fixture_of_div_2_is_not_a_signing_certificate() -> TestResult {
    let certificate = corpus("signer-largest-purpose-arc")?;
    let strict = context(SIGNING)?;
    let relaxed = context(SIGNING)?.allow_signing_without_non_repudiation();
    for context in [&strict, &relaxed] {
        assert_eq!(
            refusal(&certificate, ECDSA, context),
            Some(ErrorKind::InvalidInput)
        );
        assert_eq!(
            message(&certificate, ECDSA, context),
            Some(EXTENDED_KEY_USAGE)
        );
    }
    Ok(())
}

/// The bits of Table 1 of ETSI EN 319 412-2 V2.4.1 and of RFC 5280,
/// section 4.2.1.3.
const DIGITAL_SIGNATURE: u32 = 0;
const NON_REPUDIATION: u32 = 1;
const KEY_ENCIPHERMENT: u32 = 2;
const KEY_AGREEMENT: u32 = 4;

/// The expected outcome for the key usage of `mask`, bit n for bit n of
/// the extension: `Some(false)` accepted, `Some(true)` accepted with a
/// finding when the option is set, `None` refused.
fn expected(mask: u32) -> Option<bool> {
    let has = |bit: u32| mask & (1 << bit) != 0;
    let others = mask
        & !((1 << DIGITAL_SIGNATURE)
            | (1 << NON_REPUDIATION)
            | (1 << KEY_ENCIPHERMENT)
            | (1 << KEY_AGREEMENT));
    if others != 0 {
        return None;
    }
    let encipherment = has(KEY_ENCIPHERMENT) || has(KEY_AGREEMENT);
    match (has(NON_REPUDIATION), has(DIGITAL_SIGNATURE), encipherment) {
        // Types A, B and F.
        (true, false, false) | (true, true, false) | (true, true, true) => Some(false),
        // Type C.
        (false, true, false) => Some(true),
        _ => None,
    }
}

#[test]
fn every_key_usage_is_classified_by_table_1() -> TestResult {
    let strict = context(SIGNING)?;
    let relaxed = context(SIGNING)?.allow_signing_without_non_repudiation();
    let spki = corpus("signer-p256")?.subject_public_key_info().to_vec();
    for mask in 1u32..(1 << 9) {
        let bits: Vec<u32> = (0..9).filter(|bit| mask & (1 << bit) != 0).collect();
        let certificate = with_key_usage(&spki, &bits)?;
        let by_default = check_signing_certificate(&certificate, ECDSA, &strict);
        let with_option = check_signing_certificate(&certificate, ECDSA, &relaxed);
        match expected(mask) {
            Some(false) => {
                assert_eq!(by_default.as_ref().map(Vec::len), Ok(0), "{bits:?}");
                assert_eq!(with_option.as_ref().map(Vec::len), Ok(0), "{bits:?}");
            }
            Some(true) => {
                assert_eq!(
                    by_default.err().map(|error| error.kind()),
                    Some(ErrorKind::InvalidInput),
                    "{bits:?}"
                );
                let findings = with_option?;
                assert_eq!(findings.len(), 1, "{bits:?}");
                assert_eq!(findings[0].certificate(), &certificate);
            }
            None => {
                for result in [by_default, with_option] {
                    assert_eq!(
                        result.err().map(|error| error.kind()),
                        Some(ErrorKind::InvalidInput),
                        "{bits:?}"
                    );
                }
            }
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------
// Criterion 2, continued: no key usage extension (NAT-4.3.2-1).

/// A certificate with the key of `pki/signer-p256`, valid through the
/// corpus period, with the key usage `bits` and the extended key usage
/// `extended`.
fn p256_with(
    bits: Option<&[u32]>,
    extended: Option<&ExtendedKeyUsage<'_>>,
) -> Result<Certificate, Box<dyn std::error::Error>> {
    let spki = corpus("signer-p256")?.subject_public_key_info().to_vec();
    Ok(Certificate::from_der(
        &built_with(&spki, "290115100000Z", "320115100000Z", bits, extended)?,
        &Limits::new(),
    )?)
}

#[test]
fn a_certificate_without_key_usage_is_refused_by_default() -> TestResult {
    let certificate = p256_with(None, None)?;
    assert!(certificate.key_usage().is_none());
    assert_eq!(
        refusal(&certificate, ECDSA, &context(SIGNING)?),
        Some(ErrorKind::InvalidInput)
    );
    assert_eq!(
        message(&certificate, ECDSA, &context(SIGNING)?),
        Some("the signing certificate has no key usage extension")
    );
    Ok(())
}

#[test]
fn the_option_accepts_no_key_usage_with_a_finding_of_its_own() -> TestResult {
    let context = context(SIGNING)?.allow_signing_without_non_repudiation();
    let certificate = p256_with(None, None)?;
    let findings = check_signing_certificate(&certificate, ECDSA, &context)?;
    assert_eq!(findings.len(), 1, "{findings:?}");
    assert_eq!(findings[0].kind(), FindingKind::KeyUsageAbsent);
    assert_ne!(
        findings[0].kind(),
        FindingKind::KeyUsageWithoutNonRepudiation
    );
    assert_eq!(findings[0].certificate(), &certificate);
    Ok(())
}

// ---------------------------------------------------------------------
// The extended key usage (RFC 5280, section 4.2.1.12), decided by the
// maintainer on 2026-12-23.

/// anyExtendedKeyUsage (RFC 5280, section 4.2.1.12).
const ANY_EXTENDED_KEY_USAGE: &str = "2.5.29.37.0";
/// id-kp-documentSigning (RFC 9336, section 3).
const DOCUMENT_SIGNING: &str = "1.3.6.1.5.5.7.3.36";
/// id-kp-emailProtection (RFC 5280, section 4.2.1.12).
const EMAIL_PROTECTION: &str = "1.3.6.1.5.5.7.3.4";
/// Document Signing of Microsoft, XCN_OID_KP_DOCUMENT_SIGNING (certenroll, ObjectIdGroupId).
const MICROSOFT_DOCUMENT_SIGNING: &str = "1.3.6.1.4.1.311.10.3.12";
/// authenticdocumentstrust of Adobe (Digital Signatures Guide, OIDs and
/// Certificates, Security.5), derived from the arcs on that page:
/// adobe-arc 1.2.840.113583, acrobat 1, security 1, then Security.5.
const ADOBE_AUTHENTICDOCUMENTSTRUST: &str = "1.2.840.113583.1.1.5";
/// id-kp-timeStamping (RFC 5280, section 4.2.1.12).
const TIME_STAMPING: &str = "1.3.6.1.5.5.7.3.8";
/// id-kp-codeSigning (RFC 5280, section 4.2.1.12).
const CODE_SIGNING: &str = "1.3.6.1.5.5.7.3.3";
/// id-kp-clientAuth (RFC 5280, section 4.2.1.12).
const CLIENT_AUTH: &str = "1.3.6.1.5.5.7.3.2";

/// Types B and C of Table 1 of ETSI EN 319 412-2 V2.4.1.
const TYPE_B: &[u32] = &[DIGITAL_SIGNATURE, NON_REPUDIATION];
const TYPE_C: &[u32] = &[DIGITAL_SIGNATURE];

#[test]
fn an_extended_key_usage_without_a_signing_purpose_is_refused_whether_critical_or_not() -> TestResult
{
    let strict = context(SIGNING)?;
    let relaxed = context(SIGNING)?.allow_signing_without_non_repudiation();
    for critical in [true, false] {
        for purposes in [
            &[TIME_STAMPING][..],
            &[CODE_SIGNING],
            &[CLIENT_AUTH, TIME_STAMPING],
            &["1.3.6.1.5.5.7.3.37"],
        ] {
            let extended = ExtendedKeyUsage { critical, purposes };
            for (bits, context) in [
                (Some(TYPE_B), &strict),
                (Some(TYPE_B), &relaxed),
                (Some(TYPE_C), &relaxed),
                (None, &relaxed),
            ] {
                let certificate = p256_with(bits, Some(&extended))?;
                assert_eq!(
                    refusal(&certificate, ECDSA, context),
                    Some(ErrorKind::InvalidInput),
                    "{purposes:?}, critical {critical}, {bits:?}"
                );
                assert_eq!(
                    message(&certificate, ECDSA, context),
                    Some(EXTENDED_KEY_USAGE),
                    "{purposes:?}, critical {critical}, {bits:?}"
                );
            }
        }
    }
    Ok(())
}

#[test]
fn each_accepted_purpose_allows_the_signature_whether_critical_or_not() -> TestResult {
    let context = context(SIGNING)?;
    for critical in [true, false] {
        for purpose in [
            ANY_EXTENDED_KEY_USAGE,
            DOCUMENT_SIGNING,
            EMAIL_PROTECTION,
            MICROSOFT_DOCUMENT_SIGNING,
            ADOBE_AUTHENTICDOCUMENTSTRUST,
        ] {
            for purposes in [&[purpose][..], &[TIME_STAMPING, purpose, CLIENT_AUTH]] {
                let extended = ExtendedKeyUsage { critical, purposes };
                let certificate = p256_with(Some(TYPE_B), Some(&extended))?;
                let findings = check_signing_certificate(&certificate, ECDSA, &context);
                assert_eq!(
                    findings.as_ref().map(Vec::len),
                    Ok(0),
                    "{purposes:?}, critical {critical}"
                );
            }
        }
    }
    Ok(())
}

#[test]
fn an_accepted_purpose_keeps_the_finding_of_the_key_usage() -> TestResult {
    let context = context(SIGNING)?.allow_signing_without_non_repudiation();
    let extended = ExtendedKeyUsage {
        critical: false,
        purposes: &[ANY_EXTENDED_KEY_USAGE],
    };
    for (bits, kind) in [
        (Some(TYPE_C), FindingKind::KeyUsageWithoutNonRepudiation),
        (None, FindingKind::KeyUsageAbsent),
    ] {
        let certificate = p256_with(bits, Some(&extended))?;
        let findings = check_signing_certificate(&certificate, ECDSA, &context)?;
        assert_eq!(findings.len(), 1, "{bits:?}");
        assert_eq!(findings[0].kind(), kind, "{bits:?}");
    }
    Ok(())
}

#[test]
fn no_extended_key_usage_sets_no_restriction() -> TestResult {
    let certificate = p256_with(Some(TYPE_B), None)?;
    assert!(certificate.extended_key_usage().is_none());
    let findings = check_signing_certificate(&certificate, ECDSA, &context(SIGNING)?)?;
    assert!(findings.is_empty(), "{findings:?}");
    Ok(())
}

#[test]
fn a_malformed_extended_key_usage_is_refused_when_decoded() -> TestResult {
    // An empty SEQUENCE OF KeyPurposeId, which RFC 5280, section
    // 4.2.1.12, forbids (SIZE (1..MAX)).
    let extended = ExtendedKeyUsage {
        critical: false,
        purposes: &[],
    };
    let spki = corpus("signer-p256")?.subject_public_key_info().to_vec();
    let der = built_with(
        &spki,
        "290115100000Z",
        "320115100000Z",
        Some(TYPE_B),
        Some(&extended),
    )?;
    assert_eq!(
        Certificate::from_der(&der, &Limits::new())
            .err()
            .map(|error| error.kind()),
        Some(ErrorKind::Malformed)
    );
    Ok(())
}

// ---------------------------------------------------------------------
// Criterion 3: the validity period at the signing time.

#[test]
fn the_validity_period_is_checked_at_the_signing_time_inclusive() -> TestResult {
    let expired = corpus("signer-expired")?;
    assert_eq!(refusal(&expired, ECDSA, &context(EXPIRED_NOT_AFTER)?), None);
    assert_eq!(
        refusal(&expired, ECDSA, &context(EXPIRED_NOT_AFTER + 1)?),
        Some(ErrorKind::InvalidInput)
    );
    let not_yet = corpus("signer-not-yet-valid")?;
    assert_eq!(
        refusal(&not_yet, ECDSA, &context(NOT_YET_VALID_NOT_BEFORE - 1)?),
        Some(ErrorKind::InvalidInput)
    );
    assert_eq!(
        refusal(&not_yet, ECDSA, &context(NOT_YET_VALID_NOT_BEFORE)?),
        None
    );
    Ok(())
}

#[test]
fn the_signing_time_decides_not_the_validation_time() -> TestResult {
    let expired = corpus("signer-expired")?;
    let inside = UnixTime::from_seconds(EXPIRED_NOT_AFTER)?;
    let outside = UnixTime::from_seconds(EXPIRED_NOT_AFTER + 1)?;
    assert_eq!(
        refusal(&expired, ECDSA, &Context::for_signing(inside, outside)),
        None
    );
    assert_eq!(
        refusal(&expired, ECDSA, &Context::for_signing(outside, inside)),
        Some(ErrorKind::InvalidInput)
    );
    Ok(())
}

// ---------------------------------------------------------------------
// Criterion 4: algorithms and keys outside the scope.

#[test]
fn an_excluded_algorithm_is_not_supported() -> TestResult {
    let context = context(SIGNING)?;
    let cases = [
        (
            "signer-rsa-3072",
            SignatureAlgorithm::RsaPkcs1v15(DigestAlgorithm::Sha1),
        ),
        (
            "signer-p256",
            SignatureAlgorithm::Ecdsa(DigestAlgorithm::Sha1),
        ),
        (
            "signer-ed25519",
            SignatureAlgorithm::Excluded(ExcludedSignature::Ed448),
        ),
        (
            "signer-rsa-3072",
            SignatureAlgorithm::Excluded(ExcludedSignature::RsaPssParameters),
        ),
        (
            "signer-p256",
            SignatureAlgorithm::Excluded(ExcludedSignature::MlDsa),
        ),
    ];
    for (name, algorithm) in cases {
        assert_eq!(
            refusal(&corpus(name)?, algorithm, &context),
            Some(ErrorKind::NotSupported),
            "{name} with {algorithm:?}"
        );
    }
    Ok(())
}

#[test]
fn a_key_outside_the_scope_is_not_supported() -> TestResult {
    let context = context(SIGNING)?;
    // ADR-0019: an Ed25519 key of small order.
    let small_order = corpus("signer-ed25519-small-order")?;
    assert_eq!(
        refusal(&small_order, ED25519, &context),
        Some(ErrorKind::NotSupported)
    );
    assert_eq!(
        message(&small_order, ED25519, &context),
        Some("the Ed25519 key of the signing certificate is of small order")
    );
    // An RSA modulus below 2048 bits (docs/project/scope.md).
    let short = with_key_usage(&rsa_spki(2047), &[1])?;
    for algorithm in [PKCS1, PSS] {
        assert_eq!(
            refusal(&short, algorithm, &context),
            Some(ErrorKind::NotSupported)
        );
        assert_eq!(
            message(&short, algorithm, &context),
            Some("the RSA modulus of the signing certificate is shorter than 2048 bits")
        );
    }
    // RSASSA-PSS with a modulus of 8n + 1 bits, which verification does
    // not support; PKCS#1 v1.5 is not affected.
    let odd = with_key_usage(&rsa_spki(3073), &[1])?;
    assert_eq!(refusal(&odd, PSS, &context), Some(ErrorKind::NotSupported));
    assert_eq!(
        message(&odd, PSS, &context),
        Some("RSASSA-PSS is not supported with a modulus of 8n + 1 bits")
    );
    assert_eq!(refusal(&odd, PKCS1, &context), None);
    // ECDSA on secp224r1 (RFC 5480, section 2.1.1.1).
    let p224 = seq(&[
        &seq(&[
            &[0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01],
            &[0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x21],
        ]),
        &tlv(0x03, &[0x00, 0x04, 0x01]),
    ]);
    assert_eq!(
        refusal(&with_key_usage(&p224, &[1])?, ECDSA, &context),
        Some(ErrorKind::NotSupported)
    );
    Ok(())
}

// ---------------------------------------------------------------------
// Criterion 5: legacy RSA keys after 2028-12-31.

#[test]
fn the_legacy_rsa_signer_of_the_corpus_is_not_supported_after_2028() -> TestResult {
    let certificate = corpus("signer-rsa-2048")?;
    for seconds in [CORPUS_NOT_BEFORE, SIGNING] {
        for algorithm in [PKCS1, PSS] {
            assert_eq!(
                refusal(&certificate, algorithm, &context(seconds)?),
                Some(ErrorKind::NotSupported)
            );
        }
    }
    // Before 2029 the certificate is not yet valid: the refusal is then
    // its validity, not its key.
    assert_eq!(
        refusal(&certificate, PKCS1, &context(LAST_LEGACY_SECOND)?),
        Some(ErrorKind::InvalidInput)
    );
    Ok(())
}

#[test]
fn a_legacy_rsa_key_signs_until_the_last_second_of_2028() -> TestResult {
    let spki = corpus("signer-rsa-2048")?
        .subject_public_key_info()
        .to_vec();
    let certificate = Certificate::from_der(
        &built(&spki, "280101000000Z", "320115100000Z", &[1]),
        &Limits::new(),
    )?;
    for algorithm in [PKCS1, PSS] {
        assert_eq!(
            refusal(&certificate, algorithm, &context(LAST_LEGACY_SECOND)?),
            None
        );
        assert_eq!(
            refusal(&certificate, algorithm, &context(LAST_LEGACY_SECOND + 1)?),
            Some(ErrorKind::NotSupported)
        );
        assert_eq!(
            message(&certificate, algorithm, &context(LAST_LEGACY_SECOND + 1)?),
            Some(LEGACY)
        );
    }
    Ok(())
}

#[test]
fn a_legacy_rsa_key_is_refused_whatever_the_validity_period() -> TestResult {
    // A certificate whose validity ended in 2028 is refused after 2028
    // for its key, which is checked before the validity period.
    let spki = corpus("signer-rsa-2048")?
        .subject_public_key_info()
        .to_vec();
    let certificate = Certificate::from_der(
        &built(&spki, "270101000000Z", "280601000000Z", &[1]),
        &Limits::new(),
    )?;
    assert_eq!(
        refusal(&certificate, PKCS1, &context(SIGNING)?),
        Some(ErrorKind::NotSupported)
    );
    assert_eq!(
        message(&certificate, PKCS1, &context(SIGNING)?),
        Some(LEGACY)
    );
    Ok(())
}

#[test]
fn the_legacy_range_ends_below_3000_bits() -> TestResult {
    let context = context(SIGNING)?;
    for (bits, refused) in [
        (2048, true),
        (2056, true),
        (2992, true),
        (2999, true),
        (3000, false),
        (3072, false),
        (4096, false),
    ] {
        let certificate = with_key_usage(&rsa_spki(bits), &[1])?;
        assert_eq!(
            message(&certificate, PKCS1, &context),
            refused.then_some(LEGACY),
            "{bits} bits"
        );
    }
    Ok(())
}
