//! Certificates built in the tests: a valid one, then one change at a
//! time, for each rule listed in the documentation of `Certificate`.

use proptest::prelude::*;

use super::reader::{is_early_utc_time, named_bits, scan};
use super::*;
use crate::{DigestAlgorithm, EncodingKind};

type TestResult = Result<(), Box<dyn std::error::Error>>;

// ---------------------------------------------------------------------
// A small DER writer (ITU-T X.690 (02/2021), clauses 8.1 and 10.1).

/// The value of `tag` with `contents`, its length in the fewest octets.
fn tlv(tag: u8, contents: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let len = contents.len();
    if len < 0x80 {
        out.push(len as u8);
    } else {
        let octets: Vec<u8> = len
            .to_be_bytes()
            .into_iter()
            .skip_while(|&octet| octet == 0)
            .collect();
        out.push(0x80 | octets.len() as u8);
        out.extend(octets);
    }
    out.extend_from_slice(contents);
    out
}

fn concat(parts: &[&[u8]]) -> Vec<u8> {
    parts.concat()
}

fn seq(parts: &[&[u8]]) -> Vec<u8> {
    tlv(0x30, &concat(parts))
}

fn oid(dotted: &str) -> Vec<u8> {
    let Some(oid) = ObjectIdentifier::known(dotted) else {
        return Vec::new();
    };
    tlv(0x06, oid.as_contents())
}

fn utf8(text: &str) -> Vec<u8> {
    tlv(0x0c, text.as_bytes())
}

/// An `AttributeTypeAndValue`.
fn attribute(attribute_type: &str, value: &[u8]) -> Vec<u8> {
    seq(&[&oid(attribute_type), value])
}

/// A `Name` of one attribute per relative distinguished name.
fn name(attributes: &[Vec<u8>]) -> Vec<u8> {
    let rdns: Vec<Vec<u8>> = attributes.iter().map(|a| tlv(0x31, a)).collect();
    let parts: Vec<&[u8]> = rdns.iter().map(Vec::as_slice).collect();
    seq(&parts)
}

fn ca_name() -> Vec<u8> {
    name(&[
        attribute("2.5.4.10", &utf8("sigillum test PKI")),
        attribute("2.5.4.3", &utf8("sigillum test ECDSA CA")),
    ])
}

fn signer_name() -> Vec<u8> {
    name(&[
        attribute("2.5.4.10", &utf8("sigillum test PKI")),
        attribute("2.5.4.3", &utf8("sigillum test signer P-256")),
    ])
}

fn utc(text: &str) -> Vec<u8> {
    tlv(0x17, text.as_bytes())
}

fn generalized(text: &str) -> Vec<u8> {
    tlv(0x18, text.as_bytes())
}

/// `ecdsa-with-SHA384` (RFC 5758, section 3.2).
fn ecdsa_sha384() -> Vec<u8> {
    seq(&[&oid("1.2.840.10045.4.3.3")])
}

/// A P-256 `SubjectPublicKeyInfo` (RFC 5480, section 2) with a point of
/// fixed octets, which decoding does not check.
fn spki() -> Vec<u8> {
    let mut point = vec![0x00, 0x04];
    point.extend((0..64).map(|i| i as u8));
    seq(&[
        &seq(&[&oid("1.2.840.10045.2.1"), &oid("1.2.840.10045.3.1.7")]),
        &tlv(0x03, &point),
    ])
}

fn octets(contents: &[u8]) -> Vec<u8> {
    tlv(0x04, contents)
}

/// An `Extension`, with `critical` written only when TRUE.
fn extension(id: &str, critical: bool, value: &[u8]) -> Vec<u8> {
    let critical = if critical {
        vec![0x01, 0x01, 0xff]
    } else {
        Vec::new()
    };
    seq(&[&oid(id), &critical, &octets(value)])
}

fn uri(text: &str) -> Vec<u8> {
    tlv(0x86, text.as_bytes())
}

const SKI: &str = "2.5.29.14";
const AKI: &str = "2.5.29.35";
const KU: &str = "2.5.29.15";
const BC: &str = "2.5.29.19";
const EKU: &str = "2.5.29.37";
const AIA: &str = "1.3.6.1.5.5.7.1.1";
const CRLDP: &str = "2.5.29.31";
const NOCHECK: &str = "1.3.6.1.5.5.7.48.1.5";

fn crldp_value(points: &[Vec<u8>]) -> Vec<u8> {
    let parts: Vec<&[u8]> = points.iter().map(Vec::as_slice).collect();
    seq(&parts)
}

/// A distribution point with a full name of one URI.
fn full_name_point(text: &str) -> Vec<u8> {
    seq(&[&tlv(0xa0, &tlv(0xa0, &uri(text)))])
}

fn aia_value() -> Vec<u8> {
    seq(&[
        &seq(&[
            &oid("1.3.6.1.5.5.7.48.2"),
            &uri("http://example.invalid/ca.cer"),
        ]),
        &seq(&[
            &oid("1.3.6.1.5.5.7.48.1"),
            &uri("http://example.invalid/ocsp"),
        ]),
    ])
}

/// The parts of a certificate, each encoded, so that a test can change
/// one of them.
#[derive(Clone)]
struct Parts {
    version: Vec<u8>,
    serial: Vec<u8>,
    inner_algorithm: Vec<u8>,
    issuer: Vec<u8>,
    validity: Vec<u8>,
    subject: Vec<u8>,
    spki: Vec<u8>,
    unique_ids: Vec<u8>,
    extensions: Option<Vec<Vec<u8>>>,
    outer_algorithm: Vec<u8>,
    signature: Vec<u8>,
}

impl Parts {
    /// A version 3 certificate with every extension that sigillum
    /// decodes, as `sigillum-testpki` issues its signers.
    fn valid() -> Self {
        Self {
            version: tlv(0xa0, &[0x02, 0x01, 0x02]),
            serial: tlv(0x02, &[0x12, 0x01]),
            inner_algorithm: ecdsa_sha384(),
            issuer: ca_name(),
            validity: seq(&[&utc("290115100000Z"), &utc("320115100000Z")]),
            subject: signer_name(),
            spki: spki(),
            unique_ids: Vec::new(),
            extensions: Some(vec![
                extension(SKI, false, &octets(&[0xd6; 20])),
                extension(AKI, false, &seq(&[&tlv(0x80, &[0xc3; 20])])),
                extension(KU, true, &[0x03, 0x02, 0x06, 0xc0]),
                extension(BC, true, &seq(&[])),
                extension(EKU, false, &seq(&[&oid("1.3.6.1.5.5.7.3.9")])),
                extension(
                    CRLDP,
                    false,
                    &crldp_value(&[full_name_point("http://example.invalid/ca.crl")]),
                ),
                extension(AIA, false, &aia_value()),
                extension(NOCHECK, false, &[0x05, 0x00]),
            ]),
            outer_algorithm: ecdsa_sha384(),
            signature: tlv(
                0x03,
                &[0x00, 0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01],
            ),
        }
    }

    /// A version 1 certificate, without extensions.
    fn v1() -> Self {
        Self {
            version: Vec::new(),
            extensions: None,
            ..Self::valid()
        }
    }

    fn tbs(&self) -> Vec<u8> {
        let extensions = match &self.extensions {
            Some(list) => {
                let parts: Vec<&[u8]> = list.iter().map(Vec::as_slice).collect();
                tlv(0xa3, &seq(&parts))
            }
            None => Vec::new(),
        };
        seq(&[
            &self.version,
            &self.serial,
            &self.inner_algorithm,
            &self.issuer,
            &self.validity,
            &self.subject,
            &self.spki,
            &self.unique_ids,
            &extensions,
        ])
    }

    fn der(&self) -> Vec<u8> {
        seq(&[&self.tbs(), &self.outer_algorithm, &self.signature])
    }

    /// The certificate with one extension replaced.
    fn with_extension(mut self, index: usize, encoded: Vec<u8>) -> Self {
        if let Some(slot) = self
            .extensions
            .as_mut()
            .and_then(|list| list.get_mut(index))
        {
            *slot = encoded;
        }
        self
    }

    /// The certificate with one more extension.
    fn plus_extension(mut self, encoded: Vec<u8>) -> Self {
        self.extensions.get_or_insert_with(Vec::new).push(encoded);
        self
    }

    fn decode(&self) -> Result<Certificate, Error> {
        Certificate::from_der(&self.der(), &Limits::new())
    }
}

fn kind_of(result: Result<Certificate, Error>) -> Option<ErrorKind> {
    result.err().map(|error| error.kind())
}

fn assert_refused(parts: &Parts, kind: ErrorKind, message: &str) {
    let error = parts.decode().err();
    assert_eq!(error.as_ref().map(Error::kind), Some(kind), "{error:?}");
    assert_eq!(
        error.as_ref().map(Error::message),
        Some(message),
        "{error:?}"
    );
}

fn offset_of(error: &Error) -> Option<u64> {
    match error.location() {
        Some(Location::Offset(offset)) => Some(*offset),
        _ => None,
    }
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

// ---------------------------------------------------------------------
// The valid certificate.

#[test]
fn a_valid_certificate_gives_every_field() -> TestResult {
    let parts = Parts::valid();
    let der = parts.der();
    let certificate = Certificate::from_der(&der, &Limits::new())?;
    assert_eq!(certificate.as_der(), der.as_slice());
    assert_eq!(certificate.tbs_certificate(), parts.tbs().as_slice());
    assert_eq!(certificate.version(), CertificateVersion::V3);
    assert_eq!(certificate.serial_number(), [0x12, 0x01]);
    assert_eq!(
        certificate.signature_algorithm(),
        SignatureAlgorithm::Ecdsa(DigestAlgorithm::Sha384)
    );
    assert_eq!(certificate.issuer().as_der(), ca_name().as_slice());
    assert_eq!(certificate.subject().as_der(), signer_name().as_slice());
    let rdns = certificate.subject().rdns();
    assert_eq!(rdns.len(), 2);
    let first = rdns.first().and_then(|rdn| rdn.attributes().first());
    assert_eq!(
        first.map(AttributeTypeAndValue::attribute_type),
        ObjectIdentifier::known("2.5.4.10").as_ref()
    );
    assert_eq!(
        first.map(AttributeTypeAndValue::value_der),
        Some(utf8("sigillum test PKI").as_slice())
    );
    // 2029-01-15T10:00:00Z and 2032-01-15T10:00:00Z.
    assert_eq!(
        certificate.validity().not_before().unix_seconds(),
        1_863_165_600
    );
    assert_eq!(
        certificate.validity().not_after().unix_seconds(),
        1_957_773_600
    );
    assert_eq!(certificate.subject_public_key_info(), spki().as_slice());
    assert_eq!(
        certificate.signature_value(),
        [0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01]
    );
    assert_eq!(
        certificate.subject_key_identifier(),
        Some([0xd6; 20].as_slice())
    );
    let aki = certificate.authority_key_identifier().ok_or("no AKI")?;
    assert_eq!(aki.key_identifier(), Some([0xc3; 20].as_slice()));
    assert!(aki.authority_cert_issuer().is_none());
    assert!(aki.authority_cert_serial_number().is_none());
    let usage = certificate.key_usage().ok_or("no key usage")?;
    assert!(usage.contains(KeyUsageBit::DigitalSignature));
    assert!(usage.contains(KeyUsageBit::NonRepudiation));
    for bit in [
        KeyUsageBit::KeyEncipherment,
        KeyUsageBit::DataEncipherment,
        KeyUsageBit::KeyAgreement,
        KeyUsageBit::KeyCertSign,
        KeyUsageBit::CrlSign,
        KeyUsageBit::EncipherOnly,
        KeyUsageBit::DecipherOnly,
    ] {
        assert!(!usage.contains(bit), "{bit:?}");
    }
    let constraints = certificate
        .basic_constraints()
        .ok_or("no basic constraints")?;
    assert!(!constraints.is_ca());
    assert_eq!(constraints.path_len_constraint(), None);
    assert_eq!(
        certificate.extended_key_usage(),
        Some([ObjectIdentifier::known("1.3.6.1.5.5.7.3.9").ok_or("oid")?].as_slice())
    );
    let points = certificate.crl_distribution_points().ok_or("no CRLDP")?;
    assert_eq!(points.len(), 1);
    let point = points.first().ok_or("no point")?;
    assert!(point.reasons().is_none());
    assert!(point.crl_issuer().is_none());
    match point.distribution_point() {
        Some(DistributionPointName::FullName(names)) => match names.as_slice() {
            [GeneralName::Uri(text)] => assert_eq!(text, "http://example.invalid/ca.crl"),
            other => return Err(format!("{other:?}").into()),
        },
        other => return Err(format!("{other:?}").into()),
    }
    let access = certificate.authority_information_access().ok_or("no AIA")?;
    let methods: Vec<_> = access
        .iter()
        .map(AccessDescription::access_method)
        .collect();
    assert_eq!(
        methods,
        [
            &ObjectIdentifier::known("1.3.6.1.5.5.7.48.2").ok_or("oid")?,
            &ObjectIdentifier::known("1.3.6.1.5.5.7.48.1").ok_or("oid")?
        ]
    );
    assert!(matches!(
        access.last().map(AccessDescription::access_location),
        Some(GeneralName::Uri(text)) if text == "http://example.invalid/ocsp"
    ));
    assert!(certificate.ocsp_no_check());
    assert!(certificate.unrecognised_critical_extensions().is_empty());
    assert_eq!(certificate.clone(), certificate);
    Ok(())
}

#[test]
fn a_version_1_certificate_has_no_extension() -> TestResult {
    let certificate = Parts::v1().decode()?;
    assert_eq!(certificate.version(), CertificateVersion::V1);
    assert!(certificate.basic_constraints().is_none());
    assert!(certificate.key_usage().is_none());
    assert!(certificate.extended_key_usage().is_none());
    assert!(certificate.authority_key_identifier().is_none());
    assert!(certificate.subject_key_identifier().is_none());
    assert!(certificate.authority_information_access().is_none());
    assert!(certificate.crl_distribution_points().is_none());
    assert!(!certificate.ocsp_no_check());
    Ok(())
}

#[test]
fn certificates_are_equal_by_their_octets() -> TestResult {
    let one = Parts::valid().decode()?;
    let mut other = Parts::valid();
    other.serial = tlv(0x02, &[0x12, 0x02]);
    assert_ne!(one, other.decode()?);
    assert_eq!(one, Parts::valid().decode()?);
    Ok(())
}

// ---------------------------------------------------------------------
// Limits (ADR-0024, rules 1 and 2).

#[test]
fn the_size_limit_is_checked_before_decoding() -> TestResult {
    let der = Parts::valid().der();
    let len = u64::try_from(der.len())?;
    let at_limit = Limits::new().with_input_size(InputKind::Certificate, len)?;
    assert!(Certificate::from_der(&der, &at_limit).is_ok());
    let below = Limits::new().with_input_size(InputKind::Certificate, len - 1)?;
    let error = Certificate::from_der(&der, &below).err();
    assert_eq!(
        error.as_ref().map(Error::kind),
        Some(ErrorKind::LimitExceeded)
    );
    // Garbage one octet over the limit is refused by the limit, not read.
    let garbage = vec![0xff; der.len()];
    assert_eq!(
        kind_of(Certificate::from_der(&garbage, &below)),
        Some(ErrorKind::LimitExceeded)
    );
    Ok(())
}

#[test]
fn the_walk_runs_at_the_depth_of_the_limits() -> TestResult {
    let der = Parts::valid().der();
    // The certificate nests five constructed values deep: Certificate,
    // tbsCertificate, [3], Extensions and Extension, or Certificate,
    // tbsCertificate, Name, RelativeDistinguishedName and
    // AttributeTypeAndValue. Each extension value is walked on its own,
    // and the CRL distribution points nest four deep.
    let four = Limits::new().with_depth(EncodingKind::Der, 4)?;
    assert_eq!(
        kind_of(Certificate::from_der(&der, &four)),
        Some(ErrorKind::LimitExceeded)
    );
    let five = Limits::new().with_depth(EncodingKind::Der, 5)?;
    assert!(Certificate::from_der(&der, &five).is_ok());
    // An extension value deeper than the limit is refused, at its place.
    let deep = (0..6).fold(vec![0x05, 0x00], |inner, _| seq(&[&inner]));
    let parts = Parts::valid().plus_extension(extension("1.3.6.1.4.1.32473.9", false, &deep));
    let der = parts.der();
    let error = Certificate::from_der(&der, &five).err().ok_or("accepted")?;
    assert_eq!(error.kind(), ErrorKind::LimitExceeded);
    let at = find(&der, &deep).ok_or("not found")?;
    // The walk locates the value that opens one level too many, the
    // sixth SEQUENCE, after five headers of two octets.
    assert_eq!(offset_of(&error), Some(u64::try_from(at + 10)?));
    Ok(())
}

#[test]
fn the_number_of_values_is_bounded() -> TestResult {
    // Each attribute of a name adds four values: SET, SEQUENCE, OBJECT
    // IDENTIFIER and the value. A value that is a SEQUENCE of NULLs adds
    // one value for each NULL.
    let base = Parts::v1();
    let values = scan(&base.der(), false)?.values;
    let room = Certificate::MAXIMUM_VALUES - values;
    let filled = |extra: usize| {
        let mut parts = Parts::v1();
        let nulls: Vec<u8> = [0x05, 0x00].repeat(extra);
        let filler = attribute("2.5.4.3", &tlv(0x30, &nulls));
        // The filler attribute adds four values with no NULL.
        let mut subject = signer_name();
        let mut rdns = subject.split_off(2);
        rdns.extend(tlv(0x31, &filler));
        parts.subject = tlv(0x30, &rdns);
        parts
    };
    let at_limit = filled(room - 4);
    assert_eq!(
        scan(&at_limit.der(), false)?.values,
        Certificate::MAXIMUM_VALUES
    );
    assert!(at_limit.decode().is_ok());
    assert_refused(&filled(room - 3), ErrorKind::NotSupported, TOO_MANY_VALUES);
    Ok(())
}

#[test]
fn the_values_of_decoded_extensions_count_and_others_do_not() -> TestResult {
    let base = Parts::valid();
    let outer = scan(&base.der(), false)?.values;
    let mut extension_values = 0;
    for encoded in base.extensions.iter().flatten() {
        let mut reader = Values::new(encoded);
        let sequence = reader.expect()?;
        let mut fields = reader.within(&sequence);
        let mut value = fields.expect()?;
        while value.tag != 0x04 {
            value = fields.expect()?;
        }
        extension_values += scan(value.contents, false)?.values;
    }
    let room = Certificate::MAXIMUM_VALUES - outer - extension_values;
    // An extended key usage of n purposes holds 1 + n values in its
    // value, in place of the 2 of the valid certificate, and the same 3
    // values outside it.
    let with_purposes = |n: usize| {
        let purposes = oid("1.3.6.1.5.5.7.3.9").repeat(n);
        Parts::valid().with_extension(4, extension(EKU, false, &tlv(0x30, &purposes)))
    };
    assert!(with_purposes(room + 1).decode().is_ok());
    assert_refused(
        &with_purposes(room + 2),
        ErrorKind::NotSupported,
        TOO_MANY_VALUES,
    );
    // An extension that is not recognised is walked but not decoded, so
    // its values do not count.
    let nulls = tlv(0x30, &[0x05, 0x00].repeat(Certificate::MAXIMUM_VALUES));
    let unknown = Parts::valid().plus_extension(extension("1.3.6.1.4.1.32473.9", false, &nulls));
    assert!(unknown.decode().is_ok());
    Ok(())
}

// ---------------------------------------------------------------------
// Forms that x509-cert accepts and DER forbids (ITU-T X.690 (02/2021),
// clauses 10 and 11), refused by the round trip.

#[test]
fn ca_false_written_out_is_malformed() {
    let parts = Parts::valid().with_extension(3, extension(BC, true, &seq(&[&[0x01, 0x01, 0x00]])));
    assert_refused(
        &parts,
        ErrorKind::Malformed,
        "a certificate extension does not encode again to the same octets",
    );
}

#[test]
fn critical_false_written_out_is_malformed() {
    let value = octets(&[0xd6; 20]);
    let encoded = seq(&[&oid(SKI), &[0x01, 0x01, 0x00], &octets(&value)]);
    assert_refused(
        &Parts::valid().with_extension(0, encoded),
        ErrorKind::Malformed,
        ROUND_TRIP,
    );
}

#[test]
fn a_boolean_other_than_ff_is_malformed() {
    let encoded = seq(&[
        &oid(KU),
        &[0x01, 0x01, 0x01],
        &octets(&[0x03, 0x02, 0x06, 0xc0]),
    ]);
    assert_refused(
        &Parts::valid().with_extension(2, encoded),
        ErrorKind::Malformed,
        NOT_DECODED,
    );
}

#[test]
fn key_usage_bits_not_in_der_are_malformed() {
    for (value, message) in [
        // Unused bits that are not zero (clause 11.2.1).
        (
            vec![0x03, 0x02, 0x06, 0xc1],
            "an unused bit of a BIT STRING is not zero",
        ),
        // A trailing zero bit (clause 11.2.2).
        (
            vec![0x03, 0x02, 0x05, 0xc0],
            "a BIT STRING of named bits ends with a zero bit",
        ),
        (
            vec![0x03, 0x02, 0x00, 0x80],
            "a BIT STRING of named bits ends with a zero bit",
        ),
        // More than seven unused bits.
        (
            vec![0x03, 0x02, 0x08, 0x00],
            "a BIT STRING states more than seven unused bits",
        ),
    ] {
        let parts = Parts::valid().with_extension(2, extension(KU, true, &value));
        assert_refused(&parts, ErrorKind::Malformed, message);
    }
}

#[test]
fn a_relative_distinguished_name_out_of_order_is_malformed() {
    // Two attributes in one RDN, the larger encoding first (clause 11.6).
    let larger = attribute("2.5.4.10", &utf8("b"));
    let smaller = attribute("2.5.4.3", &utf8("a"));
    let mut parts = Parts::valid();
    parts.subject = seq(&[&tlv(0x31, &concat(&[&larger, &smaller]))]);
    assert_refused(&parts, ErrorKind::Malformed, ROUND_TRIP);
    parts.subject = seq(&[&tlv(0x31, &concat(&[&smaller, &larger]))]);
    assert!(parts.decode().is_ok());
}

#[test]
fn version_1_written_out_is_malformed() {
    let mut parts = Parts::v1();
    parts.version = tlv(0xa0, &[0x02, 0x01, 0x00]);
    assert_refused(&parts, ErrorKind::Malformed, ROUND_TRIP);
}

#[test]
fn a_generalized_time_before_2050_is_malformed() {
    // RFC 5280, section 4.1.2.5: dates through 2049 MUST be UTCTime.
    let mut parts = Parts::valid();
    parts.validity = seq(&[&generalized("20290115100000Z"), &utc("320115100000Z")]);
    assert_refused(&parts, ErrorKind::Malformed, ROUND_TRIP);
    parts.validity = seq(&[&utc("290115100000Z"), &generalized("20500101000000Z")]);
    assert!(parts.decode().is_ok());
}

#[test]
fn times_without_seconds_or_with_fractions_are_malformed() {
    for time in [
        utc("2901151000Z"),
        utc("290115100000+0100"),
        utc("290115240000Z"),
        utc("290230100000Z"),
        utc("290115100060Z"),
        generalized("20500101000000.5Z"),
        generalized("205001010000Z"),
    ] {
        let mut parts = Parts::valid();
        parts.validity = seq(&[&utc("290115100000Z"), &time]);
        assert_refused(&parts, ErrorKind::Malformed, NOT_DECODED);
    }
}

#[test]
fn integers_and_lengths_not_in_the_fewest_octets_are_malformed() {
    let mut parts = Parts::valid();
    parts.serial = tlv(0x02, &[0x00, 0x12, 0x01]);
    assert_refused(&parts, ErrorKind::Malformed, NOT_DECODED);
    // A length of one subsequent octet for 13 octets (clause 10.1).
    let mut parts = Parts::valid();
    parts.validity = seq(&[&[0x17, 0x81, 0x0d], b"290115100000Z", &utc("320115100000Z")]);
    assert_eq!(kind_of(parts.decode()), Some(ErrorKind::Malformed));
}

#[test]
fn a_constructed_octet_string_is_malformed() {
    // Clause 10.2.
    let value = tlv(0x24, &octets(&[0xd6; 20]));
    let encoded = seq(&[&oid(SKI), &value]);
    assert_refused(
        &Parts::valid().with_extension(0, encoded),
        ErrorKind::Malformed,
        NOT_DECODED,
    );
}

#[test]
fn what_the_walk_refuses_is_refused_first() {
    let der = Parts::valid().der();
    let mut trailing = der.clone();
    trailing.push(0x00);
    assert_eq!(
        Certificate::from_der(&trailing, &Limits::new())
            .err()
            .map(|e| e.message()),
        Some("bytes follow the outermost DER value")
    );
    let mut indefinite = der.clone();
    if let Some(octet) = indefinite.get_mut(1) {
        *octet = 0x80;
    }
    assert_eq!(
        kind_of(Certificate::from_der(&indefinite, &Limits::new())),
        Some(ErrorKind::Malformed)
    );
    assert_eq!(
        kind_of(Certificate::from_der(&[], &Limits::new())),
        Some(ErrorKind::Malformed)
    );
    assert_eq!(
        kind_of(Certificate::from_der(&[0x30, 0x00], &Limits::new())),
        Some(ErrorKind::Malformed)
    );
}

#[test]
fn unused_bits_of_kept_bit_strings_must_be_zero() {
    let mut parts = Parts::valid();
    parts.signature = tlv(0x03, &[0x01, 0x30, 0x01]);
    assert_refused(&parts, ErrorKind::Malformed, BIT_PADDING);
    parts.signature = tlv(0x03, &[0x01, 0x30, 0x02]);
    assert_refused(&parts, ErrorKind::Malformed, SIGNATURE_BITS);
    let mut parts = Parts::valid();
    let mut key = spki();
    if let Some(last) = key.last_mut() {
        *last = 0x3f;
    }
    // The point as a BIT STRING with one unused bit, set.
    if let Some(unused) = key.get_mut(25) {
        *unused = 0x01;
    }
    parts.spki = key;
    assert_refused(&parts, ErrorKind::Malformed, BIT_PADDING);
    let mut parts = Parts::valid();
    parts.unique_ids = tlv(0x81, &[0x01, 0x81]);
    assert_refused(&parts, ErrorKind::Malformed, BIT_PADDING);
    parts.unique_ids = tlv(0x82, &[0x01, 0x80]);
    assert!(parts.decode().is_ok());
}

// ---------------------------------------------------------------------
// The structural rules of RFC 5280, section 4.1.

#[test]
fn the_inner_and_outer_signature_algorithms_must_be_the_same() -> TestResult {
    let mut parts = Parts::valid();
    parts.inner_algorithm = seq(&[&oid("1.2.840.10045.4.3.2")]);
    let der = parts.der();
    let error = Certificate::from_der(&der, &Limits::new())
        .err()
        .ok_or("accepted")?;
    assert_eq!(error.message(), ALGORITHMS_DIFFER);
    assert_eq!(
        offset_of(&error),
        Some(u64::try_from(
            find(&der, &parts.inner_algorithm).ok_or("at")?
        )?)
    );
    // NULL parameters written in one only differ too.
    let mut parts = Parts::valid();
    parts.inner_algorithm = seq(&[&oid("1.2.840.113549.1.1.11"), &[0x05, 0x00]]);
    parts.outer_algorithm = seq(&[&oid("1.2.840.113549.1.1.11")]);
    assert_refused(&parts, ErrorKind::Malformed, ALGORITHMS_DIFFER);
    Ok(())
}

#[test]
fn the_signature_algorithm_is_decoded_by_signature_algorithm() -> TestResult {
    let mut parts = Parts::valid();
    // An unrecognised algorithm is not supported.
    parts.inner_algorithm = seq(&[&oid("1.3.6.1.4.1.32473.1.2")]);
    parts.outer_algorithm = parts.inner_algorithm.clone();
    let der = parts.der();
    let error = Certificate::from_der(&der, &Limits::new())
        .err()
        .ok_or("accepted")?;
    assert_eq!(error.kind(), ErrorKind::NotSupported);
    let at = der.len() - parts.signature.len() - parts.outer_algorithm.len();
    assert_eq!(offset_of(&error), Some(u64::try_from(at)?));
    // An excluded one decodes, and is refused when it is used.
    parts.inner_algorithm = seq(&[&oid("1.2.840.10045.4.1")]);
    parts.outer_algorithm = parts.inner_algorithm.clone();
    let certificate = parts.decode()?;
    assert!(!certificate.signature_algorithm().is_supported());
    // Malformed parameters are malformed.
    parts.inner_algorithm = seq(&[&oid("1.2.840.10045.4.3.3"), &[0x05, 0x00]]);
    parts.outer_algorithm = parts.inner_algorithm.clone();
    assert_eq!(kind_of(parts.decode()), Some(ErrorKind::Malformed));
    Ok(())
}

#[test]
fn extensions_require_version_3() {
    let mut parts = Parts::valid();
    parts.version = tlv(0xa0, &[0x02, 0x01, 0x01]);
    assert_refused(&parts, ErrorKind::Malformed, EXTENSIONS_NOT_V3);
    parts.version = Vec::new();
    assert_refused(&parts, ErrorKind::Malformed, EXTENSIONS_NOT_V3);
}

#[test]
fn unique_identifiers_require_version_2_or_3() -> TestResult {
    let mut parts = Parts::v1();
    parts.unique_ids = tlv(0x81, &[0x00, 0x01]);
    assert_refused(&parts, ErrorKind::Malformed, UNIQUE_ID_V1);
    parts.version = tlv(0xa0, &[0x02, 0x01, 0x01]);
    assert_eq!(parts.decode()?.version(), CertificateVersion::V2);
    parts.unique_ids = concat(&[&tlv(0x81, &[0x00, 0x01]), &tlv(0x82, &[0x00, 0x02])]);
    assert_eq!(parts.decode()?.version(), CertificateVersion::V2);
    parts.version = tlv(0xa0, &[0x02, 0x01, 0x02]);
    assert_eq!(parts.decode()?.version(), CertificateVersion::V3);
    // Version 4, the value 3, does not exist.
    parts.version = tlv(0xa0, &[0x02, 0x01, 0x03]);
    assert_eq!(kind_of(parts.decode()), Some(ErrorKind::Malformed));
    Ok(())
}

#[test]
fn the_serial_number_must_be_positive() -> TestResult {
    let mut parts = Parts::valid();
    for serial in [vec![0x00], vec![0xff], vec![0x80, 0x00]] {
        parts.serial = tlv(0x02, &serial);
        assert_refused(&parts, ErrorKind::Malformed, SERIAL_NOT_POSITIVE);
    }
    parts.serial = tlv(0x02, &[0x01]);
    assert_eq!(parts.decode()?.serial_number(), [0x01]);
    // Twenty octets, and twenty-one with the leading zero octet that
    // x509-cert allows, decode; twenty-two do not.
    let mut twenty = vec![0x7f];
    twenty.extend([0xff; 19]);
    parts.serial = tlv(0x02, &twenty);
    assert_eq!(parts.decode()?.serial_number(), twenty.as_slice());
    let mut twenty_one = vec![0x00];
    twenty_one.extend([0xff; 20]);
    parts.serial = tlv(0x02, &twenty_one);
    assert_eq!(parts.decode()?.serial_number(), twenty_one.as_slice());
    let mut twenty_two = vec![0x01];
    twenty_two.extend([0xff; 21]);
    parts.serial = tlv(0x02, &twenty_two);
    assert_refused(&parts, ErrorKind::Malformed, NOT_DECODED);
    Ok(())
}

#[test]
fn the_issuer_must_not_be_empty_and_the_subject_may_be() -> TestResult {
    let mut parts = Parts::valid();
    parts.issuer = seq(&[]);
    assert_refused(&parts, ErrorKind::Malformed, EMPTY_ISSUER);
    let mut parts = Parts::valid();
    parts.subject = seq(&[]);
    let certificate = parts.decode()?;
    assert!(certificate.subject().is_empty());
    assert_eq!(certificate.subject().as_der(), [0x30, 0x00]);
    Ok(())
}

#[test]
fn an_empty_relative_distinguished_name_is_malformed() -> TestResult {
    let mut parts = Parts::valid();
    parts.subject = seq(&[&tlv(0x31, &[])]);
    let der = parts.der();
    let error = Certificate::from_der(&der, &Limits::new())
        .err()
        .ok_or("accepted")?;
    assert_eq!(
        error.message(),
        "a relative distinguished name has no attribute"
    );
    // Located at the subject.
    let at = find(&der, &parts.subject).ok_or("at")?;
    assert_eq!(offset_of(&error), Some(u64::try_from(at)?));
    Ok(())
}

#[test]
fn attribute_types_go_through_object_identifier() -> TestResult {
    // An arc of 2^28 in an attribute type is not supported (DIV-2); the
    // walk refuses it first.
    let mut parts = Parts::valid();
    parts.subject = seq(&[&tlv(
        0x31,
        &seq(&[
            &tlv(0x06, &[0x2b, 0x81, 0x80, 0x80, 0x80, 0x00]),
            &utf8("x"),
        ]),
    )]);
    assert_eq!(kind_of(parts.decode()), Some(ErrorKind::NotSupported));
    // One that const-oid does not parse, 2.999.3, is not supported.
    parts.subject = seq(&[&tlv(
        0x31,
        &seq(&[&tlv(0x06, &[0x88, 0x37, 0x03]), &utf8("x")]),
    )]);
    let der = parts.der();
    let error = Certificate::from_der(&der, &Limits::new())
        .err()
        .ok_or("accepted")?;
    assert_eq!(error.kind(), ErrorKind::NotSupported);
    assert_eq!(
        error.message(),
        "const-oid does not parse an object identifier"
    );
    Ok(())
}

#[test]
fn the_extensions_must_not_be_empty() {
    let mut parts = Parts::valid();
    parts.extensions = Some(Vec::new());
    assert_refused(&parts, ErrorKind::Malformed, NO_EXTENSION);
}

#[test]
fn an_extension_must_not_appear_twice() -> TestResult {
    let duplicate = extension(SKI, false, &octets(&[0xd7; 20]));
    let parts = Parts::valid().plus_extension(duplicate.clone());
    let der = parts.der();
    let error = Certificate::from_der(&der, &Limits::new())
        .err()
        .ok_or("accepted")?;
    assert_eq!(
        error.message(),
        "a certificate extension appears more than once"
    );
    assert_eq!(
        offset_of(&error),
        Some(u64::try_from(find(&der, &duplicate).ok_or("at")?)?)
    );
    // An unrecognised extension twice too.
    let unknown = extension("1.3.6.1.4.1.32473.9", false, &[0x05, 0x00]);
    let parts = Parts::valid()
        .plus_extension(unknown.clone())
        .plus_extension(unknown);
    assert_eq!(kind_of(parts.decode()), Some(ErrorKind::Malformed));
    Ok(())
}

// ---------------------------------------------------------------------
// Extensions.

#[test]
fn an_unrecognised_critical_extension_is_recorded_not_refused() -> TestResult {
    let id = "1.3.6.1.4.1.32473.1.1";
    let parts = Parts::valid()
        .plus_extension(extension(id, true, &[0x05, 0x00]))
        .plus_extension(extension("1.3.6.1.4.1.32473.1.2", false, &[0x05, 0x00]));
    let certificate = parts.decode()?;
    assert_eq!(
        certificate.unrecognised_critical_extensions(),
        [ObjectIdentifier::known(id).ok_or("oid")?]
    );
    // A recognised critical extension is not recorded, nor is one that is
    // not yet decoded but recognised by RFC 5280, such as the certificate
    // policies, which is recorded like any other unrecognised extension.
    let policies = extension("2.5.29.32", true, &seq(&[&seq(&[&oid("2.5.29.32.0")])]));
    let certificate = Parts::valid().plus_extension(policies).decode()?;
    assert_eq!(
        certificate.unrecognised_critical_extensions(),
        [ObjectIdentifier::known("2.5.29.32").ok_or("oid")?]
    );
    Ok(())
}

#[test]
fn every_extension_value_is_walked() -> TestResult {
    // An unrecognised extension whose value is not DER.
    let parts = Parts::valid().plus_extension(extension(
        "1.3.6.1.4.1.32473.9",
        false,
        &[0x30, 0x80, 0x00, 0x00],
    ));
    let der = parts.der();
    let error = Certificate::from_der(&der, &Limits::new())
        .err()
        .ok_or("accepted")?;
    assert_eq!(error.message(), "a DER length has the indefinite form");
    // Located at the value, from the start of the certificate
    // (criterion 6).
    let at = find(&der, &[0x30, 0x80, 0x00, 0x00]).ok_or("at")?;
    assert_eq!(offset_of(&error), Some(u64::try_from(at)?));
    // An object identifier with an arc of 2^28 in it, as in the policies
    // of pki/signer-large-policy-arc, is not supported (DIV-2).
    let large = seq(&[&seq(&[&tlv(
        0x06,
        &[0x2b, 0x06, 0x81, 0x80, 0x80, 0x80, 0x00],
    )])]);
    let parts = Parts::valid().plus_extension(extension("2.5.29.32", false, &large));
    let der = parts.der();
    let error = Certificate::from_der(&der, &Limits::new())
        .err()
        .ok_or("accepted")?;
    assert_eq!(error.kind(), ErrorKind::NotSupported);
    let at = find(&der, &large).ok_or("at")?;
    assert_eq!(offset_of(&error), Some(u64::try_from(at + 4)?));
    // Bytes after the value of a recognised extension.
    let mut value = octets(&[0xd6; 20]);
    value.push(0x00);
    let parts = Parts::valid().with_extension(0, extension(SKI, false, &value));
    assert_refused(
        &parts,
        ErrorKind::Malformed,
        "bytes follow the outermost DER value",
    );
    Ok(())
}

#[test]
fn errors_in_an_extension_value_count_from_the_certificate() -> TestResult {
    // x509-cert refuses a malformed key purpose: an INTEGER in place of
    // an object identifier, at offset 2 of the value.
    let value = seq(&[&oid("1.3.6.1.5.5.7.3.9"), &[0x02, 0x01, 0x01]]);
    let parts = Parts::valid().with_extension(4, extension(EKU, false, &value));
    let der = parts.der();
    let error = Certificate::from_der(&der, &Limits::new())
        .err()
        .ok_or("accepted")?;
    assert_eq!(
        error.message(),
        "x509-cert does not decode a certificate extension"
    );
    let at = u64::try_from(find(&der, &value).ok_or("at")?)?;
    let inner = offset_of(&error).ok_or("no offset")?;
    assert!(
        inner >= at && inner < at + u64::try_from(value.len())?,
        "{inner} {at}"
    );
    // A refusal without a location of its own is located at the value.
    let parts = Parts::valid().with_extension(4, extension(EKU, false, &seq(&[])));
    let der = parts.der();
    let error = Certificate::from_der(&der, &Limits::new())
        .err()
        .ok_or("accepted")?;
    assert_eq!(
        error.message(),
        "a certificate extension holds an empty SEQUENCE OF"
    );
    let encoded = extension(EKU, false, &seq(&[]));
    let at = find(&der, &encoded).ok_or("at")? + encoded.len() - 2;
    assert_eq!(offset_of(&error), Some(u64::try_from(at)?));
    Ok(())
}

#[test]
fn basic_constraints_follow_rfc_5280() -> TestResult {
    let with = |value: Vec<u8>| Parts::valid().with_extension(3, extension(BC, true, &value));
    let ca = with(seq(&[&[0x01, 0x01, 0xff], &[0x02, 0x01, 0x00]])).decode()?;
    let constraints = ca.basic_constraints().ok_or("none")?;
    assert!(constraints.is_ca());
    assert_eq!(constraints.path_len_constraint(), Some(0));
    let ca = with(seq(&[&[0x01, 0x01, 0xff], &[0x02, 0x02, 0x00, 0xff]])).decode()?;
    assert_eq!(
        ca.basic_constraints().and_then(|c| c.path_len_constraint()),
        Some(255)
    );
    let ca = with(seq(&[&[0x01, 0x01, 0xff]])).decode()?;
    assert_eq!(
        ca.basic_constraints()
            .map(|c| (c.is_ca(), c.path_len_constraint())),
        Some((true, None))
    );
    // pathLenConstraint without cA.
    assert_refused(
        &with(seq(&[&[0x02, 0x01, 0x00]])),
        ErrorKind::Malformed,
        "a pathLenConstraint is present without cA",
    );
    // Negative.
    assert_refused(
        &with(seq(&[&[0x01, 0x01, 0xff], &[0x02, 0x01, 0xff]])),
        ErrorKind::Malformed,
        "x509-cert does not decode a certificate extension",
    );
    // Above 255, valid but not supported.
    for len in [vec![0x01, 0x00], vec![0x7f, 0xff, 0xff, 0xff]] {
        let value = seq(&[&[0x01, 0x01, 0xff], &tlv(0x02, &len)]);
        assert_refused(
            &with(value),
            ErrorKind::NotSupported,
            "a pathLenConstraint above 255 is not supported",
        );
    }
    // Above 255 and not in the fewest octets is malformed.
    let value = seq(&[&[0x01, 0x01, 0xff], &tlv(0x02, &[0x00, 0x01, 0x00])]);
    assert_eq!(kind_of(with(value).decode()), Some(ErrorKind::Malformed));
    // Not a SEQUENCE.
    assert_eq!(
        kind_of(with(vec![0x05, 0x00]).decode()),
        Some(ErrorKind::Malformed)
    );
    Ok(())
}

#[test]
fn key_usage_follows_rfc_5280() -> TestResult {
    let with = |value: Vec<u8>| Parts::valid().with_extension(2, extension(KU, true, &value));
    // keyCertSign and cRLSign.
    let usage = with(vec![0x03, 0x02, 0x01, 0x06])
        .decode()?
        .key_usage()
        .ok_or("none")?;
    assert!(usage.contains(KeyUsageBit::KeyCertSign));
    assert!(usage.contains(KeyUsageBit::CrlSign));
    assert!(!usage.contains(KeyUsageBit::DigitalSignature));
    // Every named bit, decipherOnly in a second octet.
    let usage = with(vec![0x03, 0x03, 0x07, 0xff, 0x80])
        .decode()?
        .key_usage()
        .ok_or("none")?;
    for bit in [
        KeyUsageBit::DigitalSignature,
        KeyUsageBit::NonRepudiation,
        KeyUsageBit::KeyEncipherment,
        KeyUsageBit::DataEncipherment,
        KeyUsageBit::KeyAgreement,
        KeyUsageBit::KeyCertSign,
        KeyUsageBit::CrlSign,
        KeyUsageBit::EncipherOnly,
        KeyUsageBit::DecipherOnly,
    ] {
        assert!(usage.contains(bit), "{bit:?}");
    }
    // No bit set (RFC 5280, section 4.2.1.3).
    assert_refused(
        &with(vec![0x03, 0x01, 0x00]),
        ErrorKind::Malformed,
        "a key usage extension sets no bit",
    );
    // A bit that is not named, bit 9, which X.680, clause 22.6, permits.
    assert_refused(
        &with(vec![0x03, 0x03, 0x06, 0x00, 0x40]),
        ErrorKind::NotSupported,
        "a BIT STRING of named bits sets a bit that is not named",
    );
    // Not a BIT STRING.
    assert_refused(
        &with(vec![0x04, 0x01, 0x80]),
        ErrorKind::Malformed,
        "x509-cert does not decode a certificate extension",
    );
    Ok(())
}

#[test]
fn list_extensions_hold_at_least_one_element() {
    for (index, id) in [(4, EKU), (5, CRLDP), (6, AIA)] {
        let parts = Parts::valid().with_extension(index, extension(id, false, &seq(&[])));
        assert_refused(
            &parts,
            ErrorKind::Malformed,
            "a certificate extension holds an empty SEQUENCE OF",
        );
    }
}

#[test]
fn authority_key_identifier_follows_x509() -> TestResult {
    let issuer = tlv(0xa1, &tlv(0xa4, &ca_name()));
    let serial = tlv(0x82, &[0x10, 0x01]);
    let with =
        |fields: &[&[u8]]| Parts::valid().with_extension(1, extension(AKI, false, &seq(fields)));
    let certificate = with(&[&tlv(0x80, &[0x01]), &issuer, &serial]).decode()?;
    let aki = certificate.authority_key_identifier().ok_or("none")?;
    assert_eq!(aki.key_identifier(), Some([0x01].as_slice()));
    assert_eq!(
        aki.authority_cert_serial_number(),
        Some([0x10, 0x01].as_slice())
    );
    match aki.authority_cert_issuer() {
        Some([GeneralName::DirectoryName(name)]) => assert_eq!(name.as_der(), ca_name().as_slice()),
        other => return Err(format!("{other:?}").into()),
    }
    let message = "an authority key identifier has only one of authorityCertIssuer and authorityCertSerialNumber";
    assert_refused(&with(&[&issuer]), ErrorKind::Malformed, message);
    assert_refused(&with(&[&serial]), ErrorKind::Malformed, message);
    // An empty AKI is allowed by its ASN.1.
    assert!(with(&[]).decode()?.authority_key_identifier().is_some());
    // An empty GeneralNames.
    assert_refused(
        &with(&[&tlv(0xa1, &[]), &serial]),
        ErrorKind::Malformed,
        "a GeneralNames has no general name",
    );
    Ok(())
}

#[test]
fn crl_distribution_points_follow_rfc_5280() -> TestResult {
    let with = |points: &[Vec<u8>]| {
        Parts::valid().with_extension(5, extension(CRLDP, false, &crldp_value(points)))
    };
    // A distribution point with only reasons, or with nothing.
    let reasons = tlv(0x81, &[0x07, 0x80]);
    let message = "a distribution point has neither distributionPoint nor cRLIssuer";
    assert_refused(&with(&[seq(&[&reasons])]), ErrorKind::Malformed, message);
    assert_refused(&with(&[seq(&[])]), ErrorKind::Malformed, message);
    // An empty fullName and an empty nameRelativeToCRLIssuer.
    assert_refused(
        &with(&[seq(&[&tlv(0xa0, &tlv(0xa0, &[]))])]),
        ErrorKind::Malformed,
        "a GeneralNames has no general name",
    );
    assert_refused(
        &with(&[seq(&[&tlv(0xa0, &tlv(0xa1, &[]))])]),
        ErrorKind::Malformed,
        "a relative distinguished name has no attribute",
    );
    // Every field, and a name relative to the CRL issuer.
    let crl_issuer = tlv(0xa2, &tlv(0xa4, &ca_name()));
    let relative = tlv(0xa0, &tlv(0xa1, &attribute("2.5.4.3", &utf8("CRL 1"))));
    let reasons = tlv(0x81, &[0x05, 0x60]);
    let certificate = with(&[
        seq(&[&relative, &reasons, &crl_issuer]),
        seq(&[&crl_issuer]),
    ])
    .decode()?;
    let points = certificate.crl_distribution_points().ok_or("none")?;
    let [first, second] = points else {
        return Err("two points expected".into());
    };
    match first.distribution_point() {
        Some(DistributionPointName::NameRelativeToCrlIssuer(rdn)) => {
            assert_eq!(rdn.attributes().len(), 1);
        }
        other => return Err(format!("{other:?}").into()),
    }
    let flags = first.reasons().ok_or("no reasons")?;
    assert!(flags.contains(ReasonFlag::KeyCompromise));
    assert!(flags.contains(ReasonFlag::CaCompromise));
    for flag in [
        ReasonFlag::Unused,
        ReasonFlag::AffiliationChanged,
        ReasonFlag::Superseded,
        ReasonFlag::CessationOfOperation,
        ReasonFlag::CertificateHold,
        ReasonFlag::PrivilegeWithdrawn,
        ReasonFlag::AaCompromise,
    ] {
        assert!(!flags.contains(flag), "{flag:?}");
    }
    assert!(matches!(
        first.crl_issuer(),
        Some([GeneralName::DirectoryName(_)])
    ));
    assert!(second.distribution_point().is_none());
    // Every reason, aACompromise in the second octet.
    let all = tlv(0x81, &[0x07, 0xff, 0x80]);
    let certificate = with(&[seq(&[&all, &crl_issuer])]).decode()?;
    let flags = certificate
        .crl_distribution_points()
        .and_then(|p| p.first())
        .and_then(DistributionPoint::reasons)
        .ok_or("none")?;
    for flag in [
        ReasonFlag::Unused,
        ReasonFlag::KeyCompromise,
        ReasonFlag::CaCompromise,
        ReasonFlag::AffiliationChanged,
        ReasonFlag::Superseded,
        ReasonFlag::CessationOfOperation,
        ReasonFlag::CertificateHold,
        ReasonFlag::PrivilegeWithdrawn,
        ReasonFlag::AaCompromise,
    ] {
        assert!(flags.contains(flag), "{flag:?}");
    }
    // A reason that is not named, bit 9, is not supported; reasons not in
    // DER are malformed.
    assert_refused(
        &with(&[seq(&[&tlv(0x81, &[0x06, 0x00, 0x40]), &crl_issuer])]),
        ErrorKind::NotSupported,
        "a BIT STRING of named bits sets a bit that is not named",
    );
    assert_refused(
        &with(&[seq(&[&tlv(0x81, &[0x06, 0x41]), &crl_issuer])]),
        ErrorKind::Malformed,
        "an unused bit of a BIT STRING is not zero",
    );
    Ok(())
}

#[test]
fn general_names_are_converted() -> TestResult {
    let names = [
        tlv(
            0xa0,
            &concat(&[&oid("1.3.6.1.4.1.32473.2"), &tlv(0xa0, &utf8("other"))]),
        ),
        tlv(0x81, b"user@example.invalid"),
        tlv(0x82, b"example.invalid"),
        tlv(0xa4, &ca_name()),
        tlv(0xa5, &tlv(0xa1, &utf8("party"))),
        uri("http://example.invalid/"),
        tlv(0x87, &[192, 0, 2, 1]),
        tlv(
            0x88,
            ObjectIdentifier::known("1.3.6.1.4.1.32473.3")
                .ok_or("oid")?
                .as_contents(),
        ),
    ];
    let points: Vec<Vec<u8>> = names
        .iter()
        .map(|n| seq(&[&tlv(0xa0, &tlv(0xa0, n))]))
        .collect();
    let parts = Parts::valid().with_extension(5, extension(CRLDP, false, &crldp_value(&points)));
    let certificate = parts.decode()?;
    let converted: Vec<&GeneralName> = certificate
        .crl_distribution_points()
        .ok_or("none")?
        .iter()
        .filter_map(|point| match point.distribution_point() {
            Some(DistributionPointName::FullName(names)) => names.first(),
            _ => None,
        })
        .collect();
    let [other, email, dns, directory, edi, link, ip, registered] = converted.as_slice() else {
        return Err("eight names expected".into());
    };
    assert!(matches!(other, GeneralName::OtherName { type_id, value }
        if Some(type_id) == ObjectIdentifier::known("1.3.6.1.4.1.32473.2").as_ref() && *value == utf8("other")));
    assert!(matches!(email, GeneralName::Rfc822Name(text) if text == "user@example.invalid"));
    assert!(matches!(dns, GeneralName::DnsName(text) if text == "example.invalid"));
    assert!(matches!(directory, GeneralName::DirectoryName(name) if name.as_der() == ca_name()));
    assert!(matches!(edi, GeneralName::EdiPartyName(der) if *der == names[4]));
    assert!(matches!(link, GeneralName::Uri(text) if text == "http://example.invalid/"));
    assert!(matches!(ip, GeneralName::IpAddress(octets) if octets == &[192, 0, 2, 1]));
    assert!(matches!(registered, GeneralName::RegisteredId(id)
        if Some(id) == ObjectIdentifier::known("1.3.6.1.4.1.32473.3").as_ref()));
    // A registeredID under its implicit tag is checked as the walk checks
    // object identifiers (ADR-0024, rule 4.4).
    for (contents, kind) in [
        (vec![0x2b, 0x80, 0x01], ErrorKind::Malformed),
        (
            vec![0x2b, 0x81, 0x80, 0x80, 0x80, 0x00],
            ErrorKind::NotSupported,
        ),
    ] {
        let point = seq(&[&tlv(0xa0, &tlv(0xa0, &tlv(0x88, &contents)))]);
        let parts =
            Parts::valid().with_extension(5, extension(CRLDP, false, &crldp_value(&[point])));
        assert_eq!(kind_of(parts.decode()), Some(kind));
    }
    // A URI that is not IA5.
    let point = seq(&[&tlv(0xa0, &tlv(0xa0, &tlv(0x86, &[0xc3, 0xa9])))]);
    let parts = Parts::valid().with_extension(5, extension(CRLDP, false, &crldp_value(&[point])));
    assert_eq!(kind_of(parts.decode()), Some(ErrorKind::Malformed));
    Ok(())
}

#[test]
fn ocsp_no_check_is_null() {
    for value in [vec![0x05, 0x01, 0x00], vec![0x04, 0x00], vec![0x30, 0x00]] {
        let parts = Parts::valid().with_extension(7, extension(NOCHECK, false, &value));
        assert_refused(
            &parts,
            ErrorKind::Malformed,
            "the value of id-pkix-ocsp-nocheck is not NULL",
        );
    }
}

#[test]
fn recognised_extensions_encode_again_to_their_octets() {
    // A subject key identifier with a non-minimal length is refused by
    // der; one with the constructed form too. Each recognised extension
    // with an INTEGER where a structure is expected is malformed.
    for (index, id) in [(0, SKI), (1, AKI), (4, EKU), (5, CRLDP), (6, AIA)] {
        let parts = Parts::valid().with_extension(index, extension(id, false, &[0x02, 0x01, 0x01]));
        assert_eq!(kind_of(parts.decode()), Some(ErrorKind::Malformed), "{id}");
    }
}

// ---------------------------------------------------------------------
// Valid encodings that x509-cert and der refuse: not supported
// (criterion 7; the note of 2026-11-29 in ADR-0011).

#[test]
fn a_utc_time_of_1950_to_1969_is_not_supported() {
    for time in ["500101000000Z", "600229235959Z", "691231235959Z"] {
        for first in [true, false] {
            let mut parts = Parts::valid();
            parts.validity = if first {
                seq(&[&utc(time), &utc("320115100000Z")])
            } else {
                seq(&[&utc("290115100000Z"), &utc(time)])
            };
            assert_refused(
                &parts,
                ErrorKind::NotSupported,
                "a UTCTime of 1950 to 1969 is not supported",
            );
        }
    }
    // Not a valid date, so malformed.
    for time in [
        "610229000000Z",
        "601301000000Z",
        "600100000000Z",
        "600101240000Z",
        "6001010000Z",
    ] {
        let mut parts = Parts::valid();
        parts.validity = seq(&[&utc(time), &utc("320115100000Z")]);
        assert_refused(&parts, ErrorKind::Malformed, NOT_DECODED);
    }
}

#[test]
fn values_of_universal_types_that_der_does_not_decode_are_not_supported() {
    let message = "a value of a universal type that der does not decode is not supported";
    for value in [
        // UniversalString, a choice of DirectoryString (RFC 5280,
        // section 4.1.2.4), "AB" in UCS-4.
        tlv(0x1c, &[0, 0, 0, 0x41, 0, 0, 0, 0x42]),
        tlv(0x19, b"graphic"),
        tlv(0x07, b"descriptor"),
        tlv(0x0e, b"2029-01-15"),
        tlv(0x28, &seq(&[])),
        tlv(0x2b, &seq(&[])),
        tlv(0x3d, &seq(&[])),
        // DATE, UNIVERSAL 31, in the high tag number form.
        concat(&[&[0x1f, 0x1f, 0x08], b"20290115"]),
    ] {
        let mut parts = Parts::valid();
        parts.subject = name(&[attribute("2.5.4.3", &value)]);
        assert_refused(&parts, ErrorKind::NotSupported, message);
    }
    // In the parameters of the public key algorithm too.
    let mut parts = Parts::valid();
    parts.spki = seq(&[
        &seq(&[&oid("1.2.840.10045.2.1"), &tlv(0x1c, &[])]),
        &tlv(0x03, &[0x00, 0x04]),
    ]);
    assert_refused(&parts, ErrorKind::NotSupported, message);
    // In a general name of an extension.
    let edi = tlv(0xa5, &tlv(0xa1, &tlv(0x1c, &[0, 0, 0, 0x41])));
    let point = seq(&[&tlv(0xa0, &tlv(0xa0, &edi))]);
    let parts = Parts::valid().with_extension(5, extension(CRLDP, false, &crldp_value(&[point])));
    assert_refused(&parts, ErrorKind::NotSupported, message);
}

#[test]
fn an_x400_address_is_not_supported() {
    let x400 = tlv(0xa3, &seq(&[&seq(&[])]));
    let message = "an x400Address general name is not supported";
    let point = seq(&[&tlv(0xa0, &tlv(0xa0, &x400))]);
    let parts = Parts::valid().with_extension(5, extension(CRLDP, false, &crldp_value(&[point])));
    assert_refused(&parts, ErrorKind::NotSupported, message);
    let aki = seq(&[&tlv(0xa1, &x400), &tlv(0x82, &[0x01])]);
    let parts = Parts::valid().with_extension(1, extension(AKI, false, &aki));
    assert_refused(&parts, ErrorKind::NotSupported, message);
    let aia = seq(&[&seq(&[&oid("1.3.6.1.5.5.7.48.2"), &x400])]);
    let parts = Parts::valid().with_extension(6, extension(AIA, false, &aia));
    assert_refused(&parts, ErrorKind::NotSupported, message);
}

// ---------------------------------------------------------------------
// The helpers.

#[test]
fn early_utc_times_are_recognised_exactly() {
    for valid in [
        "500101000000Z",
        "520229000000Z",
        "690430235959Z",
        "551231000000Z",
    ] {
        assert!(is_early_utc_time(valid.as_bytes()), "{valid}");
    }
    for invalid in [
        "490101000000Z",
        "700101000000Z",
        "510229000000Z",
        "500431000000Z",
        "500001000000Z",
        "501301000000Z",
        "500100000000Z",
        "500101240000Z",
        "500101006000Z",
        "500101000060Z",
        "500101000000",
        "5001010000Z",
        "50010100000Z",
        "5001010000000Z",
        "50010100000aZ",
        "50 101000000Z",
        "",
        "Z",
    ] {
        assert!(!is_early_utc_time(invalid.as_bytes()), "{invalid}");
    }
}

#[test]
fn named_bits_follow_x690() -> TestResult {
    assert_eq!(named_bits(&[0x00], 9)?, 0);
    assert_eq!(named_bits(&[0x07, 0x80], 9)?, 1);
    assert_eq!(named_bits(&[0x00, 0x01], 9)?, 1 << 7);
    assert_eq!(named_bits(&[0x07, 0xff, 0x80], 9)?, 0x1ff);
    assert_eq!(named_bits(&[0x06, 0x00, 0x40], 10)?, 1 << 9);
    for malformed in [
        &[][..],
        &[0x01],
        &[0x08, 0x80],
        &[0x01, 0x81],
        &[0x01, 0x00],
        &[0x00, 0x00],
    ] {
        assert_eq!(
            named_bits(malformed, 9).err().map(|e| e.kind()),
            Some(ErrorKind::Malformed),
            "{malformed:?}"
        );
    }
    assert_eq!(
        named_bits(&[0x06, 0x00, 0x40], 9).err().map(|e| e.kind()),
        Some(ErrorKind::NotSupported)
    );
    // A bit beyond 31 is never shifted out.
    let mut long = vec![0x07];
    long.extend([0x00; 4]);
    long.push(0x80);
    assert_eq!(
        named_bits(&long, 64).err().map(|e| e.kind()),
        Some(ErrorKind::NotSupported)
    );
    Ok(())
}

#[test]
fn the_scan_counts_every_value_once() -> TestResult {
    let value = seq(&[&seq(&[&[0x05, 0x00]]), &octets(&seq(&[&[0x05, 0x00]]))]);
    // SEQUENCE, SEQUENCE, NULL, OCTET STRING; not the contents of the
    // OCTET STRING.
    let found = scan(&value, false)?;
    assert_eq!(found.values, 4);
    assert!(found.undecoded.is_none());
    // The context-specific tag [3] is an x400Address only in general
    // names.
    let x400 = tlv(0xa3, &[]);
    assert!(scan(&x400, false)?.undecoded.is_none());
    assert_eq!(
        scan(&x400, true)?.undecoded.map(|e| e.kind()),
        Some(ErrorKind::NotSupported)
    );
    // The first undecoded value is reported, with its offset.
    let two = seq(&[&[0x05, 0x00], &tlv(0x1c, &[]), &utc("600101000000Z")]);
    let found = scan(&two, false)?;
    assert_eq!(found.undecoded.as_ref().and_then(offset_of), Some(4));
    Ok(())
}

#[test]
fn validity_includes_both_ends() -> TestResult {
    let certificate = Parts::valid().decode()?;
    let validity = certificate.validity();
    for (seconds, inside) in [
        (1_863_165_599, false),
        (1_863_165_600, true),
        (1_957_773_600, true),
        (1_957_773_601, false),
    ] {
        assert_eq!(
            validity.contains(UnixTime::from_seconds(seconds)?),
            inside,
            "{seconds}"
        );
    }
    Ok(())
}

// ---------------------------------------------------------------------
// Properties.

/// An arbitrary attribute value of a type that der decodes, as a
/// UTF8String or PrintableString.
fn attribute_value() -> impl Strategy<Value = Vec<u8>> {
    prop_oneof![
        "[a-zA-Z0-9 ]{1,40}".prop_map(|text| utf8(&text)),
        "[A-Z]{2}".prop_map(|text| tlv(0x13, text.as_bytes())),
    ]
}

proptest! {
    #[test]
    fn names_keep_their_attributes(
        values in proptest::collection::vec(attribute_value(), 1..12),
        types in proptest::collection::vec(0u32..40, 12),
    ) {
        let attributes: Vec<Vec<u8>> = values
            .iter()
            .zip(&types)
            .map(|(value, arc)| attribute(&format!("2.5.4.{arc}"), value))
            .collect();
        let mut parts = Parts::valid();
        parts.subject = name(&attributes);
        let certificate = parts.decode().map_err(|e| TestCaseError::fail(e.to_string()))?;
        let rdns = certificate.subject().rdns();
        prop_assert_eq!(rdns.len(), attributes.len());
        for ((rdn, value), arc) in rdns.iter().zip(&values).zip(&types) {
            let [decoded] = rdn.attributes() else {
                return Err(TestCaseError::fail("one attribute expected"));
            };
            prop_assert_eq!(decoded.value_der(), value.as_slice());
            let expected = ObjectIdentifier::known(&format!("2.5.4.{arc}"));
            prop_assert_eq!(Some(decoded.attribute_type()), expected.as_ref());
        }
    }

    #[test]
    fn validity_times_are_those_of_der(
        not_before in 0i64..2_524_607_999,
        not_after in 2_524_608_000i64..253_402_300_799,
    ) {
        let utc_time = der::asn1::UtcTime::from_unix_duration(std::time::Duration::from_secs(not_before.unsigned_abs()))
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
        let generalized_time = der::asn1::GeneralizedTime::from_unix_duration(std::time::Duration::from_secs(not_after.unsigned_abs()))
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
        let mut parts = Parts::valid();
        parts.validity = seq(&[
            &utc_time.to_der().map_err(|e| TestCaseError::fail(e.to_string()))?,
            &generalized_time.to_der().map_err(|e| TestCaseError::fail(e.to_string()))?,
        ]);
        let certificate = parts.decode().map_err(|e| TestCaseError::fail(e.to_string()))?;
        prop_assert_eq!(certificate.validity().not_before().unix_seconds(), not_before);
        prop_assert_eq!(certificate.validity().not_after().unix_seconds(), not_after);
    }

    #[test]
    fn early_utc_times_are_not_supported(
        year in 50u32..70,
        month in 1u32..13,
        day in 1u32..29,
        hour in 0u32..24,
        minute in 0u32..60,
        second in 0u32..60,
    ) {
        let text = format!("{year:02}{month:02}{day:02}{hour:02}{minute:02}{second:02}Z");
        let mut parts = Parts::valid();
        parts.validity = seq(&[&utc(&text), &utc("320115100000Z")]);
        prop_assert_eq!(kind_of(parts.decode()), Some(ErrorKind::NotSupported));
    }

    #[test]
    fn any_change_of_one_octet_is_decoded_again_or_refused(index in 0usize..1024, octet in any::<u8>()) {
        let mut der = Parts::valid().der();
        let len = der.len();
        if let Some(slot) = der.get_mut(index % len) {
            *slot = octet;
        }
        match Certificate::from_der(&der, &Limits::new()) {
            Ok(certificate) => {
                prop_assert_eq!(certificate.as_der(), der.as_slice());
                let again = Certificate::from_der(certificate.as_der(), &Limits::new())
                    .map_err(|e| TestCaseError::fail(e.to_string()))?;
                prop_assert_eq!(again, certificate);
            }
            Err(error) => prop_assert!(matches!(
                error.kind(),
                ErrorKind::Malformed | ErrorKind::NotSupported | ErrorKind::LimitExceeded
            ), "{error}"),
        }
    }

    #[test]
    fn a_truncated_certificate_is_refused(cut in 1usize..400) {
        let der = Parts::valid().der();
        let end = der.len().saturating_sub(cut);
        prop_assert!(Certificate::from_der(der.get(..end).unwrap_or_default(), &Limits::new()).is_err());
    }
}
