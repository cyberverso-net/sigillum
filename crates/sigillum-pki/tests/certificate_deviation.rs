//! The deviations that `Certificate::from_der` accepts with a record
//! (ADR-0028, decision 1): each is detected on the original octets, the
//! certificate keeps those octets, and each case that stays refused is
//! refused as before.

use proptest::prelude::*;
use sigillum_pki::{
    Certificate, Deviation, DeviationKind, Error, ErrorKind, ExcludedSignature, KeyUsageBit,
    Limits, ObjectIdentifier, SignatureAlgorithm,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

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

fn seq(parts: &[&[u8]]) -> Vec<u8> {
    tlv(0x30, &parts.concat())
}

fn oid(dotted: &str) -> Vec<u8> {
    ObjectIdentifier::known(dotted)
        .map(|oid| tlv(0x06, oid.as_contents()))
        .unwrap_or_default()
}

/// An `Extension` with `critical` written as `critical`, if any.
fn extension(id: &str, critical: Option<&[u8]>, value: &[u8]) -> Vec<u8> {
    seq(&[&oid(id), critical.unwrap_or_default(), &tlv(0x04, value)])
}

/// A name of one attribute of `attribute_type` with `value`.
fn single(attribute_type: &str, value: &[u8]) -> Vec<u8> {
    seq(&[&tlv(0x31, &seq(&[&oid(attribute_type), value]))])
}

const KU: &str = "2.5.29.15";
const BC: &str = "2.5.29.19";
const SKI: &str = "2.5.29.14";
const AKI: &str = "2.5.29.35";
const UNRECOGNISED: &str = "1.3.6.1.4.1.32473.9";

/// The signature value of every certificate of the tests, an
/// `ECDSA-Sig-Value`.
const SIGNATURE: &[u8] = &[0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01];

/// `ecdsa-with-SHA384` (RFC 5758, section 3.2), parameters absent.
fn ecdsa_sha384() -> Vec<u8> {
    seq(&[&oid("1.2.840.10045.4.3.3")])
}

/// The parts of a certificate that the tests change.
#[derive(Clone)]
struct Parts {
    serial: Vec<u8>,
    algorithm: Vec<u8>,
    outer_algorithm: Option<Vec<u8>>,
    issuer: Vec<u8>,
    validity: Vec<u8>,
    subject: Vec<u8>,
    key: Vec<u8>,
    extensions: Vec<Vec<u8>>,
    /// A value whose length is written with one octet more than DER
    /// allows.
    widened: Option<Widened>,
}

/// The values of the structure of the certificate that [`Parts`] can
/// write with a length not in the fewest octets.
#[derive(Clone, Copy)]
enum Widened {
    Certificate,
    Tbs,
    List,
    Extensions,
}

/// `encoded` with its length in one octet more, a leading zero octet,
/// which DER forbids (ITU-T X.690 (02/2021), clause 10.1).
fn widened(encoded: &[u8]) -> Vec<u8> {
    let (tag, rest) = encoded.split_first().unwrap_or((&0, &[]));
    let (length, contents): (Vec<u8>, &[u8]) = match rest.split_first() {
        Some((&first, after)) if first & 0x80 != 0 => {
            let count = usize::from(first & 0x7f);
            (after[..count].to_vec(), &after[count..])
        }
        Some((&first, after)) => (vec![first], after),
        None => (vec![], &[]),
    };
    let mut out = vec![
        *tag,
        0x80 | u8::try_from(length.len() + 1).unwrap_or(0),
        0x00,
    ];
    out.extend(length);
    out.extend_from_slice(contents);
    out
}

impl Parts {
    fn valid() -> Self {
        Self {
            serial: tlv(0x02, &[0x12, 0x01]),
            algorithm: ecdsa_sha384(),
            outer_algorithm: None,
            issuer: single("2.5.4.3", &tlv(0x0c, b"issuer")),
            validity: seq(&[&tlv(0x17, b"290115100000Z"), &tlv(0x17, b"320115100000Z")]),
            subject: single("2.5.4.3", &tlv(0x0c, b"signer")),
            key: Self::spki(),
            widened: None,
            extensions: vec![
                extension(SKI, None, &tlv(0x04, &[0xd6; 20])),
                extension(KU, Some(&[0x01, 0x01, 0xff]), &[0x03, 0x02, 0x06, 0xc0]),
            ],
        }
    }

    fn spki() -> Vec<u8> {
        let mut point = vec![0x00, 0x04];
        point.extend([0x11; 64]);
        seq(&[
            &seq(&[&oid("1.2.840.10045.2.1"), &oid("1.2.840.10045.3.1.7")]),
            &tlv(0x03, &point),
        ])
    }

    fn tbs(&self) -> Vec<u8> {
        let spki = self.key.clone();
        let extensions: Vec<&[u8]> = self.extensions.iter().map(Vec::as_slice).collect();
        let mut sequence = seq(&extensions);
        if matches!(self.widened, Some(Widened::Extensions)) {
            sequence = widened(&sequence);
        }
        let mut list = tlv(0xa3, &sequence);
        if matches!(self.widened, Some(Widened::List)) {
            list = widened(&list);
        }
        let tbs = seq(&[
            &tlv(0xa0, &[0x02, 0x01, 0x02]),
            &self.serial,
            &self.algorithm,
            &self.issuer,
            &self.validity,
            &self.subject,
            &spki,
            &list,
        ]);
        if matches!(self.widened, Some(Widened::Tbs)) {
            widened(&tbs)
        } else {
            tbs
        }
    }

    fn der(&self) -> Vec<u8> {
        let outer = self.outer_algorithm.as_ref().unwrap_or(&self.algorithm);
        let der = seq(&[
            &self.tbs(),
            outer,
            &tlv(0x03, &[&[0x00][..], SIGNATURE].concat()),
        ]);
        if matches!(self.widened, Some(Widened::Certificate)) {
            widened(&der)
        } else {
            der
        }
    }

    fn decode(&self) -> Result<Certificate, Error> {
        Certificate::from_der(&self.der(), &Limits::new())
    }

    fn with_extension(mut self, encoded: Vec<u8>) -> Self {
        self.extensions.push(encoded);
        self
    }
}

fn kind(parts: &Parts) -> Option<ErrorKind> {
    parts.decode().err().map(|error| error.kind())
}

/// The offset of the only occurrence of `needle` in `haystack`.
fn unique(haystack: &[u8], needle: &[u8]) -> Result<u64, Box<dyn std::error::Error>> {
    let mut found = haystack
        .windows(needle.len())
        .enumerate()
        .filter(|(_, window)| *window == needle)
        .map(|(at, _)| at);
    let at = found.next().ok_or("not found")?;
    if found.next().is_some() {
        return Err("found twice".into());
    }
    Ok(u64::try_from(at)?)
}

fn record(deviations: &[Deviation]) -> Vec<(DeviationKind, u64)> {
    deviations
        .iter()
        .map(|deviation| (deviation.kind(), deviation.offset()))
        .collect()
}

/// Decodes `parts`, checks that the certificate keeps the original
/// octets, and returns it.
fn accepted(parts: &Parts) -> Result<Certificate, Box<dyn std::error::Error>> {
    let der = parts.der();
    let certificate = Certificate::from_der(&der, &Limits::new())?;
    assert_eq!(certificate.as_der(), der.as_slice());
    assert_eq!(certificate.tbs_certificate(), parts.tbs().as_slice());
    assert_eq!(certificate.issuer().as_der(), parts.issuer.as_slice());
    assert_eq!(certificate.subject().as_der(), parts.subject.as_slice());
    assert_eq!(certificate.serial_number(), &parts.serial[2..]);
    assert_eq!(certificate.subject_public_key_info(), parts.key.as_slice());
    assert_eq!(certificate.signature_value(), SIGNATURE);
    Ok(certificate)
}

#[test]
fn a_certificate_without_deviations_records_none() -> TestResult {
    assert!(accepted(&Parts::valid())?.deviations().is_empty());
    Ok(())
}

#[test]
fn characters_outside_the_set_of_their_type_are_recorded() -> TestResult {
    // ITU-T X.680 (02/2021), clause 41, Tables 8 to 10, and clauses 41.15
    // and 41.16; ITU-T X.690 (02/2021), clauses 8.23.8 and 8.23.9 (DIV-18).
    for value in [
        tlv(0x13, b"*.example"),
        tlv(0x13, "ñ".as_bytes()),
        tlv(0x12, b"12 a"),
        tlv(0x16, &[0x41, 0x80]),
        tlv(0x1a, &[0x7f]),
        tlv(0x1a, &[0xe1]),
        tlv(0x0c, &[0xc3, 0x28]),
        tlv(0x0c, &[0xff]),
        // A surrogate, FFFE, FFFF and a signature in first place.
        tlv(0x1e, &[0x00, 0x41, 0xd8, 0x00]),
        tlv(0x1e, &[0xdf, 0xff]),
        tlv(0x1e, &[0xff, 0xfe]),
        tlv(0x1e, &[0xff, 0xff]),
        tlv(0x1e, &[0xfe, 0xff, 0x00, 0x41]),
        // Clause 8.23.9 c): SHIFT IN and SHIFT OUT; a) b) e) f): an escape
        // sequence; c): SS3.
        tlv(0x1e, &[0x00, 0x0f]),
        tlv(0x1e, &[0x00, 0x41, 0x00, 0x0e]),
        tlv(0x1e, &[0x00, 0x1b, 0x00, 0x28, 0x00, 0x42]),
        tlv(0x1e, &[0x00, 0x8f, 0x00, 0x41]),
    ] {
        // As an attribute of a type that RFC 5280, Appendix A.1, does not
        // define, so that only the character set is at fault.
        let parts = Parts {
            subject: single("2.5.4.13", &value),
            ..Parts::valid()
        };
        let certificate = accepted(&parts)?;
        let at = unique(&parts.der(), &value)?;
        assert_eq!(
            record(certificate.deviations()),
            [(DeviationKind::CharacterSet, at)],
            "{value:02x?}"
        );
        let attribute = &certificate.subject().rdns()[0].attributes()[0];
        assert_eq!(attribute.value_der(), value.as_slice());
    }
    Ok(())
}

#[test]
fn control_functions_outside_the_recorded_list_are_not_recorded() -> TestResult {
    // Line feed, carriage return and tab are among the useful control
    // functions that NOTE 1 of clause 8.23.9 keeps.
    // SS2 and the 8-bit CONTROL SEQUENCE INTRODUCER, which clause 8.23.9
    // does not name, are neither refused nor recorded.
    for value in [
        tlv(0x1e, &[0x00, 0x0a, 0x00, 0x0d, 0x00, 0x09, 0x00, 0x41]),
        tlv(0x1e, &[0x00, 0x41, 0x00, 0x8e]),
        tlv(0x1e, &[0x00, 0x9b, 0x00, 0x41]),
    ] {
        let parts = Parts {
            subject: single("2.5.4.13", &value),
            ..Parts::valid()
        };
        assert!(accepted(&parts)?.deviations().is_empty(), "{value:02x?}");
    }
    Ok(())
}

#[test]
fn a_string_of_a_length_impossible_for_its_type_stays_malformed() {
    for value in [
        tlv(0x1e, &[0x00, 0x41, 0x00]),
        tlv(0x1e, &[0x00]),
        tlv(0x1c, &[0x00, 0x00, 0x41]),
    ] {
        let parts = Parts {
            subject: single("2.5.4.13", &value),
            ..Parts::valid()
        };
        assert_eq!(kind(&parts), Some(ErrorKind::Malformed), "{value:02x?}");
    }
}

/// A certificate with a CRL distribution point whose `fullName` is the
/// general name `name`.
fn with_point(name: &[u8]) -> Parts {
    let point = seq(&[&tlv(0xa0, &tlv(0xa0, name))]);
    Parts::valid().with_extension(extension("2.5.29.31", None, &seq(&[&point])))
}

#[test]
fn characters_in_strings_that_x509_cert_decodes_stay_malformed() -> TestResult {
    // x509-cert decodes the IA5String general names and the
    // DirectoryString of an ediPartyName itself, and der refuses a
    // character outside the set as it does so.
    let party = |value: &[u8]| tlv(0xa5, &tlv(0xa1, value));
    for name in [
        tlv(0x86, &[b'a', 0x80]),
        tlv(0x82, &[b'a', 0xff]),
        party(&tlv(0x13, b"a@b")),
        party(&tlv(0x0c, &[0xff])),
        party(&tlv(0x1e, &[0xd8, 0x00])),
        party(&tlv(0x1e, &[0xff, 0xff])),
    ] {
        let parts = with_point(&name);
        assert_eq!(kind(&parts), Some(ErrorKind::Malformed), "{name:02x?}");
    }
    // der keeps a BMPString with FFFE, a signature FEFF or a control
    // function as it is, so the check of contents records it.
    for value in [
        tlv(0x1e, &[0x00, 0x41, 0xff, 0xfe]),
        tlv(0x1e, &[0xfe, 0xff, 0x00, 0x41]),
        tlv(0x1e, &[0x00, 0x41, 0x00, 0x1b]),
    ] {
        let parts = with_point(&party(&value));
        let certificate = accepted(&parts)?;
        let at = unique(&parts.der(), &value)?;
        assert_eq!(
            record(certificate.deviations()),
            [(DeviationKind::CharacterSet, at)],
            "{value:02x?}"
        );
    }
    Ok(())
}

#[test]
fn attribute_syntax_faults_are_recorded() -> TestResult {
    // RFC 5280, Appendix A.1 (ADR-0028, decision 1): each type or size
    // fault.
    for (attribute_type, value) in [
        ("2.5.4.6", tlv(0x0c, b"IT")),
        ("2.5.4.6", tlv(0x13, b"ITA")),
        ("2.5.4.6", tlv(0x13, b"I")),
        ("2.5.4.3", tlv(0x0c, b"")),
        ("2.5.4.3", tlv(0x16, b"name")),
        ("2.5.4.5", tlv(0x0c, b"123")),
        ("2.5.4.5", tlv(0x13, b"")),
        ("0.9.2342.19200300.100.1.25", tlv(0x13, b"example")),
        ("1.2.840.113549.1.9.1", tlv(0x0c, b"a@example.invalid")),
        ("1.2.840.113549.1.9.1", tlv(0x16, b"")),
        ("2.5.4.46", tlv(0x0c, b"q")),
        ("2.5.4.3", seq(&[&tlv(0x0c, b"name")])),
    ] {
        let parts = Parts {
            subject: single(attribute_type, &value),
            ..Parts::valid()
        };
        let certificate = accepted(&parts)?;
        let at = unique(&parts.der(), &parts.subject)? + 2 + 2 + 2;
        let at = at + u64::try_from(oid(attribute_type).len())?;
        assert_eq!(
            record(certificate.deviations()),
            [(DeviationKind::AttributeSyntax, at)],
            "{attribute_type} {value:02x?}"
        );
    }
    Ok(())
}

#[test]
fn a_syntax_fault_in_an_extension_is_located_in_the_certificate() -> TestResult {
    // A directoryName in authorityCertIssuer, with a country name of
    // three characters.
    let country = tlv(0x13, b"ITA");
    let directory = single("2.5.4.6", &country);
    let value = seq(&[
        &tlv(0x80, &[0x01]),
        &tlv(0xa1, &tlv(0xa4, &directory)),
        &tlv(0x82, &[0x01]),
    ]);
    let parts = Parts::valid().with_extension(extension(AKI, None, &value));
    let certificate = accepted(&parts)?;
    assert_eq!(
        record(certificate.deviations()),
        [(
            DeviationKind::AttributeSyntax,
            unique(&parts.der(), &country)?
        )]
    );
    Ok(())
}

#[test]
fn a_character_and_a_syntax_fault_in_one_value_are_both_recorded() -> TestResult {
    let value = tlv(0x0c, &[0xff, 0xfe]);
    let parts = Parts {
        subject: single("2.5.4.6", &value),
        ..Parts::valid()
    };
    let certificate = accepted(&parts)?;
    let at = unique(&parts.der(), &value)?;
    let mut kinds = record(certificate.deviations());
    kinds.sort_by_key(|(kind, _)| format!("{kind:?}"));
    assert_eq!(
        kinds,
        [
            (DeviationKind::AttributeSyntax, at),
            (DeviationKind::CharacterSet, at)
        ]
    );
    Ok(())
}

/// `ecdsa-with-SHA384` with NULL parameters.
fn ecdsa_sha384_null() -> Vec<u8> {
    seq(&[&oid("1.2.840.10045.4.3.3"), &[0x05, 0x00]])
}

#[test]
fn ecdsa_with_null_parameters_is_recorded_once() -> TestResult {
    // RFC 5758, section 3.2: the parameters "MUST be omitted".
    for (id, digest) in [
        ("1.2.840.10045.4.3.2", sigillum_pki::DigestAlgorithm::Sha256),
        ("1.2.840.10045.4.3.3", sigillum_pki::DigestAlgorithm::Sha384),
        ("1.2.840.10045.4.3.4", sigillum_pki::DigestAlgorithm::Sha512),
    ] {
        let algorithm = seq(&[&oid(id), &[0x05, 0x00]]);
        let parts = Parts {
            algorithm: algorithm.clone(),
            ..Parts::valid()
        };
        let certificate = accepted(&parts)?;
        assert_eq!(
            certificate.signature_algorithm(),
            SignatureAlgorithm::Ecdsa(digest)
        );
        // The inner algorithm comes first; its NULL is recorded.
        let der = parts.der();
        let inner = der
            .windows(algorithm.len())
            .position(|window| window == algorithm)
            .ok_or("not found")?;
        assert_eq!(
            record(certificate.deviations()),
            [(
                DeviationKind::AlgorithmNullParameters,
                u64::try_from(inner + algorithm.len() - 2)?
            )]
        );
        // SignatureAlgorithm::from_der, for other callers, is unchanged.
        assert_eq!(
            SignatureAlgorithm::from_der(&algorithm, &Limits::new())
                .err()
                .map(|error| error.kind()),
            Some(ErrorKind::Malformed)
        );
    }
    Ok(())
}

#[test]
fn other_parameters_of_ecdsa_stay_malformed() {
    for algorithm in [
        seq(&[&oid("1.2.840.10045.4.3.3"), &[0x02, 0x01, 0x00]]),
        seq(&[&oid("1.2.840.10045.4.3.3"), &[0x04, 0x00]]),
        seq(&[&oid("1.3.101.112"), &[0x05, 0x00]]),
    ] {
        let parts = Parts {
            algorithm,
            ..Parts::valid()
        };
        assert_eq!(kind(&parts), Some(ErrorKind::Malformed));
    }
    // NULL in one of the two algorithms only: they differ.
    let parts = Parts {
        outer_algorithm: Some(ecdsa_sha384_null()),
        ..Parts::valid()
    };
    assert_eq!(
        parts.decode().err().map(|error| error.message()),
        Some("the signature algorithm of tbsCertificate differs from signatureAlgorithm")
    );
}

#[test]
fn an_explicit_ca_false_is_recorded() -> TestResult {
    // ITU-T X.690 (02/2021), clause 11.5: a DEFAULT value is not encoded.
    let value = seq(&[&[0x01, 0x01, 0x00]]);
    let parts = Parts::valid().with_extension(extension(BC, Some(&[0x01, 0x01, 0xff]), &value));
    let certificate = accepted(&parts)?;
    let constraints = certificate.basic_constraints().ok_or("no constraints")?;
    assert!(!constraints.is_ca());
    assert_eq!(constraints.path_len_constraint(), None);
    assert_eq!(
        record(certificate.deviations()),
        [(
            DeviationKind::ExplicitDefault,
            unique(&parts.der(), &value)? + 2
        )]
    );
    Ok(())
}

#[test]
fn an_explicit_critical_false_is_recorded() -> TestResult {
    let encoded = extension(UNRECOGNISED, Some(&[0x01, 0x01, 0x00]), &[0x05, 0x00]);
    let parts = Parts::valid().with_extension(encoded.clone());
    let certificate = accepted(&parts)?;
    assert!(certificate.unrecognised_critical_extensions().is_empty());
    let at = unique(&parts.der(), &encoded)? + 2 + u64::try_from(oid(UNRECOGNISED).len())?;
    assert_eq!(
        record(certificate.deviations()),
        [(DeviationKind::ExplicitDefault, at)]
    );
    // On a recognised extension, the value is still decoded.
    let mut parts = Parts::valid();
    parts.extensions[1] = extension(KU, Some(&[0x01, 0x01, 0x00]), &[0x03, 0x02, 0x06, 0xc0]);
    let certificate = accepted(&parts)?;
    assert!(
        certificate
            .key_usage()
            .is_some_and(|usage| usage.contains(sigillum_pki::KeyUsageBit::NonRepudiation))
    );
    assert_eq!(certificate.deviations().len(), 1);
    Ok(())
}

#[test]
fn a_boolean_true_other_than_ff_stays_malformed() {
    let parts = Parts::valid().with_extension(extension(BC, None, &seq(&[&[0x01, 0x01, 0x01]])));
    assert_eq!(kind(&parts), Some(ErrorKind::Malformed));
    let parts = Parts::valid().with_extension(extension(
        UNRECOGNISED,
        Some(&[0x01, 0x01, 0x01]),
        &[0x05, 0x00],
    ));
    assert_eq!(kind(&parts), Some(ErrorKind::Malformed));
}

#[test]
fn a_path_length_without_ca_is_kept_as_encoded() -> TestResult {
    // "The pathLenConstraint field is meaningful only if the cA boolean is
    // asserted ..." (RFC 5280, section 4.2.1.9): the value is kept for path
    // validation to ignore and report, with cA absent, and with cA FALSE
    // written out, which is recorded only as an explicit default.
    let absent = seq(&[&[0x02, 0x01, 0x00]]);
    let parts = Parts::valid().with_extension(extension(BC, None, &absent));
    let certificate = accepted(&parts)?;
    let constraints = certificate.basic_constraints().ok_or("no constraints")?;
    assert_eq!(
        (constraints.is_ca(), constraints.path_len_constraint()),
        (false, Some(0))
    );
    assert!(certificate.deviations().is_empty());
    let written = seq(&[&[0x01, 0x01, 0x00], &[0x02, 0x01, 0x07]]);
    let parts = Parts::valid().with_extension(extension(BC, Some(&[0x01, 0x01, 0xff]), &written));
    let certificate = accepted(&parts)?;
    let constraints = certificate.basic_constraints().ok_or("no constraints")?;
    assert_eq!(
        (constraints.is_ca(), constraints.path_len_constraint()),
        (false, Some(7))
    );
    assert_eq!(
        record(certificate.deviations()),
        [(
            DeviationKind::ExplicitDefault,
            unique(&parts.der(), &written)? + 2
        )]
    );
    Ok(())
}

#[test]
fn the_seed_with_a_path_length_without_ca_is_accepted() -> TestResult {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/fuzz/seeds/certificate/path-len-without-ca.der"
    );
    let der = std::fs::read(path)?;
    let certificate = Certificate::from_der(&der, &Limits::new())?;
    assert_eq!(certificate.as_der(), der.as_slice());
    assert_eq!(
        certificate
            .basic_constraints()
            .map(|c| (c.is_ca(), c.path_len_constraint())),
        Some((false, Some(0)))
    );
    assert!(certificate.deviations().is_empty());
    Ok(())
}

#[test]
fn a_path_length_above_255_is_not_supported_with_or_without_ca() {
    // DIV-12 applies whatever cA says: absent, FALSE written out, or TRUE.
    for value in [
        seq(&[&[0x02, 0x02, 0x01, 0x00]]),
        seq(&[&[0x01, 0x01, 0x00], &[0x02, 0x02, 0x01, 0x00]]),
        seq(&[&[0x01, 0x01, 0xff], &[0x02, 0x02, 0x01, 0x00]]),
    ] {
        let parts = Parts::valid().with_extension(extension(BC, None, &value));
        assert_eq!(
            parts.decode().err().map(|error| error.message()),
            Some("a pathLenConstraint above 255 is not supported"),
            "{value:02x?}"
        );
    }
}

#[test]
fn trailing_zero_bits_of_a_key_usage_are_recorded() -> TestResult {
    // ITU-T X.690 (02/2021), clause 11.2.2, as the run found them.
    use sigillum_pki::KeyUsageBit as Bit;
    for (bits, set, deviated) in [
        (
            vec![0x03, 0x02, 0x01, 0x40],
            vec![Bit::NonRepudiation],
            true,
        ),
        (
            vec![0x03, 0x02, 0x00, 0x06],
            vec![Bit::KeyCertSign, Bit::CrlSign],
            true,
        ),
        (
            vec![0x03, 0x02, 0x00, 0xc0],
            vec![Bit::DigitalSignature, Bit::NonRepudiation],
            true,
        ),
        (
            vec![0x03, 0x03, 0x07, 0x80, 0x00],
            vec![Bit::DigitalSignature],
            true,
        ),
        (
            vec![0x03, 0x03, 0x00, 0x80, 0x80],
            vec![Bit::DigitalSignature, Bit::DecipherOnly],
            true,
        ),
        // In DER, no deviation.
        (
            vec![0x03, 0x03, 0x07, 0x80, 0x80],
            vec![Bit::DigitalSignature, Bit::DecipherOnly],
            false,
        ),
    ] {
        let mut parts = Parts::valid();
        parts.extensions[1] = extension(KU, Some(&[0x01, 0x01, 0xff]), &bits);
        let certificate = accepted(&parts)?;
        let usage = certificate.key_usage().ok_or("no key usage")?;
        for bit in [
            Bit::DigitalSignature,
            Bit::NonRepudiation,
            Bit::KeyEncipherment,
            Bit::DataEncipherment,
            Bit::KeyAgreement,
            Bit::KeyCertSign,
            Bit::CrlSign,
            Bit::EncipherOnly,
            Bit::DecipherOnly,
        ] {
            assert_eq!(
                usage.contains(bit),
                set.contains(&bit),
                "{bits:02x?} {bit:?}"
            );
        }
        let at = unique(&parts.der(), &parts.extensions[1])? + 2 + 5 + 3 + 2;
        let expected: &[(DeviationKind, u64)] = if deviated {
            &[(DeviationKind::TrailingZeroBits, at)]
        } else {
            &[]
        };
        assert_eq!(record(certificate.deviations()), expected, "{bits:02x?}");
    }
    Ok(())
}

#[test]
fn other_faults_of_named_bits_stay_malformed() {
    for bits in [
        // An unused bit set (clause 11.2.1), also with a zero octet
        // before it that trailing zero bits would remove.
        vec![0x03, 0x02, 0x06, 0xc1],
        vec![0x03, 0x03, 0x01, 0x80, 0x01],
        // More than seven unused bits.
        vec![0x03, 0x02, 0x08, 0x00],
        // No bit at all, once the trailing zero bits are removed (RFC 5280,
        // section 4.2.1.3).
        vec![0x03, 0x02, 0x07, 0x00],
        vec![0x03, 0x01, 0x00],
    ] {
        let mut parts = Parts::valid();
        parts.extensions[1] = extension(KU, None, &bits);
        assert_eq!(kind(&parts), Some(ErrorKind::Malformed), "{bits:02x?}");
    }
    // Trailing zero bits are a deviation of a key usage only: in the
    // reasons of a distribution point they stay malformed.
    let point = seq(&[
        &tlv(
            0xa0,
            &tlv(0xa0, &tlv(0x86, b"http://example.invalid/ca.crl")),
        ),
        &[0x81, 0x02, 0x00, 0x40],
    ]);
    let parts = Parts::valid().with_extension(extension("2.5.29.31", None, &seq(&[&point])));
    assert_eq!(kind(&parts), Some(ErrorKind::Malformed));
}

#[test]
fn an_early_generalized_time_is_recorded() -> TestResult {
    // RFC 5280, section 4.1.2.5 (DIV-14), from 1970, as the run found them.
    let not_before = tlv(0x18, b"19991006080000Z");
    let not_after = tlv(0x18, b"20491231235959Z");
    let parts = Parts {
        validity: seq(&[&not_before, &not_after]),
        ..Parts::valid()
    };
    let certificate = accepted(&parts)?;
    let der = parts.der();
    assert_eq!(
        record(certificate.deviations()),
        [
            (
                DeviationKind::EarlyGeneralizedTime,
                unique(&der, &not_before)?
            ),
            (
                DeviationKind::EarlyGeneralizedTime,
                unique(&der, &not_after)?
            ),
        ]
    );
    // 1999-10-06T08:00:00Z and 2049-12-31T23:59:59Z.
    let validity = certificate.validity();
    assert_eq!(validity.not_before().unix_seconds(), 939_196_800);
    assert_eq!(validity.not_after().unix_seconds(), 2_524_607_999);
    Ok(())
}

#[test]
fn generalized_times_outside_the_tolerance_keep_their_rules() {
    // Before 1970, which der cannot hold: a gap of ADR-0028, decision 3.
    for time in [
        &b"19600101000000Z"[..],
        b"19691231235959Z",
        b"18000101000000Z",
    ] {
        let parts = Parts {
            validity: seq(&[&tlv(0x18, time), &tlv(0x17, b"320115100000Z")]),
            ..Parts::valid()
        };
        assert_eq!(kind(&parts), Some(ErrorKind::NotSupported));
    }
    // With a fraction of a second, malformed (RFC 5280, section 4.1.2.5.2).
    let parts = Parts {
        validity: seq(&[
            &tlv(0x18, b"20290115100000.5Z"),
            &tlv(0x17, b"320115100000Z"),
        ]),
        ..Parts::valid()
    };
    assert_eq!(kind(&parts), Some(ErrorKind::Malformed));
}

#[test]
fn a_generalized_time_from_2050_is_no_deviation() -> TestResult {
    let parts = Parts {
        validity: seq(&[&tlv(0x17, b"290115100000Z"), &tlv(0x18, b"20500101000000Z")]),
        ..Parts::valid()
    };
    assert!(accepted(&parts)?.deviations().is_empty());
    Ok(())
}

#[test]
fn several_deviations_are_recorded_in_order_of_offset() -> TestResult {
    let not_before = tlv(0x18, b"20110101000000Z");
    let country = tlv(0x0c, b"IT");
    let parts = Parts {
        algorithm: ecdsa_sha384_null(),
        validity: seq(&[&not_before, &tlv(0x17, b"320115100000Z")]),
        subject: single("2.5.4.6", &country),
        extensions: vec![
            extension(SKI, Some(&[0x01, 0x01, 0x00]), &tlv(0x04, &[0xd6; 20])),
            extension(KU, Some(&[0x01, 0x01, 0xff]), &[0x03, 0x02, 0x01, 0x40]),
            extension(BC, None, &seq(&[&[0x01, 0x01, 0x00]])),
        ],
        ..Parts::valid()
    };
    let certificate = accepted(&parts)?;
    let kinds: Vec<DeviationKind> = certificate
        .deviations()
        .iter()
        .map(Deviation::kind)
        .collect();
    assert_eq!(
        kinds,
        [
            DeviationKind::AlgorithmNullParameters,
            DeviationKind::EarlyGeneralizedTime,
            DeviationKind::AttributeSyntax,
            DeviationKind::ExplicitDefault,
            DeviationKind::TrailingZeroBits,
            DeviationKind::ExplicitDefault,
        ]
    );
    let der = parts.der();
    let oid_len = |id: &str| u64::try_from(oid(id).len());
    // The inner algorithm comes first; the outer one, equal to it, is not
    // recorded.
    let algorithm = ecdsa_sha384_null();
    let null = der
        .windows(algorithm.len())
        .position(|window| window == algorithm)
        .ok_or("no algorithm")?;
    let ski = unique(&der, &parts.extensions[0])?;
    let ku = unique(&der, &parts.extensions[1])?;
    let bc = unique(&der, &parts.extensions[2])?;
    let offsets: Vec<u64> = certificate
        .deviations()
        .iter()
        .map(Deviation::offset)
        .collect();
    assert_eq!(
        offsets,
        [
            u64::try_from(null + algorithm.len() - 2)?,
            unique(&der, &not_before)?,
            unique(&der, &country)?,
            ski + 2 + oid_len(SKI)?,
            ku + 2 + oid_len(KU)? + 3 + 2,
            bc + 2 + oid_len(BC)? + 2 + 2,
        ]
    );
    Ok(())
}

#[test]
fn a_fault_after_a_rewritten_deviation_is_located_in_the_original() -> TestResult {
    // A BOOLEAN of 01 in the value of the authority key identifier, after
    // an extension whose critical FALSE the decoding removes.
    let fault = seq(&[&tlv(0x80, &[0x01]), &[0x81, 0x01, 0x01]]);
    let parts = Parts {
        validity: seq(&[&tlv(0x18, b"20110101000000Z"), &tlv(0x17, b"320115100000Z")]),
        ..Parts::valid()
    }
    .with_extension(extension(
        UNRECOGNISED,
        Some(&[0x01, 0x01, 0x00]),
        &[0x05, 0x00],
    ))
    .with_extension(extension(AKI, None, &fault));
    let der = parts.der();
    let error = Certificate::from_der(&der, &Limits::new())
        .err()
        .ok_or("accepted")?;
    assert_eq!(error.kind(), ErrorKind::Malformed);
    let Some(sigillum_pki::Location::Offset(at)) = error.location() else {
        return Err("no offset".into());
    };
    let start = unique(&der, &fault)?;
    assert!(
        (start..start + u64::try_from(fault.len())?).contains(at),
        "{at} not in the value at {start}"
    );
    Ok(())
}

#[test]
fn deviations_with_a_gap_are_not_supported_and_with_a_fault_malformed() {
    // A deviation is no fault: with one gap of ADR-0028, decision 3, the
    // certificate is not supported, as with the gap alone.
    let base = Parts {
        algorithm: ecdsa_sha384_null(),
        validity: seq(&[&tlv(0x17, b"600101000000Z"), &tlv(0x18, b"20300101000000Z")]),
        ..Parts::valid()
    }
    .with_extension(extension(BC, None, &seq(&[&[0x01, 0x01, 0x00]])));
    assert_eq!(kind(&base), Some(ErrorKind::NotSupported));
    // With a fault, malformed.
    let mut parts = base;
    parts.serial = tlv(0x02, &[0x00, 0x12]);
    assert_eq!(kind(&parts), Some(ErrorKind::Malformed));
}

/// The offset of the contents of the `extnValue` of the only extension
/// of `parts` with the value `value`.
fn value_offset(parts: &Parts, value: &[u8]) -> Result<u64, Box<dyn std::error::Error>> {
    let mut wrapped = tlv(0x04, value);
    let header = wrapped.len() - value.len();
    wrapped.truncate(header);
    wrapped.extend_from_slice(value);
    Ok(unique(&parts.der(), &wrapped)? + u64::try_from(header)?)
}

#[test]
fn a_malformed_unrecognised_extension_value_is_recorded() -> TestResult {
    // An IA5String of stated length 26 inside an OCTET STRING of 16
    // octets, in an unrecognised extension, as the run found it in a
    // certificate of the Spanish trusted list.
    let mut truncated = vec![0x16, 0x1a];
    truncated.extend(b"AC Subordinada");
    // A length past the value, a non-minimal length, an indefinite
    // length, a constructed form of a primitive type, octets after the
    // value, and no value at all.
    let faults = [
        truncated,
        vec![0x30, 0x05, 0x05],
        vec![0x04, 0x81, 0x01, 0x00],
        vec![0x30, 0x80, 0x05, 0x00, 0x00, 0x00],
        vec![0x24, 0x03, 0x04, 0x01, 0x00],
        vec![0x05, 0x00, 0x05, 0x00],
        vec![],
        // Contents that DER forbids: a BOOLEAN TRUE other than FF, an
        // INTEGER that is not in the fewest octets, and a NULL with a
        // length in the long form.
        vec![0x01, 0x01, 0x01],
        seq(&[&[0x02, 0x02, 0x00, 0x01]]),
        vec![0x05, 0x81, 0x00],
    ];
    for value in faults {
        for critical in [None, Some(&[0x01, 0x01, 0xff][..])] {
            let parts = Parts::valid().with_extension(extension(UNRECOGNISED, critical, &value));
            let certificate = accepted(&parts)?;
            assert_eq!(
                record(certificate.deviations()),
                [(
                    DeviationKind::UnrecognisedExtensionValue,
                    value_offset(&parts, &value)?
                )],
                "{value:02x?}"
            );
            // A critical extension that sigillum does not recognise is
            // still recorded for path validation, which refuses it.
            let expected: Vec<ObjectIdentifier> = critical
                .map(|_| ObjectIdentifier::known(UNRECOGNISED))
                .into_iter()
                .flatten()
                .collect();
            assert_eq!(
                certificate.unrecognised_critical_extensions(),
                expected.as_slice(),
                "{value:02x?}"
            );
        }
    }
    Ok(())
}

/// The truncated IA5String of the certificate of the Spanish list.
fn truncated() -> Vec<u8> {
    let mut value = vec![0x16, 0x1a];
    value.extend(b"AC Subordinada");
    value
}

#[test]
fn an_opaque_value_is_located_in_the_input_around_rewrites() -> TestResult {
    // critical FALSE and trailing zero bits change lengths in the decoded
    // copy, before and after the opaque value.
    let opaque = extension(UNRECOGNISED, None, &truncated());
    let rewritten = [
        extension(SKI, Some(&[0x01, 0x01, 0x00]), &tlv(0x04, &[0xd6; 20])),
        extension(
            KU,
            Some(&[0x01, 0x01, 0xff]),
            &[0x03, 0x03, 0x00, 0xc0, 0x00],
        ),
    ];
    for extensions in [
        vec![rewritten[0].clone(), rewritten[1].clone(), opaque.clone()],
        vec![opaque.clone(), rewritten[0].clone(), rewritten[1].clone()],
        vec![rewritten[0].clone(), opaque.clone(), rewritten[1].clone()],
    ] {
        let parts = Parts {
            extensions,
            ..Parts::valid()
        };
        let certificate = accepted(&parts)?;
        let found = record(certificate.deviations());
        assert!(
            found.contains(&(
                DeviationKind::UnrecognisedExtensionValue,
                value_offset(&parts, &truncated())?
            )),
            "{found:?}"
        );
        assert_eq!(found.len(), 3, "{found:?}");
    }
    Ok(())
}

#[test]
fn an_opaque_value_does_not_change_the_classification() {
    // One gap elsewhere, a notBefore in 1960 (DIV-9), stays not supported.
    let parts = Parts {
        validity: seq(&[&tlv(0x17, b"600115100000Z"), &tlv(0x17, b"320115100000Z")]),
        ..Parts::valid()
    }
    .with_extension(extension(UNRECOGNISED, None, &truncated()));
    assert_eq!(kind(&parts), Some(ErrorKind::NotSupported));
    // A fault elsewhere, a serial number not in the fewest octets, stays
    // malformed.
    let parts = Parts {
        serial: tlv(0x02, &[0x00, 0x12]),
        ..Parts::valid()
    }
    .with_extension(extension(UNRECOGNISED, None, &truncated()));
    assert_eq!(kind(&parts), Some(ErrorKind::Malformed));
}

#[test]
fn a_fault_deeper_than_the_default_depth_is_recorded() -> TestResult {
    // The value is checked at the largest depth that Limits allow, 64, not
    // at the default of 32.
    let value = (0..40).fold(truncated(), |inner, _| seq(&[&inner]));
    let parts = Parts::valid().with_extension(extension(UNRECOGNISED, None, &value));
    let certificate = accepted(&parts)?;
    assert_eq!(
        record(certificate.deviations()),
        [(
            DeviationKind::UnrecognisedExtensionValue,
            value_offset(&parts, &value)?
        )]
    );
    Ok(())
}

#[test]
fn the_seed_with_a_truncated_value_is_recorded() -> TestResult {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/fuzz/seeds/certificate/truncated-extension-value.der"
    );
    let der = std::fs::read(path)?;
    let certificate = Certificate::from_der(&der, &Limits::new())?;
    assert_eq!(certificate.as_der(), der.as_slice());
    let at = unique(&der, &[&[0x04, 0x10][..], &truncated()].concat())? + 2;
    assert_eq!(
        record(certificate.deviations()),
        [(DeviationKind::UnrecognisedExtensionValue, at)]
    );
    Ok(())
}

#[test]
fn an_unrecognised_extension_value_is_kept_opaque() -> TestResult {
    // The Entrust version extension: a GeneralString (DIV-17).
    let entrust = seq(&[&tlv(0x1b, b"V8.1"), &[0x03, 0x02, 0x04, 0x90]]);
    let mut deep = vec![0x05, 0x00];
    for _ in 0..80 {
        deep = tlv(0x30, &deep);
    }
    for value in [
        entrust,
        // A character outside the set of a PrintableString, a REAL, which
        // the check of contents does not check, and a VideotexString
        // (DIV-17).
        tlv(0x13, b"*"),
        tlv(0x09, &[0x00]),
        tlv(0x15, b"abc"),
        // Nesting beyond the depth limit, and an identifier with an arc
        // of 2^28 (DIV-2): neither is read, so neither is refused.
        deep,
        tlv(0x06, &[0x2a, 0x81, 0x80, 0x80, 0x80, 0x00]),
        // More values than a certificate may hold: they are not decoded,
        // so they do not count.
        tlv(0x30, &[0x05, 0x00].repeat(Certificate::MAXIMUM_VALUES)),
    ] {
        let parts = Parts::valid().with_extension(extension(UNRECOGNISED, None, &value));
        let certificate = accepted(&parts)?;
        assert!(certificate.deviations().is_empty(), "{value:02x?}");
    }
    Ok(())
}

#[test]
fn the_extension_around_an_opaque_value_keeps_its_rules() {
    // A truncated extnValue OCTET STRING, a non-minimal length of the
    // OCTET STRING or of the extension, and an OCTET STRING in the
    // constructed form stay malformed: only the contents are opaque.
    let id = oid(UNRECOGNISED);
    let truncated = tlv(0x30, &[&id[..], &[0x04, 0x05, 0x05, 0x00]].concat());
    let long_value = tlv(0x30, &[&id[..], &[0x04, 0x81, 0x02, 0x05, 0x00]].concat());
    let mut long_extension = vec![0x30, 0x81];
    long_extension.push(u8::try_from(id.len() + 4).unwrap_or_default());
    long_extension.extend(&id);
    long_extension.extend([0x04, 0x02, 0x05, 0x00]);
    let constructed = tlv(
        0x30,
        &[&id[..], &tlv(0x24, &tlv(0x04, &[0x05, 0x00]))].concat(),
    );
    for encoded in [truncated, long_value, long_extension, constructed] {
        let parts = Parts::valid().with_extension(encoded.clone());
        assert_eq!(kind(&parts), Some(ErrorKind::Malformed), "{encoded:02x?}");
    }
}

#[test]
fn an_unchecked_type_is_still_refused_where_the_schema_is_known() {
    // A GeneralString as an attribute value and as the parameters of an
    // algorithm (DIV-17).
    let parts = Parts {
        subject: single("2.5.4.13", &tlv(0x1b, b"V8.1")),
        ..Parts::valid()
    };
    assert_eq!(kind(&parts), Some(ErrorKind::NotSupported));
    // In a recognised extension, as the value of an otherName.
    let other = tlv(
        0xa0,
        &[oid("1.3.6.1.4.1.32473.2"), tlv(0xa0, &tlv(0x1b, b"x"))].concat(),
    );
    let points = seq(&[&seq(&[&tlv(0xa0, &tlv(0xa0, &other))])]);
    let parts = Parts::valid().with_extension(extension("2.5.29.31", None, &points));
    assert_eq!(kind(&parts), Some(ErrorKind::NotSupported));
}

/// An `AlgorithmIdentifier` of a digest, with NULL parameters.
fn digest(id: &str) -> Vec<u8> {
    seq(&[&oid(id), &[0x05, 0x00]])
}

/// `id-RSASSA-PSS` with `digest`, MGF1 over it, and `salt` if any.
fn pss(id: &str, salt: Option<&[u8]>) -> Vec<u8> {
    let hash = digest(id);
    let mgf = seq(&[&oid("1.2.840.113549.1.1.8"), &hash]);
    let salt = salt.map(|salt| tlv(0xa2, &tlv(0x02, salt)));
    seq(&[
        &oid("1.2.840.113549.1.1.10"),
        &seq(&[
            &tlv(0xa0, &hash),
            &tlv(0xa1, &mgf),
            salt.as_deref().unwrap_or_default(),
        ]),
    ])
}

#[test]
fn rsassa_pss_outside_the_closed_list_decodes_and_is_refused_where_used() -> TestResult {
    // The parameters of the run: SHA-256 with a salt of 222 octets,
    // SHA-512 with 446, and SHA-256 with the salt absent, 20 by default.
    for algorithm in [
        pss("2.16.840.1.101.3.4.2.1", Some(&[0x00, 0xde])),
        pss("2.16.840.1.101.3.4.2.3", Some(&[0x01, 0xbe])),
        pss("2.16.840.1.101.3.4.2.1", None),
    ] {
        let parts = Parts {
            algorithm: algorithm.clone(),
            ..Parts::valid()
        };
        let certificate = accepted(&parts)?;
        assert_eq!(
            certificate.signature_algorithm(),
            SignatureAlgorithm::Excluded(ExcludedSignature::RsaPssParameters)
        );
        assert!(certificate.deviations().is_empty());
        let error = certificate
            .signature_algorithm()
            .verify(
                certificate.subject_public_key_info(),
                certificate.tbs_certificate(),
                certificate.signature_value(),
                &Limits::new(),
            )
            .err()
            .ok_or("verified")?;
        assert_eq!(error.kind(), ErrorKind::NotSupported);
        // SignatureAlgorithm::from_der, for other callers, is unchanged.
        assert_eq!(
            SignatureAlgorithm::from_der(&algorithm, &Limits::new())
                .err()
                .map(|error| error.kind()),
            Some(ErrorKind::NotSupported)
        );
    }
    // In the closed list, it decodes to its value.
    let parts = Parts {
        algorithm: pss("2.16.840.1.101.3.4.2.1", Some(&[0x20])),
        ..Parts::valid()
    };
    assert_eq!(
        accepted(&parts)?.signature_algorithm(),
        SignatureAlgorithm::RsaPss(sigillum_pki::DigestAlgorithm::Sha256)
    );
    // A trailer field other than 1 stays malformed.
    let parts = Parts {
        algorithm: seq(&[
            &oid("1.2.840.113549.1.1.10"),
            &seq(&[&tlv(0xa3, &[0x02, 0x01, 0x02])]),
        ]),
        ..Parts::valid()
    };
    assert_eq!(kind(&parts), Some(ErrorKind::Malformed));
    Ok(())
}

const KEY_USAGE_BITS: [KeyUsageBit; 9] = [
    KeyUsageBit::DigitalSignature,
    KeyUsageBit::NonRepudiation,
    KeyUsageBit::KeyEncipherment,
    KeyUsageBit::DataEncipherment,
    KeyUsageBit::KeyAgreement,
    KeyUsageBit::KeyCertSign,
    KeyUsageBit::CrlSign,
    KeyUsageBit::EncipherOnly,
    KeyUsageBit::DecipherOnly,
];

/// The contents of a BIT STRING of `length` bits, of which those in
/// `set` are one, with the unused bits of the last octet zero.
fn bit_string(set: u16, length: usize) -> Vec<u8> {
    let octets = length.div_ceil(8);
    let mut contents = vec![u8::try_from(octets * 8 - length).unwrap_or(0)];
    contents.extend((0..octets).map(|index| {
        (0..8).fold(0u8, |octet, bit| {
            let number = index * 8 + bit;
            if number < length
                && u32::from(set)
                    .checked_shr(u32::try_from(number).unwrap_or(u32::MAX))
                    .unwrap_or(0)
                    & 1
                    == 1
            {
                octet | (0x80 >> bit)
            } else {
                octet
            }
        })
    }));
    contents
}

proptest! {
    #[test]
    fn a_key_usage_with_trailing_zero_bits_reads_as_its_der_form(
        set in 1u16..(1 << 9),
        padding in 0usize..20,
    ) {
        // The shortest length that holds every bit set, which is DER, and
        // the same bits with `padding` zero bits after them.
        let minimal = 16 - usize::try_from(set.leading_zeros()).unwrap_or(16);
        let canonical = tlv(0x03, &bit_string(set, minimal));
        let padded = tlv(0x03, &bit_string(set, minimal + padding));
        let mut parts = Parts::valid();
        parts.extensions[1] = extension(KU, None, &canonical);
        let expected = parts.decode().map_err(|e| TestCaseError::fail(e.message()))?;
        parts.extensions[1] = extension(KU, None, &padded);
        let certificate = parts.decode().map_err(|e| TestCaseError::fail(e.message()))?;
        let der = parts.der();
        prop_assert_eq!(certificate.as_der(), der.as_slice());
        for bit in KEY_USAGE_BITS {
            prop_assert_eq!(
                certificate.key_usage().map(|usage| usage.contains(bit)),
                expected.key_usage().map(|usage| usage.contains(bit))
            );
        }
        let recorded = if padding == 0 {
            vec![]
        } else {
            let encoded = &parts.extensions[1];
            let at = unique(&der, encoded).map_err(|e| TestCaseError::fail(e.to_string()))?
                + u64::try_from(2 + oid(KU).len() + 2).unwrap_or(u64::MAX);
            vec![(DeviationKind::TrailingZeroBits, at)]
        };
        prop_assert_eq!(record(certificate.deviations()), recorded);
    }
}

#[test]
fn a_ca_false_is_rewritten_only_in_basic_constraints_of_their_schema() -> TestResult {
    // BasicConstraints ::= SEQUENCE { cA BOOLEAN DEFAULT FALSE,
    // pathLenConstraint INTEGER (0..MAX) OPTIONAL } (RFC 5280, section
    // 4.2.1.9): an explicit FALSE, then at most one INTEGER.
    for value in [
        seq(&[&[0x01, 0x01, 0x00], &[0x01, 0x01, 0xff]]),
        seq(&[&[0x01, 0x01, 0x00], &[0x01, 0x01, 0x00]]),
        seq(&[
            &[0x01, 0x01, 0x00],
            &[0x02, 0x01, 0x01],
            &[0x02, 0x01, 0x01],
        ]),
        seq(&[&[0x01, 0x01, 0x00], &[0x05, 0x00]]),
    ] {
        let parts = Parts::valid().with_extension(extension(BC, None, &value));
        assert_eq!(kind(&parts), Some(ErrorKind::Malformed), "{value:02x?}");
    }
    // FALSE with one pathLenConstraint follows the schema, and is
    // accepted with the path length kept and the FALSE recorded.
    let value = seq(&[&[0x01, 0x01, 0x00], &[0x02, 0x01, 0x01]]);
    let parts = Parts::valid().with_extension(extension(BC, None, &value));
    let certificate = accepted(&parts)?;
    assert_eq!(
        certificate
            .basic_constraints()
            .map(|c| (c.is_ca(), c.path_len_constraint())),
        Some((false, Some(1)))
    );
    assert_eq!(
        record(certificate.deviations()),
        [(
            DeviationKind::ExplicitDefault,
            unique(&parts.der(), &value)? + 2
        )]
    );
    Ok(())
}

#[test]
fn a_critical_false_is_rewritten_only_in_an_extension_of_its_schema() {
    // Extension ::= SEQUENCE { extnID, critical BOOLEAN DEFAULT FALSE,
    // extnValue OCTET STRING } (RFC 5280, section 4.1).
    let id = oid(UNRECOGNISED);
    let value = tlv(0x04, &[0x05, 0x00]);
    let ski = tlv(0x04, &tlv(0x04, &[0xd7; 20]));
    for encoded in [
        seq(&[&id, &[0x01, 0x01, 0x00], &[0x01, 0x01, 0xff], &value]),
        seq(&[&id, &[0x01, 0x01, 0x00], &value, &[0x05, 0x00]]),
        seq(&[&id, &[0x01, 0x01, 0x00]]),
        seq(&[&oid(SKI), &[0x01, 0x01, 0x00], &[0x01, 0x01, 0xff], &ski]),
    ] {
        let mut parts = Parts::valid();
        if encoded.windows(oid(SKI).len()).any(|w| w == oid(SKI)) {
            parts.extensions[0] = encoded.clone();
        } else {
            parts.extensions.push(encoded.clone());
        }
        assert_eq!(kind(&parts), Some(ErrorKind::Malformed), "{encoded:02x?}");
    }
}

/// `contents` under `tag` with the length in the long form of one
/// octet, which DER forbids below 128 (ITU-T X.690 (02/2021), clause
/// 10.1).
fn long(tag: u8, contents: &[u8]) -> Vec<u8> {
    let mut encoded = vec![tag, 0x81, u8::try_from(contents.len()).unwrap_or(0)];
    encoded.extend_from_slice(contents);
    encoded
}

#[test]
fn a_deviation_in_a_header_that_is_not_der_is_not_rewritten() {
    let false_long = long(0x01, &[0x00]);
    let mut cases: Vec<(&str, Parts)> = Vec::new();
    // The rewritten value with a long length.
    cases.push((
        "critical",
        Parts::valid().with_extension(seq(&[
            &oid(UNRECOGNISED),
            &false_long,
            &tlv(0x04, &[0x05, 0x00]),
        ])),
    ));
    cases.push((
        "cA",
        Parts::valid().with_extension(extension(BC, None, &seq(&[&false_long]))),
    ));
    let mut usage = Parts::valid();
    usage.extensions[1] = extension(KU, None, &long(0x03, &[0x00, 0x80, 0x00]));
    cases.push(("key usage", usage));
    cases.push((
        "GeneralizedTime",
        Parts {
            validity: seq(&[
                &long(0x18, b"20110101000000Z"),
                &tlv(0x17, b"320115100000Z"),
            ]),
            ..Parts::valid()
        },
    ));
    // A value that encloses it with a long length.
    cases.push((
        "Extension",
        Parts::valid().with_extension(long(
            0x30,
            &[
                oid(UNRECOGNISED),
                vec![0x01, 0x01, 0x00],
                tlv(0x04, &[0x05, 0x00]),
            ]
            .concat(),
        )),
    ));
    cases.push((
        "extnValue",
        Parts::valid().with_extension(seq(&[&oid(BC), &long(0x04, &seq(&[&[0x01, 0x01, 0x00]]))])),
    ));
    cases.push((
        "BasicConstraints",
        Parts::valid().with_extension(extension(BC, None, &long(0x30, &[0x01, 0x01, 0x00]))),
    ));
    let mut usage = Parts::valid();
    usage.extensions[1] = seq(&[&oid(KU), &long(0x04, &[0x03, 0x03, 0x00, 0x80, 0x00])]);
    cases.push(("key usage extnValue", usage));
    cases.push((
        "Validity",
        Parts {
            validity: long(
                0x30,
                &[tlv(0x18, b"20110101000000Z"), tlv(0x17, b"320115100000Z")].concat(),
            ),
            ..Parts::valid()
        },
    ));
    // A value of the structure of the certificate around it: the length
    // is refused where it is, in the input as given.
    for (case, widened) in [
        ("Certificate", Widened::Certificate),
        ("tbsCertificate", Widened::Tbs),
        ("[3]", Widened::List),
        ("Extensions", Widened::Extensions),
    ] {
        let mut parts = Parts::valid().with_extension(extension(
            UNRECOGNISED,
            Some(&[0x01, 0x01, 0x00]),
            &[0x05, 0x00],
        ));
        parts.widened = Some(widened);
        let der = parts.der();
        let at = match widened {
            Widened::Certificate => 0,
            Widened::Tbs => 4,
            Widened::List => der
                .windows(3)
                .position(|window| window == [0xa3, 0x82, 0x00])
                .unwrap_or_default(),
            Widened::Extensions => der
                .windows(3)
                .position(|window| window == [0x30, 0x82, 0x00])
                .unwrap_or_default(),
        };
        let error = parts.decode().err();
        assert_eq!(
            error.as_ref().map(|e| (e.message(), e.location().cloned())),
            Some((
                "a DER length does not use the fewest octets",
                Some(sigillum_pki::Location::Offset(
                    u64::try_from(at).unwrap_or(0)
                ))
            )),
            "{case}"
        );
        cases.push((case, parts));
    }
    for (case, parts) in &cases {
        assert_eq!(kind(parts), Some(ErrorKind::Malformed), "{case}");
    }
}

#[test]
fn the_rewrite_path_refuses_what_the_plain_path_refuses() -> TestResult {
    // Each fault, alone and before a deviation that is rewritten, gives
    // the same refusal at the same place.
    let faults = vec![
        Parts {
            subject: single("2.5.4.13", &[0x01, 0x01, 0x01]),
            ..Parts::valid()
        },
        Parts {
            subject: single("2.5.4.13", &long(0x0c, b"x")),
            ..Parts::valid()
        },
        Parts::valid().with_extension(extension(SKI, None, &tlv(0x04, &[0xd7; 20]))),
        Parts::valid().with_extension(extension(
            AKI,
            None,
            &seq(&[&tlv(0x80, &[0x01]), &[0x81, 0x01, 0x01]]),
        )),
        Parts {
            serial: tlv(0x02, &[0x00, 0x12]),
            ..Parts::valid()
        },
        Parts::valid().with_extension(extension(
            BC,
            None,
            &seq(&[&[0x01, 0x01, 0xff], &[0x02, 0x02, 0x01, 0x00]]),
        )),
    ];
    for plain in faults {
        let rewritten = plain.clone().with_extension(extension(
            UNRECOGNISED,
            Some(&[0x01, 0x01, 0x00]),
            &[0x05, 0x00],
        ));
        // The headers of the Certificate and of tbsCertificate can grow by
        // an octet with the extension: offsets count from the version.
        let refusal = |parts: &Parts| -> Result<_, Box<dyn std::error::Error>> {
            let start = unique(&parts.der(), &[0xa0, 0x03, 0x02, 0x01, 0x02])?;
            Ok(parts.decode().err().map(|e| {
                let at = match e.location() {
                    Some(sigillum_pki::Location::Offset(at)) => at.checked_sub(start),
                    _ => None,
                };
                (e.kind(), e.message(), at)
            }))
        };
        let expected = refusal(&plain)?;
        assert!(expected.is_some());
        assert_eq!(refusal(&rewritten)?, expected);
    }
    Ok(())
}

#[test]
fn a_trimmed_key_usage_of_128_octets_or_more_has_a_long_length() {
    // A bit far beyond the named bits, then zero octets: once trimmed, the
    // BIT STRING keeps its length in DER, so the bit that is not named is
    // refused as not supported (DIV-13), not as malformed.
    for octets in [126usize, 127, 128, 200] {
        let mut contents = vec![0x00; octets + 1];
        if let Some(last) = contents.get_mut(octets - 1) {
            *last = 0x80;
        }
        contents.extend([0x00; 3]);
        let mut parts = Parts::valid();
        parts.extensions[1] = extension(KU, None, &tlv(0x03, &contents));
        assert_eq!(kind(&parts), Some(ErrorKind::NotSupported), "{octets}");
    }
}

#[test]
fn a_teletex_string_above_7f_in_an_edi_party_name_stays_malformed() {
    // der holds a TeletexString as ASCII text, so x509-cert refuses a
    // T.61 octet above 7F in the DirectoryString of an ediPartyName, where
    // it decodes the string itself.
    let in_point = |teletex: &[u8]| {
        let name = tlv(0xa5, &tlv(0xa1, &tlv(0x14, teletex)));
        let point = seq(&[&tlv(0xa0, &tlv(0xa0, &name))]);
        Parts::valid().with_extension(extension("2.5.29.31", None, &seq(&[&point])))
    };
    // The same shape with ASCII decodes, so the refusal is the octet's.
    assert_eq!(kind(&in_point(&[0x41, 0x42])), None);
    assert_eq!(kind(&in_point(&[0x41, 0xc1])), Some(ErrorKind::Malformed));
}

#[test]
fn a_character_in_the_parameters_of_both_algorithms_is_recorded_once() -> TestResult {
    // An algorithm that sigillum does not recognise is not supported, so
    // the parameters are those of an excluded one, which are not
    // interpreted: ecdsa-with-SHA224 (RFC 5758, section 3.2).
    let printable = tlv(0x13, b"a@b");
    let algorithm = seq(&[&oid("1.2.840.10045.4.3.1"), &printable]);
    let parts = Parts {
        algorithm: algorithm.clone(),
        ..Parts::valid()
    };
    let certificate = accepted(&parts)?;
    let der = parts.der();
    let inner = der
        .windows(algorithm.len())
        .position(|window| window == algorithm)
        .ok_or("no algorithm")?;
    assert_eq!(
        record(certificate.deviations()),
        [(
            DeviationKind::CharacterSet,
            u64::try_from(inner + algorithm.len() - printable.len())?
        )]
    );
    Ok(())
}

#[test]
fn rsassa_pss_with_mgf1_over_another_digest_is_excluded() -> TestResult {
    // SHA-256, MGF1 over SHA-384, and over SHA-1, which is excluded.
    for mask in ["2.16.840.1.101.3.4.2.2", "1.3.14.3.2.26"] {
        let hash = digest("2.16.840.1.101.3.4.2.1");
        let mgf = seq(&[&oid("1.2.840.113549.1.1.8"), &digest(mask)]);
        let algorithm = seq(&[
            &oid("1.2.840.113549.1.1.10"),
            &seq(&[
                &tlv(0xa0, &hash),
                &tlv(0xa1, &mgf),
                &tlv(0xa2, &[0x02, 0x01, 0x20]),
            ]),
        ]);
        let parts = Parts {
            algorithm,
            ..Parts::valid()
        };
        let found = accepted(&parts)?.signature_algorithm();
        assert_eq!(
            found,
            SignatureAlgorithm::Excluded(ExcludedSignature::RsaPssParameters),
            "{mask}"
        );
        assert_eq!(
            found.digest_algorithm().err().map(|e| e.kind()),
            Some(ErrorKind::NotSupported)
        );
        assert_eq!(
            found.to_der().err().map(|e| e.kind()),
            Some(ErrorKind::NotSupported)
        );
    }
    Ok(())
}

#[test]
fn a_public_key_of_id_rsassa_pss_with_parameters_decodes() -> TestResult {
    // A SubjectPublicKeyInfo whose algorithm is id-RSASSA-PSS with its
    // parameters (RFC 4055, section 1.2), as some qualified certificates
    // carry: x509-cert keeps the parameters as they are, and they are
    // checked by the rules of DER.
    let key = seq(&[
        &tlv(0x02, &[0x00, 0xc1, 0x01]),
        &tlv(0x02, &[0x01, 0x00, 0x01]),
    ]);
    let parts = Parts {
        key: seq(&[
            &pss("2.16.840.1.101.3.4.2.1", Some(&[0x20])),
            &tlv(0x03, &[&[0x00][..], &key].concat()),
        ]),
        ..Parts::valid()
    };
    let certificate = accepted(&parts)?;
    assert!(certificate.deviations().is_empty());
    Ok(())
}

#[test]
fn the_same_shapes_in_other_extensions_are_not_rewritten() -> TestResult {
    // A SEQUENCE that opens with FALSE, and a BIT STRING with trailing zero
    // bits, are deviations only in the basic constraints and the key
    // usage: in an extension that sigillum does not recognise, they are
    // neither rewritten nor recorded.
    for value in [seq(&[&[0x01, 0x01, 0x00]]), tlv(0x03, &[0x00, 0x80, 0x00])] {
        let parts = Parts::valid().with_extension(extension(UNRECOGNISED, None, &value));
        assert!(accepted(&parts)?.deviations().is_empty(), "{value:02x?}");
    }
    Ok(())
}

#[test]
fn an_escape_sequence_in_a_utf8_string_is_not_recorded() -> TestResult {
    // ITU-T X.690 (02/2021), clause 8.23.10, forbids escape sequences in
    // a UTF8String; only its encoding as UTF-8 is checked, so the common
    // name "a ESC ( B b" is accepted with no record.
    let parts = Parts {
        subject: single("2.5.4.3", &[0x0c, 0x05, 0x61, 0x1b, 0x28, 0x42, 0x62]),
        ..Parts::valid()
    };
    assert!(accepted(&parts)?.deviations().is_empty());
    Ok(())
}

#[test]
fn a_deviation_in_one_signature_algorithm_only_is_malformed() {
    // The two signature algorithms are compared as they are encoded (RFC
    // 5280, section 4.1.1.2), so NULL parameters in either one alone make
    // them differ.
    let parts = Parts {
        outer_algorithm: Some(ecdsa_sha384_null()),
        ..Parts::valid()
    };
    let inner_only = Parts {
        algorithm: ecdsa_sha384_null(),
        outer_algorithm: Some(ecdsa_sha384()),
        ..Parts::valid()
    };
    for parts in [parts, inner_only] {
        let error = parts.decode().err();
        assert_eq!(
            error.as_ref().map(|error| error.kind()),
            Some(ErrorKind::Malformed)
        );
        assert!(error.is_some_and(|error| {
            error
                .to_string()
                .contains("differs from signatureAlgorithm")
        }));
    }
}

#[test]
fn rsassa_pss_outside_the_closed_list_with_one_gap_is_not_supported() {
    // The excluded algorithm is no refusal, so a single gap elsewhere, a
    // notBefore in 1960 (DIV-9), classifies the certificate as with the
    // gap alone.
    let parts = Parts {
        algorithm: pss("2.16.840.1.101.3.4.2.1", Some(&[0x00, 0xde])),
        validity: seq(&[&tlv(0x17, b"600115100000Z"), &tlv(0x17, b"320115100000Z")]),
        ..Parts::valid()
    };
    let error = parts.decode().err();
    assert_eq!(
        error.as_ref().map(|error| error.kind()),
        Some(ErrorKind::NotSupported)
    );
    assert!(error.is_some_and(|error| {
        error
            .to_string()
            .contains("a UTCTime of 1950 to 1969 is not supported")
    }));
}

#[test]
fn a_key_usage_of_trailing_zero_bits_only_stays_malformed() {
    // Without its trailing zero bits, the key usage would hold no bit,
    // which RFC 5280, section 4.2.1.3, does not allow.
    for value in [
        vec![0x03, 0x02, 0x00, 0x00],
        vec![0x03, 0x03, 0x00, 0x00, 0x00],
    ] {
        let parts = Parts {
            extensions: vec![extension(KU, Some(&[0x01, 0x01, 0xff]), &value)],
            ..Parts::valid()
        };
        let error = parts.decode().err();
        assert_eq!(
            error.as_ref().map(|error| error.kind()),
            Some(ErrorKind::Malformed),
            "{value:02x?}"
        );
        assert!(
            error.is_some_and(|error| error.to_string().contains("sets no bit")),
            "{value:02x?}"
        );
    }
}

#[test]
fn a_critical_false_on_an_unrecognised_extension_is_recorded() -> TestResult {
    // The value, a GeneralString that sigillum does not check, is kept as
    // octets, and nothing is decoded or used from it; the BOOLEAN written
    // out is recorded.
    let value = seq(&[&tlv(0x1b, b"V8.1"), &[0x03, 0x02, 0x04, 0x90]]);
    let parts = Parts::valid().with_extension(extension(
        "1.2.840.113533.7.65.0",
        Some(&[0x01, 0x01, 0x00]),
        &value,
    ));
    let certificate = accepted(&parts)?;
    let boolean = unique(
        &parts.der(),
        &[&oid("1.2.840.113533.7.65.0")[..], &[0x01, 0x01, 0x00]].concat(),
    )? + u64::try_from(oid("1.2.840.113533.7.65.0").len())?;
    assert_eq!(
        record(certificate.deviations()),
        [(DeviationKind::ExplicitDefault, boolean)]
    );
    Ok(())
}

#[test]
fn a_rewrite_across_a_boundary_of_the_length_octets_is_located() -> TestResult {
    // A critical FALSE removed from the copy shortens the enclosing
    // values by three octets. With the extensions padded so that their
    // lengths cross 128 or 256 when shortened, the length octets of the
    // copy change form, and the record is still located in the input. A
    // country name as a UTF8String in an authority key identifier after
    // it is found in the copy, after the shortened headers, and mapped
    // back to the input.
    let issuer = tlv(0xa1, &tlv(0xa4, &single("2.5.4.6", &tlv(0x0c, b"UK"))));
    let aki = seq(&[&issuer, &tlv(0x82, &[0x01])]);
    for padding in 80..200 {
        let parts = Parts::valid()
            .with_extension(extension(
                UNRECOGNISED,
                Some(&[0x01, 0x01, 0x00]),
                &tlv(0x04, &vec![0x55; padding]),
            ))
            .with_extension(extension(AKI, None, &aki));
        let certificate = accepted(&parts)?;
        let der = parts.der();
        let boolean = unique(
            &der,
            &[&oid(UNRECOGNISED)[..], &[0x01, 0x01, 0x00]].concat(),
        )? + u64::try_from(oid(UNRECOGNISED).len())?;
        let country = unique(&der, &tlv(0x0c, b"UK"))?;
        assert_eq!(
            record(certificate.deviations()),
            [
                (DeviationKind::ExplicitDefault, boolean),
                (DeviationKind::AttributeSyntax, country)
            ],
            "{padding}"
        );
    }
    Ok(())
}

#[test]
fn an_attribute_value_with_a_high_tag_number_is_recorded() -> TestResult {
    // A value of the context class with tag number 31, which needs the
    // high form, in place of the subject's country name: the check of
    // contents has no rule for it, and the syntax check records it.
    let parts = Parts {
        subject: single("2.5.4.6", &[0x9f, 0x1f, 0x02, 0x55, 0x4b]),
        ..Parts::valid()
    };
    let certificate = accepted(&parts)?;
    let at = unique(&parts.der(), &[0x9f, 0x1f, 0x02, 0x55, 0x4b])?;
    assert_eq!(
        record(certificate.deviations()),
        [(DeviationKind::AttributeSyntax, at)]
    );
    Ok(())
}
