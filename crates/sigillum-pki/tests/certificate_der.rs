//! The contents of the values that `x509-cert` keeps as they are, the
//! refusals that only valid encodings it does not decode make not
//! supported, and the rules for CAs, through the public API of
//! [`Certificate::from_der`].

use sigillum_pki::{Certificate, DeviationKind, Error, ErrorKind, Limits, ObjectIdentifier};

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

/// A name of one attribute, a description (2.5.4.13), with `value`: an
/// attribute type that RFC 5280, Appendix A, does not define, so that the
/// tests of DER and of gaps do not depend on the syntax of a standard
/// attribute type.
fn described(value: &[u8]) -> Vec<u8> {
    seq(&[&tlv(0x31, &seq(&[&oid("2.5.4.13"), value]))])
}

/// The extension `id-pkix-ocsp-nocheck` (RFC 6960, section 4.2.2.2.1),
/// which sigillum recognises, so that its value is walked and counted.
const NOCHECK: &str = "1.3.6.1.5.5.7.48.1.5";

fn extension(id: &str, value: &[u8]) -> Vec<u8> {
    seq(&[&oid(id), &tlv(0x04, value)])
}

/// The parts of a certificate that the tests change.
struct Parts {
    version: Vec<u8>,
    serial: Vec<u8>,
    inner_algorithm: Vec<u8>,
    outer_algorithm: Vec<u8>,
    issuer: Vec<u8>,
    validity: Vec<u8>,
    subject: Vec<u8>,
    key_parameters: Vec<u8>,
    extensions: Vec<Vec<u8>>,
    signature: Vec<u8>,
}

impl Parts {
    fn valid() -> Self {
        Self {
            version: tlv(0xa0, &[0x02, 0x01, 0x02]),
            serial: tlv(0x02, &[0x12, 0x01]),
            inner_algorithm: seq(&[&oid("1.2.840.10045.4.3.3")]),
            outer_algorithm: seq(&[&oid("1.2.840.10045.4.3.3")]),
            issuer: described(&tlv(0x0c, b"issuer")),
            validity: seq(&[&tlv(0x17, b"290115100000Z"), &tlv(0x17, b"320115100000Z")]),
            subject: described(&tlv(0x0c, b"signer")),
            key_parameters: oid("1.2.840.10045.3.1.7"),
            extensions: vec![extension("2.5.29.14", &tlv(0x04, &[0xd6; 20]))],
            signature: tlv(0x03, &[0x00, 0x30, 0x00]),
        }
    }

    fn der(&self) -> Vec<u8> {
        let mut point = vec![0x00, 0x04];
        point.extend([0x11; 64]);
        let spki = seq(&[
            &seq(&[&oid("1.2.840.10045.2.1"), &self.key_parameters]),
            &tlv(0x03, &point),
        ]);
        let extensions: Vec<&[u8]> = self.extensions.iter().map(Vec::as_slice).collect();
        let tbs = seq(&[
            &self.version,
            &self.serial,
            &self.inner_algorithm,
            &self.issuer,
            &self.validity,
            &self.subject,
            &spki,
            &tlv(0xa3, &seq(&extensions)),
        ]);
        seq(&[&tbs, &self.outer_algorithm, &self.signature])
    }

    fn decode(&self) -> Result<Certificate, Error> {
        Certificate::from_der(&self.der(), &Limits::new())
    }
}

fn kind(parts: &Parts) -> Option<ErrorKind> {
    parts.decode().err().map(|error| error.kind())
}

fn with_subject(value: Vec<u8>) -> Parts {
    Parts {
        subject: described(&value),
        ..Parts::valid()
    }
}

#[test]
fn the_reference_certificate_decodes() {
    assert!(Parts::valid().decode().is_ok());
}

#[test]
fn attribute_values_follow_der_for_their_type() {
    for (value, expected) in [
        // UTF-8 (ITU-T X.680 (02/2021), clause 41.16), and the character
        // sets of Tables 8 to 10: a character outside the set is accepted
        // with a record (DIV-18), as tests/certificate_deviation.rs checks.
        (tlv(0x0c, &[0xff]), None),
        (tlv(0x0c, &[0xc3, 0x28, 0xff]), None),
        (tlv(0x0c, "é".as_bytes()), None),
        (tlv(0x13, b"a@b*"), None),
        (tlv(0x13, b"*.example"), None),
        (tlv(0x13, b"A b'()+,-./:=?"), None),
        (tlv(0x12, b"12 a"), None),
        (tlv(0x12, b"12 3"), None),
        (tlv(0x16, &[0x80]), None),
        (tlv(0x16, &[0x00, 0x7f]), None),
        (tlv(0x1a, &[0x7f]), None),
        (tlv(0x1a, b"visible ~"), None),
        // BMPString of an odd length.
        (tlv(0x1e, &[0x00, 0x41, 0x00]), Some(ErrorKind::Malformed)),
        (tlv(0x1e, &[0x00, 0x41]), None),
        // TeletexString is kept as octets.
        (tlv(0x14, &[0xc1, 0x41]), None),
        // BOOLEAN and INTEGER inside a SEQUENCE (X.690 (02/2021),
        // clauses 11.1 and 8.3.2).
        (
            seq(&[&[0x01, 0x01, 0x01], &[0x02, 0x02, 0x00, 0x01]]),
            Some(ErrorKind::Malformed),
        ),
        (seq(&[&[0x01, 0x01, 0x01]]), Some(ErrorKind::Malformed)),
        (
            seq(&[&[0x02, 0x02, 0x00, 0x01]]),
            Some(ErrorKind::Malformed),
        ),
        (
            seq(&[&[0x02, 0x02, 0xff, 0x80]]),
            Some(ErrorKind::Malformed),
        ),
        (seq(&[&[0x01, 0x01, 0xff], &[0x02, 0x01, 0x80]]), None),
        // NULL with contents, a BIT STRING with unused bits set.
        (tlv(0x05, &[0x00]), Some(ErrorKind::Malformed)),
        (tlv(0x03, &[0x01, 0x01]), Some(ErrorKind::Malformed)),
        (tlv(0x03, &[0x01]), Some(ErrorKind::Malformed)),
        (tlv(0x03, &[0x01, 0x02]), None),
        // Times in their DER forms.
        (tlv(0x17, b"991332000000Z"), Some(ErrorKind::Malformed)),
        (tlv(0x17, b"9901010000Z"), Some(ErrorKind::Malformed)),
        (tlv(0x17, b"600101000000Z"), None),
        (tlv(0x18, b"20290115100000.50Z"), Some(ErrorKind::Malformed)),
        (tlv(0x18, b"20290115100000.5Z"), None),
        // A SET OF out of order, and one in order.
        (
            tlv(0x31, &[0x02, 0x01, 0x05, 0x02, 0x01, 0x03]),
            Some(ErrorKind::Malformed),
        ),
        (tlv(0x31, &[0x02, 0x01, 0x03, 0x02, 0x01, 0x05]), None),
        // A SET of mixed tags must follow one order: that of the tags, as a
        // SET (ITU-T X.690 (02/2021), clause 10.3), or that of the
        // encodings, as a SET OF (clause 11.6). NULL then INTEGER follows
        // neither.
        (
            tlv(0x31, &[0x05, 0x00, 0x02, 0x01, 0x05]),
            Some(ErrorKind::Malformed),
        ),
        // [0] constructed then [1]: the order of the tags only.
        (tlv(0x31, &[0xa0, 0x00, 0x81, 0x00]), None),
        // [1] then [0] constructed: the order of the encodings only.
        (tlv(0x31, &[0x81, 0x00, 0xa0, 0x00]), None),
        // An object identifier that const-oid does not parse.
        (
            tlv(0x06, &[0x88, 0x37, 0x03]),
            Some(ErrorKind::NotSupported),
        ),
        // Universal types that sigillum does not check: REAL,
        // RELATIVE-OID, VideotexString, GeneralString.
        (tlv(0x09, &[0x00]), Some(ErrorKind::NotSupported)),
        (tlv(0x09, &[]), Some(ErrorKind::NotSupported)),
        (tlv(0x0d, &[0x01]), Some(ErrorKind::NotSupported)),
        (tlv(0x15, b"x"), Some(ErrorKind::NotSupported)),
        (tlv(0x1b, b"x"), Some(ErrorKind::NotSupported)),
        // The constructed form of a string (X.690, clause 10.2).
        (tlv(0x2c, &tlv(0x0c, b"a")), Some(ErrorKind::Malformed)),
        // Values of other classes have no rule of their own.
        (tlv(0x80, &[0xff]), None),
        (tlv(0xa0, &[0x01, 0x01, 0x01]), Some(ErrorKind::Malformed)),
        (tlv(0xa0, &tlv(0x0c, &[0xff])), None),
    ] {
        assert_eq!(kind(&with_subject(value.clone())), expected, "{value:02x?}");
    }
}

#[test]
fn the_check_of_contents_is_located_at_the_value() -> Result<(), Box<dyn std::error::Error>> {
    let value = vec![0x01, 0x01, 0x01];
    let parts = with_subject(value.clone());
    let der = parts.der();
    let error = parts.decode().err().ok_or("accepted")?;
    assert_eq!(
        error.message(),
        "the contents of a value do not follow DER for its type"
    );
    let at = der
        .windows(value.len())
        .position(|window| window == value)
        .ok_or("not found")?;
    assert_eq!(
        error.location(),
        Some(&sigillum_pki::Location::Offset(u64::try_from(at)?))
    );
    Ok(())
}

/// The kind of the refusal of a certificate with one more extension, the
/// authority information access, whose location is an `otherName` of
/// value `value`, which `x509-cert` keeps as it is, so that its contents
/// are checked.
fn in_extension(value: &[u8]) -> Option<ErrorKind> {
    let other = tlv(
        0xa0,
        &[oid("1.3.6.1.4.1.32473.2"), tlv(0xa0, value)].concat(),
    );
    let mut parts = Parts::valid();
    parts.extensions.push(extension(
        "1.3.6.1.5.5.7.1.1",
        &seq(&[&seq(&[&oid("1.3.6.1.5.5.7.48.2"), &other])]),
    ));
    kind(&parts)
}

#[test]
fn algorithm_parameters_and_recognised_extension_values_are_checked() {
    let parts = Parts {
        key_parameters: vec![0x01, 0x01, 0x01],
        ..Parts::valid()
    };
    assert_eq!(kind(&parts), Some(ErrorKind::Malformed));
    let parts = Parts {
        key_parameters: vec![0x09, 0x00],
        ..Parts::valid()
    };
    assert_eq!(kind(&parts), Some(ErrorKind::NotSupported));
    for (value, expected) in [
        (vec![0x01, 0x01, 0x01], Some(ErrorKind::Malformed)),
        (
            seq(&[&[0x02, 0x02, 0x00, 0x01]]),
            Some(ErrorKind::Malformed),
        ),
        (tlv(0x09, &[0x00]), Some(ErrorKind::NotSupported)),
        (seq(&[&[0x01, 0x01, 0xff], &tlv(0x0c, b"ok")]), None),
    ] {
        assert_eq!(in_extension(&value), expected, "{value:02x?}");
        // The value of an extension that sigillum does not recognise is
        // kept as octets.
        assert_eq!(with_unrecognised(&value), None, "{value:02x?}");
    }
    // The value of an otherName in a recognised extension.
    let other = tlv(
        0xa0,
        &[oid("1.3.6.1.4.1.32473.2"), tlv(0xa0, &[0x01, 0x01, 0x01])].concat(),
    );
    let points = seq(&[&seq(&[&tlv(0xa0, &tlv(0xa0, &other))])]);
    let mut parts = Parts::valid();
    parts.extensions.push(extension("2.5.29.31", &points));
    assert_eq!(kind(&parts), Some(ErrorKind::Malformed));
}

#[test]
fn a_gap_is_not_supported_only_when_it_is_the_cause() {
    let universal = tlv(0x1c, &[0, 0, 0, 0x41]);
    // Alone, a UniversalString is not supported.
    assert_eq!(
        kind(&with_subject(universal.clone())),
        Some(ErrorKind::NotSupported)
    );
    // With version 9, or a signature BIT STRING of five unused bits and
    // no octet, the certificate is malformed.
    let mut parts = with_subject(universal.clone());
    parts.version = tlv(0xa0, &[0x02, 0x01, 0x09]);
    assert_eq!(kind(&parts), Some(ErrorKind::Malformed));
    let mut parts = with_subject(universal);
    parts.signature = tlv(0x03, &[0x05]);
    assert_eq!(kind(&parts), Some(ErrorKind::Malformed));
    // Values that are not certificates.
    for input in [
        vec![0x1c, 0x00],
        tlv(0x17, b"600101000000Z"),
        seq(&[&tlv(0x1c, &[])]),
    ] {
        assert_eq!(
            Certificate::from_der(&input, &Limits::new())
                .err()
                .map(|error| error.kind()),
            Some(ErrorKind::Malformed),
            "{input:02x?}"
        );
    }
    // A tag below 31 in the high tag number form (X.690 (02/2021),
    // clause 8.1.2.2) is malformed, not a type of 31 or more.
    assert_eq!(
        kind(&with_subject(vec![0x1f, 0x01, 0x01, 0xff])),
        Some(ErrorKind::Malformed)
    );
    assert_eq!(
        kind(&with_subject(
            [&[0x1f, 0x1f, 0x08][..], b"20261129"].concat()
        )),
        Some(ErrorKind::NotSupported)
    );
    // [3] in an authority key identifier, where it is not a GeneralName,
    // is malformed; as a GeneralName it is an x400Address.
    let mut parts = Parts::valid();
    parts.extensions.push(extension(
        "2.5.29.35",
        &seq(&[&tlv(0x80, &[0x01]), &tlv(0xa3, &[])]),
    ));
    assert_eq!(kind(&parts), Some(ErrorKind::Malformed));
    let mut parts = Parts::valid();
    parts.extensions.push(extension(
        "2.5.29.35",
        &seq(&[
            &tlv(0xa1, &tlv(0xa3, &seq(&[&seq(&[])]))),
            &tlv(0x82, &[0x01]),
        ]),
    ));
    assert_eq!(kind(&parts), Some(ErrorKind::NotSupported));
}

#[test]
fn a_utc_time_of_1960_with_another_fault_is_malformed() {
    let mut parts = Parts::valid();
    parts.version = tlv(0xa0, &[0x02, 0x01, 0x09]);
    let der = parts.der();
    let early = der
        .windows(13)
        .position(|window| window == b"290115100000Z")
        .map(|at| {
            let mut changed = der.clone();
            if let Some(slot) = changed.get_mut(at..at + 2) {
                slot.copy_from_slice(b"60");
            }
            changed
        })
        .unwrap_or_default();
    assert_eq!(
        Certificate::from_der(&early, &Limits::new())
            .err()
            .map(|error| error.kind()),
        Some(ErrorKind::Malformed)
    );
}

#[test]
fn zero_and_negative_serial_numbers_are_accepted_as_encoded()
-> Result<(), Box<dyn std::error::Error>> {
    // RFC 5280, section 4.1.2.2: certificate users "SHOULD be prepared to
    // gracefully handle" serial numbers that are negative or zero, so they
    // are accepted and kept as encoded (ADR-0028, decision 1; DIV-15).
    for serial in [vec![0x00], vec![0xff], vec![0x80, 0x01]] {
        let parts = Parts {
            serial: tlv(0x02, &serial),
            ..Parts::valid()
        };
        let certificate = parts.decode()?;
        assert_eq!(certificate.serial_number(), serial.as_slice());
    }
    // Longer than 20 octets: 21 contents octets without a leading zero
    // octet, checked by the decoder, and 22, which x509-cert refuses.
    let mut twenty_one = vec![0x01];
    twenty_one.extend([0xff; 20]);
    let mut long = vec![0x01];
    long.extend([0xff; 21]);
    for serial in [&twenty_one, &long] {
        let parts = Parts {
            serial: tlv(0x02, serial),
            ..Parts::valid()
        };
        assert_eq!(
            parts.decode().err().map(|error| error.message()),
            Some("a serial number of more than 20 octets is not supported")
        );
    }
    // Not in the fewest octets, it is malformed.
    let parts = Parts {
        serial: tlv(0x02, &[0x00, 0x01]),
        ..Parts::valid()
    };
    assert_eq!(kind(&parts), Some(ErrorKind::Malformed));
    // The serial number of the authority key identifier follows the same
    // rule.
    let issuer = tlv(0xa1, &tlv(0xa4, &described(&tlv(0x0c, b"root"))));
    for (serial, expected) in [
        (vec![0x00], None),
        (vec![0x80], None),
        (twenty_one, Some(ErrorKind::NotSupported)),
        (long, Some(ErrorKind::NotSupported)),
        (vec![0x00, 0x01], Some(ErrorKind::Malformed)),
        (vec![0x01], None),
    ] {
        let mut parts = Parts::valid();
        parts.extensions.push(extension(
            "2.5.29.35",
            &seq(&[&issuer, &tlv(0x82, &serial)]),
        ));
        assert_eq!(kind(&parts), expected, "{serial:02x?}");
        if expected.is_none() {
            let certificate = parts.decode()?;
            let identifier = certificate
                .authority_key_identifier()
                .ok_or("no authority key identifier")?;
            assert_eq!(
                identifier.authority_cert_serial_number(),
                Some(serial.as_slice())
            );
        }
    }
    Ok(())
}

/// An authority key identifier whose `authorityCertSerialNumber` has 21
/// contents octets: valid DER that breaks a rule for CAs, which the
/// decoder checks itself and refuses as not supported (RFC 5280,
/// section 4.1.2.2; DIV-15).
fn long_authority_serial() -> Vec<u8> {
    let mut long = vec![0x01];
    long.extend([0xff; 20]);
    let issuer = tlv(0xa1, &tlv(0xa4, &described(&tlv(0x0c, b"root"))));
    extension("2.5.29.35", &seq(&[&issuer, &tlv(0x82, &long)]))
}

/// A certificate whose subject is a UniversalString, a valid encoding that
/// `x509-cert` does not decode, so that a refusal is not supported only
/// when nothing else is wrong.
fn universal() -> Parts {
    with_subject(tlv(0x1c, &[0, 0, 0, 0x41]))
}

#[test]
fn every_check_runs_on_the_input_with_its_stand_ins() {
    assert_eq!(kind(&universal()), Some(ErrorKind::NotSupported));
    let duplicate = || extension("2.5.29.14", &tlv(0x04, &[0xd7; 20]));
    let generalized = || seq(&[&tlv(0x18, b"20290115100000Z"), &tlv(0x17, b"320115100000Z")]);
    let early = || seq(&[&tlv(0x18, b"19600115100000Z"), &tlv(0x17, b"320115100000Z")]);
    let mut cases = Vec::new();
    let mut parts = universal();
    parts.extensions.push(duplicate());
    cases.push(("a duplicate extension", parts));
    let mut parts = universal();
    parts.issuer = described(&[0x01, 0x01, 0x01]);
    cases.push(("an issuer value 01 01 01", parts));
    let mut parts = universal();
    parts.inner_algorithm = seq(&[&oid("1.2.840.10045.4.3.2")]);
    cases.push(("different signature algorithms", parts));
    let mut parts = universal();
    parts.issuer = seq(&[]);
    cases.push(("an empty issuer", parts));
    let mut parts = Parts::valid();
    parts.validity = generalized();
    parts.extensions.push(duplicate());
    cases.push(("a GeneralizedTime of 2029 and a duplicate extension", parts));
    let mut parts = Parts::valid();
    parts.validity = early();
    parts.extensions.push(duplicate());
    cases.push(("a GeneralizedTime of 1960 and a duplicate extension", parts));
    for (name, parts) in &cases {
        assert_eq!(kind(parts), Some(ErrorKind::Malformed), "{name}");
    }
    // The GeneralizedTime of 2029 alone is accepted with a record, and
    // that of 1960 is not supported.
    let mut parts = Parts::valid();
    parts.validity = generalized();
    assert_eq!(kind(&parts), None);
    parts.validity = early();
    assert_eq!(kind(&parts), Some(ErrorKind::NotSupported));
}

#[test]
fn a_malformed_value_is_found_after_a_value_that_is_not_supported() {
    // A GeneralString issuer value, not supported, and a BOOLEAN subject
    // value that is malformed.
    let mut parts = with_subject(vec![0x01, 0x01, 0x01]);
    parts.issuer = described(&tlv(0x1b, b"general"));
    assert_eq!(kind(&parts), Some(ErrorKind::Malformed));
    parts.subject = described(&tlv(0x13, b"ab"));
    assert_eq!(kind(&parts), Some(ErrorKind::NotSupported));
    // A negative serial number, not supported, and a malformed value.
    let mut parts = with_subject(vec![0x01, 0x01, 0x01]);
    parts.serial = tlv(0x02, &[0x80, 0x01]);
    assert_eq!(kind(&parts), Some(ErrorKind::Malformed));
    // A signature algorithm that sigillum does not recognise, inside and
    // outside, and a malformed value.
    let unknown = seq(&[&oid("1.3.6.1.4.1.32473.1.2")]);
    let mut parts = with_subject(vec![0x01, 0x01, 0x01]);
    parts.inner_algorithm = unknown.clone();
    parts.outer_algorithm = unknown;
    assert_eq!(kind(&parts), Some(ErrorKind::Malformed));
    parts.subject = described(&tlv(0x0c, b"ok"));
    assert_eq!(kind(&parts), Some(ErrorKind::NotSupported));
    // In the extensions: a value of a type that is not checked, then a
    // malformed value in a later extension, each the value of an
    // otherName.
    let other = |value: &[u8]| {
        tlv(
            0xa0,
            &[oid("1.3.6.1.4.1.32473.2"), tlv(0xa0, value)].concat(),
        )
    };
    let mut parts = Parts::valid();
    parts.extensions.push(extension(
        "1.3.6.1.5.5.7.1.1",
        &seq(&[&seq(&[
            &oid("1.3.6.1.5.5.7.48.2"),
            &other(&tlv(0x09, &[0x00])),
        ])]),
    ));
    parts
        .extensions
        .push(point_with(&other(&[0x01, 0x01, 0x01])));
    assert_eq!(kind(&parts), Some(ErrorKind::Malformed));
    // An authority serial number of 21 octets, a rule for CAs, then a
    // duplicate extension.
    let mut parts = Parts::valid();
    parts.extensions.push(long_authority_serial());
    assert_eq!(kind(&parts), Some(ErrorKind::NotSupported));
    parts
        .extensions
        .push(extension("2.5.29.14", &tlv(0x04, &[0xd7; 20])));
    assert_eq!(kind(&parts), Some(ErrorKind::Malformed));
}

#[test]
fn a_set_is_sorted_again_after_its_stand_ins() {
    // A multi-valued RDN in DER order: the UTF8String "b" first, since
    // its encoding is shorter, then the UniversalString "A".
    let utf8 = seq(&[&oid("2.5.4.3"), &tlv(0x0c, b"b")]);
    let universal = seq(&[&oid("2.5.4.3"), &tlv(0x1c, &[0, 0, 0, 0x41])]);
    let mut parts = Parts::valid();
    parts.subject = seq(&[&tlv(
        0x31,
        &[utf8.as_slice(), universal.as_slice()].concat(),
    )]);
    assert_eq!(kind(&parts), Some(ErrorKind::NotSupported));
}

#[test]
fn gaps_must_be_valid_der() {
    // A serial number of 22 octets that is not in the fewest octets
    // (ITU-T X.690 (02/2021), clause 8.3.2).
    let mut serial = vec![0x00; 21];
    serial.push(0x01);
    let parts = Parts {
        serial: tlv(0x02, &serial),
        ..Parts::valid()
    };
    assert_eq!(kind(&parts), Some(ErrorKind::Malformed));
    // A UniversalString whose length is not a multiple of four (clause
    // 8.23.7).
    assert_eq!(
        kind(&with_subject(tlv(0x1c, &[0, 0, 0x41]))),
        Some(ErrorKind::Malformed)
    );
    // DATE in the constructed form.
    assert_eq!(
        kind(&with_subject(vec![0x3f, 0x1f, 0x00])),
        Some(ErrorKind::Malformed)
    );
}

#[test]
fn universal_tags_follow_x680_table_1() {
    for (value, expected) in [
        // SEQUENCE and SET in the primitive form (X.690 (02/2021),
        // clauses 8.9.1 and 8.11.1).
        (vec![0x10, 0x00], ErrorKind::Malformed),
        (vec![0x11, 0x00], ErrorKind::Malformed),
        // EXTERNAL, EMBEDDED PDV and CHARACTER STRING, always constructed.
        (vec![0x08, 0x00], ErrorKind::Malformed),
        (vec![0x0b, 0x00], ErrorKind::Malformed),
        (vec![0x1d, 0x00], ErrorKind::Malformed),
        // Reserved, and end of contents.
        (vec![0x0f, 0x00], ErrorKind::Malformed),
        (vec![0x00, 0x00], ErrorKind::Malformed),
        // DATE, primitive, checked for its syntax and then not supported;
        // reserved numbers from 37.
        (
            [&[0x1f, 0x1f, 0x08][..], b"20261129"].concat(),
            ErrorKind::NotSupported,
        ),
        (vec![0x1f, 0x1f, 0x00], ErrorKind::Malformed),
        (vec![0x1f, 0x25, 0x00], ErrorKind::Malformed),
        (vec![0x1f, 0x81, 0x00, 0x00], ErrorKind::Malformed),
        (vec![0x3f, 0x1f, 0x00], ErrorKind::Malformed),
    ] {
        assert_eq!(
            in_extension(&seq(&[&value])),
            Some(expected),
            "{value:02x?}"
        );
    }
    assert_eq!(
        with_subject(seq(&[&[0x1f, 0x25, 0x00]]))
            .decode()
            .err()
            .map(|e| e.message()),
        Some("a universal tag number of 37 or more is reserved")
    );
}

/// The kind of the refusal of a certificate with one more unrecognised
/// extension, of value `value`, which is kept as octets and never refused
/// for its contents.
fn with_unrecognised(value: &[u8]) -> Option<ErrorKind> {
    let mut parts = Parts::valid();
    parts
        .extensions
        .push(extension("1.3.6.1.4.1.32473.9", value));
    kind(&parts)
}

#[test]
fn lengths_and_tag_numbers_use_the_fewest_octets() {
    // ITU-T X.690 (02/2021), clauses 10.1 and 8.1.2.3.
    let mut long = vec![0x04, 0x82, 0x00, 0x80];
    long.extend([0x00; 128]);
    for value in [
        // The long form for a length below 128.
        vec![0x05, 0x81, 0x00],
        vec![0x30, 0x81, 0x02, 0x05, 0x00],
        // A leading zero octet in the long form.
        long,
        // A tag number below 31 in the high tag number form, of another
        // class.
        vec![0x9f, 0x01, 0x00],
    ] {
        assert_eq!(
            in_extension(&value),
            Some(ErrorKind::Malformed),
            "{value:02x?}"
        );
        // The length walk leaves them to the check of contents. In the value
        // of an unrecognised extension, its refusal only makes a record.
        assert_eq!(with_unrecognised(&value), None, "{value:02x?}");
    }
    // The same nested in an attribute value, which x509-cert keeps as it
    // is.
    for value in [
        seq(&[&[0x05, 0x81, 0x00]]),
        seq(&[&[0x30, 0x81, 0x02, 0x05, 0x00]]),
        seq(&[&[0x9f, 0x01, 0x00]]),
    ] {
        assert_eq!(
            kind(&with_subject(value.clone())),
            Some(ErrorKind::Malformed),
            "{value:02x?}"
        );
    }
    // In the fewest octets, they are accepted.
    let mut fewest = vec![0x04, 0x81, 0x80];
    fewest.extend([0x00; 128]);
    assert_eq!(in_extension(&fewest), None);
    assert_eq!(in_extension(&[0x9f, 0x1f, 0x00]), None);
}

#[test]
fn end_of_contents_is_malformed_everywhere() {
    assert_eq!(in_extension(&[0x00, 0x00]), Some(ErrorKind::Malformed));
    assert_eq!(
        in_extension(&seq(&[&[0x00, 0x00]])),
        Some(ErrorKind::Malformed)
    );
    assert_eq!(
        kind(&with_subject(seq(&[&[0x00, 0x00]]))),
        Some(ErrorKind::Malformed)
    );
}

#[test]
fn bmp_strings_hold_characters_of_the_bmp() {
    // ITU-T X.680 (02/2021), clause 41.15: the first 64K-2 cells, less the
    // surrogates; X.690 (02/2021), clause 8.23.8: no signature.
    // A cell outside them is accepted with a record (DIV-18); a length
    // that is not even is impossible for the type.
    for (octets, expected) in [
        (vec![0x00, 0x41], None),
        (vec![0x00, 0x41, 0xfe, 0xff], None),
        (vec![0xd8, 0x00], None),
        (vec![0x00, 0x41, 0xdf, 0xff], None),
        (vec![0xff, 0xfe], None),
        (vec![0xff, 0xff], None),
        (vec![0xfe, 0xff, 0x00, 0x41], None),
        (vec![0x00, 0x41, 0x00], Some(ErrorKind::Malformed)),
    ] {
        assert_eq!(
            kind(&with_subject(tlv(0x1e, &octets))),
            expected,
            "{octets:02x?}"
        );
    }
}

#[test]
fn the_original_is_checked_before_a_refusal_is_not_supported() {
    // A serial number of 22 zero octets, not in the fewest octets.
    let parts = Parts {
        serial: tlv(0x02, &[0x00; 22]),
        ..Parts::valid()
    };
    assert_eq!(kind(&parts), Some(ErrorKind::Malformed));
    let parts = Parts {
        serial: tlv(0x02, &[0x00; 22]),
        ..universal()
    };
    assert_eq!(kind(&parts), Some(ErrorKind::Malformed));
    // An early validity time, of DIV-9 or DIV-14, with a BOOLEAN of 01 as
    // an attribute value.
    for not_before in [tlv(0x17, b"600101000000Z"), tlv(0x18, b"19600115100000Z")] {
        let mut parts = with_subject(vec![0x01, 0x01, 0x01]);
        parts.validity = seq(&[&not_before, &tlv(0x17, b"320115100000Z")]);
        assert_eq!(
            kind(&parts),
            Some(ErrorKind::Malformed),
            "{not_before:02x?}"
        );
        let mut parts = Parts::valid();
        parts.validity = seq(&[&not_before, &tlv(0x17, b"320115100000Z")]);
        assert_eq!(
            kind(&parts),
            Some(ErrorKind::NotSupported),
            "{not_before:02x?}"
        );
    }
}

/// The object identifier `1.2.268435456`, whose arc of 2^28 the walk does
/// not support (DIV-2).
fn large_arc() -> Vec<u8> {
    tlv(0x06, &[0x2a, 0x81, 0x80, 0x80, 0x80, 0x00])
}

/// `2.999.3`, which const-oid does not parse.
fn unparsed(last: u8) -> Vec<u8> {
    tlv(0x06, &[0x88, 0x37, last])
}

#[test]
fn an_identifier_the_walk_does_not_support_hides_no_malformed_value() {
    // In the value of an otherName, before or after a malformed BOOLEAN.
    for value in [
        seq(&[&large_arc(), &[0x01, 0x01, 0x01]]),
        seq(&[&[0x01, 0x01, 0x01], &large_arc()]),
        seq(&[&large_arc(), &[0x05, 0x81, 0x00]]),
    ] {
        assert_eq!(
            in_extension(&value),
            Some(ErrorKind::Malformed),
            "{value:02x?}"
        );
        // The value of an unrecognised extension is kept as octets: the
        // malformed value is recorded, not refused.
        assert_eq!(with_unrecognised(&value), None, "{value:02x?}");
    }
    assert_eq!(
        in_extension(&seq(&[&large_arc(), &[0x01, 0x01, 0xff]])),
        Some(ErrorKind::NotSupported)
    );
    // As an attribute type of the subject, with a duplicate extension.
    let mut parts = Parts::valid();
    parts.subject = seq(&[&tlv(0x31, &seq(&[&large_arc(), &tlv(0x0c, b"x")]))]);
    assert_eq!(
        parts.decode().err().map(|e| e.message()),
        Some("an object identifier subidentifier has more than four octets")
    );
    parts
        .extensions
        .push(extension("2.5.29.14", &tlv(0x04, &[0xd7; 20])));
    assert_eq!(kind(&parts), Some(ErrorKind::Malformed));
}

#[test]
fn one_identifier_that_cannot_be_parsed_is_not_supported_and_two_are_malformed() {
    let unrecognised = |id: Vec<u8>| seq(&[&id, &tlv(0x04, &[0x05, 0x00])]);
    // Two identifiers that const-oid does not parse are two gaps
    // (ADR-0028, decision 3).
    let mut parts = Parts::valid();
    parts.extensions.push(unrecognised(unparsed(3)));
    parts.extensions.push(unrecognised(unparsed(4)));
    assert_eq!(kind(&parts), Some(ErrorKind::Malformed));
    // One beside a real extension 1.2.3.4 and one 1.2.3.4.0.
    let mut parts = Parts::valid();
    parts.extensions.push(unrecognised(unparsed(3)));
    parts.extensions.push(extension("1.2.3.4", &[0x05, 0x00]));
    parts.extensions.push(extension("1.2.3.4.0", &[0x05, 0x00]));
    assert_eq!(kind(&parts), Some(ErrorKind::NotSupported));
    // The same identifier twice: two gaps.
    let mut parts = Parts::valid();
    parts.extensions.push(unrecognised(unparsed(3)));
    parts.extensions.push(unrecognised(unparsed(3)));
    assert_eq!(kind(&parts), Some(ErrorKind::Malformed));
    // The two signature algorithms, compared octet for octet, are one
    // value, so equal ones hold one gap; different ones are malformed.
    for (inner, outer, expected) in [
        (3, 3, ErrorKind::NotSupported),
        (3, 4, ErrorKind::Malformed),
    ] {
        let mut parts = Parts::valid();
        parts.inner_algorithm = seq(&[&unparsed(inner)]);
        parts.outer_algorithm = seq(&[&unparsed(outer)]);
        assert_eq!(kind(&parts), Some(expected), "{inner} {outer}");
    }
}

#[test]
fn a_stand_in_longer_than_its_gap_passes_at_the_size_limit()
-> Result<(), Box<dyn std::error::Error>> {
    // An x400Address of two octets, whose stand-in, a URI of one
    // character, has three.
    let access = seq(&[&seq(&[&oid("1.3.6.1.5.5.7.48.2"), &[0xa3, 0x00]])]);
    let mut parts = Parts::valid();
    parts
        .extensions
        .push(extension("1.3.6.1.5.5.7.1.1", &access));
    let der = parts.der();
    let limits = Limits::new().with_input_size(
        sigillum_pki::InputKind::Certificate,
        u64::try_from(der.len())?,
    )?;
    let refused = Certificate::from_der(&der, &limits);
    assert_eq!(
        refused.err().map(|e| e.kind()),
        Some(ErrorKind::NotSupported)
    );
    Ok(())
}

#[test]
fn a_malformed_input_is_located_at_its_fault() -> Result<(), Box<dyn std::error::Error>> {
    // One gap, a UniversalString, and a duplicate extension: the decoding
    // with the stand-in is malformed, at the duplicate.
    let mut parts = universal();
    let duplicate = extension("2.5.29.14", &tlv(0x04, &[0xd7; 20]));
    parts.extensions.push(duplicate.clone());
    let der = parts.der();
    let error = Certificate::from_der(&der, &Limits::new())
        .err()
        .ok_or("accepted")?;
    assert_eq!(
        error.message(),
        "a certificate extension appears more than once"
    );
    let at = der
        .windows(duplicate.len())
        .rposition(|window| window == duplicate)
        .ok_or("not found")?;
    assert_eq!(
        error.location(),
        Some(&sigillum_pki::Location::Offset(u64::try_from(at)?))
    );
    // With a second gap, a validity time of 1960, the input is malformed
    // at its first gap, without decoding (ADR-0028, decision 3).
    parts.validity = seq(&[&tlv(0x17, b"600101000000Z"), &tlv(0x17, b"320115100000Z")]);
    let error = parts.decode().err().ok_or("accepted")?;
    assert_eq!(
        error.message(),
        "a valid encoding that sigillum does not decode is not the only fault of the input"
    );
    Ok(())
}

#[test]
fn universal_strings_hold_canonical_code_points() {
    // ITU-T X.690 (02/2021), clause 8.23.7: four octets for each code
    // point of ISO/IEC 10646, no signature.
    for (octets, expected) in [
        (vec![0, 0, 0, 0x41], ErrorKind::NotSupported),
        (vec![0, 0, 0xfe, 0xff, 0, 0, 0, 0x41], ErrorKind::Malformed),
        (vec![0, 0, 0xd8, 0x00], ErrorKind::Malformed),
        (vec![0, 0x11, 0, 0], ErrorKind::Malformed),
        (vec![0, 0x10, 0xff, 0xff], ErrorKind::NotSupported),
    ] {
        assert_eq!(
            kind(&with_subject(tlv(0x1c, &octets))),
            Some(expected),
            "{octets:02x?}"
        );
    }
}

#[test]
fn a_gap_in_the_certificate_and_one_in_an_extension_are_malformed() {
    // A validity time of 1960 and a serial number of the authority key
    // identifier of 22 octets are each not supported alone. Together, the
    // decoding with the stand-in of the first meets the second, a refusal,
    // so the certificate is malformed (ADR-0028, decision 3).
    let mut long = vec![0x01];
    long.extend([0xff; 21]);
    let issuer = tlv(0xa1, &tlv(0xa4, &described(&tlv(0x0c, b"root"))));
    let aki = extension("2.5.29.35", &seq(&[&issuer, &tlv(0x82, &long)]));
    let mut parts = Parts::valid();
    parts.extensions.push(aki);
    assert_eq!(kind(&parts), Some(ErrorKind::NotSupported));
    parts.validity = seq(&[&tlv(0x17, b"600101000000Z"), &tlv(0x17, b"320115100000Z")]);
    assert_eq!(kind(&parts), Some(ErrorKind::Malformed));
}

#[test]
fn an_empty_issuer_of_the_authority_key_identifier_is_malformed_first() {
    let mut parts = Parts::valid();
    parts.extensions.push(extension(
        "2.5.29.35",
        &[0x30, 0x05, 0xa1, 0x00, 0x82, 0x01, 0xff],
    ));
    assert_eq!(
        parts.decode().err().map(|e| e.message()),
        Some("a GeneralNames has no general name")
    );
}

#[test]
fn the_fuzz_seed_of_div_10_is_not_supported() -> Result<(), Box<dyn std::error::Error>> {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("fuzz/seeds/certificate/universal-string.der");
    let der = std::fs::read(path)?;
    let refused = Certificate::from_der(&der, &Limits::new());
    assert_eq!(
        refused.err().map(|e| e.message()),
        Some("a value of a universal type that der does not decode is not supported")
    );
    Ok(())
}

/// The limits with the largest certificate size, 1 MiB.
fn large() -> Limits {
    Limits::new()
        .with_input_size(
            sigillum_pki::InputKind::Certificate,
            sigillum_pki::InputKind::Certificate.maximum_size(),
        )
        .unwrap_or_default()
}

fn kind_with(parts: &Parts, limits: &Limits) -> Option<ErrorKind> {
    Certificate::from_der(&parts.der(), limits)
        .err()
        .map(|error| error.kind())
}

#[test]
fn the_bound_on_values_comes_before_any_substitution() {
    let bound = "the certificate holds more DER values than sigillum decodes";
    // An identifier the walk does not support, then 120000 empty
    // UniversalStrings, in the value of a recognised extension.
    let mut contents = large_arc();
    contents.extend([0x1c, 0x00].repeat(120_000));
    let mut parts = Parts::valid();
    parts
        .extensions
        .push(extension(NOCHECK, &tlv(0x30, &contents)));
    let refused = Certificate::from_der(&parts.der(), &large());
    assert_eq!(refused.err().map(|e| e.message()), Some(bound));
    // In an unrecognised extension, the values are not decoded, so they
    // do not count.
    let mut parts = Parts::valid();
    parts
        .extensions
        .push(extension("1.3.6.1.4.1.32473.9", &tlv(0x30, &contents)));
    assert!(Certificate::from_der(&parts.der(), &large()).is_ok());
    // Many distinct identifiers 1.2.(2^28 + n) in one shallow extension.
    let mut contents = Vec::new();
    for n in 0..5000u32 {
        let arc = (1u32 << 28) + n;
        let mut octets = vec![0x2a];
        let mut groups = Vec::new();
        let mut rest = arc;
        while rest != 0 {
            groups.push(u8::try_from(rest & 0x7f).unwrap_or(0));
            rest >>= 7;
        }
        for (index, group) in groups.iter().enumerate().rev() {
            octets.push(if index == 0 { *group } else { group | 0x80 });
        }
        contents.extend(tlv(0x06, &octets));
    }
    let mut parts = Parts::valid();
    parts
        .extensions
        .push(extension(NOCHECK, &tlv(0x30, &contents)));
    let refused = Certificate::from_der(&parts.der(), &large());
    assert_eq!(refused.err().map(|e| e.message()), Some(bound));
}

#[test]
fn a_tag_number_too_long_ends_the_walk_at_once() -> Result<(), Box<dyn std::error::Error>> {
    // A context-specific constructed tag of five subsequent octets, over
    // 100 nested SEQUENCEs with a UniversalString at the bottom: the walk
    // refuses the tag before it reads further, and nothing is substituted.
    // Decoded on a thread with a small stack, so that recursion beyond
    // the depth limit would overflow it.
    let deep = (0..100).fold(tlv(0x1c, &[0, 0, 0, 0x41]), |inner, _| seq(&[&inner]));
    let mut tagged = vec![0xbf, 0x81, 0x81, 0x81, 0x81, 0x01];
    let len = deep.len();
    tagged.extend([0x82, u8::try_from(len >> 8)?, u8::try_from(len & 0xff)?]);
    tagged.extend(deep);
    let decode =
        |id: &str| -> Result<Option<(ErrorKind, &'static str)>, Box<dyn std::error::Error>> {
            let mut parts = Parts::valid();
            parts.extensions.push(extension(id, &tagged));
            let der = parts.der();
            let message = std::thread::Builder::new()
                .stack_size(256 * 1024)
                .spawn(move || {
                    Certificate::from_der(&der, &Limits::new())
                        .err()
                        .map(|error| (error.kind(), error.message()))
                })?
                .join()
                .map_err(|_| "the decoding overflowed its stack")?;
            Ok(message)
        };
    assert_eq!(
        decode(NOCHECK)?,
        Some((
            ErrorKind::NotSupported,
            "a DER tag number has more than four subsequent octets"
        ))
    );
    // The value of an unrecognised extension is not read beyond the tag,
    // and is accepted.
    assert_eq!(decode("1.3.6.1.4.1.32473.9")?, None);
    Ok(())
}

#[test]
fn a_tag_number_with_a_leading_zero_group_is_malformed() {
    // ITU-T X.690 (02/2021), clause 8.1.2.4.2 c.
    assert_eq!(
        in_extension(&[0x9f, 0x80, 0x1f, 0x00]),
        Some(ErrorKind::Malformed)
    );
    assert_eq!(
        in_extension(&seq(&[&[0x9f, 0x80, 0x1f, 0x00]])),
        Some(ErrorKind::Malformed)
    );
    assert_eq!(
        kind(&with_subject(seq(&[&[0x9f, 0x80, 0x1f, 0x00]]))),
        Some(ErrorKind::Malformed)
    );
}

#[test]
fn the_original_extension_value_is_checked_before_its_stand_ins() {
    // An identifier the walk does not support, with a length in the long
    // form below 128.
    assert_eq!(
        in_extension(&[
            0x30, 0x09, 0x06, 0x81, 0x06, 0x2a, 0x81, 0x80, 0x80, 0x80, 0x00
        ]),
        Some(ErrorKind::Malformed)
    );
    // A UniversalString of three octets outside any gap.
    assert_eq!(
        in_extension(&[0x30, 0x05, 0x1c, 0x03, 0x00, 0x00, 0x41]),
        Some(ErrorKind::Malformed)
    );
}

#[test]
fn a_serial_number_of_21_octets_without_a_leading_zero_is_not_supported() {
    // RFC 5280, section 4.1.2.2: "Conforming CAs MUST NOT use serialNumber
    // values longer than 20 octets" (ADR-0028).
    let mut serial = vec![0x01];
    serial.extend([0xff; 20]);
    let parts = Parts {
        serial: tlv(0x02, &serial),
        ..Parts::valid()
    };
    assert_eq!(
        kind_with(&parts, &Limits::new()),
        Some(ErrorKind::NotSupported)
    );
    let issuer = tlv(0xa1, &tlv(0xa4, &described(&tlv(0x0c, b"root"))));
    let mut parts = Parts::valid();
    parts.extensions.push(extension(
        "2.5.29.35",
        &seq(&[&issuer, &tlv(0x82, &serial)]),
    ));
    assert_eq!(kind(&parts), Some(ErrorKind::NotSupported));
    // Twenty octets, with the leading zero octet of a positive value.
    let mut serial = vec![0x00, 0x80];
    serial.extend([0xff; 19]);
    let parts = Parts {
        serial: tlv(0x02, &serial),
        ..Parts::valid()
    };
    assert_eq!(kind(&parts), None);
}

/// `registeredID` `1.2.268435456`, under its implicit tag `[8]`, which
/// the walk does not see and the conversion does not support.
fn large_registered_id() -> Vec<u8> {
    tlv(0x88, &[0x2a, 0x81, 0x80, 0x80, 0x80, 0x00])
}

/// A directoryName whose only relative distinguished name is empty.
fn empty_directory_name() -> Vec<u8> {
    tlv(0xa4, &seq(&[&tlv(0x31, &[])]))
}

/// The value of an extension that holds the general names given.
type ValueOf<'a> = dyn Fn(&[&[u8]]) -> Vec<u8> + 'a;

#[test]
fn every_general_name_is_checked_before_one_is_not_supported() {
    let issuer = |names: &[&[u8]]| tlv(0xa1, &names.concat());
    let serial = tlv(0x82, &[0x01]);
    let cases: [(&str, Box<ValueOf<'_>>); 3] = [
        (
            "2.5.29.35",
            Box::new(|names: &[&[u8]]| seq(&[&issuer(names), &serial])),
        ),
        (
            "1.3.6.1.5.5.7.1.1",
            Box::new(|names: &[&[u8]]| {
                let descriptions: Vec<Vec<u8>> = names
                    .iter()
                    .map(|name| seq(&[&oid("1.3.6.1.5.5.7.48.2"), name]))
                    .collect();
                tlv(0x30, &descriptions.concat())
            }),
        ),
        (
            "2.5.29.31",
            Box::new(|names: &[&[u8]]| seq(&[&seq(&[&tlv(0xa0, &tlv(0xa0, &names.concat()))])])),
        ),
    ];
    for (id, value) in &cases {
        let mut parts = Parts::valid();
        parts
            .extensions
            .push(extension(id, &value(&[&large_registered_id()])));
        assert_eq!(kind(&parts), Some(ErrorKind::NotSupported), "{id} alone");
        let mut parts = Parts::valid();
        parts.extensions.push(extension(
            id,
            &value(&[&large_registered_id(), &empty_directory_name()]),
        ));
        assert_eq!(kind(&parts), Some(ErrorKind::Malformed), "{id}");
    }
}

#[test]
fn a_relative_name_under_an_implicit_tag_is_sorted_again() {
    // nameRelativeToCRLIssuer, [1] IMPLICIT RelativeDistinguishedName
    // (RFC 5280, section 4.2.1.13), in DER order: the UTF8String "b",
    // shorter, then the UniversalString "A".
    let utf8 = seq(&[&oid("2.5.4.3"), &tlv(0x0c, b"b")]);
    let universal = seq(&[&oid("2.5.4.3"), &tlv(0x1c, &[0, 0, 0, 0x41])]);
    let crl_issuer = tlv(0xa2, &tlv(0xa4, &described(&tlv(0x0c, b"ca"))));
    let point = |rdn: Vec<u8>| seq(&[&seq(&[&tlv(0xa0, &tlv(0xa1, &rdn)), &crl_issuer])]);
    let mut parts = Parts::valid();
    parts.extensions.push(extension(
        "2.5.29.31",
        &point([utf8.as_slice(), universal.as_slice()].concat()),
    ));
    assert_eq!(kind(&parts), Some(ErrorKind::NotSupported));
    // Out of DER order, it is malformed.
    let mut parts = Parts::valid();
    parts.extensions.push(extension(
        "2.5.29.31",
        &point([universal.as_slice(), utf8.as_slice()].concat()),
    ));
    assert_eq!(kind(&parts), Some(ErrorKind::Malformed));
}

#[test]
fn the_order_of_a_set_compares_whole_tags() {
    for (value, expected) in [
        // Context-specific 16383 then 16384, both after 9f: the order of
        // the tags.
        (
            vec![
                0x31, 0x09, 0x9f, 0xff, 0x7f, 0x00, 0x9f, 0x81, 0x80, 0x00, 0x00,
            ],
            None,
        ),
        // 16384 then 16383: the order of the encodings.
        (
            vec![
                0x31, 0x09, 0x9f, 0x81, 0x80, 0x00, 0x00, 0x9f, 0xff, 0x7f, 0x00,
            ],
            None,
        ),
        // Application then context-specific, and the reverse, which
        // follows neither order.
        (vec![0x31, 0x04, 0x41, 0x00, 0x81, 0x00], None),
        (
            vec![0x31, 0x04, 0x81, 0x00, 0x41, 0x00],
            Some(ErrorKind::Malformed),
        ),
        // The same tag twice, out of order: a SET OF.
        (
            vec![0x31, 0x06, 0x81, 0x01, 0x02, 0x81, 0x01, 0x01],
            Some(ErrorKind::Malformed),
        ),
    ] {
        assert_eq!(in_extension(&value), expected, "{value:02x?}");
    }
}

#[test]
fn the_signature_algorithms_are_compared_before_their_stand_ins() {
    // An algorithm that sigillum does not recognise, with UniversalString
    // parameters: equal, one gap, as the two are one value (ADR-0028,
    // decision 3), but the unrecognised identifier is a second fault, so
    // malformed, with the refusal of the gap; different, malformed for the
    // difference, compared before any stand-in.
    let algorithm = |text: u8| seq(&[&oid("1.3.6.1.4.1.32473.1.2"), &tlv(0x1c, &[0, 0, 0, text])]);
    let mut parts = Parts::valid();
    parts.inner_algorithm = algorithm(0x41);
    parts.outer_algorithm = algorithm(0x41);
    assert_eq!(
        parts.decode().err().map(|e| e.message()),
        Some("a valid encoding that sigillum does not decode is not the only fault of the input")
    );
    // An identifier that sigillum does not recognise, with a gap only in
    // its parameters, is a second fault: the stand-in does not make it
    // unknown, it is unknown already.
    for parameters in [tlv(0x1c, &[0, 0, 0, 0x41]), tlv(0x07, b"x")] {
        let unknown = seq(&[&oid("1.2.3.4.9"), &parameters]);
        let mut parts = Parts::valid();
        parts.inner_algorithm = unknown.clone();
        parts.outer_algorithm = unknown;
        assert_eq!(
            kind(&parts),
            Some(ErrorKind::Malformed),
            "{parameters:02x?}"
        );
    }
    // A recognised algorithm, RSASSA-PSS, with an unparsed identifier only
    // as the digest of its parameters: the stand-in digest is just as
    // unknown, but a refusal that the stand-in causes inside the
    // parameters cannot be told apart from another fault, so the
    // certificate is malformed by choice (ADR-0028, decision 3).
    let hash = seq(&[&[0x06, 0x03, 0x88, 0x37, 0x03][..]]);
    let pss = seq(&[&oid("1.2.840.113549.1.1.10"), &seq(&[&tlv(0xa0, &hash)])]);
    let mut parts = Parts::valid();
    parts.inner_algorithm = pss.clone();
    parts.outer_algorithm = pss;
    assert_eq!(kind(&parts), Some(ErrorKind::Malformed));
    // With a UniversalString subject, a kind on the list, the kinds are
    // mixed.
    let mut mixed = with_subject(tlv(0x1c, &[0, 0, 0, 0x41]));
    mixed.inner_algorithm = algorithm(0x41);
    mixed.outer_algorithm = algorithm(0x41);
    assert_eq!(kind(&mixed), Some(ErrorKind::Malformed));
    parts.outer_algorithm = algorithm(0x42);
    assert_eq!(
        parts.decode().err().map(|e| e.message()),
        Some("the signature algorithm of tbsCertificate differs from signatureAlgorithm")
    );
}

#[test]
fn an_implicit_relative_name_out_of_order_is_malformed_on_the_walk_path() {
    let attribute = |value: &[u8]| seq(&[&oid("2.5.4.3"), &tlv(0x0c, value)]);
    let large = seq(&[&large_arc(), &tlv(0x0c, b"c")]);
    let point =
        |attributes: &[&[u8]]| seq(&[&seq(&[&tlv(0xa0, &tlv(0xa1, &attributes.concat()))])]);
    let (a, b) = (attribute(b"a"), attribute(b"b"));
    let mut parts = Parts::valid();
    parts
        .extensions
        .push(extension("2.5.29.31", &point(&[&b, &a, &large])));
    assert_eq!(kind(&parts), Some(ErrorKind::Malformed));
    let mut parts = Parts::valid();
    parts
        .extensions
        .push(extension("2.5.29.31", &point(&[&a, &b, &large])));
    assert_eq!(kind(&parts), Some(ErrorKind::NotSupported));
}

#[test]
fn a_value_of_the_wrong_type_is_malformed_even_if_der_does_not_decode_it() {
    for (id, value) in [
        ("2.5.29.14", vec![0x07, 0x00]),
        ("2.5.29.14", vec![0x1c, 0x00]),
        ("2.5.29.15", vec![0x19, 0x01, 0x41]),
        ("2.5.29.19", vec![0x30, 0x02, 0x1c, 0x00]),
        ("2.5.29.37", vec![0x30, 0x02, 0x1c, 0x00]),
        ("2.5.29.35", vec![0x30, 0x02, 0x1c, 0x00]),
        (
            "1.3.6.1.5.5.7.1.1",
            vec![0x30, 0x04, 0x30, 0x02, 0x1c, 0x00],
        ),
        ("2.5.29.31", vec![0x30, 0x04, 0x30, 0x02, 0x1c, 0x00]),
        ("1.3.6.1.5.5.7.48.1.5", vec![0x07, 0x00]),
    ] {
        let mut parts = Parts::valid();
        // The only extension, so that no duplicate hides the result.
        parts.extensions = vec![extension(id, &value)];
        assert_eq!(
            kind(&parts),
            Some(ErrorKind::Malformed),
            "{id} {value:02x?}"
        );
    }
    // In the certificate: a UniversalString as the serial number, and in
    // a version.
    let parts = Parts {
        serial: tlv(0x1c, &[0, 0, 0, 0x41]),
        ..Parts::valid()
    };
    assert_eq!(kind(&parts), Some(ErrorKind::Malformed));
    // Where the schema admits any type, the same values are not supported:
    // the value of an otherName and the parameters of the public key
    // algorithm; a DirectoryString admits UniversalString but not
    // GraphicString.
    let other = tlv(
        0xa0,
        &[oid("1.3.6.1.4.1.32473.2"), tlv(0xa0, &tlv(0x19, b"g"))].concat(),
    );
    let points = seq(&[&seq(&[&tlv(0xa0, &tlv(0xa0, &other))])]);
    let mut parts = Parts::valid();
    parts.extensions.push(extension("2.5.29.31", &points));
    assert_eq!(kind(&parts), Some(ErrorKind::NotSupported));
    let parts = Parts {
        key_parameters: tlv(0x19, b"g"),
        ..Parts::valid()
    };
    assert_eq!(kind(&parts), Some(ErrorKind::NotSupported));
    for (string, expected) in [
        (tlv(0x1c, &[0, 0, 0, 0x41]), ErrorKind::NotSupported),
        (tlv(0x19, b"g"), ErrorKind::Malformed),
    ] {
        let edi = tlv(0xa5, &tlv(0xa1, &string));
        let points = seq(&[&seq(&[&tlv(0xa0, &tlv(0xa0, &edi))])]);
        let mut parts = Parts::valid();
        parts.extensions.push(extension("2.5.29.31", &points));
        assert_eq!(kind(&parts), Some(expected), "{string:02x?}");
    }
}

#[test]
fn a_gap_with_a_rule_for_cas_is_malformed() {
    // A UniversalString subject is not supported alone, and so are a
    // serial number of 21 octets (DIV-15), in the certificate or in the
    // authority key identifier, and a GeneralString attribute value
    // (DIV-17). With any of
    // them, the decoding with the stand-in is refused as not supported, so
    // the gap is not the only fault (ADR-0028, decision 3).
    let not_alone = Some((
        ErrorKind::Malformed,
        "a valid encoding that sigillum does not decode is not the only fault of the input",
    ));
    let mut long = vec![0x01];
    long.extend([0xff; 20]);
    let mut serial = universal();
    serial.serial = tlv(0x02, &long);
    let mut authority_serial = universal();
    authority_serial.extensions.push(long_authority_serial());
    let mut general_string = universal();
    general_string.issuer = described(&tlv(0x1b, b"root"));
    let mut wide = universal();
    wide.extensions.push(extension(
        "2.5.29.19",
        &seq(&[&[0x01, 0x01, 0xff], &[0x02, 0x02, 0x01, 0x00]]),
    ));
    // Above 255 without cA, with cA absent and with cA FALSE written out,
    // is refused under DIV-12 as with cA.
    let mut wide_absent = universal();
    wide_absent
        .extensions
        .push(extension("2.5.29.19", &seq(&[&[0x02, 0x02, 0x01, 0x00]])));
    let mut wide_false = universal();
    wide_false.extensions.push(extension(
        "2.5.29.19",
        &seq(&[&[0x01, 0x01, 0x00], &[0x02, 0x02, 0x01, 0x00]]),
    ));
    let mut usage = universal();
    usage
        .extensions
        .push(extension("2.5.29.15", &[0x03, 0x03, 0x06, 0x00, 0x40]));
    let mut nested = universal();
    nested.issuer = described(&seq(&[&tlv(0x1c, &[0, 0, 0, 0x41])]));
    for (parts, case) in [
        (serial, "serial"),
        (authority_serial, "authority serial"),
        (general_string, "GeneralString"),
        (wide, "pathLenConstraint above 255"),
        (wide_absent, "pathLenConstraint above 255, cA absent"),
        (wide_false, "pathLenConstraint above 255, cA FALSE"),
        (usage, "key usage bit"),
        (nested, "UniversalString where no schema admits it"),
    ] {
        assert_eq!(
            parts.decode().err().map(|e| (e.kind(), e.message())),
            not_alone,
            "{case}"
        );
    }
}

#[test]
fn a_path_length_without_ca_is_no_refusal_beside_a_gap() -> Result<(), Box<dyn std::error::Error>> {
    // "The pathLenConstraint field is meaningful only if the cA boolean is
    // asserted ..." (RFC 5280, section 4.2.1.9). Alone, with a key usage of
    // digitalSignature only, it is accepted and kept as encoded.
    let path_length = || extension("2.5.29.19", &seq(&[&[0x02, 0x01, 0x00]]));
    let mut parts = Parts::valid();
    parts.extensions.push(path_length());
    parts
        .extensions
        .push(extension("2.5.29.15", &[0x03, 0x02, 0x07, 0x80]));
    let certificate = parts.decode()?;
    assert_eq!(
        certificate
            .basic_constraints()
            .map(|c| (c.is_ca(), c.path_len_constraint())),
        Some((false, Some(0)))
    );
    assert!(certificate.deviations().is_empty());
    // It is no refusal, so a gap beside it is the only cause, and the
    // certificate is not supported (ADR-0028, decision 3).
    let mut parts = universal();
    parts.extensions.push(path_length());
    assert_eq!(kind(&parts), Some(ErrorKind::NotSupported));
    Ok(())
}

/// A name of one relative distinguished name for each of `values`, each
/// a common name.
fn names(values: &[Vec<u8>]) -> Vec<u8> {
    let sets: Vec<Vec<u8>> = values
        .iter()
        .map(|value| tlv(0x31, &seq(&[&oid("2.5.4.3"), value])))
        .collect();
    seq(&sets.iter().map(Vec::as_slice).collect::<Vec<_>>())
}

const NOT_ALONE: &str =
    "a valid encoding that sigillum does not decode is not the only fault of the input";

#[test]
fn several_gaps_of_one_kind_on_the_list_are_not_supported() {
    // ADR-0028, decision 3: UniversalString in a name, in several
    // attributes of both names, and in a directoryName of a CRL
    // distribution point, replaced in one pass.
    let universal = |text: u8| tlv(0x1c, &[0, 0, 0, text]);
    let mut parts = Parts::valid();
    parts.issuer = names(&[universal(0x41), universal(0x42)]);
    parts.subject = names(&[universal(0x43), tlv(0x0c, b"d"), universal(0x45)]);
    assert_eq!(kind(&parts), Some(ErrorKind::NotSupported));
    let point = seq(&[&tlv(
        0xa0,
        &tlv(0xa0, &tlv(0xa4, &names(&[universal(0x46)]))),
    )]);
    parts
        .extensions
        .push(extension("2.5.29.31", &seq(&[&point])));
    assert_eq!(kind(&parts), Some(ErrorKind::NotSupported));
    // UTCTime of 1950 to 1969 in both validity dates.
    let mut parts = Parts::valid();
    parts.validity = seq(&[&tlv(0x17, b"600101000000Z"), &tlv(0x17, b"691231235959Z")]);
    assert_eq!(kind(&parts), Some(ErrorKind::NotSupported));
}

#[test]
fn gaps_of_several_kinds_or_off_the_list_are_malformed() {
    let universal = || tlv(0x1c, &[0, 0, 0, 0x41]);
    let not_alone = Some((ErrorKind::Malformed, NOT_ALONE));
    let refusal = |parts: &Parts| parts.decode().err().map(|e| (e.kind(), e.message()));
    // Two kinds on the list.
    let mut mixed = Parts::valid();
    mixed.subject = names(&[universal()]);
    mixed.validity = seq(&[&tlv(0x17, b"600101000000Z"), &tlv(0x17, b"320115100000Z")]);
    assert_eq!(refusal(&mixed), not_alone);
    // A gap of a kind on the list in the subject, and one of a kind off it
    // in an extension: the certificate is classified as a whole.
    let x400 = tlv(0xa1, &tlv(0xa3, &seq(&[])));
    let mut mixed = Parts::valid();
    mixed.subject = names(&[universal()]);
    mixed
        .extensions
        .push(extension("2.5.29.35", &seq(&[&x400, &tlv(0x82, &[0x01])])));
    assert_eq!(refusal(&mixed), not_alone);
    // Two gaps of one kind off the list, in two extensions.
    let access = seq(&[&seq(&[&oid("1.3.6.1.5.5.7.48.1"), &tlv(0xa3, &seq(&[]))])]);
    let mut two = Parts::valid();
    two.extensions
        .push(extension("2.5.29.35", &seq(&[&x400, &tlv(0x82, &[0x01])])));
    two.extensions.push(extension("1.3.6.1.5.5.7.1.1", &access));
    assert_eq!(refusal(&two), not_alone);
    // Each alone is not supported.
    let mut one = Parts::valid();
    one.extensions.push(extension("1.3.6.1.5.5.7.1.1", &access));
    assert_eq!(kind(&one), Some(ErrorKind::NotSupported));
    // Several gaps of a kind on the list with another fault are malformed
    // at that fault.
    let duplicate = extension("2.5.29.14", &tlv(0x04, &[0xd7; 20]));
    let mut faulty = Parts::valid();
    faulty.subject = names(&[universal(), universal()]);
    faulty.extensions.push(duplicate.clone());
    faulty.extensions.push(duplicate);
    assert_eq!(
        faulty.decode().err().map(|e| e.message()),
        Some("a certificate extension appears more than once")
    );
}

#[test]
fn refusals_that_are_not_gaps_are_not_supported_alone() {
    // A pathLenConstraint above 255 (DIV-12), a bit of a key usage that is
    // not named (DIV-13), and a UniversalString inside an attribute value,
    // where no schema admits it, so that it falls under decision 2
    // (DIV-17).
    for value in [
        extension(
            "2.5.29.19",
            &seq(&[&[0x01, 0x01, 0xff], &[0x02, 0x02, 0x01, 0x00]]),
        ),
        extension("2.5.29.15", &[0x03, 0x03, 0x06, 0x00, 0x40]),
    ] {
        let mut parts = Parts::valid();
        parts.extensions.push(value);
        assert_eq!(kind(&parts), Some(ErrorKind::NotSupported));
    }
    let nested = with_subject(seq(&[&tlv(0x1c, &[0, 0, 0, 0x41])]));
    assert_eq!(kind(&nested), Some(ErrorKind::NotSupported));
    // A GeneralString common name breaks the syntax of its attribute
    // type, which is recorded, and is of a type that is not checked.
    let general = Parts {
        subject: single("2.5.4.3", &tlv(0x1b, b"root")),
        ..Parts::valid()
    };
    assert_eq!(kind(&general), Some(ErrorKind::NotSupported));
    // In the value of an extension that sigillum does not recognise, only
    // the length walk runs, so it is accepted.
    assert_eq!(with_unrecognised(&tlv(0x1c, &[0, 0, 0, 0x41])), None);
}

#[test]
fn early_generalized_times_are_recorded_from_1970_and_gaps_before() {
    // A GeneralizedTime of 1970 to 2049 is accepted with a record; before
    // 1970 it is a gap of a kind on the closed list (ADR-0028, decision 3;
    // DIV-14).
    let mut parts = Parts::valid();
    parts.validity = seq(&[
        &tlv(0x18, b"20400101000000Z"),
        &tlv(0x18, b"20451231235959Z"),
    ]);
    assert_eq!(kind(&parts), None);
    parts.validity = seq(&[
        &tlv(0x18, b"19600101000000Z"),
        &tlv(0x18, b"19651231235959Z"),
    ]);
    assert_eq!(kind(&parts), Some(ErrorKind::NotSupported));
    // With a UTCTime of 1960, the GeneralizedTime of 2045 is no gap, and
    // that of 1965 is of another kind.
    parts.validity = seq(&[&tlv(0x17, b"600101000000Z"), &tlv(0x18, b"20451231235959Z")]);
    assert_eq!(kind(&parts), Some(ErrorKind::NotSupported));
    parts.validity = seq(&[&tlv(0x17, b"600101000000Z"), &tlv(0x18, b"19651231235959Z")]);
    assert_eq!(kind(&parts), Some(ErrorKind::Malformed));
}

/// A CRL distribution point whose fullName is `name`.
fn point_with(name: &[u8]) -> Vec<u8> {
    extension("2.5.29.31", &seq(&[&seq(&[&tlv(0xa0, &tlv(0xa0, name))])]))
}

#[test]
fn a_registered_id_follows_der_before_it_is_a_gap() {
    // Forty contents octets, more than const-oid reads, so it refuses them
    // before their syntax: well formed, the identifier is not supported;
    // not in the fewest octets, or unterminated, it is malformed (ITU-T
    // X.690 (02/2021), clause 8.19.2).
    let mut well_formed = vec![0x2a];
    well_formed.extend([0x01; 39]);
    let mut not_minimal = vec![0x80];
    not_minimal.extend([0x01; 39]);
    let mut unterminated = vec![0x2a];
    unterminated.extend([0x81; 39]);
    for (contents, expected) in [
        (well_formed, ErrorKind::NotSupported),
        (not_minimal, ErrorKind::Malformed),
        (unterminated, ErrorKind::Malformed),
        (vec![0x2a, 0x80, 0x01], ErrorKind::Malformed),
    ] {
        let mut parts = Parts::valid();
        parts.extensions.push(point_with(&tlv(0x88, &contents)));
        assert_eq!(kind(&parts), Some(expected), "{contents:02x?}");
    }
}

#[test]
fn general_names_inside_an_other_name_are_not_gaps() {
    // An otherName whose value holds [3], as an x400Address would be
    // tagged: x509-cert keeps the value as it is, so it is no gap.
    let other = tlv(
        0xa0,
        &[oid("1.2.3.4"), tlv(0xa0, &seq(&[&[0xa3, 0x00]]))].concat(),
    );
    let access = seq(&[&seq(&[&oid("1.3.6.1.5.5.7.48.2"), &other])]);
    let base = || {
        let mut parts = Parts::valid();
        parts
            .extensions
            .push(extension("1.3.6.1.5.5.7.1.1", &access));
        parts
    };
    assert!(base().decode().is_ok());
    // With a rule for CAs, an unknown signature algorithm or one gap, the
    // certificate is not supported.
    let mut authority_serial = base();
    authority_serial.extensions.push(long_authority_serial());
    let mut algorithm = base();
    algorithm.inner_algorithm = seq(&[&oid("1.3.6.1.4.1.32473.1.2")]);
    algorithm.outer_algorithm = seq(&[&oid("1.3.6.1.4.1.32473.1.2")]);
    let mut subject = base();
    subject.subject = described(&tlv(0x1c, &[0, 0, 0, 0x41]));
    for (parts, case) in [
        (authority_serial, "authority serial"),
        (algorithm, "algorithm"),
        (subject, "UniversalString"),
    ] {
        assert_eq!(kind(&parts), Some(ErrorKind::NotSupported), "{case}");
    }
    // An [8] whose contents are no object identifier in DER, more than 39
    // octets so that const-oid refuses them for their length, is no
    // registeredID outside the place of a GeneralName: in an otherName
    // value, in an unrecognised extension and as an attribute value of
    // the subject. Each decodes alone, and with an authority serial number
    // of 21 octets it is not supported.
    let mut opaque = vec![0x2a];
    opaque.extend([0x81; 40]);
    let opaque = tlv(0x88, &opaque);
    let other = tlv(
        0xa0,
        &[oid("1.2.3.4"), tlv(0xa0, &seq(&[&opaque]))].concat(),
    );
    let in_other_name = extension(
        "1.3.6.1.5.5.7.1.1",
        &seq(&[&seq(&[&oid("1.3.6.1.5.5.7.48.2"), &other])]),
    );
    let in_unrecognised = extension("1.3.6.1.4.1.32473.1.9", &seq(&[&opaque]));
    let cases = [
        (Some(in_other_name), None, "otherName"),
        (Some(in_unrecognised), None, "unrecognised extension"),
        (None, Some(described(&opaque)), "subject"),
    ];
    for (added, subject, case) in cases {
        let mut parts = Parts::valid();
        parts.extensions.extend(added);
        if let Some(subject) = subject {
            parts.subject = subject;
        }
        assert!(parts.decode().is_ok(), "{case}");
        parts.extensions.push(long_authority_serial());
        assert_eq!(kind(&parts), Some(ErrorKind::NotSupported), "{case}");
    }
}

#[test]
fn a_deep_extension_value_is_walked_within_its_own_depth() -> Result<(), Box<dyn std::error::Error>>
{
    // The walk of the certificate and that of each extension value bound
    // their nesting apart, so a value nested 62 deep, within the limit of
    // 64, is not refused for its depth, but for the schema of the
    // extension, whose value is a NULL.
    let value = (0..62).fold(large_arc(), |inner, _| seq(&[&inner]));
    let limits = Limits::new().with_depth(sigillum_pki::EncodingKind::Der, 64)?;
    let mut parts = Parts::valid();
    parts.extensions.push(extension(NOCHECK, &value));
    let error = Certificate::from_der(&parts.der(), &limits)
        .err()
        .ok_or("accepted")?;
    assert_eq!(error.kind(), ErrorKind::Malformed, "{error}");
    // In an unrecognised extension, the value is kept as octets.
    let mut parts = Parts::valid();
    parts
        .extensions
        .push(extension("1.3.6.1.4.1.32473.1.9", &value));
    assert!(Certificate::from_der(&parts.der(), &limits).is_ok());
    Ok(())
}

#[test]
fn the_time_types_follow_their_syntax() {
    // ITU-T X.690 (02/2021), clauses 8.26.2 to 8.26.4, and ITU-T X.680
    // (02/2021), clause 38.4: DATE, TIME-OF-DAY and DATE-TIME as attribute
    // values, which der does not decode.
    let high = |number: u8, text: &[u8]| {
        let mut out = vec![0x1f, number, u8::try_from(text.len()).unwrap_or(0)];
        out.extend_from_slice(text);
        out
    };
    for (number, text, expected) in [
        (31, b"20261129".as_slice(), ErrorKind::NotSupported),
        (31, b"20240229", ErrorKind::NotSupported),
        (31, b"20230229", ErrorKind::Malformed),
        (31, b"15811231", ErrorKind::Malformed),
        (31, b"2026-11-29", ErrorKind::Malformed),
        (32, b"240000", ErrorKind::NotSupported),
        (32, b"103000", ErrorKind::NotSupported),
        (32, b"240001", ErrorKind::Malformed),
        (32, b"106000", ErrorKind::Malformed),
        (33, b"20261129103000", ErrorKind::NotSupported),
        (33, b"2026112910300", ErrorKind::Malformed),
        (33, b"20261329103000", ErrorKind::Malformed),
    ] {
        let parts = with_subject(high(number, text));
        assert_eq!(
            kind(&parts),
            Some(expected),
            "{number} {}",
            String::from_utf8_lossy(text)
        );
    }
}

#[test]
fn the_directory_strings_of_an_edi_party_name_are_not_empty() {
    // EDIPartyName ::= SEQUENCE { nameAssigner [0] DirectoryString
    // OPTIONAL, partyName [1] DirectoryString }, each choice of
    // DirectoryString SIZE (1..MAX) (RFC 5280, sections 4.1.2.4 and
    // 4.2.1.6), in the fullName of a CRL distribution point.
    let edi = |assigner: Option<&[u8]>, party: &[u8]| {
        let mut fields = Vec::new();
        if let Some(assigner) = assigner {
            fields.extend(tlv(0xa0, assigner));
        }
        fields.extend(tlv(0xa1, party));
        tlv(0xa5, &fields)
    };
    let shortest: [(Vec<u8>, Option<ErrorKind>); 5] = [
        (tlv(0x13, b"A"), None),
        (tlv(0x14, b"A"), None),
        (tlv(0x0c, b"a"), None),
        (tlv(0x1e, &[0x00, 0x41]), None),
        // UniversalString, which der does not decode: a gap.
        (tlv(0x1c, &[0, 0, 0, 0x41]), Some(ErrorKind::NotSupported)),
    ];
    let valid = tlv(0x0c, b"p");
    for (string, expected) in shortest {
        let empty = vec![string.first().copied().unwrap_or_default(), 0x00];
        for (name, case) in [
            (edi(None, &string), "partyName"),
            (edi(Some(&string), &valid), "nameAssigner"),
        ] {
            let mut parts = Parts::valid();
            parts.extensions.push(point_with(&name));
            assert_eq!(kind(&parts), expected, "{case} {string:02x?}");
        }
        for (name, case) in [
            (edi(None, &empty), "partyName"),
            (edi(Some(&empty), &valid), "nameAssigner"),
        ] {
            let mut parts = Parts::valid();
            parts.extensions.push(point_with(&name));
            assert_eq!(
                kind(&parts),
                Some(ErrorKind::Malformed),
                "{case} {empty:02x?}"
            );
        }
    }
}

/// A name of one attribute of `attribute_type`, with `value`.
fn single(attribute_type: &str, value: &[u8]) -> Vec<u8> {
    seq(&[&tlv(0x31, &seq(&[&oid(attribute_type), value]))])
}

#[test]
fn attribute_values_follow_their_syntax_in_rfc_5280() {
    // RFC 5280, Appendix A.1: each standard attribute type, its syntax and
    // its lower bound; the upper bounds are not applied (ADR-0028,
    // decision 1).
    let directory = |text: &[u8]| {
        [
            tlv(0x13, text),
            tlv(0x14, text),
            tlv(0x0c, text),
            tlv(0x1e, &text.iter().flat_map(|&c| [0, c]).collect::<Vec<_>>()),
        ]
    };
    let directory_types = [
        "2.5.4.41", "2.5.4.4", "2.5.4.42", "2.5.4.43", "2.5.4.44", "2.5.4.3", "2.5.4.7", "2.5.4.8",
        "2.5.4.10", "2.5.4.11", "2.5.4.12", "2.5.4.65",
    ];
    let mut accepted: Vec<(&str, Vec<u8>)> = Vec::new();
    // Each breach is accepted with a record (ADR-0028, decision 1).
    let mut refused: Vec<(&str, Vec<u8>)> = Vec::new();
    for attribute_type in directory_types {
        accepted.extend(directory(b"a").map(|value| (attribute_type, value)));
        refused.extend(directory(b"").map(|value| (attribute_type, value)));
        refused.push((attribute_type, tlv(0x16, b"a")));
        refused.push((attribute_type, tlv(0x02, &[0x05])));
    }
    // countryName, PrintableString (SIZE (2)).
    accepted.push(("2.5.4.6", tlv(0x13, b"IT")));
    refused.push(("2.5.4.6", tlv(0x13, b"ITA")));
    refused.push(("2.5.4.6", tlv(0x13, b"I")));
    refused.push(("2.5.4.6", tlv(0x0c, b"IT")));
    // serialNumber, PrintableString (SIZE (1..ub-serial-number)).
    accepted.push(("2.5.4.5", tlv(0x13, b"1")));
    refused.push(("2.5.4.5", tlv(0x13, b"")));
    refused.push(("2.5.4.5", tlv(0x0c, b"1")));
    // dnQualifier, PrintableString, with no bound.
    accepted.push(("2.5.4.46", tlv(0x13, b"q")));
    accepted.push(("2.5.4.46", tlv(0x13, b"")));
    refused.push(("2.5.4.46", tlv(0x0c, b"q")));
    // domainComponent, IA5String, with no bound.
    accepted.push(("0.9.2342.19200300.100.1.25", tlv(0x16, b"example")));
    accepted.push(("0.9.2342.19200300.100.1.25", tlv(0x16, b"")));
    refused.push(("0.9.2342.19200300.100.1.25", tlv(0x13, b"example")));
    // emailAddress, IA5String (SIZE (1..ub-emailaddress-length)).
    accepted.push(("1.2.840.113549.1.9.1", tlv(0x16, b"a@example.org")));
    refused.push(("1.2.840.113549.1.9.1", tlv(0x16, b"")));
    refused.push(("1.2.840.113549.1.9.1", tlv(0x0c, b"a@example.org")));
    for (attribute_type, value) in &accepted {
        let parts = Parts {
            subject: single(attribute_type, value),
            ..Parts::valid()
        };
        assert_eq!(
            recorded(&parts),
            Some(vec![]),
            "{attribute_type} {value:02x?}"
        );
    }
    for (attribute_type, value) in &refused {
        let parts = Parts {
            subject: single(attribute_type, value),
            ..Parts::valid()
        };
        assert_eq!(
            recorded(&parts),
            Some(vec![DeviationKind::AttributeSyntax]),
            "{attribute_type} {value:02x?}"
        );
    }
}

/// The kinds of the deviations of the certificate of `parts`, if it
/// decodes.
fn recorded(parts: &Parts) -> Option<Vec<DeviationKind>> {
    parts.decode().ok().map(|certificate| {
        certificate
            .deviations()
            .iter()
            .map(|deviation| deviation.kind())
            .collect()
    })
}

#[test]
fn empty_mistyped_and_missized_attribute_values_are_recorded() {
    // An empty common name in the subject and in the issuer.
    let empty = single("2.5.4.3", &[0x0c, 0x00]);
    for parts in [
        Parts {
            subject: empty.clone(),
            ..Parts::valid()
        },
        Parts {
            issuer: empty,
            ..Parts::valid()
        },
    ] {
        assert_eq!(recorded(&parts), Some(vec![DeviationKind::AttributeSyntax]));
    }
    for name in [
        single("2.5.4.6", &tlv(0x13, b"ITA")),
        single("2.5.4.6", &tlv(0x0c, b"IT")),
        single("2.5.4.3", &[0x02, 0x01, 0x05]),
    ] {
        let parts = Parts {
            subject: name,
            ..Parts::valid()
        };
        assert_eq!(recorded(&parts), Some(vec![DeviationKind::AttributeSyntax]));
    }
}

#[test]
fn upper_bounds_and_unknown_attribute_types_are_not_checked() {
    // A common name of 65 characters, above ub-common-name.
    let long = single("2.5.4.3", &tlv(0x0c, &[b'a'; 65]));
    // An attribute type that Appendix A does not define, with values of
    // any type, empty included.
    let unknown = |value: &[u8]| single("1.3.6.1.4.1.32473.1.7", value);
    for name in [
        long,
        unknown(&[0x02, 0x01, 0x05]),
        unknown(&[0x0c, 0x00]),
        unknown(&tlv(0x16, b"x")),
    ] {
        let parts = Parts {
            subject: name,
            ..Parts::valid()
        };
        assert_eq!(kind(&parts), None);
    }
}

#[test]
fn the_syntax_of_names_holds_in_a_directory_name_and_a_relative_name() {
    // A directoryName in a CRL distribution point and the
    // nameRelativeToCRLIssuer of one.
    let bad = &[0x0c, 0x00];
    let directory = point_with(&tlv(0xa4, &single("2.5.4.3", bad)));
    let relative = extension(
        "2.5.29.31",
        &seq(&[&seq(&[&tlv(
            0xa0,
            &tlv(0xa1, &seq(&[&oid("2.5.4.3"), bad])),
        )])]),
    );
    for value in [directory, relative] {
        let mut parts = Parts::valid();
        parts.extensions.push(value);
        assert_eq!(recorded(&parts), Some(vec![DeviationKind::AttributeSyntax]));
    }
}

#[test]
fn an_empty_universal_string_is_a_gap_only_where_it_may_be_empty() {
    // UniversalString itself has no SIZE constraint; DirectoryString has.
    // Where any type is admitted, an empty one is a gap, not supported.
    let empty = [0x1c, 0x00];
    let mut unknown = Parts::valid();
    unknown.subject = single("1.2.3.4", &empty);
    let mut spki = Parts::valid();
    spki.key_parameters = empty.to_vec();
    let other = tlv(0xa0, &[oid("1.2.3.4"), tlv(0xa0, &empty)].concat());
    let mut other_name = Parts::valid();
    other_name.extensions.push(extension(
        "1.3.6.1.5.5.7.1.1",
        &seq(&[&seq(&[&oid("1.3.6.1.5.5.7.48.2"), &other])]),
    ));
    for (parts, case) in [
        (unknown, "unknown attribute type"),
        (spki, "SPKI parameters"),
        (other_name, "otherName value"),
    ] {
        assert_eq!(kind(&parts), Some(ErrorKind::NotSupported), "{case}");
    }
    // In the parameters of an algorithm that sigillum does not recognise,
    // as for a UniversalString that is not empty, the identifier is a
    // second fault (ADR-0028, decision 3).
    let algorithm = seq(&[&oid("1.2.3.4.9"), &empty]);
    let mut parts = Parts::valid();
    parts.inner_algorithm = algorithm.clone();
    parts.outer_algorithm = algorithm;
    assert_eq!(kind(&parts), Some(ErrorKind::Malformed));
    // In a common name, whose syntax is a DirectoryString, it is a gap,
    // whose stand-in, empty, is a breach of the syntax accepted with a
    // record (ADR-0028, decision 1), so the gap stays the only cause. The partyName of
    // an ediPartyName, a DirectoryString, is malformed when empty.
    let cn = Parts {
        subject: single("2.5.4.3", &empty),
        ..Parts::valid()
    };
    assert_eq!(kind(&cn), Some(ErrorKind::NotSupported));
    let mut party = Parts::valid();
    party
        .extensions
        .push(point_with(&tlv(0xa5, &tlv(0xa1, &empty))));
    assert_eq!(kind(&party), Some(ErrorKind::Malformed));
}

#[test]
fn the_size_of_the_signature_algorithm_is_checked_before_its_stand_in() {
    // Two equal AlgorithmIdentifiers with the identifier 2.999.3, which
    // const-oid does not parse, and an OCTET STRING as parameters, of
    // exactly the default limit of 4096 octets, and of one more. The
    // stand-in 1.2.3.4.0 is one octet longer than 2.999.3, so the size
    // limit is checked on the original only.
    let algorithm = |parameters: usize| {
        seq(&[
            &tlv(0x06, &[0x88, 0x37, 0x03]),
            &tlv(0x04, &vec![0x00; parameters]),
        ])
    };
    for (parameters, expected) in [
        (4083, ErrorKind::NotSupported),
        (4084, ErrorKind::LimitExceeded),
    ] {
        let mut parts = Parts::valid();
        parts.inner_algorithm = algorithm(parameters);
        parts.outer_algorithm = algorithm(parameters);
        assert_eq!(parts.inner_algorithm.len(), parameters + 13, "{parameters}");
        assert_eq!(kind(&parts), Some(expected), "{parameters}");
    }
}
