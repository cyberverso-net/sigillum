//! The contents of the values that `x509-cert` keeps as they are, the
//! refusals that only valid encodings it does not decode make not
//! supported, and the rules for CAs, through the public API of
//! [`Certificate::from_der`].

use sigillum_pki::{Certificate, Error, ErrorKind, Limits, ObjectIdentifier};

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

/// A name of one attribute, the common name, with `value`.
fn common_name(value: &[u8]) -> Vec<u8> {
    seq(&[&tlv(0x31, &seq(&[&oid("2.5.4.3"), value]))])
}

fn extension(id: &str, value: &[u8]) -> Vec<u8> {
    seq(&[&oid(id), &tlv(0x04, value)])
}

/// The parts of a certificate that the tests change.
struct Parts {
    version: Vec<u8>,
    serial: Vec<u8>,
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
            subject: common_name(&tlv(0x0c, b"signer")),
            key_parameters: oid("1.2.840.10045.3.1.7"),
            extensions: vec![extension("2.5.29.14", &tlv(0x04, &[0xd6; 20]))],
            signature: tlv(0x03, &[0x00, 0x30, 0x00]),
        }
    }

    fn der(&self) -> Vec<u8> {
        let algorithm = seq(&[&oid("1.2.840.10045.4.3.3")]);
        let mut point = vec![0x00, 0x04];
        point.extend([0x11; 64]);
        let spki = seq(&[
            &seq(&[&oid("1.2.840.10045.2.1"), &self.key_parameters]),
            &tlv(0x03, &point),
        ]);
        let issuer = common_name(&tlv(0x0c, b"issuer"));
        let validity = seq(&[&tlv(0x17, b"290115100000Z"), &tlv(0x17, b"320115100000Z")]);
        let extensions: Vec<&[u8]> = self.extensions.iter().map(Vec::as_slice).collect();
        let tbs = seq(&[
            &self.version,
            &self.serial,
            &algorithm,
            &issuer,
            &validity,
            &self.subject,
            &spki,
            &tlv(0xa3, &seq(&extensions)),
        ]);
        seq(&[&tbs, &algorithm, &self.signature])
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
        subject: common_name(&value),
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
        // UTF-8 (ITU-T X.680 (02/2021), clause 41.16).
        (tlv(0x0c, &[0xff]), Some(ErrorKind::Malformed)),
        (tlv(0x0c, &[0xc3, 0x28, 0xff]), Some(ErrorKind::Malformed)),
        (tlv(0x0c, "é".as_bytes()), None),
        // PrintableString, Table 10.
        (tlv(0x13, b"a@b*"), Some(ErrorKind::Malformed)),
        (tlv(0x13, b"A b'()+,-./:=?"), None),
        // NumericString, Table 9.
        (tlv(0x12, b"12 a"), Some(ErrorKind::Malformed)),
        (tlv(0x12, b"12 3"), None),
        // IA5String and VisibleString, Table 8.
        (tlv(0x16, &[0x80]), Some(ErrorKind::Malformed)),
        (tlv(0x16, &[0x00, 0x7f]), None),
        (tlv(0x1a, &[0x7f]), Some(ErrorKind::Malformed)),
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
        // A SET OF out of order, and a SET of distinct tags, not checked.
        (
            tlv(0x31, &[0x02, 0x01, 0x05, 0x02, 0x01, 0x03]),
            Some(ErrorKind::Malformed),
        ),
        (tlv(0x31, &[0x02, 0x01, 0x03, 0x02, 0x01, 0x05]), None),
        (tlv(0x31, &[0x05, 0x00, 0x02, 0x01, 0x05]), None),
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
        (tlv(0xa0, &tlv(0x0c, &[0xff])), Some(ErrorKind::Malformed)),
    ] {
        assert_eq!(kind(&with_subject(value.clone())), expected, "{value:02x?}");
    }
}

#[test]
fn the_check_of_contents_is_located_at_the_value() -> Result<(), Box<dyn std::error::Error>> {
    let value = tlv(0x0c, &[0xff]);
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

#[test]
fn algorithm_parameters_and_unrecognised_extensions_are_checked() {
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
        let mut parts = Parts::valid();
        parts
            .extensions
            .push(extension("1.3.6.1.4.1.32473.9", &value));
        assert_eq!(kind(&parts), expected, "{value:02x?}");
    }
    // The value of an otherName in a recognised extension.
    let other = tlv(
        0xa0,
        &[oid("1.3.6.1.4.1.32473.2"), tlv(0xa0, &tlv(0x0c, &[0xff]))].concat(),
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
        kind(&with_subject(vec![0x1f, 0x1f, 0x01, 0x31])),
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
fn serial_numbers_that_cas_must_not_issue_are_not_supported() {
    // RFC 5280, section 4.1.2.2 (DIV-15).
    for serial in [vec![0x00], vec![0xff], vec![0x80, 0x01]] {
        let parts = Parts {
            serial: tlv(0x02, &serial),
            ..Parts::valid()
        };
        assert_eq!(kind(&parts), Some(ErrorKind::NotSupported), "{serial:02x?}");
    }
    let mut long = vec![0x01];
    long.extend([0xff; 21]);
    let parts = Parts {
        serial: tlv(0x02, &long),
        ..Parts::valid()
    };
    assert_eq!(
        parts.decode().err().map(|error| error.message()),
        Some("a serial number of more than 21 octets is not supported")
    );
    // Not in the fewest octets, it is malformed.
    let parts = Parts {
        serial: tlv(0x02, &[0x00, 0x01]),
        ..Parts::valid()
    };
    assert_eq!(kind(&parts), Some(ErrorKind::Malformed));
    // The serial number of the authority key identifier follows the same
    // rule.
    let issuer = tlv(0xa1, &tlv(0xa4, &common_name(&tlv(0x0c, b"root"))));
    for (serial, expected) in [
        (vec![0x00], Some(ErrorKind::NotSupported)),
        (vec![0x80], Some(ErrorKind::NotSupported)),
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
    }
}
