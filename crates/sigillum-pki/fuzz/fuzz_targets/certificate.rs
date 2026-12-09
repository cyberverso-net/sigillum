//! Fuzz target for the decoding of certificates (ADR-0024, rules 1, 2,
//! 4.7 and 5): the size limit, the length walk, the decoding by
//! `x509-cert`, the round trip and the checks of sigillum, with every
//! object identifier that the decoder parses formatted and iterated.

#![no_main]

use const_oid::ObjectIdentifier as ConstOid;
use der::asn1::Any;
use der::{Decode, Tag, Tagged};
use libfuzzer_sys::fuzz_target;
use sigillum_pki::der_walk::{self, check_object_identifier};
use sigillum_pki::{
    Certificate, DeviationKind, DistributionPointName, Error, ErrorKind, GeneralName, InputKind,
    Limits, Name, ObjectIdentifier,
};

/// A size limit of 16 KiB, below the default, so that inputs at and
/// above the limit are reached quickly.
const LIMIT: usize = 16 * 1024;

fuzz_target!(|data: &[u8]| {
    let Ok(limits) = Limits::new().with_input_size(InputKind::Certificate, LIMIT as u64) else {
        return;
    };
    let decoded = Certificate::from_der(data, &limits);
    if data.len() > LIMIT {
        let error = decoded.err();
        assert_eq!(
            error.as_ref().map(Error::kind),
            Some(ErrorKind::LimitExceeded)
        );
        assert!(error.is_some_and(|e| e.location().is_none()));
        return;
    }
    // The walk runs first, so what it refuses as malformed is refused as
    // malformed.
    let walked = der_walk::check(data, &limits);
    if let Err(error) = &walked
        && error.kind() == ErrorKind::Malformed
    {
        assert_eq!(decoded.as_ref().err(), Some(error));
    }
    if walked.is_ok() {
        visit_identifiers(data);
    }
    let certificate = match decoded {
        Ok(certificate) => certificate,
        Err(error) => {
            assert!(matches!(
                error.kind(),
                ErrorKind::Malformed | ErrorKind::NotSupported | ErrorKind::LimitExceeded
            ));
            if let Some(sigillum_pki::Location::Offset(offset)) = error.location() {
                assert!(usize::try_from(*offset).is_ok_and(|offset| offset <= data.len()));
            }
            return;
        }
    };
    assert!(walked.is_ok());
    assert_eq!(certificate.as_der(), data);
    // Every part that the certificate exposes lies in its octets, also
    // when a deviation was decoded through its canonical form.
    let der = certificate.as_der();
    for part in [
        certificate.tbs_certificate(),
        certificate.serial_number(),
        certificate.subject_public_key_info(),
        certificate.signature_value(),
    ] {
        assert!(within(der, part));
    }
    // The issuer and the subject are the octets at their places in
    // tbsCertificate, and the two signature algorithms are equal octet for
    // octet (RFC 5280, section 4.1.1.2).
    let outer = values(data);
    assert_eq!(outer.len(), 1);
    let fields = values(contents(outer[0]));
    assert_eq!(fields.len(), 3);
    let tbs = values(contents(fields[0]));
    let skip = usize::from(tbs.first().is_some_and(|value| value[0] == 0xa0));
    let (inner_algorithm, issuer, subject) = (tbs[skip + 1], tbs[skip + 2], tbs[skip + 4]);
    assert_eq!(inner_algorithm, fields[1]);
    assert_eq!(certificate.issuer().as_der(), issuer);
    assert_eq!(certificate.subject().as_der(), subject);
    let extensions = tbs
        .iter()
        .find(|value| value[0] == 0xa3)
        .map(|value| offset_in(data, value)..offset_in(data, value) + value.len());
    let names =
        [issuer, subject].map(|name| offset_in(data, name)..offset_in(data, name) + name.len());
    // The deviations are in order of offset, each at a value of the kind
    // that it names.
    let mut previous = 0;
    for deviation in certificate.deviations() {
        let at = usize::try_from(deviation.offset()).unwrap_or(usize::MAX);
        assert!(at >= previous);
        previous = at;
        let value = data.get(at..).unwrap_or_default();
        let tag = value.first().copied();
        match deviation.kind() {
            DeviationKind::CharacterSet => {
                assert!(matches!(tag, Some(0x0c | 0x12 | 0x13 | 0x16 | 0x1a | 0x1e)));
            }
            // A whole value inside a name, the issuer, the subject, or a
            // name in an extension, right after an object identifier, the
            // type of its attribute.
            DeviationKind::AttributeSyntax => {
                let end = at + value_len(value).unwrap_or(usize::MAX - at);
                assert!(
                    names
                        .iter()
                        .chain(extensions.iter())
                        .any(|range| range.contains(&at) && end <= range.end)
                );
                assert!((2..at.min(130)).any(|back| {
                    data[at - back] == 0x06 && value_len(&data[at - back..]) == Some(back)
                }));
            }
            DeviationKind::AlgorithmNullParameters => assert!(value.starts_with(&[0x05, 0x00])),
            DeviationKind::ExplicitDefault => assert!(value.starts_with(&[0x01, 0x01, 0x00])),
            DeviationKind::TrailingZeroBits => assert_eq!(tag, Some(0x03)),
            DeviationKind::EarlyGeneralizedTime => assert_eq!(tag, Some(0x18)),
            // The contents of an extnValue: an OCTET STRING header ends at
            // the offset, and its contents fit in the input.
            DeviationKind::UnrecognisedExtensionValue => {
                assert!(octet_string_contents(data, at).is_some_and(|len| at + len <= data.len()));
            }
            _ => {}
        }
    }
    // Decoding is deterministic.
    let again = Certificate::from_der(certificate.as_der(), &limits);
    assert_eq!(again.as_ref().ok(), Some(&certificate));
    assert_eq!(
        again.as_ref().map(Certificate::deviations).ok(),
        Some(certificate.deviations())
    );
    assert!(!certificate.issuer().is_empty());
    let validity = certificate.validity();
    let _ = validity.not_before() <= validity.not_after();
    // Every object identifier that the decoder parsed is formatted and
    // iterated (ADR-0024, rule 4.7).
    for name in [certificate.issuer(), certificate.subject()] {
        visit_name(name);
    }
    for id in certificate.unrecognised_critical_extensions() {
        format_and_iterate(id.as_contents());
    }
    for purpose in certificate.extended_key_usage().unwrap_or_default() {
        format_and_iterate(purpose.as_contents());
    }
    for description in certificate
        .authority_information_access()
        .unwrap_or_default()
    {
        format_and_iterate(description.access_method().as_contents());
        visit_general_name(description.access_location());
    }
    if let Some(aki) = certificate.authority_key_identifier() {
        aki.authority_cert_issuer()
            .unwrap_or_default()
            .iter()
            .for_each(visit_general_name);
    }
    for point in certificate.crl_distribution_points().unwrap_or_default() {
        match point.distribution_point() {
            Some(DistributionPointName::FullName(names)) => {
                names.iter().for_each(visit_general_name);
            }
            Some(DistributionPointName::NameRelativeToCrlIssuer(rdn)) => {
                for attribute in rdn.attributes() {
                    format_and_iterate(attribute.attribute_type().as_contents());
                }
            }
            None => {}
        }
        point
            .crl_issuer()
            .unwrap_or_default()
            .iter()
            .for_each(visit_general_name);
    }
});

/// Whether `part` is a sub-slice of `whole`, by its address.
fn within(whole: &[u8], part: &[u8]) -> bool {
    let start = whole.as_ptr() as usize;
    let at = part.as_ptr() as usize;
    at >= start && at + part.len() <= start + whole.len()
}

fn visit_name(name: &Name) {
    for rdn in name.rdns() {
        assert!(!rdn.attributes().is_empty());
        for attribute in rdn.attributes() {
            format_and_iterate(attribute.attribute_type().as_contents());
        }
    }
}

fn visit_general_name(name: &GeneralName) {
    match name {
        GeneralName::OtherName { type_id, .. } => format_and_iterate(type_id.as_contents()),
        GeneralName::RegisteredId(id) => format_and_iterate(id.as_contents()),
        GeneralName::DirectoryName(name) => visit_name(name),
        _ => {}
    }
}

/// Decodes the walked input as a tree of values, and each OCTET STRING as
/// one too when it holds DER, and formats and iterates every object
/// identifier that the content check accepts.
fn visit_identifiers(data: &[u8]) {
    let Ok(value) = Any::from_der(data) else {
        return;
    };
    let mut pending = vec![value];
    while let Some(value) = pending.pop() {
        if value.tag() == Tag::ObjectIdentifier {
            format_and_iterate(value.value());
        } else if value.tag() == Tag::OctetString {
            if der_walk::check(value.value(), &Limits::new()).is_ok()
                && let Ok(inner) = Any::from_der(value.value())
            {
                pending.push(inner);
            }
        } else if value.tag().is_constructed() {
            let mut contents = value.value();
            while let Ok((inner, rest)) = Any::from_der_partial(contents) {
                pending.push(inner);
                if rest.len() >= contents.len() {
                    break;
                }
                contents = rest;
            }
        }
    }
}

/// Parses checked contents octets with `const-oid`, then formats the
/// identifier and iterates its arcs, each of which must be the
/// matching component of the dotted form, which the dotted parser of
/// `const-oid` reads back to the same arcs.
fn format_and_iterate(contents: &[u8]) {
    if check_object_identifier(contents).is_err() {
        return;
    }
    let Ok(oid) = ConstOid::from_bytes(contents) else {
        assert!(ObjectIdentifier::from_contents(contents).is_err());
        return;
    };
    let text = oid.to_string();
    let arcs: Vec<u32> = oid.arcs().collect();
    assert_eq!(text.split('.').count(), arcs.len());
    for (arc, part) in arcs.iter().zip(text.split('.')) {
        assert_eq!(part, arc.to_string(), "{text}");
    }
    // The dotted parser of `const-oid`, independent of the decoder of
    // contents, reads the same arcs back.
    let reparsed = ConstOid::new(&text).unwrap_or_else(|error| panic!("{text}: {error}"));
    assert_eq!(reparsed.arcs().collect::<Vec<u32>>(), arcs, "{text}");
}

/// The DER values of `input`, one after another, each with its header,
/// up to the first header that does not have a definite length that fits.
fn values(input: &[u8]) -> Vec<&[u8]> {
    let mut out = Vec::new();
    let mut rest = input;
    while let Some(len) = value_len(rest) {
        let (value, after) = rest.split_at(len);
        out.push(value);
        rest = after;
    }
    out
}

/// The length of the value at the start of `input`, header included, if
/// its header has a definite length that fits. A tag number in the high
/// form, as an attribute value of another class may have, is skipped.
fn value_len(input: &[u8]) -> Option<usize> {
    let mut tag = 1;
    if *input.first()? & 0x1f == 0x1f {
        while *input.get(tag)? & 0x80 != 0 {
            tag += 1;
        }
        tag += 1;
    }
    let first = *input.get(tag)?;
    let (header, len) = if first < 0x80 {
        (tag + 1, usize::from(first))
    } else {
        let count = usize::from(first & 0x7f);
        let octets = input.get(tag + 1..tag + 1 + count)?;
        if count == 0 || count > 4 {
            return None;
        }
        (
            tag + 1 + count,
            octets
                .iter()
                .fold(0, |len, &octet| len << 8 | usize::from(octet)),
        )
    };
    let end = header.checked_add(len)?;
    (end <= input.len()).then_some(end)
}

/// The contents of `value`, without its header.
fn contents(value: &[u8]) -> &[u8] {
    let header = if value[1] < 0x80 {
        2
    } else {
        2 + usize::from(value[1] & 0x7f)
    };
    &value[header..]
}

/// The offset of `part`, a slice of `data`, in `data`.
fn offset_in(data: &[u8], part: &[u8]) -> usize {
    part.as_ptr() as usize - data.as_ptr() as usize
}

/// The length of the OCTET STRING whose header ends at `at` in `data`, if
/// one does, in the short or the long form of up to four length octets.
fn octet_string_contents(data: &[u8], at: usize) -> Option<usize> {
    (2..=6).find_map(|header: usize| {
        let start = at.checked_sub(header)?;
        let octets = data.get(start..at)?;
        if octets[0] != 0x04 {
            return None;
        }
        match octets[1..] {
            [short] if short < 0x80 => Some(usize::from(short)),
            [first, ref rest @ ..]
                if usize::from(first) == 0x80 + rest.len() && !rest.is_empty() =>
            {
                Some(
                    rest.iter()
                        .fold(0, |len, &octet| len << 8 | usize::from(octet)),
                )
            }
            _ => None,
        }
    })
}
