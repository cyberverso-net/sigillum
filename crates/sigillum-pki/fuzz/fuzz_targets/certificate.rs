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
    Certificate, DistributionPointName, Error, ErrorKind, GeneralName, InputKind, Limits, Name,
    ObjectIdentifier,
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
    let tbs = certificate.tbs_certificate();
    assert!(data.windows(tbs.len().max(1)).any(|window| window == tbs));
    // Decoding is deterministic.
    let again = Certificate::from_der(certificate.as_der(), &limits);
    assert_eq!(again.as_ref().ok(), Some(&certificate));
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
/// identifier and iterates its arcs, each below 2^28.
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
    for arc in arcs {
        assert!(arc < 1 << 28, "{text}");
    }
}
