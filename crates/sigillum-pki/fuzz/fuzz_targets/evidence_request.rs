//! Fuzz target for the evidence requests (ADR-0017, rules 3 and 8;
//! ADR-0026, decision 2): the check of the URL, which comes from a
//! certificate or from the options, of the body against the kind, and of
//! the maximum response size.
//!
//! The first octet selects the request: bits 0 and 1 the kind, bit 2 a
//! body against the rule of the kind, and bit 3 a maximum response size
//! above the response size limit. The other octets are the URL, as UTF-8 where they
//! are valid UTF-8, with the replacement character otherwise. The size
//! limit of a URL is set to 256 octets, so that the fuzzer reaches it.

#![no_main]

use libfuzzer_sys::fuzz_target;
use sigillum_pki::{
    ErrorKind, EvidenceKind, EvidenceRequest, InputKind, Limits, RequestId, SourceExtension,
};

/// The size limit of a URL in this target.
const URL_LIMIT: usize = 256;

const KINDS: [EvidenceKind; 4] = [
    EvidenceKind::Timestamp,
    EvidenceKind::Ocsp,
    EvidenceKind::Crl,
    EvidenceKind::Certificate,
];

fuzz_target!(|data: &[u8]| {
    let Some((&selector, url)) = data.split_first() else {
        return;
    };
    let url = String::from_utf8_lossy(url);
    let kind = KINDS[usize::from(selector & 0b11)];
    let wrong_body = selector & 0b100 != 0;
    let too_large = selector & 0b1000 != 0;
    let body = (kind.has_body() != wrong_body).then(|| url.as_bytes().to_vec());
    // The response size limit of the context, which bounds the size of a
    // request, is the default.
    let size = if too_large {
        Limits::DEFAULT_RESPONSE_SIZE + 1
    } else {
        Limits::DEFAULT_RESPONSE_SIZE
    };
    let Ok(limits) = Limits::new().with_input_size(InputKind::Url, URL_LIMIT as u64) else {
        return;
    };
    let result = EvidenceRequest::new(RequestId::new(7), kind, &url, body.clone(), size, &limits);
    // The URL alone decides its check, whatever the kind, the body and the
    // size, and its refusals come first.
    let url_only =
        EvidenceRequest::new(RequestId::new(0), EvidenceKind::Crl, &url, None, 0, &limits);
    match result {
        Ok(request) => {
            assert!(!wrong_body && !too_large);
            assert!(url_only.is_ok());
            assert_eq!(request.url(), url);
            assert_eq!(request.kind(), kind);
            assert_eq!(request.body(), body.as_deref());
            assert_eq!(request.max_response_size(), size);
            assert_eq!(request.origin(), None);
            let request = request.with_origin(SourceExtension::CrlDistributionPoints);
            assert_eq!(
                request.origin(),
                Some(SourceExtension::CrlDistributionPoints)
            );
            check_accepted_url(&url);
        }
        Err(error) => {
            assert_eq!(error.location(), None);
            match error.kind() {
                ErrorKind::LimitExceeded => {
                    assert!(url.len() > URL_LIMIT);
                    assert_eq!(url_only.err(), Some(error));
                }
                ErrorKind::Malformed | ErrorKind::NotSupported => {
                    assert!(url.len() <= URL_LIMIT);
                    if error.kind() == ErrorKind::NotSupported {
                        assert!(is_excluded(&url), "{url:?}");
                    }
                    assert_eq!(url_only.err(), Some(error));
                }
                ErrorKind::InvalidInput => {
                    assert!(url_only.is_ok());
                    assert!(wrong_body || too_large);
                }
                other => panic!("unexpected refusal: {other:?}"),
            }
        }
    }
});

/// An accepted URL is within its size limit, has the scheme `http` or
/// `https` in any case, holds only characters of the URI character set,
/// with every `%` followed by two hexadecimal digits, and has an authority
/// without user information, with a host that is not empty and a port of
/// digits whose value is at most 65535. A host outside brackets has no `%`, and ends in a number only
/// when it is a canonical dotted quad. After the authority the URL holds
/// no bracket and at most one `#`.
fn check_accepted_url(url: &str) {
    assert!(url.len() <= URL_LIMIT);
    let octets = url.as_bytes();
    for (index, octet) in octets.iter().enumerate() {
        assert!(
            octet.is_ascii_alphanumeric() || b"-._~:/?#[]@!$&'()*+,;=%".contains(octet),
            "{octet:#04x}"
        );
        if *octet == b'%' {
            let digits = &octets[index + 1..index + 3];
            assert!(digits.iter().all(u8::is_ascii_hexdigit));
        }
    }
    let (scheme, rest) = url.split_once("://").unwrap_or_default();
    assert!(scheme.eq_ignore_ascii_case("http") || scheme.eq_ignore_ascii_case("https"));
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (authority, after) = rest.split_at(end);
    assert!(!authority.contains('@'));
    let (host, port) = match authority.strip_prefix('[') {
        Some(literal) => {
            let (address, port) = literal.split_once(']').unwrap_or_default();
            assert!(address.parse::<std::net::Ipv6Addr>().is_ok());
            ("[", port)
        }
        None => authority.split_at(authority.find(':').unwrap_or(authority.len())),
    };
    assert!(!host.is_empty());
    if host != "[" {
        check_accepted_host(host);
    }
    assert!(port.is_empty() || port.starts_with(':'));
    assert!(port.bytes().skip(1).all(|octet| octet.is_ascii_digit()));
    assert!(port.len() <= 1 || port[1..].parse::<u16>().is_ok());
    assert!(!after.contains(['[', ']']));
    assert!(after.matches('#').count() <= 1);
}

/// A host outside brackets has no `%`. When its last label, ignoring a
/// final dot, is all digits or starts with `0x` or `0X`, the host is four
/// decimal octets without leading zeros.
fn check_accepted_host(host: &str) {
    assert!(!host.contains('%'));
    let trimmed = host
        .strip_suffix('.')
        .filter(|rest| !rest.is_empty())
        .unwrap_or(host);
    let last = trimmed.rsplit('.').next().unwrap_or_default();
    let numeric = !last.is_empty() && last.bytes().all(|octet| octet.is_ascii_digit());
    if numeric || last.starts_with("0x") || last.starts_with("0X") {
        let octets: Vec<&str> = host.split('.').collect();
        assert_eq!(octets.len(), 4, "{host}");
        for octet in octets {
            let value: u8 = octet.parse().unwrap_or_else(|_| panic!("{host}"));
            assert_eq!(value.to_string(), octet, "{host}");
        }
    }
}

/// Returns whether a URL holds one of the things that sigillum excludes
/// though a URI may hold them: another scheme than `http` or `https`,
/// user information, an IP literal of a future version, or a host outside
/// brackets that is percent-encoded or ends in a number or in a label
/// starting with `0x` or `0X`. A refusal as not supported needs one.
fn is_excluded(url: &str) -> bool {
    let Some((scheme, rest)) = url.split_once(':') else {
        return false;
    };
    if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
        return true;
    }
    let rest = rest.strip_prefix("//").unwrap_or_default();
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    if authority.contains('@') || authority.starts_with("[v") || authority.starts_with("[V") {
        return true;
    }
    let host = authority.split(':').next().unwrap_or_default();
    let trimmed = host
        .strip_suffix('.')
        .filter(|rest| !rest.is_empty())
        .unwrap_or(host);
    let last = trimmed.rsplit('.').next().unwrap_or_default();
    host.contains('%')
        || (!last.is_empty() && last.bytes().all(|octet| octet.is_ascii_digit()))
        || last.starts_with("0x")
        || last.starts_with("0X")
}
