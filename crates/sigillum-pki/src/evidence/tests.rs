use proptest::prelude::*;

use super::{
    BODY_FORBIDDEN, BODY_REQUIRED, EvidenceKind, EvidenceRequest, EvidenceResponse, FetchFailure,
    RESPONSE_SIZE, RequestId, SourceExtension, URL_AUTHORITY, URL_CHARACTERS, URL_FUTURE_HOST,
    URL_HOST, URL_NOT_HTTP, URL_PERCENT, URL_SCHEME, URL_SYNTAX, URL_TOO_LONG, URL_USERINFO,
};
use crate::{Error, ErrorKind, InputKind, Limits};

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn crl_request(url: &str) -> Result<EvidenceRequest, Error> {
    EvidenceRequest::new(
        RequestId::new(1),
        EvidenceKind::Crl,
        url,
        None,
        1024,
        &Limits::new(),
    )
}

fn refusal(url: &str) -> Option<(ErrorKind, &'static str)> {
    crl_request(url)
        .err()
        .map(|error| (error.kind(), error.message()))
}

#[test]
fn http_and_https_urls_are_accepted_in_any_case_of_the_scheme() -> TestResult {
    for url in [
        "http://ca.example/ca.crl",
        "https://ca.example/ca.crl",
        "HTTP://CA.EXAMPLE/CA.CRL",
        "HtTpS://ca.example:8443",
        "http://192.0.2.1/x?y=z#f",
        "http://[2001:db8::1]/ocsp",
        "http://[2001:db8::1]:80/ocsp",
        "http://[::ffff:192.0.2.1]",
        "http://a",
        "http://ca.example:/x",
        "http://ca.example/a%20b%2F",
        "http://ca.example/@x/?y=@#z?/",
        "http://ca-1.example/p;a=b?q=(1)*!$&'+,~_-.",
        "http://0.0.0.0/",
        "http://255.255.255.255:80/",
        "http://ca1.example/",
        "http://1a.example/",
        "http://0.example/",
        "http://ca.0example/",
        "http://ca.example./",
        "http://localhost/",
    ] {
        let request = crl_request(url)?;
        assert_eq!(request.url(), url);
    }
    Ok(())
}

#[test]
fn other_schemes_are_not_supported_whatever_follows() {
    for url in [
        "ldap://ldap.example/cn=CA?certificateRevocationList",
        "ftp://ftp.example/ca.crl",
        "file:///etc/ca.crl",
        "https+x://ca.example/",
        "httpx://ca.example/",
        "htt://ca.example/",
        "data:,crl",
        "urn:oid:1.2.3",
        // The scheme is checked first: what follows it does not matter.
        "ldap://a b",
        "ftp://ca.example/\u{e9}",
        "x:\r\n",
    ] {
        assert_eq!(
            refusal(url),
            Some((ErrorKind::NotSupported, URL_NOT_HTTP)),
            "{url:?}"
        );
    }
}

#[test]
fn urls_without_a_scheme_are_malformed() {
    for url in [
        "",
        "ca.example/ca.crl",
        ":http://x",
        "1http://x",
        "-x:y",
        "/x:y",
        " http://x",
        "h ttp://x",
        "\u{e9}http://x",
    ] {
        assert_eq!(
            refusal(url),
            Some((ErrorKind::Malformed, URL_SCHEME)),
            "{url:?}"
        );
    }
}

#[test]
fn http_urls_with_characters_outside_the_uri_character_set_are_malformed() {
    for url in [
        "http://ca.example/a b",
        "http://ca.example/\r\nHost: other",
        "http://ca.example/\t",
        "http://ca.example/\u{7f}",
        "http://ca.example/\u{e9}",
        "http://ca.example/\0",
        "http://ca.example/\"",
        "http://ca.example/<x>",
        "http://ca.example/a\\b",
        "http://ca.example/^",
        "http://ca.example/`",
        "http://ca.example/{x}",
        "http://ca.example/a|b",
        "http://ca\\.example/",
    ] {
        assert_eq!(
            refusal(url),
            Some((ErrorKind::Malformed, URL_CHARACTERS)),
            "{url:?}"
        );
    }
}

#[test]
fn incomplete_percent_encodings_are_malformed() {
    for url in [
        "http://ca.example/%",
        "http://ca.example/%2",
        "http://ca.example/%zz",
        "http://ca.example/%2g",
        "http://ca%/",
    ] {
        assert_eq!(
            refusal(url),
            Some((ErrorKind::Malformed, URL_PERCENT)),
            "{url:?}"
        );
    }
}

#[test]
fn http_urls_without_a_host_are_malformed() {
    for url in [
        "http:",
        "http:/ca.example",
        "http:ca.example",
        "http://",
        "https:///ca.crl",
        "http://?x",
        "http://#x",
        "http://:80/",
        "http://:/",
        "http://[]/",
        "http://[2001:db8::1/",
        "http://[2001:db8::1]x/",
        "http://[2001:db8::1]:8x/",
        "http://[fe80::1%25en0]/",
        "http://ca.example:8x/",
        "http://ca.example:80:80/",
        "http://a[1]/",
        "http://a]/",
    ] {
        assert_eq!(
            refusal(url),
            Some((ErrorKind::Malformed, URL_AUTHORITY)),
            "{url:?}"
        );
    }
}

#[test]
fn hosts_that_a_url_parser_would_rewrite_are_not_supported() {
    for url in [
        // A percent-encoding in a name, well formed but excluded: a host
        // name in a certificate is in ASCII.
        "http://ca%2Eexample/",
        "http://%6Cocalhost/",
        "http://127%2E0%2E0%2E1/",
        // A last label that is a number, other than a canonical dotted
        // quad: read as an IPv4 address in other forms by URL parsers.
        "http://2130706433/",
        "http://0x7f.1/",
        "http://127.1/",
        "http://0177.0.0.1/",
        "http://1.2.3.04/",
        "http://256.0.0.1/",
        "http://1.2.3.4.5/",
        "http://127.0.0.1./",
        "http://example.123/",
        "http://ca.0x1/",
        "http://ca.0X/",
        "http://00.0.0.0/",
    ] {
        assert_eq!(
            refusal(url),
            Some((ErrorKind::NotSupported, URL_HOST)),
            "{url:?}"
        );
    }
}

#[test]
fn http_urls_with_userinfo_are_not_supported() {
    for url in [
        "http://user@ca.example/",
        "http://user:password@ca.example/ca.crl",
        "http://@ca.example/",
        "https://a@[2001:db8::1]/",
    ] {
        assert_eq!(
            refusal(url),
            Some((ErrorKind::NotSupported, URL_USERINFO)),
            "{url:?}"
        );
    }
}

#[test]
fn ports_from_0_to_65535_are_accepted_and_larger_ones_are_malformed() -> TestResult {
    for url in [
        "http://ca.example:/",
        "http://ca.example:0/",
        "http://ca.example:65535/",
        "http://ca.example:0065535/",
        "http://[::1]:65535/",
    ] {
        crl_request(url)?;
    }
    for url in [
        "http://ca.example:65536/",
        "http://ca.example:99999999999999999999/",
        "http://[::1]:65536/",
        "http://ca.example:+80/",
    ] {
        assert_eq!(
            refusal(url),
            Some((ErrorKind::Malformed, URL_AUTHORITY)),
            "{url:?}"
        );
    }
    Ok(())
}

#[test]
fn http_urls_with_a_future_ip_literal_are_not_supported() {
    for url in ["http://[v1.x]/", "http://[V7.a:b]:80/"] {
        assert_eq!(
            refusal(url),
            Some((ErrorKind::NotSupported, URL_FUTURE_HOST)),
            "{url:?}"
        );
    }
}

#[test]
fn brackets_outside_the_host_and_a_second_fragment_are_malformed() {
    for url in [
        "http://ca.example/x[1]",
        "http://ca.example/?a=[1]",
        "http://ca.example/#]",
        "http://ca.example/#x#y",
    ] {
        assert_eq!(
            refusal(url),
            Some((ErrorKind::Malformed, URL_SYNTAX)),
            "{url:?}"
        );
    }
}

#[test]
fn the_url_is_bounded_by_its_size_limit_before_it_is_read() -> TestResult {
    let default = InputKind::Url.default_size();
    let at_limit = format!("http://a/{}", "x".repeat(default as usize - 9));
    assert_eq!(at_limit.len() as u64, default);
    crl_request(&at_limit)?;
    let above = format!("{at_limit}x");
    assert_eq!(
        refusal(&above),
        Some((ErrorKind::LimitExceeded, URL_TOO_LONG))
    );
    // Above the limit, nothing else is checked: neither the scheme nor the
    // characters.
    let foreign = format!("ldap://a b{}", "x".repeat(default as usize));
    assert_eq!(
        refusal(&foreign),
        Some((ErrorKind::LimitExceeded, URL_TOO_LONG))
    );
    // The limit of the caller applies.
    let limits = Limits::new().with_input_size(InputKind::Url, 10)?;
    let new = |url: &str| {
        EvidenceRequest::new(RequestId::new(0), EvidenceKind::Crl, url, None, 0, &limits)
    };
    assert_eq!(new("http://abc")?.url(), "http://abc");
    assert_eq!(
        new("http://abcd").err().map(|error| error.kind()),
        Some(ErrorKind::LimitExceeded)
    );
    Ok(())
}

#[test]
fn the_body_is_required_exactly_for_timestamp_and_ocsp_requests() -> TestResult {
    let new = |kind, body| {
        EvidenceRequest::new(
            RequestId::new(3),
            kind,
            "http://x.example/",
            body,
            1024,
            &Limits::new(),
        )
    };
    for kind in [EvidenceKind::Timestamp, EvidenceKind::Ocsp] {
        let request = new(kind, Some(vec![0x30, 0x00]))?;
        assert_eq!(request.body(), Some(&[0x30, 0x00][..]));
        assert_eq!(request.kind(), kind);
        // An empty body is a body.
        assert_eq!(new(kind, Some(Vec::new()))?.body(), Some(&[][..]));
        let error = new(kind, None).err().ok_or("accepted")?;
        assert_eq!(
            (error.kind(), error.message()),
            (ErrorKind::InvalidInput, BODY_REQUIRED)
        );
    }
    for kind in [EvidenceKind::Crl, EvidenceKind::Certificate] {
        assert_eq!(new(kind, None)?.body(), None);
        let error = new(kind, Some(Vec::new())).err().ok_or("accepted")?;
        assert_eq!(
            (error.kind(), error.message()),
            (ErrorKind::InvalidInput, BODY_FORBIDDEN)
        );
    }
    Ok(())
}

#[test]
fn the_maximum_response_size_is_bounded_by_the_response_size_limit() -> TestResult {
    let new = |size, limits: &Limits| {
        EvidenceRequest::new(
            RequestId::new(0),
            EvidenceKind::Certificate,
            "http://x.example/",
            None,
            size,
            limits,
        )
    };
    let refused = |size, limits: &Limits| -> TestResult {
        let error = new(size, limits).err().ok_or("accepted")?;
        assert_eq!(
            (error.kind(), error.message()),
            (ErrorKind::InvalidInput, RESPONSE_SIZE)
        );
        Ok(())
    };
    // The default limit.
    let default = Limits::new();
    for size in [0, 1, Limits::DEFAULT_RESPONSE_SIZE] {
        assert_eq!(new(size, &default)?.max_response_size(), size);
    }
    for size in [
        Limits::DEFAULT_RESPONSE_SIZE + 1,
        Limits::MAXIMUM_RESPONSE_SIZE,
        u64::MAX,
    ] {
        refused(size, &default)?;
    }
    // A lower and the highest limit of the caller.
    let low = Limits::new().with_response_size(1000)?;
    assert_eq!(new(1000, &low)?.max_response_size(), 1000);
    refused(1001, &low)?;
    let zero = Limits::new().with_response_size(0)?;
    assert_eq!(new(0, &zero)?.max_response_size(), 0);
    refused(1, &zero)?;
    let high = Limits::new().with_response_size(Limits::MAXIMUM_RESPONSE_SIZE)?;
    let size = Limits::MAXIMUM_RESPONSE_SIZE;
    assert_eq!(new(size, &high)?.max_response_size(), size);
    refused(size + 1, &high)?;
    Ok(())
}

#[test]
fn the_checks_run_in_their_documented_order() -> TestResult {
    // Size limit, scheme, characters, percent-encodings, authority,
    // brackets and fragments, then body, then maximum response size.
    let limits = Limits::new().with_input_size(InputKind::Url, 64)?;
    let new = |url: &str, body: Option<Vec<u8>>, size| {
        EvidenceRequest::new(
            RequestId::new(0),
            EvidenceKind::Crl,
            url,
            body,
            size,
            &limits,
        )
        .err()
        .map(|error| error.message())
    };
    let big = u64::MAX;
    let long = format!("x {}", "%".repeat(64));
    assert_eq!(new(&long, Some(vec![]), big), Some(URL_TOO_LONG));
    assert_eq!(new("x", Some(vec![]), big), Some(URL_SCHEME));
    assert_eq!(new("ldap://a b%", Some(vec![]), big), Some(URL_NOT_HTTP));
    assert_eq!(new("http://@ b%", Some(vec![]), big), Some(URL_CHARACTERS));
    assert_eq!(new("http://@[%", Some(vec![]), big), Some(URL_PERCENT));
    assert_eq!(new("http://@a/[", Some(vec![]), big), Some(URL_USERINFO));
    assert_eq!(new("http:a/[", Some(vec![]), big), Some(URL_AUTHORITY));
    assert_eq!(new("http://a/[", Some(vec![]), big), Some(URL_SYNTAX));
    assert_eq!(new("http://a", Some(vec![]), big), Some(BODY_FORBIDDEN));
    assert_eq!(new("http://a", None, big), Some(RESPONSE_SIZE));
    Ok(())
}

#[test]
fn a_request_states_its_identifier_and_origin() -> TestResult {
    let request = EvidenceRequest::new(
        RequestId::new(u32::MAX),
        EvidenceKind::Certificate,
        "http://ca.example/ca.cer",
        None,
        4096,
        &Limits::new(),
    )?;
    assert_eq!(request.id(), RequestId::new(u32::MAX));
    assert_eq!(request.id().value(), u32::MAX);
    assert_eq!(request.origin(), None);
    for origin in [
        SourceExtension::AuthorityInformationAccess,
        SourceExtension::CrlDistributionPoints,
    ] {
        let request = request.clone().with_origin(origin);
        assert_eq!(request.origin(), Some(origin));
        assert_eq!(request.url(), "http://ca.example/ca.cer");
        assert_eq!(request.kind(), EvidenceKind::Certificate);
        assert_eq!(request.max_response_size(), 4096);
    }
    Ok(())
}

#[test]
fn a_response_is_bytes_or_a_failure() {
    let id = RequestId::new(5);
    let response = EvidenceResponse::new(id, vec![1, 2, 3]);
    assert_eq!(response.id(), id);
    assert_eq!(response.bytes(), Some(&[1, 2, 3][..]));
    assert!(!response.is_failure());
    let empty = EvidenceResponse::new(id, Vec::new());
    assert_eq!(empty.bytes(), Some(&[][..]));
    assert!(!empty.is_failure());
    let failure = EvidenceResponse::failure(RequestId::new(6));
    assert_eq!(failure.id(), RequestId::new(6));
    assert_eq!(failure.bytes(), None);
    assert!(failure.is_failure());
    assert_ne!(empty, failure);
}

#[test]
fn a_fetch_failure_carries_nothing() {
    assert_eq!(FetchFailure::new(), FetchFailure::default());
    assert_eq!(FetchFailure::new().to_string(), "the request failed");
}

/// A character of the URI character set allowed outside the host, other than `%`,
/// `[`, `]` and `#`, which have rules of their own.
fn path_character() -> impl Strategy<Value = char> {
    prop_oneof![
        proptest::char::range('a', 'z'),
        proptest::char::range('A', 'Z'),
        proptest::char::range('0', '9'),
        proptest::sample::select(vec![
            '-', '.', '_', '~', ':', '/', '?', '@', '!', '$', '&', '\'', '(', ')', '*', '+', ',',
            ';', '='
        ]),
    ]
}

proptest! {
    #[test]
    fn any_port_above_65535_is_malformed(port in 65_536_u64.., zeros in 0_usize..3) {
        let url = format!("http://ca.example:{}{port}/", "0".repeat(zeros));
        prop_assert_eq!(refusal(&url), Some((ErrorKind::Malformed, URL_AUTHORITY)));
    }

    #[test]
    fn any_http_url_of_uri_characters_is_kept_as_given(
        https in any::<bool>(),
        upper in any::<bool>(),
        host in "([a-z0-9-]{1,10}\\.){0,3}[a-z][a-z0-9-]{0,10}",
        port in proptest::option::of("|[0-9]{1,4}|[1-5][0-9]{4}|6[0-4][0-9]{3}|65[0-4][0-9]{2}|655[0-2][0-9]|6553[0-5]"),
        path in proptest::collection::vec(path_character(), 0..60),
    ) {
        let scheme = match (https, upper) {
            (false, false) => "http",
            (false, true) => "HTTP",
            (true, false) => "https",
            (true, true) => "HTTPS",
        };
        let port = port.map(|port| format!(":{port}")).unwrap_or_default();
        let path: String = path.into_iter().collect();
        let url = format!("{scheme}://{host}{port}/{path}");
        let request = crl_request(&url);
        prop_assert_eq!(request.map(|request| request.url().to_owned()).ok(), Some(url));
    }

    #[test]
    fn any_other_scheme_is_not_supported(
        scheme in "[a-zA-Z][a-zA-Z0-9+.-]{0,12}",
        rest in ".{0,40}",
    ) {
        prop_assume!(!scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https"));
        let url = format!("{scheme}:{rest}");
        prop_assert_eq!(refusal(&url), Some((ErrorKind::NotSupported, URL_NOT_HTTP)));
    }

    #[test]
    fn any_http_url_with_a_character_outside_the_uri_character_set_is_malformed(
        before in "[a-z0-9./]{1,20}",
        bad in prop_oneof![
            proptest::sample::select(vec![' ', '"', '<', '>', '\\', '^', '`', '{', '|', '}', '\u{7f}']),
            any::<char>().prop_filter("outside printable ASCII", |c| !('!'..='~').contains(c)),
        ],
        after in "[a-z0-9./]{0,20}",
    ) {
        let url = format!("http://{before}{bad}{after}");
        prop_assert_eq!(refusal(&url), Some((ErrorKind::Malformed, URL_CHARACTERS)));
    }

    #[test]
    fn any_canonical_dotted_quad_is_accepted(octets in any::<[u8; 4]>()) {
        let [a, b, c, d] = octets;
        let url = format!("http://{a}.{b}.{c}.{d}/");
        prop_assert!(crl_request(&url).is_ok(), "{}", url);
    }

    #[test]
    fn any_other_host_ending_in_a_number_is_not_supported(
        labels in proptest::collection::vec("[a-z0-9]{1,5}", 0..5),
        last in prop_oneof!["[0-9]{1,12}", "0[xX][0-9a-fA-F]{0,6}"],
    ) {
        let host = [labels, vec![last]].concat().join(".");
        let canonical = host.split('.').count() == 4
            && host.split('.').all(|label| {
                label.parse::<u8>().is_ok_and(|octet| octet.to_string() == label)
            });
        prop_assume!(!canonical);
        let url = format!("http://{host}/");
        prop_assert_eq!(refusal(&url), Some((ErrorKind::NotSupported, URL_HOST)), "{}", url);
    }
}
