//! The evidence requests that the format crates return to the caller, the
//! responses that the caller gives back, and the blocking [`Fetcher`]
//! (ADR-0026, decision 2; ADR-0017, rules 3 and 8).
//!
//! The core never waits for the network. When `assemble` or `resume` needs
//! a timestamp token, revocation data or a certificate, it returns
//! [`Assembly::NeedsEvidence`](crate::Assembly::NeedsEvidence) with a list
//! of [`EvidenceRequest`]s. The caller performs them in whatever way suits
//! the platform and answers each with exactly one [`EvidenceResponse`],
//! the bytes received or a failure, which names the identifier of its
//! request. The [`Fetcher`] is a convenience over this loop for Rust
//! callers with blocking network access, which the driver
//! [`sign_with`](crate::sign_with) uses.
//!
//! Which evidence is requested, and how the responses are checked, is the
//! evidence loop of the format crates. This module defines only the types
//! that carry requests and responses, and the rules that every request
//! meets whatever the loop: a bounded `http` or `https` URL with a host
//! and without user information, a body exactly for the kinds that have
//! one, and a maximum response size within the response size limit of
//! the context.

use std::fmt;
use std::net::Ipv6Addr;

use crate::error::{Error, ErrorKind};
use crate::limits::{InputKind, Limits};

const URL_TOO_LONG: &str = "the URL is larger than its size limit";
const URL_SCHEME: &str = "the URL does not start with a scheme";
const URL_NOT_HTTP: &str = "the URL scheme is not http or https";
const URL_CHARACTERS: &str = "the URL holds a character outside the URI character set";
const URL_PERCENT: &str = "the URL holds an incomplete percent-encoding";
const URL_USERINFO: &str = "the http or https URL has user information";
const URL_AUTHORITY: &str = "the http or https URL has no valid host";
const URL_HOST: &str = "the URL host is neither a domain name nor a dotted IPv4 address";
const URL_FUTURE_HOST: &str = "the URL host is an IP literal of a future version";
const URL_SYNTAX: &str = "the URL has a bracket outside its host or a second fragment";
const BODY_REQUIRED: &str = "a timestamp or OCSP request has no body";
const BODY_FORBIDDEN: &str = "a CRL or certificate request has a body";
const RESPONSE_SIZE: &str =
    "the maximum response size of the request is above the response size limit";

/// Names the kind of evidence that a request asks for (ADR-0026,
/// decision 2).
///
/// More kinds can be added without a breaking change.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EvidenceKind {
    /// A timestamp token, requested with a `TimeStampReq` as the body and
    /// answered with a `TimeStampResp` (RFC 3161, sections 2.4.1 and
    /// 2.4.2).
    Timestamp,
    /// An OCSP response, requested with an `OCSPRequest` as the body and
    /// answered with an `OCSPResponse` (RFC 6960, sections 4.1 and 4.2).
    Ocsp,
    /// A certificate revocation list (RFC 5280, section 5), requested
    /// without a body.
    Crl,
    /// One certificate or a bundle of certificates, such as an issuer
    /// named by the authority information access extension, requested
    /// without a body (RFC 5280, section 4.2.2.1).
    Certificate,
}

impl EvidenceKind {
    /// Returns whether a request of this kind carries a body: a timestamp
    /// or OCSP request does, a CRL or certificate request does not.
    #[must_use]
    pub const fn has_body(self) -> bool {
        match self {
            Self::Timestamp | Self::Ocsp => true,
            Self::Crl | Self::Certificate => false,
        }
    }
}

/// Names the certificate extension that the URL of a request came from
/// (ADR-0017, rule 3), so that the caller can apply its own policy to it.
///
/// More extensions can be added without a breaking change.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SourceExtension {
    /// The authority information access extension, `id-pe-authorityInfoAccess`
    /// (RFC 5280, section 4.2.2.1), with its `id-ad-caIssuers` and
    /// `id-ad-ocsp` access methods.
    AuthorityInformationAccess,
    /// The CRL distribution points extension, `id-ce-cRLDistributionPoints`
    /// (RFC 5280, section 4.2.1.13).
    CrlDistributionPoints,
}

/// Identifies an evidence request within one signing operation, so that
/// a response can name the request it answers (ADR-0026, decision 2).
///
/// The format crate chooses the identifiers, unique within the operation
/// (ADR-0026, decision 2). [`EvidenceNeeded::new`](crate::EvidenceNeeded::new)
/// checks that the requests of one round have distinct identifiers. A
/// caller only copies the identifier of a request into its response.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RequestId(u32);

impl RequestId {
    /// Creates an identifier from its number.
    #[must_use]
    pub const fn new(value: u32) -> Self {
        Self(value)
    }

    /// Returns the number of the identifier.
    #[must_use]
    pub const fn value(self) -> u32 {
        self.0
    }
}

/// Asks the caller for one piece of evidence: a timestamp token, an OCSP
/// response, a CRL or certificates (ADR-0026, decision 2).
///
/// A request states its identifier, its [kind](EvidenceKind), its URL, the
/// certificate extension the URL came from when it came from one, its
/// body for the kinds that have one, and the maximum size of the response
/// that the library accepts (ADR-0017, rules 3 and 8), never above the
/// response size limit of the context it was built with. The caller may
/// stop reading a response at that size and answer with a failure. A
/// larger response is refused: by the driver [`sign_with`](crate::sign_with)
/// as soon as the [`Fetcher`] returns it, and by `resume` when the caller
/// answers the requests itself. The driver also refuses, before it
/// performs any request of a round, a request whose maximum response size
/// is above the response size limit of its own context, so that a fetcher
/// is never given a bound larger than that limit.
///
/// A request is built only through [`new`](Self::new), which checks the
/// URL, the body and the size, so that every request that reaches the
/// caller meets these rules.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct EvidenceRequest {
    id: RequestId,
    kind: EvidenceKind,
    url: String,
    origin: Option<SourceExtension>,
    body: Option<Vec<u8>>,
    max_response_size: u64,
}

impl EvidenceRequest {
    /// Creates a request, without an origin. The format crate adds the
    /// certificate extension that `url` came from with
    /// [`with_origin`](Self::with_origin).
    ///
    /// `url` is kept as given. Its checks, in this order, are:
    ///
    /// 1. Its length is within the size limit of [`InputKind::Url`] in
    ///    `limits`, checked before the URL is read (ADR-0024, rule 1).
    /// 2. It starts with a scheme: a letter, then letters, digits, `+`,
    ///    `-` or `.`, then `:`.
    /// 3. The scheme is `http` or `https`, in any case of its letters
    ///    (ADR-0017, rule 3). Other schemes, such as `ldap` and `ftp`,
    ///    are outside the scope of sigillum (`docs/project/scope.md`),
    ///    whatever follows them.
    /// 4. Every character is one that a URI may hold: an ASCII letter or
    ///    digit, or one of `-._~:/?#[]@!$&'()*+,;=%`. A URL in a
    ///    certificate is an `IA5String` that follows the URI syntax (RFC
    ///    5280, section 4.2.1.6), so a space, a control character, such
    ///    as a line break that could add a header to a request written by
    ///    hand, any character outside ASCII, and `"<>\^`{|}` are refused.
    /// 5. Every `%` starts a percent-encoding: `%` and two hexadecimal
    ///    digits.
    /// 6. The scheme is followed by `//` and an authority, which ends at
    ///    the first `/`, `?` or `#`. The authority holds no user
    ///    information, that is no `@`. It holds a host that is not empty,
    ///    as RFC 5280, section 4.2.1.6, requires of a URI with an
    ///    authority, then optionally `:` and a port of decimal digits
    ///    whose value is at most 65535, which may be empty. The host
    ///    is an IPv6 address in brackets, or a name or an IPv4 address
    ///    without `[` or `]`. An IP literal of a future version, in
    ///    brackets and starting with `v`, is not supported. An IPv6 zone
    ///    identifier is malformed, as the address in brackets does not
    ///    parse with it. The user information is refused because a URL of
    ///    a certificate or of the options has no need of credentials,
    ///    which would be sent to the server or logged.
    /// 7. A host outside brackets holds no `%`: a name in a URI of a
    ///    certificate is in ASCII, with an internationalised name in its
    ///    ASCII compatible encoding (RFC 5280, sections 7.2 and 7.4), so a
    ///    percent-encoded name, though well formed, is not supported. Its
    ///    last label, ignoring a final `.`, is not a number of decimal
    ///    digits and does not start with `0x` or `0X`, unless the whole
    ///    host is a dotted quad: four decimal octets from 0 to 255,
    ///    without leading zeros. A URL parser may read any other such
    ///    host as an IPv4 address in another form, such as `127.1`,
    ///    `0x7f.1` or `2130706433`, so that the host checked here would
    ///    not be the host reached. Such a host is well formed as a name,
    ///    and is not supported.
    /// 8. After the authority, no `[` or `]`, and at most one `#`.
    ///
    /// The URL is not otherwise parsed: the caller resolves the host and
    /// applies its own policy, such as blocking private addresses
    /// (threat F2).
    ///
    /// `body` is required for a [kind](EvidenceKind::has_body) that has
    /// one, and refused for the others. `max_response_size` is in bytes,
    /// and at most [`Limits::response_size`] of `limits`, the limits of
    /// the context of the call that builds the request, so that the bound
    /// a caller or a [`Fetcher`] reads is the bound that applies.
    ///
    /// # Errors
    ///
    /// The checks run in the order above, then the body, then the maximum
    /// response size, and the first that fails gives the error:
    ///
    /// - [`ErrorKind::LimitExceeded`] for a URL above its size limit.
    /// - [`ErrorKind::Malformed`] for a URL without a scheme.
    /// - [`ErrorKind::NotSupported`] for a URL with another scheme than
    ///   `http` or `https`.
    /// - [`ErrorKind::Malformed`] for an `http` or `https` URL with a
    ///   character outside the URI character set, an incomplete
    ///   percent-encoding, no authority, no valid host or port, a bracket
    ///   after the authority or a second `#`.
    /// - [`ErrorKind::NotSupported`] for an `http` or `https` URL with
    ///   user information, with an IP literal of a future version, or with
    ///   a host that a URL parser would read otherwise: a percent-encoded
    ///   name, or a name ending in a number that is not a dotted quad.
    /// - [`ErrorKind::InvalidInput`] for a body missing from a timestamp
    ///   or OCSP request, or given with a CRL or certificate request, and
    ///   for a maximum response size above [`Limits::response_size`] of
    ///   `limits`.
    ///
    /// The errors have no location, and do not repeat the URL.
    pub fn new(
        id: RequestId,
        kind: EvidenceKind,
        url: &str,
        body: Option<Vec<u8>>,
        max_response_size: u64,
        limits: &Limits,
    ) -> Result<Self, Error> {
        check_url(url, limits)?;
        let invalid = |message| Err(Error::new(ErrorKind::InvalidInput, message));
        match (kind.has_body(), &body) {
            (true, None) => return invalid(BODY_REQUIRED),
            (false, Some(_)) => return invalid(BODY_FORBIDDEN),
            _ => {}
        }
        if max_response_size > limits.response_size() {
            return invalid(RESPONSE_SIZE);
        }
        Ok(Self {
            id,
            kind,
            url: url.to_owned(),
            origin: None,
            body,
            max_response_size,
        })
    }

    /// Returns this request with the certificate extension that its URL
    /// came from.
    #[must_use]
    pub const fn with_origin(mut self, origin: SourceExtension) -> Self {
        self.origin = Some(origin);
        self
    }

    /// Returns the identifier, which the response to this request names.
    #[must_use]
    pub const fn id(&self) -> RequestId {
        self.id
    }

    /// Returns the kind of evidence requested.
    #[must_use]
    pub const fn kind(&self) -> EvidenceKind {
        self.kind
    }

    /// Returns the URL, an `http` or `https` URL that meets the checks of
    /// [`new`](Self::new), as the format crate gave it.
    #[must_use]
    pub fn url(&self) -> &str {
        &self.url
    }

    /// Returns the certificate extension that the URL came from, or `None`
    /// when it did not come from a certificate, as for the URL of a
    /// timestamping unit given in the options.
    #[must_use]
    pub const fn origin(&self) -> Option<SourceExtension> {
        self.origin
    }

    /// Returns the body to send, for a timestamp or OCSP request, or
    /// `None` for a CRL or certificate request.
    #[must_use]
    pub fn body(&self) -> Option<&[u8]> {
        self.body.as_deref()
    }

    /// Returns the largest response, in bytes, that the library accepts
    /// for this request (ADR-0017, rule 8).
    #[must_use]
    pub const fn max_response_size(&self) -> u64 {
        self.max_response_size
    }
}

/// Answers one [`EvidenceRequest`], by its identifier, with the bytes
/// received or with a failure (ADR-0026, decision 2).
///
/// The bytes are untrusted: `resume` checks their size against the
/// maximum response size of the request and the limits of its context
/// before it decodes them, and validates the evidence they
/// hold before it embeds it (ADR-0017, rules 6 and 8). A failure marks
/// the request as unavailable, and `resume` then tries another source, or
/// ends with [`ErrorKind::EvidenceUnavailable`].
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct EvidenceResponse {
    id: RequestId,
    bytes: Option<Vec<u8>>,
}

impl EvidenceResponse {
    /// Creates the response to the request `id`, with the bytes received:
    /// the body of an HTTP response, for example.
    #[must_use]
    pub const fn new(id: RequestId, bytes: Vec<u8>) -> Self {
        Self {
            id,
            bytes: Some(bytes),
        }
    }

    /// Creates a failure for the request `id`: nothing was received, or
    /// the caller stopped reading at the maximum response size.
    #[must_use]
    pub const fn failure(id: RequestId) -> Self {
        Self { id, bytes: None }
    }

    /// Returns the identifier of the request answered.
    #[must_use]
    pub const fn id(&self) -> RequestId {
        self.id
    }

    /// Returns the bytes received, or `None` for a failure.
    #[must_use]
    pub fn bytes(&self) -> Option<&[u8]> {
        self.bytes.as_deref()
    }

    /// Returns whether the response is a failure.
    #[must_use]
    pub const fn is_failure(&self) -> bool {
        self.bytes.is_none()
    }
}

/// Reports that a [`Fetcher`] could not perform a request.
///
/// It carries no detail, so that no text received from the network
/// reaches the library. The driver turns it into
/// [`EvidenceResponse::failure`]. More detail can be added without a
/// breaking change.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct FetchFailure {}

impl FetchFailure {
    /// Creates a failure.
    #[must_use]
    pub const fn new() -> Self {
        Self {}
    }
}

impl fmt::Display for FetchFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the request failed")
    }
}

impl std::error::Error for FetchFailure {}

/// Performs evidence requests with blocking network access, for Rust
/// callers that use the driver [`sign_with`](crate::sign_with) (ADR-0026,
/// decision 2; ADR-0006).
///
/// The library itself performs no network access. An implementation
/// sends the [body](EvidenceRequest::body) of a timestamp or OCSP request
/// in an HTTP POST, and fetches a CRL or certificate with an HTTP GET, as
/// its platform requires. It may refuse a request by its policy, for
/// example a URL that names a private address (threat F2), and should
/// stop reading at the [maximum response
/// size](EvidenceRequest::max_response_size). That bound is the effective
/// one: the driver gives a fetcher no request whose bound is above the
/// response size limit of the context. The driver refuses a
/// larger response with [`ErrorKind::LimitExceeded`] as soon as it is
/// returned, and performs no further request. Callers that do not block,
/// such as those of the bindings, answer the requests of
/// [`Assembly::NeedsEvidence`](crate::Assembly::NeedsEvidence) themselves
/// and call `resume`.
pub trait Fetcher {
    /// Performs one request and returns the bytes received.
    ///
    /// # Errors
    ///
    /// [`FetchFailure`] when the request could not be performed, was
    /// refused by the policy of the fetcher, or would receive more than
    /// the maximum response size. The driver answers the request with a
    /// failure, and the operation goes on with another source or ends
    /// with [`ErrorKind::EvidenceUnavailable`].
    fn fetch(&mut self, request: &EvidenceRequest) -> Result<Vec<u8>, FetchFailure>;
}

/// Checks a URL of an evidence request, as [`EvidenceRequest::new`]
/// documents.
fn check_url(url: &str, limits: &Limits) -> Result<(), Error> {
    let malformed = |message| Err(Error::new(ErrorKind::Malformed, message));
    let not_supported = |message| Err(Error::new(ErrorKind::NotSupported, message));
    if limits.check_input_size(InputKind::Url, url.len()).is_err() {
        return Err(Error::new(ErrorKind::LimitExceeded, URL_TOO_LONG));
    }
    let Some((scheme, rest)) = url.split_once(':') else {
        return malformed(URL_SCHEME);
    };
    let mut octets = scheme.bytes();
    let starts_with_letter = octets
        .next()
        .is_some_and(|octet| octet.is_ascii_alphabetic());
    if !starts_with_letter
        || !octets.all(|octet| octet.is_ascii_alphanumeric() || matches!(octet, b'+' | b'-' | b'.'))
    {
        return malformed(URL_SCHEME);
    }
    if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
        return not_supported(URL_NOT_HTTP);
    }
    if !rest.bytes().all(is_uri_character) {
        return malformed(URL_CHARACTERS);
    }
    if !percent_encodings_are_complete(rest) {
        return malformed(URL_PERCENT);
    }
    let Some(rest) = rest.strip_prefix("//") else {
        return malformed(URL_AUTHORITY);
    };
    let (authority, after) = rest.split_at(rest.find(['/', '?', '#']).unwrap_or(rest.len()));
    if authority.contains('@') {
        return not_supported(URL_USERINFO);
    }
    check_host_and_port(authority)?;
    if after.contains(['[', ']']) || after.matches('#').count() > 1 {
        return malformed(URL_SYNTAX);
    }
    Ok(())
}

/// Returns whether `octet` is one of the characters that a URI may hold:
/// unreserved, reserved, or `%`.
const fn is_uri_character(octet: u8) -> bool {
    octet.is_ascii_alphanumeric()
        || matches!(
            octet,
            b'-' | b'.'
                | b'_'
                | b'~'
                | b':'
                | b'/'
                | b'?'
                | b'#'
                | b'['
                | b']'
                | b'@'
                | b'!'
                | b'$'
                | b'&'
                | b'\''
                | b'('
                | b')'
                | b'*'
                | b'+'
                | b','
                | b';'
                | b'='
                | b'%'
        )
}

/// Returns whether every `%` of `text` is followed by two hexadecimal
/// digits.
fn percent_encodings_are_complete(text: &str) -> bool {
    let octets = text.as_bytes();
    octets.iter().enumerate().all(|(index, octet)| {
        *octet != b'%'
            || octets
                .get(index + 1..index + 3)
                .is_some_and(|digits| digits.iter().all(u8::is_ascii_hexdigit))
    })
}

/// Checks the host and the port of an authority without user
/// information.
fn check_host_and_port(authority: &str) -> Result<(), Error> {
    let malformed = || Err(Error::new(ErrorKind::Malformed, URL_AUTHORITY));
    let (host, port) = if let Some(literal) = authority.strip_prefix('[') {
        let Some((address, port)) = literal.split_once(']') else {
            return malformed();
        };
        if address.starts_with(['v', 'V']) {
            return Err(Error::new(ErrorKind::NotSupported, URL_FUTURE_HOST));
        }
        if address.parse::<Ipv6Addr>().is_err() {
            return malformed();
        }
        (None, port)
    } else {
        let end = authority.find(':').unwrap_or(authority.len());
        let (host, port) = authority.split_at(end);
        if host.is_empty() || host.contains(['[', ']']) {
            return malformed();
        }
        (Some(host), port)
    };
    let port_is_valid = port.is_empty()
        || port.strip_prefix(':').is_some_and(|digits| {
            digits.bytes().all(|octet| octet.is_ascii_digit())
                && (digits.is_empty() || digits.parse::<u16>().is_ok())
        });
    if !port_is_valid {
        return malformed();
    }
    match host {
        Some(host) if !is_name_or_dotted_quad(host) => {
            Err(Error::new(ErrorKind::NotSupported, URL_HOST))
        }
        _ => Ok(()),
    }
}

/// Returns whether a host outside brackets is a name without
/// percent-encoding whose last label is not a number, or a canonical
/// dotted quad: four decimal octets from 0 to 255 without leading zeros.
/// A URL parser may read any other host that ends in a number as an IPv4
/// address in another form, such as `127.1` or `0x7f.1`, and a
/// percent-encoded name as another name.
fn is_name_or_dotted_quad(host: &str) -> bool {
    if host.contains('%') {
        return false;
    }
    let mut labels: Vec<&str> = host.split('.').collect();
    if labels.len() > 1 && labels.last() == Some(&"") {
        labels.pop();
    }
    let last = labels.last().copied().unwrap_or_default();
    let ends_in_a_number = (!last.is_empty() && last.bytes().all(|octet| octet.is_ascii_digit()))
        || last.starts_with("0x")
        || last.starts_with("0X");
    !ends_in_a_number || is_dotted_quad(host)
}

/// Returns whether `host` is four decimal octets from 0 to 255, separated
/// by dots, without leading zeros.
fn is_dotted_quad(host: &str) -> bool {
    let labels: Vec<&str> = host.split('.').collect();
    labels.len() == 4
        && labels.iter().all(|label| {
            label
                .parse::<u8>()
                .is_ok_and(|octet| octet.to_string() == *label)
        })
}

#[cfg(test)]
mod tests;
