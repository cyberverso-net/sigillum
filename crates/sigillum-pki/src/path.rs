//! Certification path building to a trust anchor of the context (RFC 5280,
//! section 6.1; ADR-0012; ADR-0032, decision 5; threat K1).
//!
//! A path runs from a target certificate to one of the trust anchors of
//! the [`Context`], through certificates that the caller supplied in the
//! context or that the signed object embeds. Building links each
//! certificate to an issuer by name and by the signature of the
//! certificate. It checks no validity period and no extension: path
//! validation (RFC 5280, section 6.1.3) does that, takes the paths in the
//! order given here and keeps the first that validates.

use std::collections::{HashMap, HashSet};

use crate::certificate::{Certificate, CertificateVersion, NameComparison};
use crate::context::Context;
use crate::error::{Error, ErrorKind};
use crate::limits::{InputKind, Limits};

/// Holds one certification path: the target certificate first, then each
/// issuer in turn, and the trust anchor last (RFC 5280, section 6.1).
///
/// Every certificate after the first has a subject that compares
/// [`Equal`](NameComparison::Equal) with the issuer name of the one
/// before it (ADR-0032, decision 5), and a public key that verifies its
/// signature, or one whose verification sigillum does not support. The
/// last is one of the trust anchors of the context, and no certificate
/// appears twice. Nothing else about the path has been checked.
///
/// The order is the reverse of RFC 5280, section 6.1, which numbers the
/// certificates from the one issued by the trust anchor to the target,
/// and takes the trust anchor as an input apart from the path. Here the
/// trust anchor is the last certificate, so that validation receives the
/// whole sequence that path building found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertificationPath {
    certificates: Vec<Certificate>,
}

impl CertificationPath {
    /// Returns the certificates of the path, from the target to the trust
    /// anchor. A target that is itself a trust anchor is a path of one
    /// certificate.
    #[must_use]
    pub fn certificates(&self) -> &[Certificate] {
        &self.certificates
    }

    /// Returns the target certificate, the first of the path.
    #[must_use]
    pub fn target(&self) -> &Certificate {
        // A path is never empty: it starts with the target.
        &self.certificates[0]
    }

    /// Returns the trust anchor, the last certificate of the path.
    #[must_use]
    pub fn trust_anchor(&self) -> &Certificate {
        &self.certificates[self.certificates.len() - 1]
    }
}

/// The rank of a candidate issuer by its key identifier: the
/// `keyIdentifier` of the authority key identifier of the certificate
/// against the subject key identifier of the candidate (RFC 5280,
/// sections 4.2.1.1 and 4.2.1.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum KeyIdentifierRank {
    /// Both are present and equal.
    Match,
    /// Either is absent.
    Unknown,
    /// Both are present and differ.
    Mismatch,
}

impl KeyIdentifierRank {
    fn of(certificate: &Certificate, candidate: &Certificate) -> Self {
        let authority = certificate
            .authority_key_identifier()
            .and_then(|identifier| identifier.key_identifier());
        match (authority, candidate.subject_key_identifier()) {
            (Some(authority), Some(subject)) if authority == subject => Self::Match,
            (Some(_), Some(_)) => Self::Mismatch,
            _ => Self::Unknown,
        }
    }
}

/// What the key of a candidate says of the signature of a certificate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Signature {
    /// The key verifies the signature.
    Verified,
    /// sigillum does not support the verification, so the candidate is
    /// kept for validation to report.
    NotSupported,
    /// The signature does not verify, or the key cannot serve the
    /// signature algorithm: the candidate is not the issuer.
    Failed,
    /// The verification refuses the key or the signature value as
    /// malformed or above a limit: the candidate is not the issuer, and
    /// the certificate is recorded as refused.
    Refused,
}

/// An issuer of a certificate, with whether its key verified the
/// signature, or its verification is not supported.
#[derive(Debug, Clone, Copy)]
struct Issuer {
    index: usize,
    verified: bool,
}

/// A certificate that may issue another: a trust anchor, a certificate of
/// the context or an embedded certificate, in that order of sources.
#[derive(Debug, Clone)]
struct Candidate {
    certificate: Certificate,
    anchor: bool,
    /// The source, in the order of attempts: 0 for a trust anchor, 1 for
    /// a certificate of the context, 2 for an embedded certificate.
    source: u8,
}

/// The candidates whose subject compares equal, and those whose subject
/// is undetermined, against one issuer name.
#[derive(Debug, Clone, Default)]
struct NameMatches {
    equal: Vec<usize>,
    undetermined: Vec<usize>,
}

/// The links whose verification is not supported that the rest of a path
/// may or must hold, from a certificate to its trust anchor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Links {
    /// None: the first pass, of paths made only of verified links.
    Verified,
    /// Exactly one, not yet met: the second pass, before the link.
    One,
    /// None any more: the second pass, after the one link.
    Used,
}

impl Links {
    /// The walks kept for the state: verified links only, for the first
    /// pass and after the one link, or exactly one link not supported.
    const fn slot(self) -> usize {
        match self {
            Self::Verified | Self::Used => 0,
            Self::One => 1,
        }
    }

    /// The state after a link to `issuer`, or `None` when the state does
    /// not allow the link.
    const fn after(self, issuer: Issuer) -> Option<Self> {
        match (self, issuer.verified) {
            (_, true) => Some(self),
            (Self::One, false) => Some(Self::Used),
            (Self::Verified | Self::Used, false) => None,
        }
    }

    /// Whether a path may end at a trust anchor in this state.
    const fn may_end(self) -> bool {
        !matches!(self, Self::One)
    }
}

/// The candidates that a walk may use: those supplied by the caller, the
/// trust anchors and the certificates of the context, in the first stage;
/// any, in the second stage once the path holds an embedded certificate;
/// any, with at least one embedded certificate, in the second stage
/// before.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Scope {
    Context,
    Any,
    Embedded,
}

/// A certificate of the partial path, by node, with its issuers allowed by
/// the state of the links and the links left, in the order of attempts,
/// each with the state of the links after it, and the position of the
/// next.
#[derive(Debug, Clone)]
struct Frame {
    node: usize,
    next: usize,
    issuers: Vec<(Issuer, Links)>,
}

/// Finds the certification paths from a target certificate to the trust
/// anchors of a [`Context`], one at a time, in a documented order (RFC
/// 5280, section 6.1; ADR-0012).
///
/// # Candidates
///
/// The candidate issuers are, in this order of sources, the trust anchors
/// of the context, the certificates of the context and the certificates
/// embedded in the signed object, each in the order given. Only the trust
/// anchors of the context end a path: a certificate of the context or an
/// embedded certificate is never trusted, even when it is self-signed
/// (threat K1). A certificate given more than once, by identical DER, is
/// one candidate, of its first source. A certificate is never a candidate
/// issuer of itself, by identical DER, even when it is self-signed and
/// also among the candidates, as a target that the signed object also
/// carries: a path holds each certificate once (RFC 5280, section 6.1).
///
/// Every path made only of certificates that the caller supplied, the
/// trust anchors and the certificates of the context, is given before
/// any path through an embedded certificate, and no embedded certificate
/// is verified before then. A caller that supplies the true intermediate
/// certificates in the context so protects itself against a signed object
/// that carries crafted certificates: the true path comes first, at about
/// four units of work for each of its links, whatever the embedded
/// certificates (see the bounds below). Once a path of the context has
/// been given, the search through embedded certificates that reaches the
/// work bound ends the search, which returns `None` and records it
/// ([`embedded_search_incomplete`](Self::embedded_search_incomplete)),
/// rather than refusing: the result of the paths of the context stands. A
/// valid path that exists only through embedded certificates may then be
/// missed, and the result reports the failure of the paths of the context
/// together with the record. Any other search that reaches the bound,
/// before any path of the context or while the paths of the context are
/// still sought, ends with [`ErrorKind::LimitExceeded`]: it has not
/// decided whether a path exists, and is reported as INDETERMINATE, never
/// as a signature that fails (#136).
///
/// Every candidate is decoded by [`new`](Self::new) with
/// [`Certificate::from_der`], under the limits of the context. A
/// certificate that does not decode, or that the limits refuse, is not a
/// candidate, and the search goes on without it: it cannot be an issuer,
/// and leaving it out can only find fewer paths, never more. A trust
/// anchor left out so is recorded by its position
/// ([`trust_anchors_not_decoded`](Self::trust_anchors_not_decoded)), and
/// a certificate of the context or an embedded certificate by its position
/// and the kind of the refusal
/// ([`context_certificates_not_decoded`](Self::context_certificates_not_decoded),
/// [`embedded_certificates_not_decoded`](Self::embedded_certificates_not_decoded)).
///
/// # Issuers
///
/// A candidate is the issuer of a certificate only when all of these
/// hold:
///
/// 0. the candidate is a trust anchor, or a version 3 certificate whose
///    basic constraints extension is present and asserts cA (RFC 5280,
///    section 6.1.4 (k)). Version 1 and 2 certificates are rejected as
///    intermediates, as the section allows, and trust anchors are exempt.
///    This is checked first and costs no verification; a certificate for
///    which a candidate that is not a CA would have been the issuer by its
///    signature is recorded ([`issuers_not_ca`](Self::issuers_not_ca));
/// 1. the issuer name of the certificate and the subject of the candidate
///    compare [`Equal`](NameComparison::Equal) by [`Name::compare`]
///    (ADR-0032, decision 5). A comparison that is
///    [`Undetermined`](NameComparison::Undetermined) is never a match
///    (decision 1);
/// 2. the public key of the candidate verifies the signature of the
///    certificate over its `tbsCertificate`, with
///    [`SignatureAlgorithm::verify`] under the limits of the context
///    (RFC 5280, section 6.1.3, step (a)(1)). The signature decides among
///    candidates with equal names (ADR-0032, decision 5). A candidate for
///    which sigillum does not support the verification, an
///    [`ErrorKind::NotSupported`] such as a key of an algorithm outside
///    its scope or a certificate signed with an excluded algorithm, is
///    kept, so that validation reports it, but only in the second pass of
///    each stage of the search (see the order of attempts), only from a
///    certificate through which no verified path was given, and only on a
///    partial path that
///    holds no such link yet: one is enough for validation to report that
///    the verification is not supported. Any
///    other failure of the verification excludes the candidate: a
///    signature that does not verify, a key or signature value that the
///    verification refuses as malformed or above a limit, which is also
///    recorded ([`issuers_refused`](Self::issuers_refused)), and a key
///    that cannot serve the signature algorithm. The type of the key is
///    read from the object identifier of its algorithm, before the
///    verification and whether or not sigillum decodes the key: RSA keys
///    serve the RSA algorithms, keys restricted to RSASSA-PSS (RFC 4055,
///    section 1.2) only RSASSA-PSS, elliptic-curve keys on any curve only
///    ECDSA, Ed25519 and Ed448 keys only their own algorithm (RFC 8410,
///    section 3), DSA keys only DSA (RFC 3279, section 2.3.2), and keys
///    restricted to key agreement or key transport, X25519, X448 (RFC
///    8410, section 3), ECDH, ECMQV (RFC 5480, section 2.1.2) and
///    RSAES-OAEP (RFC 4055, section 1.2), no signature. An excluded
///    algorithm of one of these families, such as RSASSA-PSS outside the
///    closed list of sigillum, keeps a key of its family as not
///    supported, and ML-DSA and SLH-DSA take none of these keys. A key of
///    another identifier, such as an ML-DSA key, is left to the
///    verification.
///
/// Several candidates with equal names are normal: renewed keys and
/// cross-certificates. No validity period and no extension is checked.
///
/// A path ends at the first trust anchor reached: no path goes beyond an
/// anchor. A target that is itself a trust anchor, by identical DER, has
/// one path, of itself alone. A target with the subject and key of a
/// trust anchor but another encoding is not that anchor: it has a path
/// to the anchor when the anchor verifies it, as any other certificate.
/// No certificate appears twice on a path, by identical DER (RFC 5280,
/// section 6.1). The same key or name may appear twice, as with a
/// self-issued certificate of a new key or mutual cross-certificates; the
/// path length and the candidate bound end such searches.
///
/// # Order of attempts
///
/// The search runs in two stages, each of two passes, which share the
/// bounds below:
///
/// 0. the first stage gives every path made only of the trust anchors and
///    the certificates of the context, and the second stage then every
///    path that holds an embedded certificate, so that no path of the
///    second stage repeats one of the first. In each stage, the first
///    pass gives every path made only of links whose key verifies the
///    signature, and the second pass then every path with exactly one
///    link whose verification is not supported. Such a link is taken only
///    from a certificate through which no path made only of verified
///    links was given in an earlier stage or pass, so that it adds no
///    path beside a verified one. A path of the first stage with a link
///    not supported so comes before a verified path through an embedded
///    certificate.
///
/// Within each pass, the paths come by length: every path of one link,
/// then every path of two, and so on up to the path length, so that the
/// shortest path comes first. The paths of one length come depth first,
/// and at each certificate its issuers are tried in this order:
///
/// 1. those whose key verifies the signature before those whose
///    verification is not supported, which only the second pass tries;
/// 2. then by source: trust anchors, certificates of the context,
///    embedded certificates;
/// 3. then a key identifier match, then candidates for which either
///    identifier is absent, then a mismatch. The key identifiers, the
///    `keyIdentifier` of the authority key identifier of the certificate
///    and the subject key identifier of the candidate, only order the
///    candidates: they never replace the name comparison, and a mismatch
///    excludes no candidate (RFC 5280, sections 4.2.1.1 and 6.1.3, step
///    (a)(4));
/// 4. then in the order given.
///
/// The paths come out in that order, one by each call of
/// [`next_path`](Self::next_path), and the search stops where it is until
/// the next call. The same inputs always give the same paths in the same
/// order.
///
/// The order bounds what certificates of the signed object can do, but
/// not all of it. A certificate that is not a CA, such as an end-entity
/// certificate genuinely issued under a trust anchor, issues nothing, so
/// its key cannot make paths to the anchor. Certificates of the signed
/// object can still use up the work bound before a true path made of
/// embedded certificates is given, as residual risk 12 of
/// `docs/design/threat-model.md` describes.
///
/// # Bounds
///
/// The work of a search is bounded by the limits of the context (threat
/// P2):
///
/// - [`new`](Self::new) refuses more certificates of the context and
///   embedded certificates together than
///   [`Limits::path_certificates`](crate::Limits::path_certificates),
///   counted before any is decoded, those that do not decode included.
///   Each is also bounded by the size limit of
///   [`InputKind::Certificate`](crate::InputKind::Certificate).
/// - A path holds at most [`Limits::path_length`](crate::Limits::path_length)
///   certificates, the target and the trust anchor included.
/// - The paths of each length are sought depth first, from one link up
///   to the path length. An issuer is taken only when a walk of exactly
///   the links left leads from it to a trust anchor, ignoring the rule
///   that no certificate appears twice. Whether such a walk exists is
///   found lazily, trying the issuers in the order of attempts until one
///   leads to an anchor, and kept for each certificate, number of links
///   and state of the links, so that no certificate is searched twice for
///   the same question, and no verification is made twice. With one link
///   left, only the issuers of a certificate among the trust anchors are
///   sought; with more, all of them. Certificates that verify one another
///   but reach no anchor, such as a mesh made with a key of one's own,
///   are never searched one order after another, and each path given is
///   a path to a trust anchor. Certificates that reach an anchor only
///   through a link whose verification is not supported, such as one
///   claiming an excluded algorithm under the name of a real CA, are
///   searched only after every verified path has been given.
/// - When a pass ends, every certificate that the links of the pass reach
///   from the target within the path length gets all its issuers, so that
///   the records are complete. When an issuer is left with no room after
///   it for a trust anchor, the paths to an anchor with no certificate
///   twice, of any length, are followed through the certificates that
///   lead to one at all: one of more links than a path may hold sets
///   [`path_length_reached`](Self::path_length_reached). A cycle sets
///   nothing.
/// - Each certificate first searched, each signature verification and
///   each issuer taken from the order above, whether it is then tried or
///   skipped as already on the path, counts one unit against
///   [`Limits::path_candidates`](crate::Limits::path_candidates), over all
///   the calls of [`next_path`](Self::next_path), as do each certificate
///   explored beyond the path length and each step of the paths followed
///   for that flag. Going
///   beyond it is [`ErrorKind::LimitExceeded`]. The work not counted goes
///   over the issuers of a certificate at most once for each number of
///   links and state of the links, and once for each issuer taken.
/// - The first path costs about one unit for each certificate searched
///   before it, and one for each distinct key among the candidates of
///   the names verified. Measured with `n` copies of the subject and key
///   of the first intermediate, under an issuer name held by `n`
///   certificates of distinct keys:
///   - with the true intermediates in the context, the first path costs
///     4 × `k` + 1 units for `k` intermediates, whatever `n`: 5, 9, 13 and
///     21 units for 1, 2, 3 and 5 intermediates, up to 256 certificates;
///   - with true intermediates embedded after the copies, the case of
///     residual risk 12 of `docs/design/threat-model.md`, the first path
///     costs 2 × `n` + 5 units with one intermediate: never beyond the
///     default bound at the default of 256 certificates, and beyond the
///     largest bound of 4096 units from `n` = 2046, 4093 certificates.
///     With two intermediates it costs `n` × `n` + 3 × `n` + 9 units:
///     beyond the default bound of 1024 units from `n` = 31, 64
///     certificates, and beyond the largest from `n` = 63, 128
///     certificates. With three it costs `n` × `n` + 4 × `n` + 13 units:
///     beyond the default bound from `n` = 30, 63 certificates, and beyond
///     the largest from `n` = 62, 127 certificates. Each further
///     intermediate costs more, so these thresholds do not rise;
///   - giving every path after the first, the copies included, costs
///     more than `n` × `n` units: beyond the default bound from `n` = 26
///     and beyond the largest from `n` = 58. After a path of the context,
///     the search then ends with
///     [`embedded_search_incomplete`](Self::embedded_search_incomplete)
///     set rather than a refusal.
/// - The signature of a certificate is verified, and counted, once for
///   each distinct `SubjectPublicKeyInfo` among its candidates, by
///   identical DER: candidates that copy one key, such as certificates
///   that copy the subject and key of a CA, cost one verification
///   together, and stay distinct candidates.
/// - The names of all the candidates are compared once for each distinct
///   issuer name met, which happens at most once for each issuer taken,
///   and the issuers of a certificate are found once.
///
/// # Record
///
/// [`issuers_not_found`](Self::issuers_not_found) gives each certificate
/// reached for which no issuer was found: no candidate with an equal name
/// whose key verifies its signature or whose verification is not
/// supported. Its issuer can then be requested through its authority
/// information access extension (RFC 5280, section 4.2.2.1). The
/// certificates come in the order first searched, except those for
/// which a candidate of an equal name, other than the certificate
/// itself, is not a CA and no issuer was found, which come after the
/// others, when the search ends.
/// [`issuers_refused`](Self::issuers_refused) gives those of them for
/// which the verification refused the key of a candidate with an equal
/// name, or the signature value, so that validation can report the
/// encoding rather than a missing issuer.
/// [`issuers_undetermined`](Self::issuers_undetermined) gives each
/// certificate reached through which the search has given no path, and for
/// which a candidate excluded by an undetermined name comparison would
/// have been an issuer by its signature, so that validation can report
/// INDETERMINATE with "name comparison not supported" when no path
/// validates (ADR-0032, decision 7).
/// [`issuers_not_supported`](Self::issuers_not_supported) gives each
/// certificate reached through which the search has given no path, and
/// that a second link whose verification is not supported keeps from a
/// trust anchor: reached after one such link, with an issuer of such a
/// verification that leads to an anchor within the path length, so that
/// validation can report INDETERMINATE with a "not supported" reason
/// rather than a missing issuer (ADR-0017, rule 4). The other records do
/// not depend on the pass: the issuers of a certificate are found once,
/// for both. [`issuers_not_found`](Self::issuers_not_found) and
/// [`issuers_refused`](Self::issuers_refused) cover the certificates
/// whose issuers the search has found so far, each recorded once;
/// [`issuers_undetermined`](Self::issuers_undetermined),
/// [`issuers_not_supported`](Self::issuers_not_supported) and
/// [`issuers_not_ca`](Self::issuers_not_ca) are filled when the search
/// ends, as is [`issuers_not_found`](Self::issuers_not_found) for a
/// certificate for which no issuer was found and a candidate of an equal
/// name, other than the certificate itself, is not a CA. Every
/// record is complete once [`next_path`](Self::next_path) has returned
/// `None`, except as
/// [`embedded_search_incomplete`](Self::embedded_search_incomplete)
/// says.
///
/// [`Name::compare`]: crate::Name::compare
/// [`SignatureAlgorithm::verify`]: crate::SignatureAlgorithm::verify
#[derive(Debug, Clone)]
pub struct CertificationPaths {
    target: Certificate,
    target_is_anchor: bool,
    candidates: Vec<Candidate>,
    trust_anchors_not_decoded: Vec<usize>,
    context_not_decoded: Vec<(usize, ErrorKind)>,
    embedded_not_decoded: Vec<(usize, ErrorKind)>,
    limits: Limits,
    /// The name matches by issuer name, as DER, once compared.
    name_matches: HashMap<Vec<u8>, NameMatches>,
    /// The ordered issuers of each certificate, by node, once the search
    /// has expanded it.
    issuers: Vec<Option<Vec<Issuer>>>,
    /// The ordered issuers among the trust anchors of each certificate, by
    /// node, once needed and while its other issuers are not.
    anchor_issuers: Vec<Option<Vec<Issuer>>>,
    /// For each certificate, by node, and each state of the links, the
    /// numbers of links, as bits, for which whether a walk of exactly that
    /// many links leads from it to a trust anchor is known, and those for
    /// which one does.
    walks_known: Vec<[u64; 6]>,
    walks_found: Vec<[u64; 6]>,
    /// The ordered issuers of each certificate among the trust anchors and
    /// the certificates of the context, by node, once needed in the first
    /// stage while its other issuers are not.
    context_issuers: Vec<Option<Vec<Issuer>>>,
    /// Whether the search is in its second stage, in which embedded
    /// certificates are candidates.
    second_stage: bool,
    /// The certificates reached by the end of each pass, in order, once
    /// each.
    reached: Vec<usize>,
    reached_seen: Vec<bool>,
    /// The number of links of the paths sought.
    length: usize,
    /// Whether every path has been given.
    done: bool,
    /// Whether a path through each certificate was given, by node.
    found: Vec<bool>,
    /// Whether the undetermined candidates of each certificate were
    /// checked, by node.
    undetermined_checked: Vec<bool>,
    /// For each candidate, the index of the first candidate of the same
    /// `SubjectPublicKeyInfo`, by identical DER.
    keys: Vec<usize>,
    /// What each key, by that index, says of the signature of each
    /// certificate, by node, once checked.
    signatures: HashMap<(usize, usize), Signature>,
    /// The node of the target: the candidate of identical DER, when there
    /// is one, or the index one past the last candidate.
    root: usize,
    /// Whether a path made only of verified links was given through each
    /// certificate, by node.
    found_verified: Vec<bool>,
    /// Whether the search is in its second pass, of paths with one link
    /// whose verification is not supported.
    second_pass: bool,
    stack: Vec<Frame>,
    started: bool,
    spent: u32,
    refused: bool,
    missing: Vec<usize>,
    refused_issuers: Vec<usize>,
    undetermined: Vec<usize>,
    /// The certificates that a second link whose verification is not
    /// supported keeps from a trust anchor, by node.
    not_supported: Vec<usize>,
    path_length_reached: bool,
    /// The certificates whose candidates of an equal name are not CAs, by
    /// node, with whether the verification refused one of the others: in
    /// [`missing`](Self::missing) or [`not_ca`](Self::not_ca) once the
    /// search ends.
    pending_not_ca: Vec<(usize, bool)>,
    /// The certificates for which a candidate that is not a CA would have
    /// been an issuer by its signature, by node.
    not_ca: Vec<usize>,
    /// Whether the search gave a path made only of trust anchors and
    /// certificates of the context.
    context_path_given: bool,
    /// Whether the search through embedded certificates ended at the work
    /// bound.
    embedded_search_incomplete: bool,
}

impl CertificationPaths {
    /// Prepares the search for the paths of `target`, with the
    /// certificates `embedded` in the signed object, as DER, and the trust
    /// anchors, certificates and limits of `context`.
    ///
    /// The number of certificates of the context and embedded
    /// certificates is checked first. The length of each trust anchor,
    /// certificate of the context and embedded certificate is then
    /// checked against the size limit of
    /// [`InputKind::Certificate`](crate::InputKind::Certificate), before
    /// anything else is done with it, and each is decoded with
    /// [`Certificate::from_der`], under the limits of `context`. One that
    /// is too large or does not decode is left out. No path is searched until
    /// [`next_path`](Self::next_path).
    ///
    /// Every path made only of the trust anchors and certificates of
    /// `context` is given before any path through a certificate of
    /// `embedded`: supplying the true intermediate certificates in the
    /// context is how a caller protects itself against a signed object
    /// that carries crafted certificates. A search that ends with
    /// [`ErrorKind::LimitExceeded`] is reported as INDETERMINATE, never as
    /// a signature that fails (#136).
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LimitExceeded`] when the certificates of the context
    /// and the embedded certificates together are more than
    /// [`Limits::path_certificates`](crate::Limits::path_certificates).
    pub fn new(
        target: &Certificate,
        embedded: &[Vec<u8>],
        context: &Context,
    ) -> Result<Self, Error> {
        let limits = *context.limits();
        let others = context.certificates().len().saturating_add(embedded.len());
        if u32::try_from(others).map_or(true, |count| count > limits.path_certificates()) {
            return Err(Error::new(
                ErrorKind::LimitExceeded,
                "the certificates for path building are more than their limit",
            ));
        }
        let mut seen: HashSet<&[u8]> = HashSet::new();
        let mut candidates = Vec::new();
        let mut trust_anchors_not_decoded = Vec::new();
        let fits = |der: &[u8]| {
            limits
                .check_input_size(InputKind::Certificate, der.len())
                .is_ok()
        };
        for (position, der) in context.trust_anchors().iter().enumerate() {
            if !fits(der) {
                trust_anchors_not_decoded.push(position);
                continue;
            }
            match Certificate::from_der(der, &limits) {
                Ok(certificate) => {
                    if seen.insert(der) {
                        candidates.push(Candidate {
                            certificate,
                            anchor: true,
                            source: 0,
                        });
                    }
                }
                Err(_) => trust_anchors_not_decoded.push(position),
            }
        }
        let mut not_decoded = [Vec::new(), Vec::new()];
        for (source, ders) in [context.certificates(), embedded].into_iter().enumerate() {
            for (position, der) in ders.iter().enumerate() {
                // The size first, before the bytes are hashed or read.
                if let Err(error) = limits.check_input_size(InputKind::Certificate, der.len()) {
                    not_decoded[source].push((position, error.kind()));
                    continue;
                }
                if seen.contains(der.as_slice()) {
                    continue;
                }
                match Certificate::from_der(der, &limits) {
                    Ok(certificate) => {
                        seen.insert(der);
                        candidates.push(Candidate {
                            certificate,
                            anchor: false,
                            source: if source == 0 { 1 } else { 2 },
                        });
                    }
                    Err(error) => not_decoded[source].push((position, error.kind())),
                }
            }
        }
        let [context_not_decoded, embedded_not_decoded] = not_decoded;
        let target_is_anchor = candidates
            .iter()
            .any(|candidate| candidate.anchor && candidate.certificate == *target);
        // A target given again among the candidates is one certificate,
        // with one record.
        let root = candidates
            .iter()
            .position(|candidate| candidate.certificate == *target)
            .unwrap_or(candidates.len());
        let keys = {
            let mut first: HashMap<&[u8], usize> = HashMap::new();
            candidates
                .iter()
                .enumerate()
                .map(|(index, candidate)| {
                    *first
                        .entry(candidate.certificate.subject_public_key_info())
                        .or_insert(index)
                })
                .collect()
        };
        Ok(Self {
            target: target.clone(),
            target_is_anchor,
            issuers: vec![None; candidates.len() + 1],
            found: vec![false; candidates.len() + 1],
            undetermined_checked: vec![false; candidates.len() + 1],
            keys,
            signatures: HashMap::new(),
            root,
            anchor_issuers: vec![None; candidates.len() + 1],
            walks_known: vec![[0; 6]; candidates.len() + 1],
            walks_found: vec![[0; 6]; candidates.len() + 1],
            context_issuers: vec![None; candidates.len() + 1],
            second_stage: false,
            reached: Vec::new(),
            reached_seen: vec![false; candidates.len() + 1],
            length: 0,
            done: false,
            found_verified: vec![false; candidates.len() + 1],
            second_pass: false,
            candidates,
            trust_anchors_not_decoded,
            context_not_decoded,
            embedded_not_decoded,
            limits,
            name_matches: HashMap::new(),
            stack: Vec::new(),
            started: false,
            spent: 0,
            refused: false,
            missing: Vec::new(),
            refused_issuers: Vec::new(),
            undetermined: Vec::new(),
            not_supported: Vec::new(),
            path_length_reached: false,
            pending_not_ca: Vec::new(),
            not_ca: Vec::new(),
            context_path_given: false,
            embedded_search_incomplete: false,
        })
    }

    /// Returns the next path in the order of attempts, or `None` once
    /// every path has been given.
    ///
    /// The paths come in the order of attempts of [`CertificationPaths`]:
    /// the paths made only of the trust anchors and certificates of the
    /// context first, then those through an embedded certificate; in
    /// each, every path made only of verified links first, then the paths
    /// with exactly one link whose verification is not supported, each
    /// from a certificate through which no verified path was given before;
    /// and the shortest first. Each path given
    /// stays as it was built: an error of a later call, such as
    /// [`ErrorKind::LimitExceeded`] in the second pass, ends the search
    /// there and changes nothing about the paths already given.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LimitExceeded`] when the search does more work than
    /// [`Limits::path_candidates`](crate::Limits::path_candidates),
    /// counted over every call, before any path made only of trust anchors
    /// and certificates of the context was given, or while those paths are
    /// still sought. The error is returned again by every later call. Once
    /// such a path was given, reaching the bound in the search through
    /// embedded certificates returns `None` instead, and sets
    /// [`embedded_search_incomplete`](Self::embedded_search_incomplete): a
    /// valid path that exists only through embedded certificates may then
    /// be missed.
    pub fn next_path(&mut self) -> Result<Option<CertificationPath>, Error> {
        if self.refused {
            return Err(candidates_exceeded());
        }
        match self.search() {
            Err(error) if self.refused && self.second_stage && self.context_path_given => {
                // The paths of the context were all given, one at least:
                // the search through embedded certificates ends here.
                drop(error);
                self.refused = false;
                self.done = true;
                self.stack.clear();
                self.embedded_search_incomplete = true;
                Ok(None)
            }
            result => result,
        }
    }

    /// The search behind [`next_path`](Self::next_path).
    fn search(&mut self) -> Result<Option<CertificationPath>, Error> {
        if !self.started {
            self.started = true;
            if self.target_is_anchor {
                self.done = true;
                // A trust anchor ends the path: the target alone.
                if self.limits.path_length() == 0 {
                    self.path_length_reached = true;
                    return Ok(None);
                }
                return Ok(Some(CertificationPath {
                    certificates: vec![self.target.clone()],
                }));
            }
        }
        if self.done {
            return Ok(None);
        }
        // The most links of a path: one fewer than its certificates.
        let most = usize::try_from(self.limits.path_length())
            .unwrap_or(usize::MAX)
            .saturating_sub(1);
        loop {
            let Some(frame) = self.stack.last_mut() else {
                if self.length < most {
                    // The paths of one more link.
                    self.length += 1;
                    let links = if self.second_pass {
                        Links::One
                    } else {
                        Links::Verified
                    };
                    self.push(self.root, links)?;
                    continue;
                }
                if self.second_stage {
                    self.end_pass(most)?;
                }
                if !self.second_pass {
                    // The paths with one link whose verification is not
                    // supported follow.
                    self.second_pass = true;
                    self.length = 0;
                    continue;
                }
                if !self.second_stage {
                    // The paths that use an embedded certificate follow.
                    self.second_stage = true;
                    self.second_pass = false;
                    self.length = 0;
                    continue;
                }
                self.finish(most)?;
                self.done = true;
                return Ok(None);
            };
            let Some(&(issuer, after)) = frame.issuers.get(frame.next) else {
                self.stack.pop();
                continue;
            };
            frame.next += 1;
            self.spend()?;
            let candidate = issuer.index;
            if self.on_path(candidate) {
                continue;
            }
            if self.is_anchor(candidate) {
                if self.second_stage && !self.embedded_on_path() {
                    // Given in the first stage.
                    continue;
                }
                for frame in &self.stack {
                    self.found[frame.node] = true;
                    if !self.second_pass {
                        self.found_verified[frame.node] = true;
                    }
                }
                if !self.second_stage {
                    self.context_path_given = true;
                }
                return Ok(Some(self.path_to(candidate)));
            }
            let left = self.length - self.stack.len();
            let scope = if !self.second_stage {
                Scope::Context
            } else if self.embedded_on_path() {
                Scope::Any
            } else {
                Scope::Embedded
            };
            if self.walk(candidate, left, after.slot(), scope)? {
                self.push(candidate, after)?;
            }
        }
    }

    /// Whether `node` is a trust anchor.
    fn is_anchor(&self, node: usize) -> bool {
        self.candidates
            .get(node)
            .is_some_and(|candidate| candidate.anchor)
    }

    /// Whether `node` is an embedded certificate.
    fn is_embedded(&self, node: usize) -> bool {
        self.candidates
            .get(node)
            .is_some_and(|candidate| candidate.source == 2)
    }

    /// Whether the partial path holds an embedded certificate after the
    /// target.
    fn embedded_on_path(&self) -> bool {
        self.stack
            .iter()
            .skip(1)
            .any(|frame| self.is_embedded(frame.node))
    }

    /// The issuers of `node` that `scope` allows, in the order of
    /// attempts: among the trust anchors and the certificates of the
    /// context, found without verifying any embedded certificate, or all.
    fn issuers_in(&mut self, node: usize, scope: Scope) -> Result<Vec<Issuer>, Error> {
        if scope != Scope::Context {
            self.complete(node)?;
            return Ok(self.issuers[node].clone().unwrap_or_default());
        }
        if let Some(issuers) = &self.issuers[node] {
            return Ok(issuers
                .iter()
                .copied()
                .filter(|issuer| !self.is_embedded(issuer.index))
                .collect());
        }
        if let Some(issuers) = &self.context_issuers[node] {
            return Ok(issuers.clone());
        }
        let supplied: Vec<usize> = self
            .name_matches_of(node)
            .equal
            .into_iter()
            .filter(|&index| !self.is_embedded(index))
            .collect();
        let (issuers, _) = self.ranked(node, supplied)?;
        self.context_issuers[node] = Some(issuers.clone());
        Ok(issuers)
    }

    /// Whether the pass in progress follows the link from `node` to
    /// `issuer`: a verified link, or in the second pass one whose
    /// verification is not supported from a certificate through which no
    /// verified path was given.
    fn follows(&self, node: usize, issuer: Issuer) -> bool {
        issuer.verified || (self.second_pass && !self.found_verified[node])
    }

    /// Whether a walk of exactly `links` links leads from `node`, not a
    /// trust anchor, to a trust anchor, ignoring the rule that no
    /// certificate appears twice: by verified links only (`slot` 0) or
    /// with exactly one link whose verification is not supported (`slot`
    /// 1). Each result is kept, and the first sought from a certificate
    /// counts one unit. With one link, only
    /// the issuers of `node` among the trust anchors are needed; with more,
    /// all its issuers, tried in the order of attempts until a walk is
    /// found.
    fn walk(
        &mut self,
        node: usize,
        links: usize,
        slot: usize,
        scope: Scope,
    ) -> Result<bool, Error> {
        let scope = if scope == Scope::Embedded && self.is_embedded(node) {
            Scope::Any
        } else {
            scope
        };
        let index = scope as usize * 2 + slot;
        let bit = 1_u64 << links;
        if self.walks_known[node][index] & bit != 0 {
            return Ok(self.walks_found[node][index] & bit != 0);
        }
        if self.walks_known[node] == [0; 6] {
            // The first walk sought from the certificate: it is reached.
            self.spend()?;
        }
        let found = if links == 1 && scope == Scope::Embedded {
            // A trust anchor is never embedded.
            false
        } else if links == 1 {
            self.find_anchor_issuers(node)?;
            self.known_issuers(node).iter().any(|&issuer| {
                self.is_anchor(issuer.index)
                    && if slot == 0 {
                        issuer.verified
                    } else {
                        !issuer.verified && !self.found_verified[node]
                    }
            })
        } else {
            let issuers = self.issuers_in(node, scope)?;
            let mut found = false;
            for issuer in issuers {
                let above = match (slot, issuer.verified) {
                    (_, true) => slot,
                    (1, false) if !self.found_verified[node] => 0,
                    _ => continue,
                };
                if !self.is_anchor(issuer.index)
                    && self.walk(issuer.index, links - 1, above, scope)?
                {
                    found = true;
                    break;
                }
            }
            found
        };
        self.walks_known[node][index] |= bit;
        if found {
            self.walks_found[node][index] |= bit;
        }
        Ok(found)
    }

    /// Finds the issuers of `node` among the trust anchors, once. When
    /// every candidate of its issuer name is a trust anchor, those are all
    /// its issuers.
    fn find_anchor_issuers(&mut self, node: usize) -> Result<(), Error> {
        if self.issuers[node].is_some() || self.anchor_issuers[node].is_some() {
            return Ok(());
        }
        let matches = self.name_matches_of(node);
        if matches.equal.iter().all(|&index| self.is_anchor(index)) {
            return self.complete(node);
        }
        let anchors: Vec<usize> = matches
            .equal
            .into_iter()
            .filter(|&index| self.is_anchor(index))
            .collect();
        let (issuers, _) = self.ranked(node, anchors)?;
        self.anchor_issuers[node] = Some(issuers);
        Ok(())
    }

    /// Finds every issuer of `node`, once.
    fn complete(&mut self, node: usize) -> Result<(), Error> {
        if self.issuers[node].is_some() {
            return Ok(());
        }
        let issuers = self.issuers_of(node)?;
        self.issuers[node] = Some(issuers);
        self.anchor_issuers[node] = None;
        Ok(())
    }

    /// The issuers found of `node`: all of them, or those among the trust
    /// anchors.
    fn known_issuers(&self, node: usize) -> &[Issuer] {
        self.issuers[node]
            .as_deref()
            .or(self.anchor_issuers[node].as_deref())
            .unwrap_or_default()
    }

    /// Ends the pass in progress: every certificate that a walk of the
    /// links that the pass allows reaches from the target within the path
    /// length gets all its issuers, so that the records are complete. When
    /// an issuer is left with no room after it for an anchor, a path to an
    /// anchor with no certificate twice and more links than a path may
    /// hold is sought: it is a path that the path length left out.
    fn end_pass(&mut self, most: usize) -> Result<(), Error> {
        let mut level = vec![self.root];
        let mut position = 0;
        let mut left_out = Vec::new();
        while !level.is_empty() {
            let mut seen = vec![false; self.candidates.len() + 1];
            let mut next_level = Vec::new();
            for node in level {
                if !self.reached_seen[node] {
                    self.reached_seen[node] = true;
                    self.reached.push(node);
                }
                self.complete(node)?;
                for &issuer in self.issuers[node].as_deref().unwrap_or_default() {
                    if !self.follows(node, issuer) {
                        continue;
                    }
                    let next = issuer.index;
                    let anchor = self.is_anchor(next);
                    // An anchor needs room for itself, another issuer also
                    // for an anchor after it.
                    let needs = if anchor { position + 1 } else { position + 2 };
                    if needs > most {
                        if anchor {
                            self.path_length_reached = true;
                        } else {
                            left_out.push(next);
                        }
                    } else if !anchor && !seen[next] {
                        seen[next] = true;
                        next_level.push(next);
                    }
                }
            }
            level = next_level;
            position += 1;
        }
        if !self.path_length_reached && !left_out.is_empty() && self.longer_path(most)? {
            self.path_length_reached = true;
        }
        Ok(())
    }

    /// Whether a path from the target to a trust anchor, by the links that
    /// the pass allows and with no certificate twice, holds more than
    /// `most` links. The certificates that the links reach from the target,
    /// beyond the path length too, are explored first, each one not yet
    /// given its issuers counting one unit, and nothing is recorded; the
    /// paths are then followed depth first through the certificates that
    /// lead to an anchor at all, each step counting one unit.
    fn longer_path(&mut self, most: usize) -> Result<bool, Error> {
        let nodes = self.candidates.len() + 1;
        let mut links: Vec<Option<Vec<usize>>> = vec![None; nodes];
        let mut order = Vec::new();
        let mut queue = vec![self.root];
        while let Some(node) = queue.pop() {
            if links[node].is_some() {
                continue;
            }
            let issuers = match &self.issuers[node] {
                Some(issuers) => issuers.clone(),
                None => {
                    self.spend()?;
                    let equal = self.name_matches_of(node).equal;
                    self.ranked(node, equal)?.0
                }
            };
            let next: Vec<usize> = issuers
                .into_iter()
                .filter(|&issuer| self.follows(node, issuer))
                .map(|issuer| issuer.index)
                .collect();
            for &index in &next {
                if !self.is_anchor(index) && links[index].is_none() {
                    queue.push(index);
                }
            }
            links[node] = Some(next);
            order.push(node);
        }
        // The certificates that lead to an anchor at all, from the
        // anchors back.
        let mut issued: Vec<Vec<usize>> = vec![Vec::new(); nodes];
        let mut reaches = vec![false; nodes];
        let mut pending = Vec::new();
        for &node in &order {
            for &index in links[node].as_deref().unwrap_or_default() {
                if self.is_anchor(index) {
                    if !reaches[node] {
                        reaches[node] = true;
                        pending.push(node);
                    }
                } else {
                    issued[index].push(node);
                }
            }
        }
        while let Some(node) = pending.pop() {
            for &child in &issued[node] {
                if !reaches[child] {
                    reaches[child] = true;
                    pending.push(child);
                }
            }
        }
        if !reaches[self.root] {
            return Ok(false);
        }
        let mut on_path = vec![false; nodes];
        on_path[self.root] = true;
        let mut stack = vec![(self.root, 0_usize)];
        while let Some(&mut (node, ref mut next)) = stack.last_mut() {
            let Some(&index) = links[node].as_deref().unwrap_or_default().get(*next) else {
                on_path[node] = false;
                stack.pop();
                continue;
            };
            *next += 1;
            self.spend()?;
            if self.is_anchor(index) {
                if stack.len() > most {
                    return Ok(true);
                }
            } else if reaches[index] && !on_path[index] {
                on_path[index] = true;
                stack.push((index, 0));
            }
        }
        Ok(false)
    }

    /// Completes the records once every path has been given: the
    /// certificates reached with no path through them are checked for
    /// undetermined candidates, and those that a second link whose
    /// verification is not supported keeps from an anchor are recorded.
    fn finish(&mut self, most: usize) -> Result<(), Error> {
        let mut reached = self.reached.clone();
        for &(node, _) in &self.pending_not_ca {
            if !self.reached_seen[node] {
                reached.push(node);
            }
        }
        for &node in &reached {
            if !self.found[node] {
                self.check_undetermined(node)?;
                self.check_not_ca(node)?;
            }
        }
        // A certificate without an issuer, with a candidate of an equal
        // name other than itself that is not a CA, none of whose keys
        // verifies it, is missing its issuer.
        for (node, refused) in std::mem::take(&mut self.pending_not_ca) {
            if !self.not_ca.contains(&node) {
                self.missing.push(node);
                if refused {
                    self.refused_issuers.push(node);
                }
            }
        }
        self.record_not_supported(most);
        Ok(())
    }

    /// Records `node`, left with no path through it, when a candidate of
    /// an equal name that is not a CA would have been its issuer by its
    /// signature. Each certificate is checked once, when the search ends.
    fn check_not_ca(&mut self, node: usize) -> Result<(), Error> {
        if self.not_ca.contains(&node) {
            return Ok(());
        }
        for index in self.name_matches_of(node).equal {
            if Self::is_itself(node, index) || self.may_issue(index) {
                continue;
            }
            if matches!(
                self.checked_signature(node, index)?,
                Signature::Verified | Signature::NotSupported
            ) {
                self.not_ca.push(node);
                break;
            }
        }
        Ok(())
    }

    /// Whether the candidate `index` may issue a certificate: a trust
    /// anchor, or a version 3 certificate whose basic constraints assert
    /// cA (RFC 5280, section 6.1.4 (k)). Version 1 and 2 certificates are
    /// rejected as intermediates, as the section allows.
    fn may_issue(&self, index: usize) -> bool {
        let candidate = &self.candidates[index];
        candidate.anchor
            || (candidate.certificate.version() == CertificateVersion::V3
                && candidate
                    .certificate
                    .basic_constraints()
                    .is_some_and(|constraints| constraints.is_ca()))
    }

    /// Whether the candidate `index` is the certificate of `node` itself,
    /// by identical DER. A path holds each certificate once (RFC 5280,
    /// section 6.1), so a certificate is never a candidate issuer of
    /// itself, even when it is self-signed and also among the candidates,
    /// as a target that the signed object also carries.
    ///
    /// The candidates are distinct by DER, as [`Self::new`] keeps one of
    /// each, and the target is the candidate of identical DER when there
    /// is one (`root`), so the comparison is one of positions and costs
    /// no work that the bound would have to count. Two encodings of one
    /// certificate, such as two signatures over the same
    /// `tbsCertificate`, are two certificates.
    fn is_itself(node: usize, index: usize) -> bool {
        node == index
    }

    /// Records each certificate that a path of the second pass reaches
    /// after its one link whose verification is not supported, and whose
    /// issuer of such a verification would lead to a trust anchor within
    /// the path length.
    fn record_not_supported(&mut self, most: usize) {
        let nodes = self.candidates.len() + 1;
        // The fewest links from each certificate to a trust anchor, by any
        // links, over the issuers found.
        let mut to_anchor = vec![usize::MAX; nodes];
        for _ in 0..most {
            let mut changed = false;
            for node in 0..nodes {
                let best = self
                    .known_issuers(node)
                    .iter()
                    .map(|issuer| {
                        if self.is_anchor(issuer.index) {
                            1
                        } else {
                            to_anchor[issuer.index].saturating_add(1)
                        }
                    })
                    .min()
                    .unwrap_or(usize::MAX);
                if best < to_anchor[node] {
                    to_anchor[node] = best;
                    changed = true;
                }
            }
            if !changed {
                break;
            }
        }
        // The fewest links from the target to each certificate, after the
        // one link, breadth first.
        let mut after_one = vec![usize::MAX; nodes];
        let mut before_one = vec![usize::MAX; nodes];
        before_one[self.root] = 0;
        let mut queue = std::collections::VecDeque::from([(self.root, false)]);
        let mut order = Vec::new();
        while let Some((node, used)) = queue.pop_front() {
            let links = if used {
                after_one[node]
            } else {
                before_one[node]
            };
            if used {
                order.push(node);
            }
            for &issuer in self.known_issuers(node) {
                let next = issuer.index;
                if self.is_anchor(next) {
                    continue;
                }
                let state = if issuer.verified {
                    used
                } else if !used && !self.found_verified[node] {
                    true
                } else {
                    continue;
                };
                let distances = if state {
                    &mut after_one
                } else {
                    &mut before_one
                };
                if distances[next] == usize::MAX {
                    distances[next] = links + 1;
                    queue.push_back((next, state));
                }
            }
        }
        for node in order {
            let blocked = self.known_issuers(node).iter().any(|issuer| {
                !issuer.verified
                    && after_one[node].saturating_add(if self.is_anchor(issuer.index) {
                        1
                    } else {
                        to_anchor[issuer.index].saturating_add(1)
                    }) <= most
            });
            if blocked && !self.not_supported.contains(&node) {
                self.not_supported.push(node);
            }
        }
    }

    /// Returns the certificates that the search reached and for which no
    /// issuer was found, each once, so that their issuers can be requested
    /// through authority information access (RFC 5280, section 4.2.2.1).
    /// A certificate whose candidates with an equal name all failed the
    /// signature check is among them. They come in the order first
    /// searched, except a certificate for which no issuer was found and a
    /// candidate with an equal name, other than the certificate itself,
    /// is not a CA (RFC 5280, section 4.2.1.9): whether it is here or in
    /// [`issuers_not_ca`](Self::issuers_not_ca) is decided when the search
    /// ends, so such certificates come after the others, in the order
    /// first searched among themselves. When the search through embedded
    /// certificates is incomplete
    /// ([`embedded_search_incomplete`](Self::embedded_search_incomplete)),
    /// it is not decided, and they are absent.
    #[must_use]
    pub fn issuers_not_found(&self) -> Vec<&Certificate> {
        self.missing
            .iter()
            .map(|&node| self.certificate(node))
            .collect()
    }

    /// Returns the certificates that the search reached and through which
    /// it has given no path, each once, in the order first searched, for which a
    /// candidate whose name comparison was undetermined would have been an
    /// issuer by its signature: its key verifies the signature of the
    /// certificate, or the verification is not supported (ADR-0032,
    /// decisions 1 and 7). It holds such a certificate whether or not
    /// candidates with an equal name existed and led nowhere. When no path
    /// validates and this is not empty, validation reports INDETERMINATE
    /// with "name comparison not supported".
    #[must_use]
    pub fn issuers_undetermined(&self) -> Vec<&Certificate> {
        // A certificate first left with no path, then reached again by a
        // shorter partial path and given one, is no longer recorded.
        self.undetermined
            .iter()
            .filter(|&&node| !self.found[node])
            .map(|&node| self.certificate(node))
            .collect()
    }

    /// Returns the certificates that the search reached and through which
    /// it has given no path, each once, in the order first searched, for
    /// which a candidate of an equal name that is not a CA would have been
    /// an issuer by its signature: its key verifies the signature of the
    /// certificate, or the verification is not supported. A candidate
    /// that is not a trust anchor is an issuer only when it is a version 3
    /// certificate whose basic constraints assert cA (RFC 5280, section
    /// 6.1.4 (k)), and version 1 and 2 certificates are rejected as
    /// intermediates, as the section allows. A certificate whose only
    /// candidates of an equal name are not CAs is here when one of their
    /// keys verifies it, and in
    /// [`issuers_not_found`](Self::issuers_not_found) otherwise, never in
    /// both. The signatures are checked only when the search ends, for the
    /// certificates left with no path, so that the check costs nothing
    /// when a path is found, and a name match alone, without the key of
    /// the issuer, changes nothing. When no path validates and this is not
    /// empty, validation can report that the issuer is not a CA rather
    /// than missing.
    #[must_use]
    pub fn issuers_not_ca(&self) -> Vec<&Certificate> {
        self.not_ca
            .iter()
            .filter(|&&node| !self.found[node])
            .map(|&node| self.certificate(node))
            .collect()
    }

    /// Returns whether the search through embedded certificates ended at
    /// the work bound, after at least one path made only of trust anchors
    /// and certificates of the context was given.
    ///
    /// [`next_path`](Self::next_path) then returns `None` rather than
    /// [`ErrorKind::LimitExceeded`]: the paths of the context were all
    /// given, and the result of their validation stands, reported with
    /// this record. A valid path that exists only through embedded
    /// certificates may so be missed, and the records that are completed
    /// when the search ends,
    /// [`issuers_undetermined`](Self::issuers_undetermined),
    /// [`issuers_not_supported`](Self::issuers_not_supported) and
    /// [`issuers_not_ca`](Self::issuers_not_ca), may lack certificates
    /// that only the embedded search would have reached; a certificate
    /// for which no issuer was found and a candidate of an equal name,
    /// other than the certificate itself, is not a CA is then in none of
    /// them nor in
    /// [`issuers_not_found`](Self::issuers_not_found).
    #[must_use]
    pub const fn embedded_search_incomplete(&self) -> bool {
        self.embedded_search_incomplete
    }

    /// Returns the certificates of
    /// [`issuers_not_found`](Self::issuers_not_found) for which the
    /// verification refused, for at least one candidate with an equal
    /// name, the key of the candidate or the signature value of the
    /// certificate as malformed or above a limit, rather than finding that
    /// the signature does not verify or that the key cannot serve the
    /// algorithm. Such a candidate may be the issuer, so validation can
    /// report the encoding rather than a missing issuer.
    #[must_use]
    pub fn issuers_refused(&self) -> Vec<&Certificate> {
        self.refused_issuers
            .iter()
            .map(|&node| self.certificate(node))
            .collect()
    }

    /// Returns the certificates that the search reached, and through
    /// which it has given no path, that a path of the second pass reaches
    /// after its one link whose verification is not supported, and that
    /// have an issuer of such a verification leading to a trust anchor
    /// within the path length: the second such link is what leaves them
    /// without a path. Each appears once, by the fewest links from the
    /// target, and the record is filled when the search ends. When no
    /// path validates and this is not empty, validation can report
    /// INDETERMINATE with a "not supported" reason rather than a missing
    /// issuer (ADR-0017, rule 4).
    #[must_use]
    pub fn issuers_not_supported(&self) -> Vec<&Certificate> {
        // A certificate later given a path is no longer recorded.
        self.not_supported
            .iter()
            .filter(|&&node| !self.found[node])
            .map(|&node| self.certificate(node))
            .collect()
    }

    /// Returns the certificates of the context left out because they did
    /// not decode under the limits of the context, each by its position
    /// among the certificates of the context, in ascending order, with the
    /// kind of the refusal: [`ErrorKind::LimitExceeded`] for one larger
    /// than the size limit of
    /// [`InputKind::Certificate`](crate::InputKind::Certificate), and the
    /// kind that [`Certificate::from_der`] returns otherwise, such as
    /// [`ErrorKind::NotSupported`] for a feature outside the scope of
    /// sigillum. When no path is found, validation can report the
    /// intermediate that sigillum left out rather than one that is absent
    /// (ADR-0017, rule 4). A certificate given again after one that
    /// decoded is not decoded twice and not listed. It holds at most
    /// [`Limits::path_certificates`](crate::Limits::path_certificates)
    /// entries, with the embedded certificates.
    #[must_use]
    pub fn context_certificates_not_decoded(&self) -> &[(usize, ErrorKind)] {
        &self.context_not_decoded
    }

    /// Returns the embedded certificates left out because they did not
    /// decode under the limits of the context, each by its position among
    /// the embedded certificates given to [`new`](Self::new), as
    /// [`context_certificates_not_decoded`](Self::context_certificates_not_decoded)
    /// gives those of the context.
    #[must_use]
    pub fn embedded_certificates_not_decoded(&self) -> &[(usize, ErrorKind)] {
        &self.embedded_not_decoded
    }

    /// Returns the positions, among the trust anchors of the context, of
    /// those that did not decode under the limits of the context and so
    /// end no path, in ascending order.
    #[must_use]
    pub fn trust_anchors_not_decoded(&self) -> &[usize] {
        &self.trust_anchors_not_decoded
    }

    /// Returns whether a path to a trust anchor was left out because it
    /// would have been longer than
    /// [`Limits::path_length`](crate::Limits::path_length).
    ///
    /// It is set when a path from the target to a trust anchor, by the
    /// links that a pass allows and with no certificate twice, holds more
    /// links than the path length allows. An issuer that leads to no
    /// anchor, or only back through a certificate already on the way, does
    /// not set it.
    #[must_use]
    pub const fn path_length_reached(&self) -> bool {
        self.path_length_reached
    }

    /// Counts one unit of work against the candidate bound.
    fn spend(&mut self) -> Result<(), Error> {
        self.spent = self.spent.saturating_add(1);
        if self.spent > self.limits.path_candidates() {
            self.refused = true;
            return Err(candidates_exceeded());
        }
        Ok(())
    }

    /// The certificate of `node`: a candidate, or the target one past the
    /// last candidate.
    fn certificate(&self, node: usize) -> &Certificate {
        self.candidates
            .get(node)
            .map_or(&self.target, |candidate| &candidate.certificate)
    }

    /// Adds `node` to the partial path, in the state `links`, with its
    /// issuers that the state allows: with one link left, its issuers
    /// among the trust anchors that may end the path; with more, its other
    /// issuers, whose walks are checked as each is taken.
    fn push(&mut self, node: usize, links: Links) -> Result<(), Error> {
        let left = self.length - self.stack.len();
        let found = if left == 1 {
            self.find_anchor_issuers(node)?;
            self.known_issuers(node).to_vec()
        } else if self.second_stage {
            self.issuers_in(node, Scope::Any)?
        } else {
            self.issuers_in(node, Scope::Context)?
        };
        let issuers = found
            .into_iter()
            .filter_map(|issuer| {
                // The first pass leaves out the links not supported; the
                // second takes one, from a certificate without a verified
                // path.
                let after = links.after(issuer)?;
                if !issuer.verified && self.found_verified[node] {
                    return None;
                }
                let fits = if self.is_anchor(issuer.index) {
                    left == 1 && after.may_end()
                } else {
                    left >= 2
                };
                fits.then_some((issuer, after))
            })
            .collect();
        self.stack.push(Frame {
            node,
            next: 0,
            issuers,
        });
        Ok(())
    }

    /// The issuers of `node` in the order of attempts, recording the
    /// certificate when it has none, and whether an undetermined
    /// comparison excluded one.
    fn issuers_of(&mut self, node: usize) -> Result<Vec<Issuer>, Error> {
        let matches = self.name_matches_of(node);
        let not_ca = matches
            .equal
            .iter()
            .any(|&index| !Self::is_itself(node, index) && !self.may_issue(index));
        let (issuers, refused) = self.ranked(node, matches.equal)?;
        if issuers.is_empty() {
            if not_ca {
                // Missing or not a CA: decided when the search ends.
                self.pending_not_ca.push((node, refused));
            } else {
                self.missing.push(node);
                if refused {
                    self.refused_issuers.push(node);
                }
            }
        }
        Ok(issuers)
    }

    /// The issuers of `node` among `equal`, candidates of its issuer name,
    /// in the order of attempts, and whether the verification refused one.
    fn ranked(&mut self, node: usize, equal: Vec<usize>) -> Result<(Vec<Issuer>, bool), Error> {
        let mut ranked = Vec::new();
        let mut refused = false;
        // The certificate itself, and a candidate that is not a CA, are
        // left out before any verification.
        let equal: Vec<usize> = equal
            .into_iter()
            .filter(|&index| !Self::is_itself(node, index) && self.may_issue(index))
            .collect();
        for index in equal {
            let signature = self.checked_signature(node, index)?;
            match signature {
                Signature::Verified | Signature::NotSupported => {
                    let candidate = &self.candidates[index];
                    ranked.push((
                        signature,
                        candidate.source,
                        KeyIdentifierRank::of(self.certificate(node), &candidate.certificate),
                        index,
                    ));
                }
                Signature::Refused => refused = true,
                Signature::Failed => {}
            }
        }
        // The index follows the order of sources and of input, and is
        // unique, so the order is total.
        ranked.sort_unstable();
        let issuers = ranked
            .into_iter()
            .map(|(signature, _, _, index)| Issuer {
                index,
                verified: signature == Signature::Verified,
            })
            .collect();
        Ok((issuers, refused))
    }

    /// Records `node`, left with no path through it, when a candidate
    /// excluded by an undetermined name comparison would have been its
    /// issuer by its signature. Each certificate is checked once.
    fn check_undetermined(&mut self, node: usize) -> Result<(), Error> {
        if self.undetermined_checked[node] {
            return Ok(());
        }
        self.undetermined_checked[node] = true;
        for index in self.name_matches_of(node).undetermined {
            if Self::is_itself(node, index) {
                continue;
            }
            if matches!(
                self.checked_signature(node, index)?,
                Signature::Verified | Signature::NotSupported
            ) {
                self.undetermined.push(node);
                break;
            }
        }
        Ok(())
    }

    /// The candidates whose subject compares equal or undetermined with
    /// the issuer name of `node`, compared once for each issuer name.
    fn name_matches_of(&mut self, node: usize) -> NameMatches {
        let issuer = self.certificate(node).issuer();
        if let Some(matches) = self.name_matches.get(issuer.as_der()) {
            return matches.clone();
        }
        let mut matches = NameMatches::default();
        for (index, candidate) in self.candidates.iter().enumerate() {
            match issuer.compare(candidate.certificate.subject()) {
                NameComparison::Equal => matches.equal.push(index),
                NameComparison::Undetermined => matches.undetermined.push(index),
                NameComparison::Different => {}
            }
        }
        let key = issuer.as_der().to_vec();
        self.name_matches.insert(key, matches.clone());
        matches
    }

    /// What the key of `candidate` says of the signature of `node`, checked
    /// and counted against the candidate bound once for each certificate
    /// and each distinct key, so that copies of one key cost one
    /// verification.
    fn checked_signature(&mut self, node: usize, candidate: usize) -> Result<Signature, Error> {
        let key = (node, self.keys[candidate]);
        if let Some(&signature) = self.signatures.get(&key) {
            return Ok(signature);
        }
        self.spend()?;
        let signature = self.signature(node, candidate);
        self.signatures.insert(key, signature);
        Ok(signature)
    }

    /// Whether the key of `candidate` verifies the signature of `node`.
    fn signature(&self, node: usize, candidate: usize) -> Signature {
        let certificate = self.certificate(node);
        let algorithm = certificate.signature_algorithm();
        let key = self.candidates[candidate]
            .certificate
            .subject_public_key_info();
        // A key that cannot serve the algorithm cannot be the issuer, even
        // when decoding it is not supported, as on another curve: checked
        // by its algorithm identifier before the verification.
        if crate::key::key_can_serve(key, algorithm) == Some(false) {
            return Signature::Failed;
        }
        let result = algorithm.verify(
            key,
            certificate.tbs_certificate(),
            certificate.signature_value(),
            &self.limits,
        );
        match result {
            Ok(()) => Signature::Verified,
            Err(error) => match error.kind() {
                ErrorKind::NotSupported => Signature::NotSupported,
                ErrorKind::SignatureMismatch => Signature::Failed,
                _ => Signature::Refused,
            },
        }
    }

    /// Whether `candidate` is already on the partial path, by identical
    /// DER.
    fn on_path(&self, candidate: usize) -> bool {
        let candidate = &self.candidates[candidate].certificate;
        self.stack
            .iter()
            .any(|frame| self.certificate(frame.node) == candidate)
    }

    /// The partial path, ended by the trust anchor `anchor`.
    fn path_to(&self, anchor: usize) -> CertificationPath {
        let certificates = self
            .stack
            .iter()
            .map(|frame| frame.node)
            .chain([anchor])
            .map(|node| self.certificate(node).clone())
            .collect();
        CertificationPath { certificates }
    }
}

const fn candidates_exceeded() -> Error {
    Error::new(
        ErrorKind::LimitExceeded,
        "the search for a certification path did more work than its candidate limit",
    )
}

#[cfg(test)]
mod tests;
