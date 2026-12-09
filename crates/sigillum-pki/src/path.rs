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

use crate::certificate::{Certificate, NameComparison};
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
    /// The signature does not verify, or the key is of another type than
    /// the signature algorithm: the candidate is not the issuer.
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
}

/// The candidates whose subject compares equal, and those whose subject
/// is undetermined, against one issuer name.
#[derive(Debug, Clone, Default)]
struct NameMatches {
    equal: Vec<usize>,
    undetermined: Vec<usize>,
}

/// A certificate of the partial path, by its index in the candidates, or
/// the target at the index one past the last candidate, with the position
/// of the next issuer candidate to try, whether a path through it was
/// given, and whether a link whose verification is not supported lies
/// between it and the target.
#[derive(Debug, Clone, Copy)]
struct Frame {
    node: usize,
    next: usize,
    found: bool,
    not_supported: bool,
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
/// one candidate, of its first source.
///
/// Every candidate is decoded by [`new`](Self::new) with
/// [`Certificate::from_der`], under the limits of the context. A
/// certificate that does not decode, or that the limits refuse, is not a
/// candidate, and the search goes on without it: it cannot be an issuer,
/// and leaving it out can only find fewer paths, never more. A trust
/// anchor left out so is recorded by its position
/// ([`trust_anchors_not_decoded`](Self::trust_anchors_not_decoded)).
///
/// # Issuers
///
/// A candidate is the issuer of a certificate only when both of these
/// hold:
///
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
///    kept, so that validation reports it, but is tried only when no
///    issuer of the certificate that verified led to a path, so that such
///    candidates never add paths after a verified one, and only on a
///    partial path that holds no such link yet: one is enough for
///    validation to report that the verification is not supported. Any
///    other failure of the verification excludes the candidate: a
///    signature that does not verify, a key of a type that does not match
///    the signature algorithm, which cannot be the issuer, and a key or
///    signature value that the verification refuses as malformed or above
///    a limit, which is also recorded
///    ([`issuers_refused`](Self::issuers_refused)).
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
/// The search is depth first. At each certificate its issuers are tried
/// in this order:
///
/// 1. those whose key verifies the signature before those whose
///    verification is not supported, which are tried only when no path
///    has been given through the certificate since it was last reached,
///    and no such link lies between it and the target;
/// 2. then trust anchors before other certificates;
/// 3. then a key identifier match, then candidates for which either
///    identifier is absent, then a mismatch. The key identifiers, the
///    `keyIdentifier` of the authority key identifier of the certificate
///    and the subject key identifier of the candidate, only order the
///    candidates: they never replace the name comparison, and a mismatch
///    excludes no candidate (RFC 5280, sections 4.2.1.1 and 6.1.3, step
///    (a)(4));
/// 4. then by source: trust anchors, certificates of the context,
///    embedded certificates;
/// 5. then in the order given.
///
/// The paths come out in that order, one by each call of
/// [`next_path`](Self::next_path), and the search stops where it is until
/// the next call. The same inputs always give the same paths in the same
/// order.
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
///   certificates, the target and the trust anchor included. A candidate
///   that would make a longer path, or for a candidate that is not an
///   anchor, one with no room left for an anchor after it, is not tried,
///   and [`path_length_reached`](Self::path_length_reached) records it.
/// - Each signature verification, and each issuer taken from the order
///   above, whether it is then tried, skipped as already on the path or
///   left out by the path length, counts against
///   [`Limits::path_candidates`](crate::Limits::path_candidates), over all
///   the calls of [`next_path`](Self::next_path). Going beyond it is
///   [`ErrorKind::LimitExceeded`].
/// - The names of all the candidates are compared once for each distinct
///   issuer name met, which happens at most once for each issuer taken,
///   and the verifications of a certificate are made once.
///
/// # Record
///
/// [`issuers_not_found`](Self::issuers_not_found) gives each certificate
/// reached for which no issuer was found: no candidate with an equal name
/// whose key verifies its signature or whose verification is not
/// supported. Its issuer can then be requested through its authority
/// information access extension (RFC 5280, section 4.2.2.1).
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
/// whose issuers whose verification is not supported were left out
/// because a link whose verification is not supported was already on the
/// partial path, so that validation can report INDETERMINATE with a "not
/// supported" reason rather than a missing issuer (ADR-0017, rule 4). The
/// records cover the certificates that the search has reached so far, at
/// most one for each issuer taken, and are complete once
/// [`next_path`](Self::next_path) has returned `None`.
///
/// [`Name::compare`]: crate::Name::compare
/// [`SignatureAlgorithm::verify`]: crate::SignatureAlgorithm::verify
#[derive(Debug, Clone)]
pub struct CertificationPaths {
    target: Certificate,
    target_is_anchor: bool,
    candidates: Vec<Candidate>,
    trust_anchors_not_decoded: Vec<usize>,
    limits: Limits,
    /// The name matches by issuer name, as DER, once compared.
    name_matches: HashMap<Vec<u8>, NameMatches>,
    /// The ordered issuers of each certificate, by node, once the search
    /// has reached it.
    issuers: Vec<Option<Vec<Issuer>>>,
    /// Whether a path through each certificate was given, by node.
    found: Vec<bool>,
    /// Whether the undetermined candidates of each certificate were
    /// checked, by node.
    undetermined_checked: Vec<bool>,
    stack: Vec<Frame>,
    started: bool,
    spent: u32,
    refused: bool,
    missing: Vec<usize>,
    refused_issuers: Vec<usize>,
    undetermined: Vec<usize>,
    /// The certificates whose issuers of a verification not supported were
    /// left out for such a link already on the path, by node.
    not_supported: Vec<usize>,
    path_length_reached: bool,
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
                        });
                    }
                }
                Err(_) => trust_anchors_not_decoded.push(position),
            }
        }
        for der in context.certificates().iter().chain(embedded) {
            if !fits(der) || seen.contains(der.as_slice()) {
                continue;
            }
            if let Ok(certificate) = Certificate::from_der(der, &limits) {
                seen.insert(der);
                candidates.push(Candidate {
                    certificate,
                    anchor: false,
                });
            }
        }
        let target_is_anchor = candidates
            .iter()
            .any(|candidate| candidate.anchor && candidate.certificate == *target);
        Ok(Self {
            target: target.clone(),
            target_is_anchor,
            issuers: vec![None; candidates.len() + 1],
            found: vec![false; candidates.len() + 1],
            undetermined_checked: vec![false; candidates.len() + 1],
            candidates,
            trust_anchors_not_decoded,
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
        })
    }

    /// Returns the next path in the order of attempts, or `None` once
    /// every path has been given.
    ///
    /// The paths come in the order of attempts of [`CertificationPaths`].
    /// A path through an issuer whose verification is not supported comes
    /// only when no path through a verified issuer of the same
    /// certificate was given since that certificate was reached, so that
    /// once a path through verified issuers has been given, such
    /// candidates add no path beside it. Each path given stays as it was
    /// built: an error of a later call, such as
    /// [`ErrorKind::LimitExceeded`], ends the search there and changes
    /// nothing about the paths already given.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LimitExceeded`] when the search makes more signature
    /// verifications and takes more issuers together than
    /// [`Limits::path_candidates`](crate::Limits::path_candidates),
    /// counted over every call. The error is returned again by every later
    /// call.
    pub fn next_path(&mut self) -> Result<Option<CertificationPath>, Error> {
        if self.refused {
            return Err(candidates_exceeded());
        }
        if !self.started {
            self.started = true;
            if self.target_is_anchor {
                // A trust anchor ends the path: the target alone.
                if self.limits.path_length() == 0 {
                    self.path_length_reached = true;
                    return Ok(None);
                }
                return Ok(Some(CertificationPath {
                    certificates: vec![self.target.clone()],
                }));
            }
            self.push(self.candidates.len(), false)?;
        }
        let path_length = usize::try_from(self.limits.path_length()).unwrap_or(usize::MAX);
        loop {
            let depth = self.stack.len();
            let Some(frame) = self.stack.last_mut() else {
                return Ok(None);
            };
            // An issuer whose verification is not supported is tried only
            // when no path was given through this certificate, and no such
            // link is on the partial path.
            let next = self.issuers[frame.node]
                .as_deref()
                .and_then(|issuers| issuers.get(frame.next))
                .copied();
            let not_supported = frame.not_supported;
            if next.is_some_and(|issuer| !issuer.verified && not_supported && !frame.found)
                && !self.not_supported.contains(&frame.node)
            {
                self.not_supported.push(frame.node);
            }
            let next =
                next.filter(|issuer| issuer.verified || !(frame.found || frame.not_supported));
            let Some(Issuer {
                index: candidate,
                verified,
            }) = next
            else {
                let node = frame.node;
                self.stack.pop();
                if !self.found[node] {
                    self.check_undetermined(node)?;
                }
                continue;
            };
            frame.next += 1;
            self.spend()?;
            if self.on_path(candidate) {
                continue;
            }
            let anchor = self.candidates[candidate].anchor;
            // The certificates of the path with the candidate, and, for a
            // candidate that is not an anchor, at least one more to reach
            // an anchor.
            let needed = depth + if anchor { 1 } else { 2 };
            if needed > path_length {
                self.path_length_reached = true;
                continue;
            }
            if anchor {
                for frame in &mut self.stack {
                    frame.found = true;
                    self.found[frame.node] = true;
                }
                return Ok(Some(self.path_to(candidate)));
            }
            self.push(candidate, not_supported || !verified)?;
        }
    }

    /// Returns the certificates that the search reached and for which no
    /// issuer was found, each once, in the order first reached, so that
    /// their issuers can be requested through authority information
    /// access (RFC 5280, section 4.2.2.1). A certificate whose candidates
    /// with an equal name all failed the signature check is among them.
    #[must_use]
    pub fn issuers_not_found(&self) -> Vec<&Certificate> {
        self.missing
            .iter()
            .map(|&node| self.certificate(node))
            .collect()
    }

    /// Returns the certificates that the search reached and through which
    /// it has given no path, each once, in the order first left, for which a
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

    /// Returns the certificates of
    /// [`issuers_not_found`](Self::issuers_not_found) for which the
    /// verification refused, for at least one candidate with an equal
    /// name, the key of the candidate or the signature value of the
    /// certificate as malformed or above a limit, rather than finding that
    /// the signature does not verify or that the key is of another type.
    /// Such a candidate may be the issuer, so validation can report the
    /// encoding rather than a missing issuer.
    #[must_use]
    pub fn issuers_refused(&self) -> Vec<&Certificate> {
        self.refused_issuers
            .iter()
            .map(|&node| self.certificate(node))
            .collect()
    }

    /// Returns the certificates that the search reached, and through
    /// which it has given no path, for which an issuer whose verification
    /// is not supported was left out because a link whose verification is
    /// not supported was already on the partial path. Each appears once,
    /// in the order first met. When no path validates and this is not
    /// empty, validation can report INDETERMINATE with a "not supported"
    /// reason rather than a missing issuer (ADR-0017, rule 4).
    #[must_use]
    pub fn issuers_not_supported(&self) -> Vec<&Certificate> {
        // A certificate later given a path is no longer recorded.
        self.not_supported
            .iter()
            .filter(|&&node| !self.found[node])
            .map(|&node| self.certificate(node))
            .collect()
    }

    /// Returns the positions, among the trust anchors of the context, of
    /// those that did not decode under the limits of the context and so
    /// end no path, in ascending order.
    #[must_use]
    pub fn trust_anchors_not_decoded(&self) -> &[usize] {
        &self.trust_anchors_not_decoded
    }

    /// Returns whether a candidate was not tried because the path would
    /// have been longer than
    /// [`Limits::path_length`](crate::Limits::path_length).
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

    /// Adds `node` to the partial path, with its issuers found and ordered
    /// on its first visit, and whether a link whose verification is not
    /// supported lies between it and the target.
    fn push(&mut self, node: usize, not_supported: bool) -> Result<(), Error> {
        if self.issuers[node].is_none() {
            let issuers = self.issuers_of(node)?;
            self.issuers[node] = Some(issuers);
        }
        self.stack.push(Frame {
            node,
            next: 0,
            found: false,
            not_supported,
        });
        Ok(())
    }

    /// The issuers of `node` in the order of attempts, recording the
    /// certificate when it has none, and whether an undetermined
    /// comparison excluded one.
    fn issuers_of(&mut self, node: usize) -> Result<Vec<Issuer>, Error> {
        let matches = self.name_matches_of(node);
        let mut ranked = Vec::new();
        let mut refused = false;
        for index in matches.equal {
            self.spend()?;
            let signature = self.signature(node, index);
            match signature {
                Signature::Verified | Signature::NotSupported => {
                    let candidate = &self.candidates[index];
                    ranked.push((
                        signature,
                        !candidate.anchor,
                        KeyIdentifierRank::of(self.certificate(node), &candidate.certificate),
                        index,
                    ));
                }
                Signature::Refused => refused = true,
                Signature::Failed => {}
            }
        }
        if ranked.is_empty() {
            self.missing.push(node);
            if refused {
                self.refused_issuers.push(node);
            }
        }
        // The index follows the order of sources and of input, and is
        // unique, so the order is total.
        ranked.sort_unstable();
        Ok(ranked
            .into_iter()
            .map(|(signature, _, _, index)| Issuer {
                index,
                verified: signature == Signature::Verified,
            })
            .collect())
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
            self.spend()?;
            if matches!(
                self.signature(node, index),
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

    /// Whether the key of `candidate` verifies the signature of `node`.
    fn signature(&self, node: usize, candidate: usize) -> Signature {
        let certificate = self.certificate(node);
        let result = certificate.signature_algorithm().verify(
            self.candidates[candidate]
                .certificate
                .subject_public_key_info(),
            certificate.tbs_certificate(),
            certificate.signature_value(),
            &self.limits,
        );
        match result {
            Ok(()) => Signature::Verified,
            Err(error) => match error.kind() {
                ErrorKind::NotSupported => Signature::NotSupported,
                ErrorKind::SignatureMismatch => Signature::Failed,
                // A key of another type than the algorithm cannot be the
                // issuer. The message tells this refusal apart from the
                // other causes of the same kind.
                ErrorKind::InvalidInput if error.message() == crate::key::WRONG_KEY_TYPE => {
                    Signature::Failed
                }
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
