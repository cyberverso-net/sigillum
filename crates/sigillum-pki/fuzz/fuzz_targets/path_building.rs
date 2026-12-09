//! Fuzz target for the building of certification paths of
//! `CertificationPaths`, over trust anchors, certificates of the context
//! and embedded certificates taken from the input.
//!
//! The first three octets set the limits: the path length, from 0 to 8
//! certificates, the work bound, from 0 to 1020 units in steps of 4, and
//! the number of certificates of the context and embedded certificates,
//! from 0 to 15. The fourth octet chooses the target among certificates
//! of the corpus. Records follow, at most 16. The first octet of a record
//! gives with its two low bits where the certificate goes, a trust
//! anchor, a certificate of the context or an embedded certificate, or
//! nowhere, and with bit 2 whether the certificate is a certificate of
//! the corpus, chosen by the next octet and changed at one place by the
//! two octets after it and an octet to add, or bytes of the input, of the
//! length that the next two octets give, big-endian, at most 4096.
//!
//! The search is drained to its end. It must refuse only with
//! `LimitExceeded`, end within its bound, and give paths that start at the
//! target, end at a trust anchor of the context, chain by names, verify
//! at every link except at most one whose verification is not supported,
//! never repeat a certificate and keep within the path length. Every path
//! made only of trust anchors and certificates of the context comes
//! before any path through an embedded certificate, and within each of
//! these stages every path without a link not supported comes first. The
//! search through embedded certificates ends at the bound without a
//! refusal only after a path of the context. The certificates whose
//! issuer is not a CA appear once each, on no path given and never among
//! those whose issuer was not found.

#![no_main]

use libfuzzer_sys::fuzz_target;
use sigillum_pki::{
    Certificate, CertificationPaths, Context, ErrorKind, Limits, NameComparison, UnixTime,
};

/// Certificates of the corpus, in DER. `pki/ca-rsa` is issued by
/// `pki/root-ca`.
const TEMPLATES: [&[u8]; 6] = [
    include_bytes!("../seeds/certificate/root-ca.der"),
    include_bytes!("../seeds/certificate/ca-rsa.der"),
    include_bytes!("../seeds/certificate/signer-p256.der"),
    include_bytes!("../seeds/certificate/signer-ed25519.der"),
    include_bytes!("../seeds/certificate/ocsp-responder.der"),
    include_bytes!("../seeds/certificate/signer-too-large-purpose-arc.der"),
];

/// The most records read from the input.
const RECORDS: usize = 16;

/// The longest certificate taken as bytes of the input.
const RAW: usize = 4096;

/// A reader of the input, which gives nothing once it runs out.
struct Input<'a>(&'a [u8]);

impl<'a> Input<'a> {
    fn byte(&mut self) -> Option<u8> {
        let (first, rest) = self.0.split_first()?;
        self.0 = rest;
        Some(*first)
    }

    fn bytes(&mut self, len: usize) -> Option<&'a [u8]> {
        let (taken, rest) = self.0.split_at_checked(len)?;
        self.0 = rest;
        Some(taken)
    }
}

/// A certificate of the corpus changed at one place, or bytes of the
/// input.
fn certificate(input: &mut Input<'_>, raw: bool) -> Option<Vec<u8>> {
    if raw {
        let len = usize::from(u16::from_be_bytes([input.byte()?, input.byte()?])).min(RAW);
        return Some(input.bytes(len)?.to_vec());
    }
    let mut der = TEMPLATES[usize::from(input.byte()?) % TEMPLATES.len()].to_vec();
    let place = usize::from(u16::from_be_bytes([input.byte()?, input.byte()?]));
    let change = input.byte()?;
    if let Some(octet) = der.get_mut(place) {
        *octet = octet.wrapping_add(change);
    }
    Some(der)
}

fuzz_target!(|data: &[u8]| {
    let mut input = Input(data);
    let (Some(length), Some(work), Some(count), Some(choice)) =
        (input.byte(), input.byte(), input.byte(), input.byte())
    else {
        return;
    };
    let Ok(limits) = Limits::new()
        .with_path_length(u32::from(length % 9))
        .and_then(|limits| limits.with_path_candidates(u32::from(work) * 4))
        .and_then(|limits| limits.with_path_certificates(u32::from(count % 16)))
    else {
        return;
    };
    let Ok(target) = Certificate::from_der(
        TEMPLATES[usize::from(choice) % TEMPLATES.len()],
        &Limits::new(),
    ) else {
        return;
    };
    let Ok(time) = UnixTime::from_seconds(1_900_000_000) else {
        return;
    };
    let mut context = Context::for_validation(time).with_limits(limits);
    let mut embedded = Vec::new();
    for _ in 0..RECORDS {
        let Some(header) = input.byte() else {
            break;
        };
        let Some(der) = certificate(&mut input, header & 4 != 0) else {
            break;
        };
        match header & 3 {
            0 => context = context.with_trust_anchor(der),
            1 => context = context.with_certificate(der),
            2 => embedded.push(der),
            _ => {}
        }
    }
    let others = context.certificates().len() + embedded.len();
    let mut paths = match CertificationPaths::new(&target, &embedded, &context) {
        Ok(paths) => paths,
        Err(error) => {
            assert_eq!(error.kind(), ErrorKind::LimitExceeded);
            assert!(others > usize::from(count % 16));
            return;
        }
    };
    assert!(others <= usize::from(count % 16));
    // Each path takes at least one unit of work, and the target that is
    // an anchor none.
    let bound = usize::from(work) * 4 + 1;
    let mut found = 0;
    let mut on_paths = Vec::new();
    let mut second_pass = false;
    let mut second_stage = false;
    let mut context_path = false;
    // The embedded certificates that are candidates as embedded: those
    // not also given as trust anchors or certificates of the context.
    let supplied: Vec<&[u8]> = context
        .trust_anchors()
        .iter()
        .chain(context.certificates())
        .map(Vec::as_slice)
        .collect();
    loop {
        match paths.next_path() {
            Ok(Some(path)) => {
                found += 1;
                assert!(found <= bound);
                let certificates = path.certificates();
                // Every path of certificates supplied by the caller comes
                // before any path through an embedded certificate.
                let through_embedded = certificates.iter().skip(1).any(|certificate| {
                    let der = certificate.as_der();
                    embedded.iter().any(|item| item.as_slice() == der) && !supplied.contains(&der)
                });
                assert!(through_embedded || !second_stage);
                context_path |= !through_embedded;
                if through_embedded && !second_stage {
                    second_stage = true;
                    second_pass = false;
                }
                // Within each stage, every path of verified links comes
                // before any path with a link whose verification is not
                // supported.
                let links = check_path(certificates, &target, &context, length % 9, limits);
                assert!(links == 1 || !second_pass);
                second_pass |= links == 1;
                on_paths.extend_from_slice(&certificates[..certificates.len() - 1]);
            }
            Ok(None) => break,
            Err(error) => {
                assert_eq!(error.kind(), ErrorKind::LimitExceeded);
                assert_eq!(
                    paths.next_path().err().map(|e| e.kind()),
                    Some(ErrorKind::LimitExceeded)
                );
                break;
            }
        }
    }
    // The search through embedded certificates ends at the bound, rather
    // than refusing, only after a path of the context.
    assert!(!paths.embedded_search_incomplete() || context_path);
    let missing = paths.issuers_not_found();
    let not_ca = paths.issuers_not_ca();
    for (index, certificate) in not_ca.iter().enumerate() {
        assert!(!not_ca[index + 1..].contains(certificate));
        assert!(!on_paths.contains(certificate));
        assert!(!missing.contains(certificate));
    }
    for certificate in paths.issuers_refused() {
        assert!(missing.contains(&certificate));
    }
    let undetermined = paths.issuers_undetermined();
    for (index, certificate) in undetermined.iter().enumerate() {
        assert!(!undetermined[index + 1..].contains(certificate));
        // A certificate through which a path was given is not recorded.
        assert!(!on_paths.contains(certificate));
    }
    let not_supported = paths.issuers_not_supported();
    for (index, certificate) in not_supported.iter().enumerate() {
        assert!(!not_supported[index + 1..].contains(certificate));
        assert!(!on_paths.contains(certificate));
    }
    let mut left_out = 0;
    for (records, count) in [
        (
            paths.context_certificates_not_decoded(),
            context.certificates().len(),
        ),
        (paths.embedded_certificates_not_decoded(), embedded.len()),
    ] {
        for pair in records.windows(2) {
            assert!(pair[0].0 < pair[1].0);
        }
        for &(position, kind) in records {
            assert!(position < count);
            assert!(matches!(
                kind,
                ErrorKind::Malformed | ErrorKind::NotSupported | ErrorKind::LimitExceeded
            ));
        }
        left_out += records.len();
    }
    assert!(left_out <= usize::from(count % 16));
    for &position in paths.trust_anchors_not_decoded() {
        assert!(position < context.trust_anchors().len());
    }
});

/// The invariants of one path.
fn check_path(
    path: &[Certificate],
    target: &Certificate,
    context: &Context,
    length: u8,
    limits: Limits,
) -> usize {
    assert!(!path.is_empty());
    assert!(path.len() <= usize::from(length));
    assert_eq!(&path[0], target);
    let anchors = context.trust_anchors();
    let last = &path[path.len() - 1];
    assert!(anchors.iter().any(|der| der.as_slice() == last.as_der()));
    // Each link verifies, except at most one whose verification is not
    // supported.
    let mut not_supported = 0;
    for pair in path.windows(2) {
        assert_eq!(
            pair[0].issuer().compare(pair[1].subject()),
            NameComparison::Equal
        );
        let verified = pair[0].signature_algorithm().verify(
            pair[1].subject_public_key_info(),
            pair[0].tbs_certificate(),
            pair[0].signature_value(),
            &limits,
        );
        match verified {
            Ok(()) => {}
            Err(error) => {
                assert_eq!(error.kind(), ErrorKind::NotSupported);
                not_supported += 1;
            }
        }
    }
    assert!(not_supported <= 1);
    for (index, certificate) in path.iter().enumerate() {
        assert!(!path[index + 1..].contains(certificate));
        // Only the last certificate is a trust anchor: a path ends at the
        // first anchor, and the target alone when it is one.
        if index + 1 < path.len() {
            assert!(
                !anchors
                    .iter()
                    .any(|der| der.as_slice() == certificate.as_der())
            );
        }
    }
    not_supported
}
