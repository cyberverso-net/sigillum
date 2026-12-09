//! Certification paths built over certificates made in the tests, signed
//! with Ed25519 keys made from a seed. Path building checks the signature
//! of each link, and no validity or extension, so each certificate needs
//! only its names, its key, its key identifiers and its signature.

use proptest::prelude::*;

use super::*;
use crate::{InputKind, Limits, NameComparison, ObjectIdentifier, UnixTime};

type TestResult = Result<(), Box<dyn std::error::Error>>;

// ---------------------------------------------------------------------
// A small DER writer (ITU-T X.690 (02/2021), clauses 8.1 and 10.1).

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
    let Some(oid) = ObjectIdentifier::known(dotted) else {
        return Vec::new();
    };
    tlv(0x06, oid.as_contents())
}

fn utf8(text: &str) -> Vec<u8> {
    tlv(0x0c, text.as_bytes())
}

/// A `Name` of an organisation and a common name, each a UTF8String in a
/// relative distinguished name of its own.
fn name(common_name: &str) -> Vec<u8> {
    name_of(&[utf8("sigillum test PKI"), utf8(common_name)])
}

/// A `Name` of an organisation then common names, one attribute per
/// relative distinguished name, with the values as encoded.
fn name_of(values: &[Vec<u8>]) -> Vec<u8> {
    let rdns: Vec<Vec<u8>> = values
        .iter()
        .enumerate()
        .map(|(index, value)| {
            let attribute_type = if index == 0 { "2.5.4.10" } else { "2.5.4.3" };
            tlv(0x31, &seq(&[&oid(attribute_type), value]))
        })
        .collect();
    let parts: Vec<&[u8]> = rdns.iter().map(Vec::as_slice).collect();
    seq(&parts)
}

/// `id-Ed25519` (RFC 8410, section 3).
fn ed25519() -> Vec<u8> {
    seq(&[&oid("1.3.101.112")])
}

/// The Ed25519 key made from the seed `key`.
fn signing_key(key: u8) -> ed25519_dalek::SigningKey {
    ed25519_dalek::SigningKey::from_bytes(&[key; 32])
}

/// An Ed25519 `SubjectPublicKeyInfo` (RFC 8410, section 4) of `point`.
fn spki_of(point: &[u8]) -> Vec<u8> {
    let mut bits = vec![0x00];
    bits.extend_from_slice(point);
    seq(&[&ed25519(), &tlv(0x03, &bits)])
}

/// A P-256 `SubjectPublicKeyInfo` (RFC 5480, section 2) of the generator
/// point (SEC 2 version 2.0, section 2.4.2).
fn p256_spki() -> Vec<u8> {
    let mut bits = vec![0x00, 0x04];
    bits.extend_from_slice(&[
        0x6b, 0x17, 0xd1, 0xf2, 0xe1, 0x2c, 0x42, 0x47, 0xf8, 0xbc, 0xe6, 0xe5, 0x63, 0xa4, 0x40,
        0xf2, 0x77, 0x03, 0x7d, 0x81, 0x2d, 0xeb, 0x33, 0xa0, 0xf4, 0xa1, 0x39, 0x45, 0xd8, 0x98,
        0xc2, 0x96, 0x4f, 0xe3, 0x42, 0xe2, 0xfe, 0x1a, 0x7f, 0x9b, 0x8e, 0xe7, 0xeb, 0x4a, 0x7c,
        0x0f, 0x9e, 0x16, 0x2b, 0xce, 0x33, 0x57, 0x6b, 0x31, 0x5e, 0xce, 0xcb, 0xb6, 0x40, 0x68,
        0x37, 0xbf, 0x51, 0xf5,
    ]);
    let algorithm = seq(&[
        &[0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01],
        &[0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07],
    ]);
    seq(&[&algorithm, &tlv(0x03, &bits)])
}

fn extension(id: &str, critical: bool, value: &[u8]) -> Vec<u8> {
    let critical = if critical {
        vec![0x01, 0x01, 0xff]
    } else {
        Vec::new()
    };
    seq(&[&oid(id), &critical, &tlv(0x04, value)])
}

/// The public key of a certificate in the making.
#[derive(Clone, Copy)]
enum Key {
    /// The Ed25519 key of a seed.
    Seed(u8),
    /// The Ed25519 point of order 1, the identity, which verification
    /// does not support (ADR-0019).
    SmallOrder,
    /// An Ed25519 key of 31 octets, which does not decode.
    Short,
    /// The P-256 key whose point is the generator, of another type than
    /// the Ed25519 signatures of the tests.
    P256,
}

/// A certificate in the making: its names as DER, its key, the key that
/// signs it, its key identifiers and a serial number that keeps two
/// certificates of the same names and key apart.
#[derive(Clone)]
struct Issued {
    issuer: Vec<u8>,
    subject: Vec<u8>,
    key: Key,
    /// The seed of the key that signs, or `None` for a value that no key
    /// gives.
    signer: Option<u8>,
    serial: u8,
    subject_key_identifier: Option<u8>,
    authority_key_identifier: Option<u8>,
    /// Whether the signature algorithm is `sha1WithRSAEncryption`, which
    /// sigillum excludes, instead of Ed25519.
    excluded: bool,
}

impl Issued {
    /// A certificate for `subject` with the key of seed `key`, issued by
    /// `issuer` and signed with the key of seed `by`.
    fn new(issuer: &str, subject: &str, key: u8, by: u8) -> Self {
        Self::of_names(name(issuer), name(subject), key, by)
    }

    fn of_names(issuer: Vec<u8>, subject: Vec<u8>, key: u8, by: u8) -> Self {
        Self {
            issuer,
            subject,
            key: Key::Seed(key),
            signer: Some(by),
            serial: 1,
            subject_key_identifier: None,
            authority_key_identifier: None,
            excluded: false,
        }
    }

    /// The certificate signed with an excluded algorithm.
    fn excluded(mut self) -> Self {
        self.excluded = true;
        self
    }

    fn short_key(mut self) -> Self {
        self.key = Key::Short;
        self
    }

    fn algorithm(&self) -> Vec<u8> {
        if self.excluded {
            seq(&[&oid("1.2.840.113549.1.1.5"), &[0x05, 0x00]])
        } else {
            ed25519()
        }
    }

    /// The certificate with a subject key identifier of 20 octets `id`.
    fn ski(mut self, id: u8) -> Self {
        self.subject_key_identifier = Some(id);
        self
    }

    /// The certificate with an authority key identifier of 20 octets `id`.
    fn aki(mut self, id: u8) -> Self {
        self.authority_key_identifier = Some(id);
        self
    }

    fn serial(mut self, serial: u8) -> Self {
        self.serial = serial;
        self
    }

    /// The certificate with a signature value that no key gives.
    fn unsigned(mut self) -> Self {
        self.signer = None;
        self
    }

    fn small_order(mut self) -> Self {
        self.key = Key::SmallOrder;
        self
    }

    fn p256_key(mut self) -> Self {
        self.key = Key::P256;
        self
    }

    fn spki(&self) -> Vec<u8> {
        match self.key {
            Key::Seed(seed) => spki_of(signing_key(seed).verifying_key().as_bytes()),
            Key::SmallOrder => {
                let mut identity = [0; 32];
                identity[0] = 1;
                spki_of(&identity)
            }
            Key::Short => spki_of(&[7; 31]),
            Key::P256 => p256_spki(),
        }
    }

    fn tbs(&self) -> Vec<u8> {
        let mut extensions = vec![extension("2.5.29.19", true, &seq(&[&[0x01, 0x01, 0xff]]))];
        if let Some(id) = self.subject_key_identifier {
            extensions.push(extension("2.5.29.14", false, &tlv(0x04, &[id; 20])));
        }
        if let Some(id) = self.authority_key_identifier {
            extensions.push(extension(
                "2.5.29.35",
                false,
                &seq(&[&tlv(0x80, &[id; 20])]),
            ));
        }
        let extensions: Vec<&[u8]> = extensions.iter().map(Vec::as_slice).collect();
        let key = match self.key {
            Key::Seed(seed) => seed,
            Key::SmallOrder | Key::Short | Key::P256 => 0,
        };
        seq(&[
            &tlv(0xa0, &[0x02, 0x01, 0x02]),
            &tlv(0x02, &[0x01, self.serial, key]),
            &self.algorithm(),
            &self.issuer,
            &seq(&[&tlv(0x17, b"290115100000Z"), &tlv(0x17, b"320115100000Z")]),
            &self.subject,
            &self.spki(),
            &tlv(0xa3, &seq(&extensions)),
        ])
    }

    fn der(&self) -> Vec<u8> {
        let tbs = self.tbs();
        let value = match self.signer {
            Some(seed) => ed25519_dalek::Signer::sign(&signing_key(seed), &tbs).to_bytes(),
            None => [0x55; 64],
        };
        let mut bits = vec![0x00];
        bits.extend_from_slice(&value);
        seq(&[&tbs, &self.algorithm(), &tlv(0x03, &bits)])
    }

    fn decode(&self) -> Result<Certificate, Error> {
        Certificate::from_der(&self.der(), &Limits::new())
    }
}

fn validation_context() -> Result<Context, Error> {
    UnixTime::from_seconds(1_900_000_000).map(Context::for_validation)
}

fn with_limits(limits: Limits) -> Result<Context, Error> {
    Ok(validation_context()?.with_limits(limits))
}

/// Every path, in the order produced, each as the DER of its
/// certificates from the target to the trust anchor.
fn all_paths(paths: &mut CertificationPaths) -> Result<Vec<Vec<Vec<u8>>>, Error> {
    let mut found = Vec::new();
    while let Some(path) = paths.next_path()? {
        assert_eq!(path.target(), &path.certificates()[0]);
        assert_eq!(
            Some(path.trust_anchor()),
            path.certificates().last(),
            "the trust anchor ends the path"
        );
        found.push(
            path.certificates()
                .iter()
                .map(|certificate| certificate.as_der().to_vec())
                .collect(),
        );
        if found.len() > 64 {
            break;
        }
    }
    Ok(found)
}

fn ders(issued: &[&Issued]) -> Vec<Vec<u8>> {
    issued.iter().map(|certificate| certificate.der()).collect()
}

fn decoded(issued: &[&Issued]) -> Result<Vec<Certificate>, Error> {
    issued
        .iter()
        .map(|certificate| certificate.decode())
        .collect()
}

fn owned(certificates: Vec<&Certificate>) -> Vec<Certificate> {
    certificates.into_iter().cloned().collect()
}

/// A root, a CA under it and a target under the CA.
struct Hierarchy {
    root: Issued,
    ca: Issued,
    target: Issued,
}

fn hierarchy() -> Hierarchy {
    Hierarchy {
        root: Issued::new("root", "root", 1, 1).ski(1),
        ca: Issued::new("root", "ca", 2, 1).ski(2).aki(1),
        target: Issued::new("ca", "target", 3, 2).aki(2),
    }
}

// ---------------------------------------------------------------------
// Criterion 1: the sources of candidates.

#[test]
fn an_embedded_issuer_leads_to_an_anchor_of_the_context() -> TestResult {
    let h = hierarchy();
    let context = validation_context()?.with_trust_anchor(h.root.der());
    let mut paths = CertificationPaths::new(&h.target.decode()?, &[h.ca.der()], &context)?;
    assert_eq!(all_paths(&mut paths)?, [ders(&[&h.target, &h.ca, &h.root])]);
    assert!(paths.issuers_not_found().is_empty());
    assert!(paths.issuers_undetermined().is_empty());
    assert!(paths.trust_anchors_not_decoded().is_empty());
    assert!(!paths.path_length_reached());
    // Exhausted: no further path.
    assert!(paths.next_path()?.is_none());
    Ok(())
}

#[test]
fn a_certificate_of_the_context_is_a_candidate() -> TestResult {
    let h = hierarchy();
    let context = validation_context()?
        .with_trust_anchor(h.root.der())
        .with_certificate(h.ca.der());
    let mut paths = CertificationPaths::new(&h.target.decode()?, &[], &context)?;
    assert_eq!(all_paths(&mut paths)?, [ders(&[&h.target, &h.ca, &h.root])]);
    Ok(())
}

#[test]
fn anchors_come_only_from_the_trust_anchors_of_the_context() -> TestResult {
    let h = hierarchy();
    // The root as an embedded certificate, and as a certificate of the
    // context, is a candidate but never an anchor.
    let context = validation_context()?.with_certificate(h.root.der());
    let mut paths =
        CertificationPaths::new(&h.target.decode()?, &[h.ca.der(), h.root.der()], &context)?;
    assert!(all_paths(&mut paths)?.is_empty());
    // Its issuer is itself, which signs it: an issuer was found, and
    // never repeated on the path.
    assert!(paths.issuers_not_found().is_empty());
    Ok(())
}

#[test]
fn a_target_that_is_a_trust_anchor_is_a_path_by_itself() -> TestResult {
    let h = hierarchy();
    let context = validation_context()?.with_trust_anchor(h.root.der());
    let mut paths = CertificationPaths::new(&h.root.decode()?, &[], &context)?;
    assert_eq!(all_paths(&mut paths)?, [ders(&[&h.root])]);
    Ok(())
}

#[test]
fn a_target_of_the_subject_and_key_of_an_anchor_leads_to_it() -> TestResult {
    // The same subject and key under another encoding is not the anchor,
    // but the anchor's key verifies it: a path of two certificates.
    let h = hierarchy();
    let twin = h.root.clone().serial(9);
    let context = validation_context()?.with_trust_anchor(h.root.der());
    let mut paths = CertificationPaths::new(&twin.decode()?, &[], &context)?;
    assert_eq!(all_paths(&mut paths)?, [ders(&[&twin, &h.root])]);
    Ok(())
}

#[test]
fn a_certificate_given_twice_is_one_candidate() -> TestResult {
    let h = hierarchy();
    let context = validation_context()?
        .with_trust_anchor(h.root.der())
        .with_trust_anchor(h.root.der())
        .with_certificate(h.ca.der())
        .with_certificate(h.ca.der());
    let mut paths = CertificationPaths::new(
        &h.target.decode()?,
        &[h.ca.der(), h.root.der(), h.ca.der()],
        &context,
    )?;
    assert_eq!(all_paths(&mut paths)?, [ders(&[&h.target, &h.ca, &h.root])]);
    Ok(())
}

// ---------------------------------------------------------------------
// Criteria 2 and 6: the issuer by name; key identifiers only order.

#[test]
fn a_candidate_is_considered_only_when_its_name_is_equal() -> TestResult {
    let h = hierarchy();
    let other = Issued::new("root", "another ca", 2, 1).ski(2).aki(1);
    let context = validation_context()?.with_trust_anchor(h.root.der());
    let target = h.target.decode()?;
    let mut paths = CertificationPaths::new(&target, &[other.der()], &context)?;
    assert!(all_paths(&mut paths)?.is_empty());
    assert_eq!(owned(paths.issuers_not_found()), [target]);
    assert!(paths.issuers_undetermined().is_empty());
    Ok(())
}

#[test]
fn names_are_compared_by_name_compare_not_by_octets() -> TestResult {
    // RFC 5280, section 7.1: case and spaces of ASCII values do not
    // matter, nor does PrintableString against UTF8String.
    let h = hierarchy();
    let ca = Issued::of_names(
        name("root"),
        name_of(&[tlv(0x13, b"SIGILLUM  test PKI"), utf8(" CA ")]),
        2,
        1,
    );
    let target = h.target.decode()?;
    let issuer = ca.decode()?;
    assert_ne!(target.issuer().as_der(), issuer.subject().as_der());
    assert_eq!(
        target.issuer().compare(issuer.subject()),
        NameComparison::Equal
    );
    let context = validation_context()?.with_trust_anchor(h.root.der());
    let mut paths = CertificationPaths::new(&target, &[ca.der()], &context)?;
    assert_eq!(all_paths(&mut paths)?, [ders(&[&h.target, &ca, &h.root])]);
    Ok(())
}

#[test]
fn a_key_identifier_mismatch_does_not_exclude_a_candidate() -> TestResult {
    let h = hierarchy();
    // The target names key identifier 2; the only CA has 7.
    let ca = Issued::new("root", "ca", 2, 1).ski(7).aki(1);
    let context = validation_context()?.with_trust_anchor(h.root.der());
    let mut paths = CertificationPaths::new(&h.target.decode()?, &[ca.der()], &context)?;
    assert_eq!(all_paths(&mut paths)?, [ders(&[&h.target, &ca, &h.root])]);
    Ok(())
}

#[test]
fn a_key_identifier_match_never_replaces_the_name() -> TestResult {
    let h = hierarchy();
    // Key identifier 2 and the key that signs the target, under another
    // name.
    let impostor = Issued::new("root", "not the ca", 2, 1).ski(2).aki(1);
    let anchor = Issued::new("not the ca", "not the ca", 2, 2).ski(2);
    let context = validation_context()?
        .with_trust_anchor(h.root.der())
        .with_trust_anchor(anchor.der());
    let target = h.target.decode()?;
    let mut paths = CertificationPaths::new(&target, &[impostor.der()], &context)?;
    assert!(all_paths(&mut paths)?.is_empty());
    assert_eq!(owned(paths.issuers_not_found()), [target]);
    Ok(())
}

// ---------------------------------------------------------------------
// The signature of each link (ADR-0032, decision 5).

#[test]
fn a_candidate_whose_key_does_not_verify_is_not_an_issuer() -> TestResult {
    let h = hierarchy();
    // The right name and key identifier, another key.
    let other_key = Issued::new("root", "ca", 5, 1).ski(2).aki(1);
    let context = validation_context()?.with_trust_anchor(h.root.der());
    let target = h.target.decode()?;
    let mut paths = CertificationPaths::new(&target, &[other_key.der()], &context)?;
    assert!(all_paths(&mut paths)?.is_empty());
    // Criterion 5: the target is recorded, so that its issuer is
    // requested.
    assert_eq!(owned(paths.issuers_not_found()), [target]);
    Ok(())
}

/// Six self-issued certificates under the name of the CA, of other keys,
/// with the key identifier that the target names.
fn decoys() -> Vec<Issued> {
    (0..6)
        .map(|index| Issued::new("ca", "ca", 20 + index, 20 + index).ski(2))
        .collect()
}

#[test]
fn decoys_before_the_real_ca_do_not_hide_it() -> TestResult {
    let h = hierarchy();
    let mut embedded: Vec<Vec<u8>> = decoys().iter().map(Issued::der).collect();
    embedded.push(h.ca.der());
    let context = validation_context()?.with_trust_anchor(h.root.der());
    let mut paths = CertificationPaths::new(&h.target.decode()?, &embedded, &context)?;
    let first = paths.next_path()?.map(|path| {
        path.certificates()
            .iter()
            .map(|certificate| certificate.as_der().to_vec())
            .collect::<Vec<_>>()
    });
    assert_eq!(first, Some(ders(&[&h.target, &h.ca, &h.root])));
    assert!(paths.next_path()?.is_none());
    // The decoys cost one verification each: seven at the target, the
    // CA taken, the root verified and taken.
    let limits = Limits::new().with_path_candidates(10)?;
    let context = with_limits(limits)?.with_trust_anchor(h.root.der());
    let mut paths = CertificationPaths::new(&h.target.decode()?, &embedded, &context)?;
    assert_eq!(all_paths(&mut paths)?.len(), 1);
    Ok(())
}

#[test]
fn a_candidate_whose_key_is_not_supported_is_tried_only_without_a_verified_path() -> TestResult {
    let h = hierarchy();
    // A small-order key: verification is not supported, so the candidate
    // is kept for validation to report, but only when no candidate that
    // verifies led to a path.
    let weak = Issued::new("root", "ca", 2, 1)
        .small_order()
        .ski(2)
        .aki(1)
        .serial(7);
    let context = validation_context()?.with_trust_anchor(h.root.der());
    let mut paths =
        CertificationPaths::new(&h.target.decode()?, &[weak.der(), h.ca.der()], &context)?;
    assert_eq!(all_paths(&mut paths)?, [ders(&[&h.target, &h.ca, &h.root])]);
    // Alone, it gives the path.
    let mut paths = CertificationPaths::new(&h.target.decode()?, &[weak.der()], &context)?;
    assert_eq!(all_paths(&mut paths)?, [ders(&[&h.target, &weak, &h.root])]);
    // A CA that verifies but leads nowhere does not hide it.
    let stray = Issued::new("missing", "ca", 2, 9).serial(8);
    let mut paths =
        CertificationPaths::new(&h.target.decode()?, &[stray.der(), weak.der()], &context)?;
    assert_eq!(all_paths(&mut paths)?, [ders(&[&h.target, &weak, &h.root])]);
    Ok(())
}

#[test]
fn decoys_that_are_not_supported_end_the_sequence_after_the_real_path() -> TestResult {
    // Six self-issued decoys of a key whose verification is not
    // supported, which would each be kept for the other, and a decoy under
    // the root signed with an excluded algorithm, which would reach the
    // root: after the real path, the sequence ends.
    let h = hierarchy();
    let mut embedded: Vec<Vec<u8>> = (0..6)
        .map(|serial| {
            Issued::new("ca", "ca", 100, 1)
                .small_order()
                .ski(2)
                .serial(serial)
                .unsigned()
                .der()
        })
        .collect();
    embedded.push(
        Issued::new("root", "ca", 100, 1)
            .small_order()
            .excluded()
            .serial(9)
            .unsigned()
            .der(),
    );
    embedded.push(h.ca.der());
    let context = validation_context()?.with_trust_anchor(h.root.der());
    let mut paths = CertificationPaths::new(&h.target.decode()?, &embedded, &context)?;
    assert_eq!(
        paths.next_path()?.map(|path| path
            .certificates()
            .iter()
            .map(|c| c.as_der().to_vec())
            .collect::<Vec<_>>()),
        Some(ders(&[&h.target, &h.ca, &h.root]))
    );
    assert!(paths.next_path()?.is_none());
    Ok(())
}

#[test]
fn decoys_that_are_not_supported_beside_a_dead_end_ca_end_without_a_path() -> TestResult {
    // The real CA verifies the target, but its own issuer is missing, to
    // be requested through authority information access. Six self-issued
    // decoys under the name of the CA, of a key whose verification is not
    // supported, would each be kept for the other: the search ends with
    // no path and the CA recorded, within the default bounds.
    let h = hierarchy();
    let mut embedded: Vec<Vec<u8>> = (0..6)
        .map(|serial| {
            Issued::new("ca", "ca", 100, 1)
                .small_order()
                .serial(serial)
                .unsigned()
                .der()
        })
        .collect();
    embedded.push(h.ca.der());
    let unrelated = Issued::new("other", "other", 9, 9);
    let context = validation_context()?.with_trust_anchor(unrelated.der());
    let mut paths = CertificationPaths::new(&h.target.decode()?, &embedded, &context)?;
    assert!(all_paths(&mut paths)?.is_empty());
    assert!(paths.issuers_not_found().contains(&&h.ca.decode()?));
    Ok(())
}

#[test]
fn a_path_holds_at_most_one_link_whose_verification_is_not_supported() -> TestResult {
    // The CA and the intermediate above it both hold keys whose
    // verification is not supported: the one link is enough for
    // validation to report it, so a path of two such links is not built.
    let root = Issued::new("root", "root", 1, 1);
    let upper = Issued::new("root", "upper", 2, 1).small_order();
    let ca = Issued::new("upper", "ca", 3, 2).small_order();
    let target = Issued::new("ca", "target", 4, 3);
    let context = validation_context()?.with_trust_anchor(root.der());
    let mut paths = CertificationPaths::new(&target.decode()?, &[ca.der(), upper.der()], &context)?;
    assert!(all_paths(&mut paths)?.is_empty());
    // The CA is recorded, so that validation reports the verification
    // that is not supported rather than a missing issuer.
    assert_eq!(owned(paths.issuers_not_supported()), decoded(&[&ca])?);
    assert!(paths.issuers_not_found().is_empty());
    // One such link gives the path.
    let upper = Issued::new("root", "upper", 2, 1);
    let ca = Issued::new("upper", "ca", 3, 2).small_order();
    let mut paths = CertificationPaths::new(&target.decode()?, &[ca.der(), upper.der()], &context)?;
    assert_eq!(
        all_paths(&mut paths)?,
        [ders(&[&target, &ca, &upper, &root])]
    );
    assert!(paths.issuers_not_supported().is_empty());
    Ok(())
}

// ---------------------------------------------------------------------
// Criterion 4: the order of attempts.

/// A target under the name "issuer", and candidates under that name of
/// every rank, all of the key that signs the target, each non-anchor
/// issued by the root.
struct Ranked {
    target: Issued,
    root: Issued,
    anchor_mismatch: Issued,
    anchor_match: Issued,
    anchor_without: Issued,
    context_mismatch: Issued,
    context_without: Issued,
    context_match: Issued,
    embedded_match: Issued,
    embedded_without: Issued,
}

fn ranked() -> Ranked {
    let anchor = |serial: u8| Issued::new("issuer", "issuer", 50, 50).serial(serial);
    let other = |serial: u8| Issued::new("root", "issuer", 50, 1).serial(serial).aki(1);
    Ranked {
        target: Issued::new("issuer", "target", 10, 50).aki(5),
        root: Issued::new("root", "root", 1, 1).ski(1),
        anchor_mismatch: anchor(11).ski(6),
        anchor_match: anchor(12).ski(5),
        anchor_without: anchor(13),
        context_mismatch: other(14).ski(6),
        context_without: other(15),
        context_match: other(16).ski(5),
        embedded_match: other(17).ski(5),
        embedded_without: other(18),
    }
}

fn ranked_paths(r: &Ranked) -> Result<Vec<Vec<Vec<u8>>>, Error> {
    let context = validation_context()?
        .with_trust_anchor(r.root.der())
        .with_trust_anchor(r.anchor_mismatch.der())
        .with_trust_anchor(r.anchor_match.der())
        .with_trust_anchor(r.anchor_without.der())
        .with_certificate(r.context_mismatch.der())
        .with_certificate(r.context_without.der())
        .with_certificate(r.context_match.der());
    let embedded = [r.embedded_without.der(), r.embedded_match.der()];
    let mut paths = CertificationPaths::new(&r.target.decode()?, &embedded, &context)?;
    all_paths(&mut paths)
}

#[test]
fn anchors_then_key_identifiers_then_sources_then_input_order() -> TestResult {
    let r = ranked();
    let expected = vec![
        // Anchors: key identifier match, none, mismatch.
        ders(&[&r.target, &r.anchor_match]),
        ders(&[&r.target, &r.anchor_without]),
        ders(&[&r.target, &r.anchor_mismatch]),
        // Others: match, context before embedded; then none, context
        // before embedded; then mismatch.
        ders(&[&r.target, &r.context_match, &r.root]),
        ders(&[&r.target, &r.embedded_match, &r.root]),
        ders(&[&r.target, &r.context_without, &r.root]),
        ders(&[&r.target, &r.embedded_without, &r.root]),
        ders(&[&r.target, &r.context_mismatch, &r.root]),
    ];
    assert_eq!(ranked_paths(&r)?, expected);
    // The same inputs give the same order.
    assert_eq!(ranked_paths(&r)?, expected);
    Ok(())
}

#[test]
fn without_an_authority_key_identifier_the_input_order_decides() -> TestResult {
    let root = Issued::new("root", "root", 1, 1);
    let target = Issued::new("issuer", "target", 10, 50);
    let first = Issued::new("root", "issuer", 50, 1).serial(11).ski(5);
    let second = Issued::new("root", "issuer", 50, 1).serial(12);
    let third = Issued::new("root", "issuer", 50, 1).serial(13).ski(6);
    let context = validation_context()?.with_trust_anchor(root.der());
    let mut paths = CertificationPaths::new(
        &target.decode()?,
        &ders(&[&first, &second, &third]),
        &context,
    )?;
    assert_eq!(
        all_paths(&mut paths)?,
        [
            ders(&[&target, &first, &root]),
            ders(&[&target, &second, &root]),
            ders(&[&target, &third, &root]),
        ]
    );
    Ok(())
}

#[test]
fn the_search_is_depth_first() -> TestResult {
    // Two CAs under the name "ca", each under two intermediates: the
    // paths through the first CA come before those through the second.
    let target = Issued::new("ca", "target", 10, 11);
    let ca_1 = Issued::new("mid", "ca", 11, 13).serial(1);
    let ca_2 = Issued::new("mid", "ca", 11, 13).serial(2);
    let mid_1 = Issued::new("root", "mid", 13, 1).serial(1);
    let mid_2 = Issued::new("root", "mid", 13, 1).serial(2);
    let root = Issued::new("root", "root", 1, 1);
    let context = validation_context()?.with_trust_anchor(root.der());
    let mut paths = CertificationPaths::new(
        &target.decode()?,
        &ders(&[&ca_1, &ca_2, &mid_1, &mid_2]),
        &context,
    )?;
    assert_eq!(
        all_paths(&mut paths)?,
        [
            ders(&[&target, &ca_1, &mid_1, &root]),
            ders(&[&target, &ca_1, &mid_2, &root]),
            ders(&[&target, &ca_2, &mid_1, &root]),
            ders(&[&target, &ca_2, &mid_2, &root]),
        ]
    );
    Ok(())
}

// ---------------------------------------------------------------------
// Cross-certification and loops (criterion 3).

/// Root A and root B, with B cross-certified by A, a CA under B and a
/// target under the CA.
struct Cross {
    root_a: Issued,
    root_b: Issued,
    cross: Issued,
    ca: Issued,
    target: Issued,
}

fn cross() -> Cross {
    Cross {
        root_a: Issued::new("root a", "root a", 1, 1).ski(1),
        root_b: Issued::new("root b", "root b", 2, 2).ski(2),
        cross: Issued::new("root a", "root b", 2, 1).ski(2).aki(1),
        ca: Issued::new("root b", "ca", 3, 2).ski(3).aki(2),
        target: Issued::new("ca", "target", 4, 3).aki(3),
    }
}

#[test]
fn a_cross_certificate_leads_to_the_other_root() -> TestResult {
    let c = cross();
    // Only root A is trusted: the path goes through the cross
    // certificate. Root B, self-signed and not an anchor, is tried first;
    // its issuers are itself, never repeated, and the cross certificate,
    // which leads to root A.
    let context = validation_context()?
        .with_trust_anchor(c.root_a.der())
        .with_certificate(c.root_b.der())
        .with_certificate(c.cross.der());
    let mut paths = CertificationPaths::new(&c.target.decode()?, &[c.ca.der()], &context)?;
    assert_eq!(
        all_paths(&mut paths)?,
        [
            ders(&[&c.target, &c.ca, &c.root_b, &c.cross, &c.root_a]),
            ders(&[&c.target, &c.ca, &c.cross, &c.root_a]),
        ]
    );
    // Both roots trusted: the shorter path, through anchor B, first.
    let context = validation_context()?
        .with_trust_anchor(c.root_a.der())
        .with_trust_anchor(c.root_b.der())
        .with_certificate(c.cross.der());
    let mut paths = CertificationPaths::new(&c.target.decode()?, &[c.ca.der()], &context)?;
    assert_eq!(
        all_paths(&mut paths)?,
        [
            ders(&[&c.target, &c.ca, &c.root_b]),
            ders(&[&c.target, &c.ca, &c.cross, &c.root_a]),
        ]
    );
    Ok(())
}

#[test]
fn a_cross_signed_target_reaches_the_anchor_of_its_own_key() -> TestResult {
    // A certified by B, B certified by A, and A self-signed and trusted:
    // the anchor has the subject and key of the target, and is a
    // different certificate (RFC 5280, section 6.1).
    let a_by_b = Issued::new("b", "a", 1, 2);
    let b_by_a = Issued::new("a", "b", 2, 1);
    let a = Issued::new("a", "a", 1, 1);
    let context = validation_context()?.with_trust_anchor(a.der());
    let mut paths =
        CertificationPaths::new(&a_by_b.decode()?, &ders(&[&b_by_a, &a_by_b]), &context)?;
    assert_eq!(all_paths(&mut paths)?, [ders(&[&a_by_b, &b_by_a, &a])]);
    Ok(())
}

#[test]
fn mutual_cross_certificates_end_without_a_path() -> TestResult {
    // A certified by B, B certified by A, and an unrelated anchor.
    let a = Issued::new("b", "a", 1, 2);
    let b = Issued::new("a", "b", 2, 1);
    let target = Issued::new("a", "target", 3, 1);
    let anchor = Issued::new("z", "z", 4, 4);
    let context = validation_context()?.with_trust_anchor(anchor.der());
    let mut paths = CertificationPaths::new(&target.decode()?, &ders(&[&a, &b]), &context)?;
    assert!(all_paths(&mut paths)?.is_empty());
    assert!(paths.issuers_not_found().is_empty());
    assert!(!paths.path_length_reached());
    Ok(())
}

#[test]
fn a_certificate_is_never_repeated_on_a_path() -> TestResult {
    // A self-issued certificate is its own issuer, and is not taken
    // twice. A second certificate of its subject and key, under the
    // root, may follow it.
    let root = Issued::new("root", "root", 1, 1);
    let self_issued = Issued::new("ca", "ca", 2, 2).serial(1);
    let under_root = Issued::new("root", "ca", 2, 1).serial(2);
    let target = Issued::new("ca", "target", 3, 2);
    let context = validation_context()?.with_trust_anchor(root.der());
    let mut paths = CertificationPaths::new(
        &target.decode()?,
        &ders(&[&self_issued, &under_root]),
        &context,
    )?;
    assert_eq!(
        all_paths(&mut paths)?,
        [
            ders(&[&target, &self_issued, &under_root, &root]),
            ders(&[&target, &under_root, &root]),
        ]
    );
    Ok(())
}

#[test]
fn a_self_issued_key_rollover_is_followed() -> TestResult {
    // RFC 5280, section 6.1: a self-issued certificate of the new key,
    // signed with the old key, links the same name twice.
    let root = Issued::new("root", "root", 1, 1);
    let old = Issued::new("root", "ca", 2, 1);
    let new_with_old = Issued::new("ca", "ca", 3, 2).ski(3).aki(2);
    let target = Issued::new("ca", "target", 4, 3).aki(3);
    let context = validation_context()?.with_trust_anchor(root.der());
    let mut paths =
        CertificationPaths::new(&target.decode()?, &ders(&[&old, &new_with_old]), &context)?;
    assert_eq!(
        all_paths(&mut paths)?,
        [ders(&[&target, &new_with_old, &old, &root])]
    );
    Ok(())
}

// ---------------------------------------------------------------------
// Criterion 3: the bounds.

/// A target, `length` CAs each under the next, and the root, or no root
/// when `rooted` is false: the last CA then names an issuer that nothing
/// holds.
fn ladder(length: u8, rooted: bool) -> (Issued, Vec<Issued>, Issued) {
    let root = Issued::new("root", "root", 1, 1);
    let mut cas = Vec::new();
    for step in 0..length {
        let (issuer, by) = if step + 1 == length {
            let issuer = if rooted { "root" } else { "missing" };
            (issuer.to_owned(), 1)
        } else {
            (format!("ca {}", step + 1), 11 + step)
        };
        cas.push(Issued::new(&issuer, &format!("ca {step}"), 10 + step, by));
    }
    let target = Issued::new("ca 0", "target", 2, 10);
    (target, cas, root)
}

#[test]
fn the_path_length_counts_the_target_and_the_anchor() -> TestResult {
    let (target, cas, root) = ladder(3, true);
    let embedded: Vec<Vec<u8>> = cas.iter().map(Issued::der).collect();
    // Five certificates: the target, three CAs and the root.
    let limits = Limits::new().with_path_length(5)?;
    let context = with_limits(limits)?.with_trust_anchor(root.der());
    let mut paths = CertificationPaths::new(&target.decode()?, &embedded, &context)?;
    assert_eq!(all_paths(&mut paths)?.len(), 1);
    assert!(!paths.path_length_reached());
    let limits = Limits::new().with_path_length(4)?;
    let context = with_limits(limits)?.with_trust_anchor(root.der());
    let mut paths = CertificationPaths::new(&target.decode()?, &embedded, &context)?;
    assert!(all_paths(&mut paths)?.is_empty());
    assert!(paths.path_length_reached());
    assert!(paths.issuers_not_found().is_empty());
    Ok(())
}

#[test]
fn a_certificate_left_out_by_the_path_length_is_not_searched() -> TestResult {
    // The last CA names an issuer that nothing holds, but a path of four
    // certificates leaves no room after it for an anchor, so it is not
    // taken, and not recorded.
    let (target, cas, root) = ladder(3, false);
    let embedded: Vec<Vec<u8>> = cas.iter().map(Issued::der).collect();
    let limits = Limits::new().with_path_length(4)?;
    let context = with_limits(limits)?.with_trust_anchor(root.der());
    let mut paths = CertificationPaths::new(&target.decode()?, &embedded, &context)?;
    assert!(all_paths(&mut paths)?.is_empty());
    assert!(paths.path_length_reached());
    assert!(paths.issuers_not_found().is_empty());
    // With room, it is searched and recorded.
    let limits = Limits::new().with_path_length(5)?;
    let context = with_limits(limits)?.with_trust_anchor(root.der());
    let mut paths = CertificationPaths::new(&target.decode()?, &embedded, &context)?;
    assert!(all_paths(&mut paths)?.is_empty());
    assert_eq!(owned(paths.issuers_not_found()), decoded(&[&cas[2]])?);
    Ok(())
}

#[test]
fn the_default_path_length_holds_eight_certificates() -> TestResult {
    let (target, cas, root) = ladder(6, true);
    let embedded: Vec<Vec<u8>> = cas.iter().map(Issued::der).collect();
    let context = validation_context()?.with_trust_anchor(root.der());
    let mut paths = CertificationPaths::new(&target.decode()?, &embedded, &context)?;
    assert_eq!(all_paths(&mut paths)?.len(), 1);
    let (target, cas, root) = ladder(7, true);
    let embedded: Vec<Vec<u8>> = cas.iter().map(Issued::der).collect();
    let context = validation_context()?.with_trust_anchor(root.der());
    let mut paths = CertificationPaths::new(&target.decode()?, &embedded, &context)?;
    assert!(all_paths(&mut paths)?.is_empty());
    assert!(paths.path_length_reached());
    Ok(())
}

#[test]
fn a_path_length_of_one_allows_only_a_target_that_is_an_anchor() -> TestResult {
    let h = hierarchy();
    let limits = Limits::new().with_path_length(1)?;
    let context = with_limits(limits)?.with_trust_anchor(h.root.der());
    let mut paths = CertificationPaths::new(&h.root.decode()?, &[], &context)?;
    assert_eq!(all_paths(&mut paths)?, [ders(&[&h.root])]);
    let mut paths = CertificationPaths::new(&h.ca.decode()?, &[], &context)?;
    assert!(all_paths(&mut paths)?.is_empty());
    assert!(paths.path_length_reached());
    let limits = Limits::new().with_path_length(0)?;
    let context = with_limits(limits)?.with_trust_anchor(h.root.der());
    let mut paths = CertificationPaths::new(&h.root.decode()?, &[], &context)?;
    assert!(all_paths(&mut paths)?.is_empty());
    assert!(paths.path_length_reached());
    Ok(())
}

#[test]
fn every_verification_and_every_candidate_taken_counts() -> TestResult {
    let h = hierarchy();
    // The CA verified and taken, the root verified and taken.
    let limits = Limits::new().with_path_candidates(4)?;
    let context = with_limits(limits)?.with_trust_anchor(h.root.der());
    let mut paths = CertificationPaths::new(&h.target.decode()?, &[h.ca.der()], &context)?;
    assert_eq!(all_paths(&mut paths)?.len(), 1);
    let limits = Limits::new().with_path_candidates(3)?;
    let context = with_limits(limits)?.with_trust_anchor(h.root.der());
    let mut paths = CertificationPaths::new(&h.target.decode()?, &[h.ca.der()], &context)?;
    let error = paths.next_path().err();
    assert_eq!(
        error.as_ref().map(Error::kind),
        Some(ErrorKind::LimitExceeded)
    );
    assert_eq!(error.as_ref().and_then(Error::location), None);
    // The refusal stays.
    let again = paths.next_path().err();
    assert_eq!(again.map(|e| e.kind()), Some(ErrorKind::LimitExceeded));
    Ok(())
}

/// A target and `count` CAs of one name and one key, each issued under
/// that name by that key, with no anchor: every order of the CAs is a
/// partial path.
fn mesh(count: u8) -> (Issued, Vec<Vec<u8>>) {
    let target = Issued::new("mesh", "target", 1, 9);
    let cas = (0..count)
        .map(|index| Issued::new("mesh", "mesh", 9, 9).serial(index).der())
        .collect();
    (target, cas)
}

#[test]
fn a_mesh_reaches_the_candidate_bound() -> TestResult {
    let (target, cas) = mesh(6);
    let context = validation_context()?.with_trust_anchor(Issued::new("z", "z", 2, 2).der());
    let mut paths = CertificationPaths::new(&target.decode()?, &cas, &context)?;
    let error = paths.next_path().err();
    assert_eq!(error.map(|e| e.kind()), Some(ErrorKind::LimitExceeded));
    Ok(())
}

#[test]
fn a_small_mesh_ends_within_the_bound() -> TestResult {
    let (target, cas) = mesh(3);
    let context = validation_context()?.with_trust_anchor(Issued::new("z", "z", 2, 2).der());
    let mut paths = CertificationPaths::new(&target.decode()?, &cas, &context)?;
    assert!(all_paths(&mut paths)?.is_empty());
    assert!(paths.issuers_not_found().is_empty());
    Ok(())
}

#[test]
fn a_mesh_of_mutual_cross_certificates_ends_within_the_bounds() -> TestResult {
    // Four keys under one name, each certified by each other: twelve
    // certificates, with no anchor among them, at the largest bound.
    let mut cas = Vec::new();
    for key in 1..=4 {
        for by in (1..=4).filter(|by| *by != key) {
            cas.push(Issued::new("mesh", "mesh", key, by).der());
        }
    }
    let target = Issued::new("mesh", "target", 9, 1);
    let limits = Limits::new().with_path_candidates(Limits::MAXIMUM_PATH_CANDIDATES)?;
    let context = with_limits(limits)?.with_trust_anchor(Issued::new("z", "z", 5, 5).der());
    let mut paths = CertificationPaths::new(&target.decode()?, &cas, &context)?;
    let mut calls = 0;
    let outcome = loop {
        calls += 1;
        assert!(calls < 10, "a search without an anchor gives no path");
        match paths.next_path() {
            Ok(Some(_)) => {}
            Ok(None) => break None,
            Err(error) => break Some(error.kind()),
        }
    };
    assert!(matches!(outcome, None | Some(ErrorKind::LimitExceeded)));
    Ok(())
}

#[test]
fn the_number_of_certificates_is_bounded_before_decoding() -> TestResult {
    // Bytes that do not decode count too: the bound is checked first.
    let h = hierarchy();
    let limits = Limits::new().with_path_certificates(3)?;
    let context = with_limits(limits)?
        .with_trust_anchor(h.root.der())
        .with_certificate(vec![0x30])
        .with_certificate(h.ca.der());
    let target = h.target.decode()?;
    let mut paths = CertificationPaths::new(&target, &[vec![0x04]], &context)?;
    assert_eq!(all_paths(&mut paths)?.len(), 1);
    let error = CertificationPaths::new(&target, &[vec![0x04], vec![0x05]], &context).err();
    assert_eq!(error.map(|e| e.kind()), Some(ErrorKind::LimitExceeded));
    let limits = Limits::new().with_path_certificates(0)?;
    let context = with_limits(limits)?.with_trust_anchor(h.root.der());
    assert!(CertificationPaths::new(&target, &[], &context).is_ok());
    let error = CertificationPaths::new(&target, &[h.ca.der()], &context).err();
    assert_eq!(error.map(|e| e.kind()), Some(ErrorKind::LimitExceeded));
    Ok(())
}

#[test]
fn many_candidates_of_one_name_end_within_the_default_bounds() -> TestResult {
    // As many embedded certificates as the default allows, each under
    // the name the target names, under issuer names of their own, with a
    // value that no key gives.
    let h = hierarchy();
    let count = u8::try_from(Limits::DEFAULT_PATH_CERTIFICATES / 2)?;
    let mut embedded = Vec::new();
    for high in 0..2 {
        for low in 0..count {
            let issuer = format!("issuer {high} {low}");
            embedded.push(
                Issued::new(&issuer, "ca", 100 + low, 1)
                    .serial(high)
                    .unsigned()
                    .der(),
            );
        }
    }
    let context = validation_context()?.with_trust_anchor(h.root.der());
    let target = h.target.decode()?;
    let mut paths = CertificationPaths::new(&target, &embedded, &context)?;
    assert!(all_paths(&mut paths)?.is_empty());
    assert_eq!(owned(paths.issuers_not_found()), [target]);
    Ok(())
}

#[test]
fn as_many_decoys_as_allowed_do_not_hide_the_real_ca() -> TestResult {
    // The default number of certificates, all under the name of the CA:
    // self-issued decoys of a key whose verification is not supported,
    // which are kept, and the real CA last. The real CA verifies, so it
    // is tried first, and its path comes within the default bound.
    let h = hierarchy();
    let count = Limits::DEFAULT_PATH_CERTIFICATES - 1;
    let mut embedded = Vec::new();
    for index in 0..count {
        let serial = u8::try_from(index % 200)?;
        let issuer = format!("decoy {index}");
        embedded.push(
            Issued::new(&issuer, "ca", 100, 1)
                .small_order()
                .ski(2)
                .serial(serial)
                .unsigned()
                .der(),
        );
    }
    embedded.push(h.ca.der());
    let context = validation_context()?.with_trust_anchor(h.root.der());
    let mut paths = CertificationPaths::new(&h.target.decode()?, &embedded, &context)?;
    let first = paths.next_path()?.map(|path| {
        path.certificates()
            .iter()
            .map(|certificate| certificate.as_der().to_vec())
            .collect::<Vec<_>>()
    });
    assert_eq!(first, Some(ders(&[&h.target, &h.ca, &h.root])));
    Ok(())
}

// ---------------------------------------------------------------------
// Malformed candidates and anchors.

#[test]
fn a_trust_anchor_that_does_not_decode_is_skipped_and_recorded() -> TestResult {
    let h = hierarchy();
    let mut truncated = h.root.der();
    truncated.pop();
    let context = validation_context()?
        .with_trust_anchor(Vec::new())
        .with_trust_anchor(h.root.der())
        .with_trust_anchor(truncated);
    let mut paths = CertificationPaths::new(&h.target.decode()?, &[h.ca.der()], &context)?;
    assert_eq!(all_paths(&mut paths)?, [ders(&[&h.target, &h.ca, &h.root])]);
    assert_eq!(paths.trust_anchors_not_decoded(), [0, 2]);
    // Above the size limit of a certificate: no anchor remains.
    let limits = Limits::new().with_input_size(InputKind::Certificate, 64)?;
    let context = with_limits(limits)?.with_trust_anchor(h.root.der());
    let mut paths = CertificationPaths::new(&h.target.decode()?, &[], &context)?;
    assert!(all_paths(&mut paths)?.is_empty());
    assert_eq!(paths.trust_anchors_not_decoded(), [0]);
    Ok(())
}

#[test]
fn a_candidate_that_does_not_decode_is_not_a_candidate() -> TestResult {
    let h = hierarchy();
    let mut truncated = h.ca.der();
    truncated.pop();
    let context = validation_context()?
        .with_trust_anchor(h.root.der())
        .with_certificate(truncated.clone())
        .with_certificate(vec![0x30, 0x80]);
    let mut paths = CertificationPaths::new(
        &h.target.decode()?,
        &[Vec::new(), truncated, h.ca.der()],
        &context,
    )?;
    assert_eq!(all_paths(&mut paths)?, [ders(&[&h.target, &h.ca, &h.root])]);
    Ok(())
}

#[test]
fn candidates_are_decoded_under_the_limits_of_the_context() -> TestResult {
    let h = hierarchy();
    let root = h.root.der();
    let ca = h.ca.der();
    // A limit that admits the root but not the CA, which is longer.
    let size = u64::try_from(root.len())?;
    assert!(ca.len() > root.len());
    let limits = Limits::new().with_input_size(InputKind::Certificate, size)?;
    let context = with_limits(limits)?.with_trust_anchor(root);
    let target = h.target.decode()?;
    let mut paths = CertificationPaths::new(&target, &[ca], &context)?;
    assert!(all_paths(&mut paths)?.is_empty());
    assert_eq!(owned(paths.issuers_not_found()), [target]);
    Ok(())
}

// ---------------------------------------------------------------------
// Criterion 5: the certificates that lacked an issuer.

#[test]
fn each_certificate_without_an_issuer_is_recorded_once() -> TestResult {
    // Two CAs under "ca", each issued by "mid"; "mid" is issued by
    // "missing", which nothing holds.
    let target = Issued::new("ca", "target", 1, 2);
    let ca_1 = Issued::new("mid", "ca", 2, 4).serial(1);
    let ca_2 = Issued::new("mid", "ca", 2, 4).serial(2);
    let mid = Issued::new("missing", "mid", 4, 7);
    let lone = Issued::new("absent", "ca", 2, 7).serial(3);
    let context = validation_context()?.with_trust_anchor(Issued::new("root", "root", 9, 9).der());
    let mut paths = CertificationPaths::new(
        &target.decode()?,
        &ders(&[&ca_1, &lone, &ca_2, &mid]),
        &context,
    )?;
    assert!(all_paths(&mut paths)?.is_empty());
    // In the order first met, the intermediate once though met twice.
    assert_eq!(owned(paths.issuers_not_found()), decoded(&[&mid, &lone])?);
    Ok(())
}

#[test]
fn a_certificate_whose_candidates_all_fail_their_signature_is_recorded() -> TestResult {
    // The CA after a key rollover: only the old certificate of the CA is
    // held, and only decoys of the name.
    let h = hierarchy();
    let old = Issued::new("root", "ca", 8, 1).ski(8).aki(1);
    let mut embedded: Vec<Vec<u8>> = decoys().iter().map(Issued::der).collect();
    embedded.push(old.der());
    let context = validation_context()?.with_trust_anchor(h.root.der());
    let target = h.target.decode()?;
    let mut paths = CertificationPaths::new(&target, &embedded, &context)?;
    assert!(all_paths(&mut paths)?.is_empty());
    assert_eq!(owned(paths.issuers_not_found()), [target]);
    assert!(paths.issuers_undetermined().is_empty());
    Ok(())
}

#[test]
fn a_candidate_refused_for_its_encoding_is_recorded_apart() -> TestResult {
    // The only CA of the name has a key that does not decode: it is not
    // an issuer, and the target is recorded as refused, apart from a
    // missing issuer.
    let h = hierarchy();
    let broken = Issued::new("root", "ca", 2, 1).short_key();
    let context = validation_context()?.with_trust_anchor(h.root.der());
    let target = h.target.decode()?;
    let mut paths = CertificationPaths::new(&target, &[broken.der()], &context)?;
    assert!(all_paths(&mut paths)?.is_empty());
    assert_eq!(paths.issuers_not_found(), [&target]);
    assert_eq!(paths.issuers_refused(), [&target]);
    // A signature that does not verify is no refusal.
    let other_key = Issued::new("root", "ca", 5, 1);
    let mut paths = CertificationPaths::new(&target, &[other_key.der()], &context)?;
    assert!(all_paths(&mut paths)?.is_empty());
    assert!(paths.issuers_refused().is_empty());
    Ok(())
}

#[test]
fn a_candidate_of_another_key_type_is_not_an_issuer_and_not_refused() -> TestResult {
    // A CA of the same name with a P-256 key, beside Ed25519 signatures:
    // such a key cannot verify the signature, so it is no issuer, and no
    // refusal is recorded.
    let h = hierarchy();
    let elliptic = Issued::new("root", "ca", 2, 1).p256_key().serial(5);
    let context = validation_context()?.with_trust_anchor(h.root.der());
    let target = h.target.decode()?;
    let mut paths = CertificationPaths::new(&target, &[elliptic.der()], &context)?;
    assert!(all_paths(&mut paths)?.is_empty());
    assert_eq!(paths.issuers_not_found(), [&target]);
    assert!(paths.issuers_refused().is_empty());
    // Beside the real CA, the path is found and nothing is recorded.
    let mut paths = CertificationPaths::new(&target, &[elliptic.der(), h.ca.der()], &context)?;
    assert_eq!(all_paths(&mut paths)?, [ders(&[&h.target, &h.ca, &h.root])]);
    assert!(paths.issuers_not_found().is_empty());
    assert!(paths.issuers_refused().is_empty());
    Ok(())
}

#[test]
fn an_oversized_certificate_is_left_out_before_anything_else() -> TestResult {
    let h = hierarchy();
    let ca = h.ca.der();
    let size = u64::try_from(ca.len() - 1)?;
    let limits = Limits::new().with_input_size(InputKind::Certificate, size)?;
    // The root fits; the CA, given twice, does not.
    let context = with_limits(limits)?
        .with_trust_anchor(ca.clone())
        .with_trust_anchor(h.root.der())
        .with_certificate(ca.clone());
    let target = h.target.decode()?;
    let mut paths = CertificationPaths::new(&target, &[ca], &context)?;
    assert!(all_paths(&mut paths)?.is_empty());
    assert_eq!(paths.trust_anchors_not_decoded(), [0]);
    assert_eq!(paths.issuers_not_found(), [&target]);
    Ok(())
}

// ---------------------------------------------------------------------
// Criterion 7: undetermined comparisons.

#[test]
fn an_undetermined_comparison_that_excluded_the_issuer_is_recorded() -> TestResult {
    // U+00C4 against U+00E4: equal under RFC 4518, undetermined under
    // ADR-0032 (DIV-19, case (a)). The CA signs the target.
    let root = Issued::new("root", "root", 1, 1);
    let ca = Issued::of_names(name("root"), name("\u{e4} CA"), 2, 1);
    let target = Issued::of_names(name("\u{c4} CA"), name("target"), 3, 2);
    let context = validation_context()?.with_trust_anchor(root.der());
    let certificate = target.decode()?;
    let mut paths = CertificationPaths::new(&certificate, &[ca.der()], &context)?;
    assert!(all_paths(&mut paths)?.is_empty());
    assert_eq!(paths.issuers_not_found(), [&certificate]);
    assert_eq!(owned(paths.issuers_undetermined()), [certificate]);
    Ok(())
}

#[test]
fn a_path_found_beside_names_outside_ascii_records_nothing() -> TestResult {
    // An anchor and a CA whose names hold U+20B9 are undetermined against
    // every name of the same structure, and do not matter here.
    let h = hierarchy();
    let odd = Issued::of_names(name("\u{20b9}"), name("\u{20b9}"), 8, 8);
    let odd_ca = Issued::of_names(name("\u{20b9}"), name("\u{e4}"), 2, 8);
    let context = validation_context()?
        .with_trust_anchor(odd.der())
        .with_trust_anchor(h.root.der());
    let mut paths =
        CertificationPaths::new(&h.target.decode()?, &[odd_ca.der(), h.ca.der()], &context)?;
    assert_eq!(all_paths(&mut paths)?, [ders(&[&h.target, &h.ca, &h.root])]);
    assert!(paths.issuers_undetermined().is_empty());
    Ok(())
}

#[test]
fn an_ordinary_missing_issuer_beside_names_outside_ascii_is_not_undetermined() -> TestResult {
    // The target names an issuer that nothing holds; an anchor whose name
    // holds U+20B9 is undetermined against it but does not sign it.
    let h = hierarchy();
    let odd = Issued::of_names(name("\u{20b9}"), name("\u{20b9}"), 8, 8);
    let context = validation_context()?
        .with_trust_anchor(odd.der())
        .with_trust_anchor(h.root.der());
    let target = h.target.decode()?;
    let mut paths = CertificationPaths::new(&target, &[], &context)?;
    assert!(all_paths(&mut paths)?.is_empty());
    assert_eq!(owned(paths.issuers_not_found()), [target]);
    assert!(paths.issuers_undetermined().is_empty());
    Ok(())
}

#[test]
fn an_undetermined_alternative_is_recorded_when_the_equal_issuer_leads_nowhere() -> TestResult {
    // The target names "\u{c4} CA". A CA of that very encoding verifies it
    // but names an issuer that nothing holds; a CA of "\u{e4} CA", of the
    // same key and under the root, is undetermined (DIV-19, case (a)).
    let root = Issued::new("root", "root", 1, 1);
    let dead_end = Issued::of_names(name("missing"), name("\u{c4} CA"), 2, 9);
    let alternative = Issued::of_names(name("root"), name("\u{e4} CA"), 2, 1);
    let target = Issued::of_names(name("\u{c4} CA"), name("target"), 3, 2);
    let context = validation_context()?.with_trust_anchor(root.der());
    let certificate = target.decode()?;
    let mut paths =
        CertificationPaths::new(&certificate, &[dead_end.der(), alternative.der()], &context)?;
    assert!(all_paths(&mut paths)?.is_empty());
    assert_eq!(owned(paths.issuers_not_found()), decoded(&[&dead_end])?);
    assert_eq!(paths.issuers_undetermined(), [&certificate]);
    Ok(())
}

#[test]
fn a_certificate_left_without_a_path_then_reached_with_one_is_not_undetermined() -> TestResult {
    // X is first reached deep, through B and C, where the path length
    // leaves no room for its issuer Y; it is then reached from the target
    // directly, with a path. U, of the key of Y, is undetermined against
    // the issuer name of X, so X would be recorded when first left.
    let root = Issued::new("root", "root", 1, 1);
    let y = Issued::of_names(name("root"), name("\u{c4} y"), 6, 1);
    let u = Issued::of_names(name("root"), name("\u{e4} y"), 6, 1);
    let x = Issued::of_names(name("\u{c4} y"), name("n"), 4, 6);
    let b = Issued::new("m", "n", 4, 5);
    let c = Issued::new("n", "m", 5, 4);
    let target = Issued::new("n", "target", 3, 4);
    let context = with_limits(Limits::new().with_path_length(5)?)?.with_trust_anchor(root.der());
    let embedded = ders(&[&b, &c, &x, &y, &u]);
    let mut paths = CertificationPaths::new(&target.decode()?, &embedded, &context)?;
    assert_eq!(all_paths(&mut paths)?, [ders(&[&target, &x, &y, &root])]);
    assert!(paths.path_length_reached());
    assert!(paths.issuers_undetermined().is_empty());
    Ok(())
}

/// An attribute value of a common name: ASCII in either string type,
/// with case and spaces varied, letters outside ASCII, a character
/// assigned after Unicode 3.2, and other string types.
fn value() -> impl Strategy<Value = Vec<u8>> {
    prop_oneof![
        Just(utf8("ca")),
        Just(utf8("CA")),
        Just(utf8(" c  a ")),
        Just(tlv(0x13, b"Ca")),
        Just(utf8("\u{e4}")),
        Just(utf8("\u{c4}")),
        Just(utf8("\u{20b9}")),
        Just(tlv(0x1e, &[0x00, 0x63, 0x00, 0x61])),
        Just(tlv(0x14, b"ca")),
        Just(tlv(0x16, b"ca")),
    ]
}

fn names() -> impl Strategy<Value = Vec<u8>> {
    prop::collection::vec(value(), 1..=2).prop_map(|values| {
        let mut all = vec![utf8("sigillum test PKI")];
        all.extend(values);
        name_of(&all)
    })
}

proptest! {
    /// ADR-0032, decision 1: an undetermined comparison is never a
    /// match, so the candidate is never an issuer, even when it signs;
    /// it is recorded against the certificate (decision 7).
    #[test]
    fn an_undetermined_comparison_never_makes_an_issuer(
        issuer in names(),
        subject in names(),
        as_anchor in any::<bool>(),
    ) {
        // The root has four relative distinguished names, the generated
        // names two or three, so that it is different from all of them.
        let root_name = name_of(&[utf8("sigillum test PKI"), utf8("r"), utf8("o"), utf8("t")]);
        let target = Issued::of_names(issuer, name("target"), 1, 2);
        let candidate = Issued::of_names(root_name.clone(), subject, 2, 3);
        let root = Issued::of_names(root_name.clone(), root_name, 3, 3);
        let (Ok(target_certificate), Ok(candidate_certificate)) =
            (target.decode(), candidate.decode())
        else {
            return Ok(());
        };
        let comparison = target_certificate
            .issuer()
            .compare(candidate_certificate.subject());
        let mut context = validation_context()?.with_trust_anchor(root.der());
        let embedded = if as_anchor {
            context = context.with_trust_anchor(candidate.der());
            Vec::new()
        } else {
            vec![candidate.der()]
        };
        let mut paths = CertificationPaths::new(&target_certificate, &embedded, &context)?;
        let found = all_paths(&mut paths)?;
        if comparison == NameComparison::Equal {
            prop_assert_eq!(found.len(), 1);
            prop_assert!(paths.issuers_not_found().is_empty());
        } else {
            prop_assert!(found.is_empty());
            prop_assert_eq!(owned(paths.issuers_not_found()), [target_certificate.clone()]);
        }
        let undetermined = owned(paths.issuers_undetermined());
        if comparison == NameComparison::Undetermined {
            prop_assert_eq!(undetermined, [target_certificate]);
        } else {
            prop_assert!(undetermined.is_empty());
        }
    }
}

// ---------------------------------------------------------------------
// Random graphs of candidates.

/// One certificate of a random graph: its subject and issuer among three
/// names, its key and the key that signs it among four, and its source:
/// 0 an anchor, 1 a certificate of the context, 2 embedded.
type Node = (u8, u8, u8, u8, u8);

fn graph_names(index: u8) -> &'static str {
    ["a", "b", "c"][usize::from(index % 3)]
}

fn node() -> impl Strategy<Value = Node> {
    (0..3u8, 0..3u8, 1..5u8, 1..5u8, 0..3u8)
}

/// The paths of a graph, or the kind of the error that ended the search,
/// with the inputs.
type Outcome = (Vec<Vec<Vec<u8>>>, Option<ErrorKind>);

fn search(target: &Certificate, nodes: &[Node]) -> Result<(Outcome, Context), Error> {
    let mut context = validation_context()?.with_limits(Limits::new().with_path_candidates(512)?);
    let mut embedded = Vec::new();
    for (serial, &(subject, issuer, key, by, source)) in nodes.iter().enumerate() {
        let der = Issued::new(graph_names(issuer), graph_names(subject), key, by)
            .serial(u8::try_from(serial).unwrap_or(u8::MAX))
            .der();
        match source {
            0 => context = context.with_trust_anchor(der),
            1 => context = context.with_certificate(der),
            _ => embedded.push(der),
        }
    }
    let mut paths = CertificationPaths::new(target, &embedded, &context)?;
    let mut found = Vec::new();
    let error = loop {
        match paths.next_path() {
            Ok(Some(path)) => found.push(
                path.certificates()
                    .iter()
                    .map(|certificate| certificate.as_der().to_vec())
                    .collect(),
            ),
            Ok(None) => break None,
            Err(error) => break Some(error.kind()),
        }
        // Each path takes at least one candidate of the bound.
        assert!(found.len() <= 512);
    };
    Ok(((found, error), context))
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    /// Over random graphs, the search ends within its bounds, and every
    /// path is chained by names and signatures, never repeats a
    /// certificate and ends at a trust anchor of the context, in the same
    /// order each time.
    #[test]
    fn every_path_of_a_random_graph_is_chained_and_ends_at_an_anchor(
        target_issuer in 0..3u8,
        target_signer in 1..5u8,
        nodes in prop::collection::vec(node(), 0..7),
    ) {
        let target = Issued::new(graph_names(target_issuer), "target", 9, target_signer).decode()?;
        let ((found, error), context) = search(&target, &nodes)?;
        prop_assert!(matches!(error, None | Some(ErrorKind::LimitExceeded)));
        for path in &found {
            prop_assert_eq!(path.first().map(Vec::as_slice), Some(target.as_der()));
            prop_assert!(path.len() <= 8);
            let certificates = path
                .iter()
                .map(|der| Certificate::from_der(der, &Limits::new()))
                .collect::<Result<Vec<_>, _>>()?;
            for pair in certificates.windows(2) {
                let (child, issuer) = (&pair[0], &pair[1]);
                prop_assert_eq!(
                    child.issuer().compare(issuer.subject()),
                    NameComparison::Equal
                );
                prop_assert!(child
                    .signature_algorithm()
                    .verify(
                        issuer.subject_public_key_info(),
                        child.tbs_certificate(),
                        child.signature_value(),
                        &Limits::new(),
                    )
                    .is_ok());
            }
            // The last is a trust anchor of the context, and none before
            // it is.
            let anchors = context.trust_anchors();
            for (index, der) in path.iter().enumerate() {
                let is_anchor = anchors.contains(der) && der.as_slice() != target.as_der();
                prop_assert_eq!(is_anchor, index + 1 == path.len() && index > 0);
            }
            if path.len() == 1 {
                prop_assert!(anchors.contains(&path[0]));
            }
            let mut unique = path.clone();
            unique.sort();
            unique.dedup();
            prop_assert_eq!(unique.len(), path.len());
        }
        // The same inputs give the same outcome.
        let (again, _) = search(&target, &nodes)?;
        prop_assert_eq!(again, (found, error));
    }
}
