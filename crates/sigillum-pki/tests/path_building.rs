//! Certification paths over the corpus under `testdata/pki`: every
//! certificate leads to the root through the chain that
//! `testdata/manifest.toml` records, the fixtures of DIV-19 have no path,
//! with the record of an undetermined name comparison (ADR-0032,
//! decision 7), the fixture of DIV-20, whose issuer name differs from the
//! subject of its CA only in string type, has its path, and the
//! certificates issued by a CA certificate that is
//! not a CA have no path, with the record of an issuer that is not a CA
//! (RFC 5280, section 6.1.4 (k)).

use std::collections::BTreeMap;
use std::path::PathBuf;

use base64ct::{Base64, Encoding};
use sigillum_pki::{Certificate, CertificationPaths, Context, Error, ErrorKind, Limits, UnixTime};

type TestResult = Result<(), Box<dyn std::error::Error>>;

/// The root of the corpus, its one trust anchor.
const ROOT: &str = "pki/root-ca";

/// The fixtures of DIV-19, whose issuer name is undetermined against the
/// subject of the CA that signs them.
const DIV_19: [&str; 2] = [
    "pki/signer-under-ca-non-ascii-case",
    "pki/signer-under-ca-after-unicode-3-2",
];

/// The fixture of DIV-20, whose issuer name holds as a UTF8String the
/// value that the subject of its CA, [`STRING_TYPE_CA`], holds as a
/// PrintableString.
const STRING_TYPE: &str = "pki/signer-under-ca-string-type";

/// The CA of the fixture of DIV-20.
const STRING_TYPE_CA: &str = "pki/ca-string-type";

/// The certificates of the corpus whose issuer is a version 3 certificate
/// without basic constraints, or whose basic constraints do not assert
/// cA.
const NOT_CA: [&str; 2] = [
    "pki/signer-under-ca-without-basic-constraints",
    "pki/signer-under-ca-without-ca-flag",
];

/// The certificate of the corpus that the library refuses as not
/// supported (DIV-2).
const NOT_SUPPORTED: &str = "pki/signer-too-large-purpose-arc";

fn testdata() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../testdata")
}

/// The DER of the one PEM block in `text` (RFC 7468, section 2).
fn pem(text: &str) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let mut body = String::new();
    let mut inside = false;
    let mut blocks = 0;
    for line in text.lines().map(str::trim) {
        if line.starts_with("-----BEGIN ") {
            inside = true;
            blocks += 1;
        } else if line.starts_with("-----END ") {
            inside = false;
        } else if inside {
            body.push_str(line);
        }
    }
    if blocks != 1 {
        return Err(format!("{blocks} PEM blocks").into());
    }
    Ok(Base64::decode_vec(&body)?)
}

/// The value of `key = "value"` on a line of `block`.
fn field(block: &str, key: &str) -> Option<String> {
    let prefix = format!("{key} = \"");
    block.lines().find_map(|line| {
        let rest = line.trim().strip_prefix(&prefix)?;
        Some(rest.split('"').next()?.to_owned())
    })
}

/// A certificate of the corpus: its DER, and the chain that its `links`
/// record, from its issuer to the root.
struct Entry {
    der: Vec<u8>,
    chain: Vec<String>,
}

/// Every certificate of the manifest, by identifier.
fn corpus() -> Result<BTreeMap<String, Entry>, Box<dyn std::error::Error>> {
    let text = std::fs::read_to_string(testdata().join("manifest.toml"))?;
    let mut certificates = BTreeMap::new();
    for block in text.split("[[artefact]]").skip(1) {
        if field(block, "kind").as_deref() != Some("certificate") {
            continue;
        }
        let id = field(block, "id").ok_or("an artefact has no id")?;
        let path = testdata().join(field(block, "path").ok_or("an artefact has no path")?);
        let der = pem(&std::fs::read_to_string(path)?)?;
        let chain = block
            .lines()
            .find_map(|line| {
                let rest = line.trim().strip_prefix("links = {")?;
                let rest = rest.split("chain = [").nth(1)?;
                let list = rest.split(']').next()?;
                Some(
                    list.split(',')
                        .map(|item| item.trim().trim_matches('"').to_owned())
                        .filter(|item| !item.is_empty())
                        .collect(),
                )
            })
            .unwrap_or_default();
        certificates.insert(id, Entry { der, chain });
    }
    Ok(certificates)
}

fn validation_context() -> Result<Context, Error> {
    UnixTime::from_seconds(1_900_000_000).map(Context::for_validation)
}

/// The identifiers of the certificates of a path, from their DER.
fn identify(corpus: &BTreeMap<String, Entry>, path: &[Certificate]) -> Vec<String> {
    path.iter()
        .map(|certificate| {
            corpus
                .iter()
                .find(|(_, entry)| entry.der == certificate.as_der())
                .map_or_else(|| "unknown".to_owned(), |(id, _)| id.clone())
        })
        .collect()
}

/// Builds the paths of every certificate of the corpus with the root as
/// the one anchor and every other certificate as a candidate, embedded
/// or from the context.
fn check_corpus(embedded: bool) -> TestResult {
    let corpus = corpus()?;
    assert_eq!(corpus.len(), 42);
    let others: Vec<Vec<u8>> = corpus
        .iter()
        .filter(|(id, _)| id.as_str() != ROOT)
        .map(|(_, entry)| entry.der.clone())
        .collect();
    let mut context = validation_context()?.with_trust_anchor(corpus[ROOT].der.clone());
    let candidates = if embedded {
        others
    } else {
        for der in others {
            context = context.with_certificate(der);
        }
        Vec::new()
    };
    let mut checked = 0;
    for (id, entry) in &corpus {
        let target = match Certificate::from_der(&entry.der, &Limits::new()) {
            Ok(target) => target,
            Err(error) if error.kind() == ErrorKind::NotSupported && id == NOT_SUPPORTED => {
                continue;
            }
            Err(error) => return Err(format!("{id}: {error}").into()),
        };
        let mut paths = CertificationPaths::new(&target, &candidates, &context)?;
        let first = paths.next_path()?;
        if DIV_19.contains(&id.as_str()) {
            assert!(first.is_none(), "{id}");
            // The CA that signs it is undetermined against its issuer
            // name: the only reason no issuer is found.
            assert_eq!(paths.issuers_not_found(), [&target], "{id}");
            assert_eq!(paths.issuers_undetermined(), [&target], "{id}");
        } else if NOT_CA.contains(&id.as_str()) {
            assert!(first.is_none(), "{id}");
            // The certificate that signs it is not a CA: its issuer is
            // refused as such, not missing.
            assert_eq!(paths.issuers_not_ca(), [&target], "{id}");
            assert!(paths.issuers_not_found().is_empty(), "{id}");
        } else {
            let first = first.ok_or_else(|| format!("{id}: no path"))?;
            let mut expected = vec![id.clone()];
            expected.extend(entry.chain.iter().cloned());
            assert_eq!(identify(&corpus, first.certificates()), expected, "{id}");
            // Each certificate has one issuer in the corpus: one path.
            assert!(paths.next_path()?.is_none(), "{id}");
            assert!(paths.issuers_not_found().is_empty(), "{id}");
            // The names of the CAs of DIV-19, outside ASCII, are
            // undetermined against every issuer name of the corpus, but
            // an issuer is found for each certificate, so none is
            // recorded.
            assert!(paths.issuers_undetermined().is_empty(), "{id}");
        }
        checked += 1;
    }
    assert_eq!(checked, 41);
    Ok(())
}

#[test]
fn every_certificate_of_the_corpus_leads_to_the_root_by_its_manifest_chain() -> TestResult {
    check_corpus(true)
}

#[test]
fn the_corpus_chains_the_same_from_certificates_of_the_context() -> TestResult {
    check_corpus(false)
}

#[test]
fn the_div_19_fixtures_have_no_path_with_their_cas_as_anchors() -> TestResult {
    let corpus = corpus()?;
    for (signer, ca) in DIV_19
        .into_iter()
        .zip(["pki/ca-non-ascii-case", "pki/ca-after-unicode-3-2"])
    {
        let target = Certificate::from_der(&corpus[signer].der, &Limits::new())?;
        let context = validation_context()?
            .with_trust_anchor(corpus[ca].der.clone())
            .with_trust_anchor(corpus[ROOT].der.clone());
        let mut paths = CertificationPaths::new(&target, &[corpus[ca].der.clone()], &context)?;
        assert!(paths.next_path()?.is_none(), "{signer}");
        assert_eq!(paths.issuers_not_found(), [&target], "{signer}");
        assert_eq!(paths.issuers_undetermined(), [&target], "{signer}");
    }
    Ok(())
}

/// The fixture of DIV-20: RFC 5280, section 7.1, and ADR-0032, decision
/// 3, make its issuer name equal to the subject of its CA, whose encoding
/// differs only in the string type of the common name, so the CA is its
/// issuer: as a candidate under the root, and as a trust anchor of its
/// own.
#[test]
fn the_div_20_fixture_has_its_path_through_its_ca() -> TestResult {
    let corpus = corpus()?;
    let target = Certificate::from_der(&corpus[STRING_TYPE].der, &Limits::new())?;
    assert_ne!(
        target.issuer().as_der(),
        Certificate::from_der(&corpus[STRING_TYPE_CA].der, &Limits::new())?
            .subject()
            .as_der()
    );
    let candidates = [corpus[STRING_TYPE_CA].der.clone()];
    // Under the root, with the CA embedded.
    let context = validation_context()?.with_trust_anchor(corpus[ROOT].der.clone());
    let mut paths = CertificationPaths::new(&target, &candidates, &context)?;
    let path = paths.next_path()?.ok_or("no path under the root")?;
    assert_eq!(
        identify(&corpus, path.certificates()),
        [STRING_TYPE, STRING_TYPE_CA, ROOT]
    );
    assert!(paths.next_path()?.is_none());
    assert!(paths.issuers_not_found().is_empty());
    assert!(paths.issuers_undetermined().is_empty());
    // With the CA as the one trust anchor.
    let context = validation_context()?.with_trust_anchor(corpus[STRING_TYPE_CA].der.clone());
    let mut paths = CertificationPaths::new(&target, &[], &context)?;
    let path = paths.next_path()?.ok_or("no path to the CA as anchor")?;
    assert_eq!(
        identify(&corpus, path.certificates()),
        [STRING_TYPE, STRING_TYPE_CA]
    );
    assert!(paths.next_path()?.is_none());
    assert!(paths.issuers_not_found().is_empty());
    assert!(paths.issuers_undetermined().is_empty());
    Ok(())
}

#[test]
fn a_certificate_refused_as_not_supported_is_skipped_as_candidate_and_anchor() -> TestResult {
    let corpus = corpus()?;
    let refused = corpus[NOT_SUPPORTED].der.clone();
    let target = Certificate::from_der(&corpus["pki/ca-ecdsa"].der, &Limits::new())?;
    // As an embedded certificate or one of the context: not a candidate,
    // and not an error.
    let context = validation_context()?
        .with_trust_anchor(corpus[ROOT].der.clone())
        .with_certificate(refused.clone());
    let mut paths = CertificationPaths::new(&target, std::slice::from_ref(&refused), &context)?;
    assert!(paths.next_path()?.is_some());
    // As a trust anchor: skipped and recorded, and the other anchor
    // still serves.
    let context = validation_context()?
        .with_trust_anchor(refused)
        .with_trust_anchor(corpus[ROOT].der.clone());
    let mut paths = CertificationPaths::new(&target, &[], &context)?;
    assert!(paths.next_path()?.is_some());
    assert_eq!(paths.trust_anchors_not_decoded(), [0]);
    Ok(())
}
