//! The comparison of distinguished names of ADR-0032 on the certificates
//! of the corpus under `testdata/pki`: the issuer name of each certificate
//! compared with the subject of every certificate gives the links that
//! `testdata/manifest.toml` records, the fixtures of DIV-19 are
//! undetermined, and the names of the fixture of DIV-20, which differ
//! only in string type, are equal.

use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;

use base64ct::{Base64, Encoding};
use sigillum_pki::{Certificate, ErrorKind, Limits, NameComparison};

type TestResult = Result<(), Box<dyn std::error::Error>>;

/// The fixture of case (a) of DIV-19, whose issuer name differs from the
/// subject of its CA in the case of a non-ASCII letter.
const NON_ASCII_CASE: &str = "pki/signer-under-ca-non-ascii-case";

/// The fixture of case (b) of DIV-19, whose issuer name, identical to the
/// subject of its CA, holds a character assigned after Unicode 3.2.
const AFTER_UNICODE_3_2: &str = "pki/signer-under-ca-after-unicode-3-2";

/// The fixture of DIV-20, whose issuer name holds as a UTF8String the
/// value that the subject of its CA holds as a PrintableString.
const STRING_TYPE: &str = "pki/signer-under-ca-string-type";

/// The CAs of DIV-19, whose subjects hold a common name that is not in
/// ASCII.
const NON_ASCII_CAS: [&str; 2] = ["pki/ca-non-ascii-case", "pki/ca-after-unicode-3-2"];

/// The certificates of the corpus that the library refuses as not
/// supported, an intentional restriction, so that their names are not
/// compared: the key purpose of the first has an arc of 2^32 (DIV-2).
const NOT_SUPPORTED: [&str; 1] = ["pki/signer-too-large-purpose-arc"];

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

/// The certificates of the corpus by identifier, each with the identifier
/// of its linked issuer.
type Corpus = BTreeMap<String, (Certificate, Option<String>)>;

/// Every certificate of the manifest that the library decodes, with the
/// issuer that its `links` name, or none for the self-issued root. A
/// certificate refused as not supported is skipped only when it is one of
/// [`NOT_SUPPORTED`], and each of those must be refused so.
fn corpus() -> Result<Corpus, Box<dyn std::error::Error>> {
    let text = std::fs::read_to_string(testdata().join("manifest.toml"))?;
    let mut certificates = BTreeMap::new();
    let mut refused = Vec::new();
    for block in text.split("[[artefact]]").skip(1) {
        if field(block, "kind").as_deref() != Some("certificate") {
            continue;
        }
        let id = field(block, "id").ok_or("an artefact has no id")?;
        let path = testdata().join(field(block, "path").ok_or("an artefact has no path")?);
        let der = pem(&std::fs::read_to_string(path)?)?;
        let certificate = match Certificate::from_der(&der, &Limits::new()) {
            Ok(certificate) => certificate,
            Err(error)
                if error.kind() == ErrorKind::NotSupported
                    && NOT_SUPPORTED.contains(&id.as_str()) =>
            {
                refused.push(id);
                continue;
            }
            Err(error) => return Err(format!("{id}: {error}").into()),
        };
        let issuer = block.lines().find_map(|line| {
            let rest = line.trim().strip_prefix("links = {")?;
            let rest = rest.split("issuer = \"").nth(1)?;
            Some(rest.split('"').next()?.to_owned())
        });
        certificates.insert(id, (certificate, issuer));
    }
    assert_eq!(refused, NOT_SUPPORTED);
    Ok(certificates)
}

#[test]
fn the_chaining_of_the_corpus_gives_the_links_of_the_manifest() -> TestResult {
    let certificates = corpus()?;
    assert_eq!(certificates.len(), 41);
    let mut undetermined_pairs = Vec::new();
    for (id, (certificate, linked)) in &certificates {
        // Every certificate of the corpus whose subject compares with the
        // issuer name of this one, by result.
        let mut found: HashMap<NameComparison, Vec<&str>> = HashMap::new();
        for (candidate_id, (candidate, _)) in &certificates {
            let result = certificate.issuer().compare(candidate.subject());
            assert_eq!(candidate.subject().compare(certificate.issuer()), result);
            found.entry(result).or_default().push(candidate_id);
        }
        let equal = found.remove(&NameComparison::Equal).unwrap_or_default();
        let undetermined = found
            .remove(&NameComparison::Undetermined)
            .unwrap_or_default();
        let linked = linked.as_deref().unwrap_or(id);
        match id.as_str() {
            // The fixtures of DIV-19: no candidate is equal, so none is
            // considered (decision 5), and the CA that signs each is
            // undetermined.
            NON_ASCII_CASE | AFTER_UNICODE_3_2 => {
                assert!(equal.is_empty(), "{id}: {equal:?}");
                assert!(undetermined.contains(&linked), "{id}");
            }
            // Every other certificate: the issuer that the manifest links
            // is the only candidate that is equal.
            _ => {
                assert_eq!(equal, [linked], "{id}");
                assert!(!undetermined.contains(&linked), "{id}");
            }
        }
        for candidate in undetermined {
            undetermined_pairs.push((id.as_str(), candidate));
        }
    }
    // The undetermined pairs: those in which the issuer name or the
    // subject holds a common name that is not in ASCII, that is, the name
    // of a CA of DIV-19. Every name of the corpus has the same attribute
    // types in the same order, with values in ASCII but for those common
    // names, so a pair whose only difference is such a common name is
    // undetermined; every other pair is equal or different.
    let mut expected = Vec::new();
    for id in certificates.keys() {
        for candidate in certificates.keys() {
            if [NON_ASCII_CASE, AFTER_UNICODE_3_2].contains(&id.as_str())
                || NON_ASCII_CAS.contains(&candidate.as_str())
            {
                expected.push((id.as_str(), candidate.as_str()));
            }
        }
    }
    assert_eq!(undetermined_pairs, expected);
    assert_eq!(undetermined_pairs.len(), 160);
    Ok(())
}

#[test]
fn the_names_of_the_div_19_fixtures_are_undetermined() -> TestResult {
    let certificates = corpus()?;
    let get = |id: &str| {
        certificates
            .get(id)
            .map(|(certificate, _)| certificate)
            .ok_or_else(|| format!("{id} is not decoded"))
    };
    // Case (a): U+00E4 against U+00C4 in a UTF8String.
    let signer = get(NON_ASCII_CASE)?;
    let ca = get("pki/ca-non-ascii-case")?;
    assert_ne!(signer.issuer().as_der(), ca.subject().as_der());
    assert_eq!(
        signer.issuer().compare(ca.subject()),
        NameComparison::Undetermined
    );
    assert_eq!(
        signer.issuer().compare_within_subtree(ca.subject()),
        NameComparison::Undetermined
    );
    // Each name is equal to itself: it holds no prohibited code point.
    assert_eq!(ca.subject().compare(ca.subject()), NameComparison::Equal);
    assert_eq!(
        signer.issuer().compare(signer.issuer()),
        NameComparison::Equal
    );
    // Case (b): U+20B9, identical in both names, prohibited by table A.1
    // of RFC 3454.
    let signer = get(AFTER_UNICODE_3_2)?;
    let ca = get("pki/ca-after-unicode-3-2")?;
    assert_eq!(signer.issuer().as_der(), ca.subject().as_der());
    assert_eq!(
        signer.issuer().compare(ca.subject()),
        NameComparison::Undetermined
    );
    assert_eq!(
        ca.subject().compare(ca.subject()),
        NameComparison::Undetermined
    );
    assert_eq!(
        signer.issuer().compare_within_subtree(ca.subject()),
        NameComparison::Undetermined
    );
    // Their issuers are names in ASCII, equal to the subject of the root.
    let root = get("pki/root-ca")?;
    assert_eq!(ca.issuer().compare(root.subject()), NameComparison::Equal);
    Ok(())
}

/// The fixture of DIV-20: the common name of the issuer name of the
/// certificate is a UTF8String, that of the subject of its CA a
/// PrintableString, with the same value made only of the characters
/// U+0020 to U+007E. RFC 5280, section 7.1, and ADR-0032, decision 3,
/// compare such values with the string type ignored, so the names are
/// equal although their encodings differ.
#[test]
fn the_names_of_the_div_20_fixture_are_equal() -> TestResult {
    let certificates = corpus()?;
    let get = |id: &str| {
        certificates
            .get(id)
            .map(|(certificate, _)| certificate)
            .ok_or_else(|| format!("{id} is not decoded"))
    };
    let signer = get(STRING_TYPE)?;
    let ca = get("pki/ca-string-type")?;
    assert_ne!(signer.issuer().as_der(), ca.subject().as_der());
    assert_eq!(signer.issuer().compare(ca.subject()), NameComparison::Equal);
    assert_eq!(ca.subject().compare(signer.issuer()), NameComparison::Equal);
    assert_eq!(
        signer.issuer().compare_within_subtree(ca.subject()),
        NameComparison::Equal
    );
    assert_eq!(
        ca.subject().compare_within_subtree(signer.issuer()),
        NameComparison::Equal
    );
    // The CA is issued by the root, whose name is equal to its issuer
    // name and different from its subject.
    let root = get("pki/root-ca")?;
    assert_eq!(ca.issuer().compare(root.subject()), NameComparison::Equal);
    assert_eq!(
        ca.subject().compare(root.subject()),
        NameComparison::Different
    );
    Ok(())
}
