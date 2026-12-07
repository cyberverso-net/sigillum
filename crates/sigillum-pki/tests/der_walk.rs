//! The DER length walk accepts what `der` 0.8 encodes (ADR-0024, rule 2):
//! random values built from its types, and the artefacts of the corpus
//! under `testdata/`, as they are and once decoded and encoded again.

use std::path::{Path, PathBuf};

use base64ct::{Base64, Encoding};
use const_oid::ObjectIdentifier;
use der::asn1::{Any, BitString, Null, OctetString};
use der::{Decode, Encode, Reader, SliceReader, Tag, TagNumber, Tagged};
use proptest::prelude::*;
use sigillum_pki::der_walk::{check, leading_value_len};
use sigillum_pki::{EncodingKind, ErrorKind, Limits, Location};
use x509_cert::Certificate;
use x509_cert::certificate::Rfc5280;
use x509_cert::crl::CertificateList;

type TestResult = Result<(), Box<dyn std::error::Error>>;

/// The artefacts of the corpus, each with the file it comes from.
type Artefacts = Vec<(PathBuf, Vec<u8>)>;

fn testdata() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../testdata")
}

/// Every file under `dir`, in a stable order.
fn files(dir: &Path) -> std::io::Result<Vec<PathBuf>> {
    let mut found = Vec::new();
    let mut pending = vec![dir.to_path_buf()];
    while let Some(dir) = pending.pop() {
        for entry in std::fs::read_dir(&dir)? {
            let path = entry?.path();
            if path.is_dir() {
                pending.push(path);
            } else {
                found.push(path);
            }
        }
    }
    found.sort();
    Ok(found)
}

/// The DER of each PEM block in `text` (RFC 7468, section 2).
fn pem_blocks(text: &str) -> Result<Vec<Vec<u8>>, base64ct::Error> {
    let mut blocks = Vec::new();
    let mut body: Option<String> = None;
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with("-----BEGIN ") {
            body = Some(String::new());
        } else if line.starts_with("-----END ") {
            if let Some(body) = body.take() {
                blocks.push(Base64::decode_vec(&body)?);
            }
        } else if let Some(body) = body.as_mut() {
            body.push_str(line);
        }
    }
    Ok(blocks)
}

/// The DER artefacts of the corpus: CRLs, OCSP responses, timestamp
/// tokens, CMS signatures, and the certificates and keys in PEM.
fn corpus() -> Result<Artefacts, Box<dyn std::error::Error>> {
    let mut artefacts = Vec::new();
    for path in files(&testdata())? {
        let extension = path.extension().and_then(|e| e.to_str()).unwrap_or("");
        match extension {
            "crl" | "der" | "p7m" | "p7s" | "tst" => {
                let bytes = std::fs::read(&path)?;
                artefacts.push((path, bytes));
            }
            "pem" => {
                for block in pem_blocks(&std::fs::read_to_string(&path)?)? {
                    artefacts.push((path.clone(), block));
                }
            }
            _ => {}
        }
    }
    Ok(artefacts)
}

/// Decodes `bytes` as one DER value with `der` 0.8, every constructed
/// value down to its primitives, and encodes it again.
fn reencode(bytes: &[u8]) -> der::Result<Vec<u8>> {
    let any = Any::from_der(bytes)?;
    reencode_any(&any, 0)
}

fn reencode_any(any: &Any, depth: u32) -> der::Result<Vec<u8>> {
    if !any.tag().is_constructed() || depth > 64 {
        return any.to_der();
    }
    let mut reader = SliceReader::new(any.value())?;
    let mut contents = Vec::new();
    while !reader.is_finished() {
        let child = Any::decode(&mut reader)?;
        contents.extend(reencode_any(&child, depth + 1)?);
    }
    Any::new(any.tag(), contents)?.to_der()
}

#[test]
fn the_corpus_is_accepted_as_it_is_and_once_encoded_again() -> TestResult {
    let corpus = corpus()?;
    assert!(
        corpus.len() > 100,
        "the corpus looks incomplete: {}",
        corpus.len()
    );
    let mut decoded = 0;
    for (path, bytes) in &corpus {
        // Every artefact that der 0.8 decodes as DER passes the walk, as it
        // is and once encoded again.
        let Ok(encoded) = reencode(bytes) else {
            continue;
        };
        decoded += 1;
        assert_eq!(check(bytes, &Limits::new()), Ok(()), "{}", path.display());
        assert_eq!(&encoded, bytes, "{}", path.display());
        assert_eq!(
            check(&encoded, &Limits::new()),
            Ok(()),
            "{}",
            path.display()
        );
    }
    assert!(decoded > 100, "only {decoded} artefacts decoded");
    Ok(())
}

/// The DIV-2 fixture of `docs/design/divergences.md`, whose extended key
/// usage extension the walk refuses as not supported.
const TOO_LARGE_PURPOSE_ARC: &str = "pki/signer-too-large-purpose-arc.pem";

/// id-ce-extKeyUsage (RFC 5280, section 4.2.1.12).
const EXTENDED_KEY_USAGE: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.37");

#[test]
fn certificates_and_crls_encoded_by_x509_cert_are_accepted() -> TestResult {
    let mut certificates = 0;
    let mut large_arcs = 0;
    let mut crls = 0;
    for (path, bytes) in corpus()? {
        if let Ok(certificate) = Certificate::from_der(&bytes) {
            certificates += 1;
            let encoded = certificate.to_der()?;
            assert_eq!(
                check(&encoded, &Limits::new()),
                Ok(()),
                "{}",
                path.display()
            );
            let tbs = certificate.tbs_certificate().to_der()?;
            assert_eq!(check(&tbs, &Limits::new()), Ok(()), "{}", path.display());
            // Each extnValue holds a DER value of its own (ADR-0024, rule 2).
            for extension in certificate
                .tbs_certificate()
                .extensions()
                .map(Vec::as_slice)
                .unwrap_or_default()
            {
                let value = extension.extn_value.as_bytes();
                let result = check(value, &Limits::new());
                if path.ends_with(TOO_LARGE_PURPOSE_ARC) && extension.extn_id == EXTENDED_KEY_USAGE
                {
                    // The DIV-2 fixture: its key purpose, at offset 2 of
                    // the extnValue, has the arc 2^32, a subidentifier of
                    // five octets whose first octet is 0x90 (ADR-0024,
                    // rule 4.4, and its note of 2026-12-07). The policy
                    // arc 2^28 of pki/signer-large-policy-arc and the key
                    // purpose arc 2^32 - 1 of
                    // pki/signer-largest-purpose-arc are accepted.
                    large_arcs += 1;
                    assert_eq!(
                        result.map_err(|e| (e.kind(), e.location().cloned())),
                        Err((ErrorKind::NotSupported, Some(Location::Offset(2)))),
                        "{}",
                        path.display()
                    );
                } else {
                    assert_eq!(result, Ok(()), "{}", path.display());
                }
            }
        }
        if let Ok(crl) = CertificateList::<Rfc5280>::from_der(&bytes) {
            crls += 1;
            let encoded = crl.to_der()?;
            assert_eq!(
                check(&encoded, &Limits::new()),
                Ok(()),
                "{}",
                path.display()
            );
        }
    }
    assert!(certificates >= 30, "only {certificates} certificates");
    assert!(crls >= 13, "only {crls} CRLs");
    // The DIV-2 fixture is in the corpus, once.
    assert_eq!(large_arcs, 1);
    Ok(())
}

/// One DER value encoded by `der` 0.8: a primitive of one of its types, or
/// a SEQUENCE, SET or explicit context-specific tag around such values.
fn value() -> impl Strategy<Value = Vec<u8>> {
    let primitive = prop_oneof![
        Just(Null.to_der()),
        any::<bool>().prop_map(|value| value.to_der()),
        any::<i64>().prop_map(|value| value.to_der()),
        proptest::collection::vec(any::<u8>(), 0..300)
            .prop_map(|bytes| OctetString::new(bytes).and_then(|value| value.to_der())),
        proptest::collection::vec(any::<u8>(), 0..40)
            .prop_map(|bytes| BitString::from_bytes(&bytes).and_then(|value| value.to_der())),
        "[ -~]{0,40}".prop_map(|text| text.to_der()),
        (
            0..=2u32,
            0..40u32,
            proptest::collection::vec(0..=u32::MAX, 0..8)
        )
            .prop_map(|(first, second, rest)| {
                let arcs = [first, second].into_iter().chain(rest);
                ObjectIdentifier::from_arcs(arcs)
                    .map_err(|_| der::Error::from(der::ErrorKind::Failed))
                    .and_then(|oid| oid.to_der())
            }),
    ]
    .prop_filter_map("der refused the value", Result::ok);
    primitive.prop_recursive(8, 64, 6, |inner| {
        (
            prop_oneof![
                Just(Tag::Sequence),
                Just(Tag::Set),
                (0..40u16).prop_map(|number| Tag::ContextSpecific {
                    constructed: true,
                    number: TagNumber(number.into()),
                }),
            ],
            proptest::collection::vec(inner, 0..6),
        )
            .prop_filter_map("der refused the value", |(tag, children)| {
                Any::new(tag, children.concat())
                    .and_then(|any| any.to_der())
                    .ok()
            })
    })
}

proptest! {
    #[test]
    fn every_value_that_der_encodes_is_accepted(der in value()) {
        prop_assert_eq!(check(&der, &Limits::new()), Ok(()));
        prop_assert_eq!(leading_value_len(&der, &Limits::new()), Ok(der.len()));
    }

    #[test]
    fn a_value_followed_by_padding_is_measured(
        der in value(),
        padding in 0..64usize,
    ) {
        let mut padded = der.clone();
        padded.resize(der.len() + padding, 0);
        prop_assert_eq!(leading_value_len(&padded, &Limits::new()), Ok(der.len()));
    }
}

#[test]
fn values_nested_to_the_limit_by_der_are_accepted() -> TestResult {
    for levels in [1, 31, 32, 64] {
        let mut encoded = Null.to_der()?;
        for _ in 0..levels {
            encoded = Any::new(Tag::Sequence, encoded)?.to_der()?;
        }
        let limits = Limits::new().with_depth(EncodingKind::Der, levels)?;
        assert_eq!(check(&encoded, &limits), Ok(()), "{levels}");
        let shallower = Limits::new().with_depth(EncodingKind::Der, levels - 1)?;
        assert!(check(&encoded, &shallower).is_err(), "{levels}");
    }
    Ok(())
}
