//! Differential test of the two DER length walks (ADR-0025, rule 5): the
//! walk of `sigillum-pki` against `check_der` of `sigillum-testpki`, two
//! implementations written independently from ITU-T X.690 (02/2021).
//!
//! Both run over the same inputs: every file of the corpus under
//! `testdata/`, with the certificates and keys in PEM decoded, every seed
//! of the fuzz projects under `crates/*/fuzz/seeds`, variants of these,
//! and inputs at each refusal. When `SIGILLUM_FUZZ_CORPUS` names a
//! directory, such as a checkout of the branch `fuzz-corpus` that the
//! nightly fuzzing keeps, every file under it is compared too.
//!
//! Only the structural checks are compared: the identifier octets, the
//! length octets, the nesting depth and trailing data. The library walk
//! runs in whole-input mode, at the depth limit of 32 of `check_der`. The
//! two walks must give the same verdict and, for a refusal, the same
//! class of cause. The one expected difference is mapped explicitly: the
//! library walk also checks the contents of every object identifier
//! (ADR-0024, rule 4.4). When it refuses one, the identifier octet of that
//! value is moved from the universal to the application class, which
//! changes nothing that `check_der` reads, and the library walk runs
//! again. The configurable depth is the other difference, and the depth
//! of 32 removes it.

use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use base64ct::{Base64, Encoding};
use proptest::prelude::*;
use sigillum_pki::der_walk::check;
use sigillum_pki::{EncodingKind, Error, Limits, Location};
use sigillum_testpki::timestamp::input::{DerError, MAX_DER_DEPTH, check_der};

type TestResult = Result<(), Box<dyn std::error::Error>>;

/// Named inputs, each with the file it comes from.
type Inputs = Vec<(String, Vec<u8>)>;

/// The cause of a refusal, in the terms of `check_der`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Refusal {
    Truncated,
    IndefiniteLength,
    LengthTooLong,
    TagTooLong,
    TooDeep,
    TrailingData,
}

/// What a walk says of an input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Verdict {
    Accepted,
    Refused(Refusal),
}

fn testpki(input: &[u8]) -> Verdict {
    match check_der(input) {
        Ok(()) => Verdict::Accepted,
        Err(error) => Verdict::Refused(match error {
            DerError::Truncated => Refusal::Truncated,
            DerError::IndefiniteLength => Refusal::IndefiniteLength,
            DerError::LengthTooLong => Refusal::LengthTooLong,
            DerError::TagTooLong => Refusal::TagTooLong,
            DerError::TooDeep => Refusal::TooDeep,
            DerError::TrailingData => Refusal::TrailingData,
        }),
    }
}

/// The structural cause of a refusal of the library walk, or `None` for
/// a refusal of the contents of an object identifier.
fn structural(error: &Error) -> Result<Option<Refusal>, String> {
    Ok(Some(match error.message() {
        "the DER identifier octets run past their parent or the input"
        | "the DER length octets run past their parent or the input"
        | "a DER length runs past its parent"
        | "a DER length runs past the input" => Refusal::Truncated,
        "a DER length has the indefinite form" => Refusal::IndefiniteLength,
        "a DER length has more than four subsequent octets" => Refusal::LengthTooLong,
        "a DER tag number has more than four subsequent octets"
        | "a DER tag number does not use the fewest octets" => Refusal::TagTooLong,
        "DER values are nested deeper than the depth limit" => Refusal::TooDeep,
        "bytes follow the outermost DER value" => Refusal::TrailingData,
        "an object identifier has the constructed form"
        | "an object identifier has no contents octets"
        | "an object identifier subidentifier does not use the fewest octets"
        | "the last object identifier subidentifier is not terminated"
        | "an object identifier subidentifier is 2^32 or more" => return Ok(None),
        other => return Err(format!("an unknown refusal of the library walk: {other}")),
    }))
}

/// The library walk at the depth of `check_der`, with its object
/// identifier checks mapped as described above, and the number of values
/// whose class was changed to reach its structural verdict.
fn library(input: &[u8]) -> Result<(Verdict, usize), String> {
    let depth = u32::try_from(MAX_DER_DEPTH).map_err(|e| e.to_string())?;
    let limits = Limits::new()
        .with_depth(EncodingKind::Der, depth)
        .map_err(|e| e.to_string())?;
    let mut input = input.to_vec();
    let mut mapped = 0;
    loop {
        let error = match check(&input, &limits) {
            Ok(()) => return Ok((Verdict::Accepted, mapped)),
            Err(error) => error,
        };
        if let Some(refusal) = structural(&error)? {
            return Ok((Verdict::Refused(refusal), mapped));
        }
        let Some(Location::Offset(offset)) = error.location() else {
            return Err(format!(
                "an object identifier refused without an offset: {error}"
            ));
        };
        let identifier = usize::try_from(*offset)
            .ok()
            .and_then(|offset| input.get_mut(offset))
            .ok_or_else(|| format!("an offset outside the input: {error}"))?;
        if *identifier & 0xc0 != 0 {
            return Err(format!(
                "an object identifier outside the universal class: {error}"
            ));
        }
        *identifier |= 0x40;
        mapped += 1;
    }
}

/// Compares the two walks on `input`, and returns the number of mapped
/// differences.
fn compare(name: &str, input: &[u8]) -> Result<usize, String> {
    let expected = testpki(input);
    let (found, mapped) = library(input)?;
    if found == expected {
        Ok(mapped)
    } else {
        Err(format!(
            "{name}: check_der gives {expected:?}, the library walk {found:?}, after {mapped} mapped object identifiers"
        ))
    }
}

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// Every file under `dir`, in a stable order, outside hidden directories
/// such as the `.git` of a checkout.
fn files(dir: &Path) -> std::io::Result<Vec<PathBuf>> {
    let mut found = Vec::new();
    let mut pending = vec![dir.to_path_buf()];
    while let Some(dir) = pending.pop() {
        for entry in std::fs::read_dir(&dir)? {
            let entry = entry?;
            let path = entry.path();
            if path.is_dir() {
                if !entry.file_name().to_string_lossy().starts_with('.') {
                    pending.push(path);
                }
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

/// Every file of the corpus as it is, and the DER of each of its PEM
/// blocks.
fn corpus() -> Result<Inputs, Box<dyn std::error::Error>> {
    let mut inputs = Vec::new();
    for path in files(&root().join("testdata"))? {
        let bytes = std::fs::read(&path)?;
        let name = path.display().to_string();
        if path.extension().is_some_and(|e| e == "pem") {
            for (index, block) in pem_blocks(&String::from_utf8_lossy(&bytes))?
                .into_iter()
                .enumerate()
            {
                inputs.push((format!("{name}, block {index}"), block));
            }
        }
        inputs.push((name, bytes));
    }
    Ok(inputs)
}

/// Every seed of the fuzz projects of the repository.
fn seeds() -> std::io::Result<Vec<(String, Vec<u8>)>> {
    let mut inputs = Vec::new();
    for entry in std::fs::read_dir(root().join("crates"))? {
        let seeds = entry?.path().join("fuzz/seeds");
        if seeds.is_dir() {
            for path in files(&seeds)? {
                inputs.push((path.display().to_string(), std::fs::read(&path)?));
            }
        }
    }
    inputs.sort();
    Ok(inputs)
}

/// The DER artefacts of the corpus, which the variants derive from, read
/// once.
fn der_artefacts() -> Result<&'static [Vec<u8>], String> {
    static ARTEFACTS: OnceLock<Result<Vec<Vec<u8>>, String>> = OnceLock::new();
    ARTEFACTS
        .get_or_init(|| {
            Ok(corpus()
                .map_err(|e| e.to_string())?
                .into_iter()
                .map(|(_, bytes)| bytes)
                .filter(|bytes| check_der(bytes).is_ok())
                .collect())
        })
        .as_deref()
        .map_err(Clone::clone)
}

fn compare_all(inputs: &[(String, Vec<u8>)]) -> Result<(usize, usize), String> {
    let mut failures = Vec::new();
    let mut accepted = 0;
    let mut mapped = 0;
    for (name, input) in inputs {
        match compare(name, input) {
            Ok(count) => mapped += count,
            Err(failure) => failures.push(failure),
        }
        accepted += usize::from(testpki(input) == Verdict::Accepted);
    }
    if failures.is_empty() {
        Ok((accepted, mapped))
    } else {
        Err(failures.join("\n"))
    }
}

#[test]
fn the_walks_agree_on_the_corpus() -> TestResult {
    let inputs = corpus()?;
    assert!(
        inputs.len() > 200,
        "the corpus looks incomplete: {}",
        inputs.len()
    );
    let (accepted, mapped) = compare_all(&inputs)?;
    // The certificates, keys, CRLs, OCSP responses, timestamp tokens and
    // CMS signatures in DER are accepted by both.
    assert!(accepted >= 130, "only {accepted} inputs accepted");
    // No object identifier of the corpus is refused, so no refusal can be
    // mapped away.
    assert_eq!(mapped, 0, "object identifiers of the corpus refused");
    eprintln!(
        "corpus: {} inputs, {accepted} accepted, {mapped} object identifiers mapped",
        inputs.len()
    );
    Ok(())
}

#[test]
fn the_walks_agree_on_the_seeds_of_the_fuzz_projects() -> TestResult {
    let inputs = seeds()?;
    assert!(
        inputs.len() > 20,
        "the seeds look incomplete: {}",
        inputs.len()
    );
    let (accepted, mapped) = compare_all(&inputs)?;
    // No seed holds an object identifier that the library walk refuses.
    assert_eq!(mapped, 0, "object identifiers of the seeds refused");
    eprintln!(
        "seeds: {} inputs, {accepted} accepted, {mapped} object identifiers mapped",
        inputs.len()
    );
    Ok(())
}

#[test]
fn the_walks_agree_on_the_fuzz_corpus_when_given() -> TestResult {
    let Some(dir) = std::env::var_os("SIGILLUM_FUZZ_CORPUS") else {
        eprintln!("SIGILLUM_FUZZ_CORPUS is not set: the fuzz corpus was not compared");
        return Ok(());
    };
    let mut inputs = Vec::new();
    for path in files(Path::new(&dir))? {
        inputs.push((path.display().to_string(), std::fs::read(&path)?));
    }
    assert!(
        !inputs.is_empty(),
        "no file under {}",
        Path::new(&dir).display()
    );
    let (accepted, mapped) = compare_all(&inputs)?;
    eprintln!(
        "fuzz corpus: {} inputs, {accepted} accepted, {mapped} object identifiers mapped",
        inputs.len()
    );
    Ok(())
}

/// `levels` SEQUENCEs nested inside each other around a NULL.
fn nested(levels: usize) -> Vec<u8> {
    let mut encoded = vec![0x05, 0x00];
    for _ in 0..levels {
        let len = encoded.len();
        let mut wrapped = vec![0x30];
        if len < 0x80 {
            wrapped.push(u8::try_from(len).unwrap_or_default());
        } else {
            wrapped.push(0x82);
            wrapped.extend(u16::try_from(len).unwrap_or_default().to_be_bytes());
        }
        wrapped.extend(encoded);
        encoded = wrapped;
    }
    encoded
}

#[test]
fn the_walks_agree_at_each_refusal() -> TestResult {
    let cases: Vec<(&str, Vec<u8>, Verdict, usize)> = vec![
        ("empty", vec![], Verdict::Refused(Refusal::Truncated), 0),
        ("null", vec![0x05, 0x00], Verdict::Accepted, 0),
        (
            "truncated tag",
            vec![0x1f, 0x81],
            Verdict::Refused(Refusal::Truncated),
            0,
        ),
        (
            "tag of four octets",
            vec![0x1f, 0x81, 0x81, 0x81, 0x01, 0x00],
            Verdict::Accepted,
            0,
        ),
        (
            "tag of five octets",
            vec![0x1f, 0x81, 0x81, 0x81, 0x81, 0x01, 0x00],
            Verdict::Refused(Refusal::TagTooLong),
            0,
        ),
        (
            "tag of five octets, the first 0x80",
            vec![0x1f, 0x80, 0x81, 0x81, 0x81, 0x01, 0x00],
            Verdict::Refused(Refusal::TagTooLong),
            0,
        ),
        (
            "truncated length",
            vec![0x04, 0x82, 0x01],
            Verdict::Refused(Refusal::Truncated),
            0,
        ),
        (
            "indefinite",
            vec![0x30, 0x80, 0x00, 0x00],
            Verdict::Refused(Refusal::IndefiniteLength),
            0,
        ),
        (
            "length of five octets",
            vec![0x04, 0x85, 0x00, 0x00, 0x00, 0x00, 0x00],
            Verdict::Refused(Refusal::LengthTooLong),
            0,
        ),
        (
            "length of four octets",
            vec![0x04, 0x84, 0x00, 0x00, 0x00, 0x01, 0xaa],
            Verdict::Accepted,
            0,
        ),
        (
            "past the input",
            vec![0x04, 0x02, 0x00],
            Verdict::Refused(Refusal::Truncated),
            0,
        ),
        (
            "past the parent",
            vec![0x30, 0x03, 0x04, 0x02, 0x00, 0x00],
            Verdict::Refused(Refusal::Truncated),
            0,
        ),
        (
            "trailing",
            vec![0x05, 0x00, 0x00],
            Verdict::Refused(Refusal::TrailingData),
            0,
        ),
        ("depth 32", nested(32), Verdict::Accepted, 0),
        (
            "depth 33",
            nested(33),
            Verdict::Refused(Refusal::TooDeep),
            0,
        ),
        // The mapped difference: both accept the structure, and only the
        // library walk refuses the object identifier.
        (
            "empty object identifier",
            vec![0x06, 0x00],
            Verdict::Accepted,
            1,
        ),
        (
            "constructed object identifier",
            vec![0x30, 0x04, 0x26, 0x02, 0x05, 0x00],
            Verdict::Accepted,
            1,
        ),
        // The bound of ADR-0024, rule 4.4, as its note of 2026-12-07 sets
        // it: arcs of 2^28 to 2^32 - 1 pass both walks unmapped, and an
        // arc of 2^32 or more, or a leading 0x80 octet at any length, is
        // refused by the library walk only, and mapped.
        (
            "arc of 2^28",
            vec![0x06, 0x06, 0x2a, 0x81, 0x80, 0x80, 0x80, 0x00],
            Verdict::Accepted,
            0,
        ),
        (
            "arc of 2^32 - 1",
            vec![0x06, 0x06, 0x2a, 0x8f, 0xff, 0xff, 0xff, 0x7f],
            Verdict::Accepted,
            0,
        ),
        (
            "arc of 2^32",
            vec![0x06, 0x06, 0x2a, 0x90, 0x80, 0x80, 0x80, 0x00],
            Verdict::Accepted,
            1,
        ),
        (
            "subidentifier of six octets",
            vec![0x06, 0x07, 0x2a, 0x81, 0x80, 0x80, 0x80, 0x80, 0x00],
            Verdict::Accepted,
            1,
        ),
        (
            "leading 0x80 in five octets",
            vec![0x06, 0x06, 0x2a, 0x80, 0x80, 0x80, 0x80, 0x01],
            Verdict::Accepted,
            1,
        ),
        (
            "arc of 2^32 - 1 and arc of 2^32 in one SEQUENCE",
            vec![
                0x30, 0x10, 0x06, 0x06, 0x2a, 0x8f, 0xff, 0xff, 0xff, 0x7f, 0x06, 0x06, 0x2a, 0x90,
                0x80, 0x80, 0x80, 0x00,
            ],
            Verdict::Accepted,
            1,
        ),
        (
            "object identifier, then a length past the parent",
            vec![0x30, 0x06, 0x06, 0x00, 0x04, 0x03, 0x00, 0x00],
            Verdict::Refused(Refusal::Truncated),
            1,
        ),
    ];
    for (name, input, verdict, mapped) in &cases {
        assert_eq!(testpki(input), *verdict, "{name}");
        assert_eq!(compare(name, input)?, *mapped, "{name}");
    }
    Ok(())
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    #[test]
    fn the_walks_agree_on_variants_of_the_corpus(
        pick in any::<prop::sample::Index>(),
        position in any::<prop::sample::Index>(),
        octet in any::<u8>(),
        cut in any::<prop::sample::Index>(),
    ) {
        let artefacts = der_artefacts().map_err(TestCaseError::fail)?;
        prop_assume!(!artefacts.is_empty());
        let artefact = pick.get(artefacts);
        let mut changed = artefact.clone();
        let at = position.index(changed.len());
        if let Some(byte) = changed.get_mut(at) {
            *byte = octet;
        }
        compare("changed octet", &changed).map_err(TestCaseError::fail)?;
        let truncated = artefact.get(..cut.index(artefact.len())).unwrap_or_default();
        compare("truncated", truncated).map_err(TestCaseError::fail)?;
        let mut extended = artefact.clone();
        extended.push(octet);
        compare("extended", &extended).map_err(TestCaseError::fail)?;
    }

    #[test]
    fn the_walks_agree_on_any_bytes(bytes in proptest::collection::vec(any::<u8>(), 0..64)) {
        compare("bytes", &bytes).map_err(TestCaseError::fail)?;
    }

    #[test]
    fn the_walks_agree_on_headers(
        identifier in prop::sample::select(vec![0x04u8, 0x05, 0x06, 0x1f, 0x24, 0x26, 0x30, 0x31, 0xa0, 0xbf]),
        rest in proptest::collection::vec(
            prop::sample::select(vec![0x00u8, 0x01, 0x02, 0x03, 0x7f, 0x80, 0x81, 0x82, 0x84, 0x85, 0xff, 0x30, 0x06]),
            0..24,
        ),
    ) {
        let mut input = vec![identifier];
        input.extend(rest);
        compare("header", &input).map_err(TestCaseError::fail)?;
    }
}
