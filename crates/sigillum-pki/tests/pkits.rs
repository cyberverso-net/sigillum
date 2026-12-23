//! The harness of the NIST Public Key Interoperability Test Suite (PKITS),
//! without the suite: the listing of its test cases, the recorded source
//! and digests, the location of the cache and the checks of the files in
//! it, run on files that the tests write. The suite itself is checked by
//! the test target `pkits_suite`, which runs only when it is named.

#[path = "pkits/cases.rs"]
mod cases;
#[path = "pkits/harness.rs"]
mod harness;

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use cases::{CASES, Case, Expected, SECTIONS};
use harness::{Error, Source};
use sha2::{Digest, Sha256};

type TestResult = Result<(), Box<dyn std::error::Error>>;

/// A directory under the temporary directory of the system, removed when
/// dropped.
struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Result<Self, std::io::Error> {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let path = std::env::temp_dir().join(format!(
            "sigillum-pkits-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        if path.exists() {
            fs::remove_dir_all(&path)?;
        }
        fs::create_dir_all(&path)?;
        Ok(Self(path))
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn repository() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn write(path: &Path, contents: &[u8]) -> Result<(), std::io::Error> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(path, contents)
}

fn sha256(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

/// A cache with an archive and a data directory of two files, and the
/// source whose digests match them.
fn cache(scratch: &Scratch) -> Result<Source, Box<dyn std::error::Error>> {
    let archive = b"not a real archive".as_slice();
    write(&scratch.path().join(harness::ARCHIVE), archive)?;
    let data = scratch.path().join(harness::DATA);
    write(&data.join("certs/A.crt"), b"first")?;
    write(&data.join("smime/B.eml"), b"second")?;
    let tree = harness::tree_digest(&data)?;
    Ok(Source {
        archive_url: "https://csrc.nist.gov/example.zip".to_owned(),
        archive_sha256: sha256(archive),
        tree_sha256: tree,
    })
}

// The listing.

#[test]
fn the_listing_has_the_sixteen_sections_of_chapter_4() {
    let numbers: Vec<&str> = SECTIONS.iter().map(|section| section.number).collect();
    let wanted: Vec<String> = (1..=16).map(|n| format!("4.{n}")).collect();
    assert_eq!(numbers, wanted);
    assert_eq!(SECTIONS[0].title, "Signature Verification");
    assert_eq!(SECTIONS[3].title, "Basic Certificate Revocation Tests");
    assert_eq!(SECTIONS[12].title, "Name Constraints");
    assert_eq!(SECTIONS[15].title, "Private Certificate Extensions");
}

#[test]
fn the_listing_has_the_number_of_cases_of_each_section() {
    // Counted in sections 4.1 to 4.16 of the PKITS document, version 1.0.1.
    let wanted = [6, 8, 11, 21, 8, 17, 5, 20, 8, 14, 11, 10, 38, 35, 10, 2];
    let counts: Vec<usize> = SECTIONS
        .iter()
        .map(|section| {
            CASES
                .iter()
                .filter(|case| case.section() == section.number)
                .count()
        })
        .collect();
    assert_eq!(counts, wanted);
    assert_eq!(CASES.len(), 224);
}

#[test]
fn the_cases_of_each_section_are_numbered_from_one_in_order() {
    for section in SECTIONS.iter() {
        let numbers: Vec<&str> = CASES
            .iter()
            .filter(|case| case.section() == section.number)
            .map(|case| case.number)
            .collect();
        let wanted: Vec<String> = (1..=numbers.len())
            .map(|n| format!("{}.{n}", section.number))
            .collect();
        assert_eq!(numbers, wanted, "section {}", section.number);
    }
}

#[test]
fn every_title_ends_with_the_test_number_and_is_unique() {
    let mut titles = std::collections::BTreeSet::new();
    for case in CASES.iter() {
        let last = case.number.rsplit('.').next().unwrap_or_default();
        assert!(
            case.title.ends_with(&format!(" Test{last}")),
            "{} {}",
            case.number,
            case.title
        );
        assert!(titles.insert(case.title), "{} repeated", case.title);
    }
}

#[test]
fn a_title_that_says_valid_or_invalid_agrees_with_the_expected_result() {
    for case in CASES.iter() {
        if case.title.starts_with("Valid ") {
            assert_eq!(case.expected, Expected::Valid, "{}", case.number);
        } else if case.title.starts_with("Invalid ") {
            assert_eq!(case.expected, Expected::Invalid, "{}", case.number);
        }
    }
}

#[test]
fn the_cases_without_valid_or_invalid_in_their_title_are_those_of_the_document() {
    // Their expected results under the default settings of section 3, read
    // from the text of each case.
    let wanted = [
        ("4.4.1", Expected::Invalid),
        ("4.8.1", Expected::Valid),
        ("4.8.2", Expected::Valid),
        ("4.8.3", Expected::Valid),
        ("4.8.4", Expected::Invalid),
        ("4.8.5", Expected::Invalid),
        ("4.8.6", Expected::Valid),
        ("4.8.7", Expected::Invalid),
        ("4.8.8", Expected::Invalid),
        ("4.8.9", Expected::Invalid),
        ("4.8.10", Expected::Valid),
        ("4.8.11", Expected::Valid),
        ("4.8.12", Expected::Invalid),
        ("4.8.13", Expected::Valid),
        ("4.8.14", Expected::Valid),
        ("4.8.15", Expected::Valid),
        ("4.8.16", Expected::Valid),
        ("4.8.17", Expected::Valid),
        ("4.8.18", Expected::Valid),
        ("4.8.19", Expected::Valid),
        ("4.8.20", Expected::Valid),
        ("4.12.3", Expected::Valid),
    ];
    let found: Vec<(&str, Expected)> = CASES
        .iter()
        .filter(|case| !case.title.starts_with("Valid ") && !case.title.starts_with("Invalid "))
        .map(|case| (case.number, case.expected))
        .collect();
    assert_eq!(found, wanted);
}

#[test]
fn the_listing_counts_the_valid_and_invalid_cases() {
    let valid = CASES
        .iter()
        .filter(|case| case.expected == Expected::Valid)
        .count();
    let invalid = CASES
        .iter()
        .filter(|case| case.expected == Expected::Invalid)
        .count();
    assert_eq!((valid, invalid), (103, 121));
}

#[test]
fn the_message_file_of_a_case_is_named_after_its_title() {
    let find = |number: &str| CASES.iter().find(|case| case.number == number);
    let name = |case: Option<&Case>| case.map(Case::message_file);
    assert_eq!(
        name(find("4.1.1")).as_deref(),
        Some("smime/SignedValidSignaturesTest1.eml")
    );
    assert_eq!(
        name(find("4.11.7")).as_deref(),
        Some("smime/SignedValidSelfIssuedinhibitPolicyMappingTest7.eml")
    );
    assert_eq!(
        name(find("4.15.10")).as_deref(),
        Some("smime/SignedInvaliddeltaCRLTest10.eml")
    );
    let mut files = std::collections::BTreeSet::new();
    for case in CASES.iter() {
        assert!(files.insert(case.message_file()), "{}", case.number);
    }
}

#[test]
fn the_listing_names_each_section_and_case_with_its_expected_result() {
    let listing = harness::listing(&SECTIONS, &CASES);
    assert!(listing.contains("4.1 Signature Verification (6 cases)\n"));
    assert!(listing.contains("  4.1.1 Valid Signatures Test1: valid\n"));
    assert!(listing.contains("  4.4.1 Missing CRL Test1: invalid\n"));
    assert!(listing.contains("4.16 Private Certificate Extensions (2 cases)\n"));
    assert!(listing.ends_with("224 cases: 103 valid, 121 invalid\n"));
    assert_eq!(listing.lines().count(), 16 + 224 + 1);
}

// The recorded source.

#[test]
fn the_recorded_source_is_the_archive_of_nist() -> TestResult {
    let source = Source::parse(harness::SOURCE)?;
    assert_eq!(
        source.archive_url,
        "https://csrc.nist.gov/CSRC/media/Projects/PKI-Testing/documents/PKITS_data.zip"
    );
    assert_eq!(
        harness::hex(&source.archive_sha256),
        "592f66030d2eff80fced7ad022e197d96b7ee4ccce7da9df9c9b2007b1665665"
    );
    Ok(())
}

#[test]
fn a_source_without_a_digest_is_refused() {
    let digest = "ab".repeat(32);
    let text = format!("archive-url https://example.org/a.zip\ntree-sha256 {digest}\n");
    let error = Source::parse(&text);
    assert!(
        matches!(&error, Err(Error::Source(reason)) if reason.contains("archive-sha256")),
        "{error:?}"
    );
}

#[test]
fn a_source_with_a_digest_that_is_not_sixty_four_hex_digits_is_refused() {
    let digest = "ab".repeat(32);
    for bad in [
        &digest[1..],
        "zz".repeat(32).as_str(),
        &digest.to_uppercase(),
    ] {
        let text = format!(
            "archive-url https://example.org/a.zip\narchive-sha256 {bad}\ntree-sha256 {digest}\n"
        );
        assert!(
            matches!(Source::parse(&text), Err(Error::Source(_))),
            "{bad}"
        );
    }
}

#[test]
fn a_source_with_an_unknown_or_repeated_key_is_refused() {
    let digest = "ab".repeat(32);
    let base = format!(
        "archive-url https://example.org/a.zip\narchive-sha256 {digest}\ntree-sha256 {digest}\n"
    );
    assert!(Source::parse(&base).is_ok());
    let unknown = format!("{base}colour blue\n");
    assert!(matches!(Source::parse(&unknown), Err(Error::Source(_))));
    let repeated = format!("{base}tree-sha256 {digest}\n");
    assert!(matches!(Source::parse(&repeated), Err(Error::Source(_))));
}

#[test]
fn comments_and_blank_lines_of_the_source_are_ignored() {
    let digest = "cd".repeat(32);
    let text = format!(
        "# a comment\n\narchive-url https://example.org/a.zip\n# another\narchive-sha256 {digest}\ntree-sha256 {digest}\n"
    );
    let source = Source::parse(&text);
    assert!(matches!(source, Ok(Source { archive_sha256, .. }) if archive_sha256 == [0xcd; 32]));
}

// The location of the cache.

#[test]
fn no_cache_directory_is_refused_with_the_steps_to_get_the_suite() {
    let error = harness::locate(None, &repository());
    let Err(error) = error else {
        unreachable!("no directory was given")
    };
    assert!(matches!(error, Error::NotConfigured));
    let message = error.to_string();
    assert!(message.contains(harness::DIR_VARIABLE), "{message}");
    assert!(
        message.contains(".github/scripts/pkits-fetch.sh"),
        "{message}"
    );
}

#[test]
fn an_empty_cache_directory_variable_is_refused() {
    let error = harness::locate(Some("".into()), &repository());
    assert!(matches!(error, Err(Error::NotConfigured)));
}

#[test]
fn a_cache_directory_that_does_not_exist_is_refused() -> TestResult {
    let scratch = Scratch::new()?;
    let missing = scratch.path().join("absent");
    let error = harness::locate(Some(missing.clone().into()), &repository());
    let Err(error) = error else {
        unreachable!("the directory does not exist")
    };
    assert!(matches!(&error, Error::Missing(path) if *path == missing));
    let message = error.to_string();
    assert!(
        message.contains(".github/scripts/pkits-fetch.sh"),
        "{message}"
    );
    Ok(())
}

#[test]
fn a_cache_directory_inside_the_repository_is_refused() {
    let inside = repository().join("crates");
    let error = harness::locate(Some(inside.into()), &repository());
    assert!(matches!(error, Err(Error::InsideRepository(_))));
    let root = harness::locate(Some(repository().into()), &repository());
    assert!(matches!(root, Err(Error::InsideRepository(_))));
}

#[test]
fn a_cache_directory_that_holds_other_files_is_refused() -> TestResult {
    let scratch = Scratch::new()?;
    write(&scratch.path().join("data/file"), b"mine")?;
    let error = harness::locate(Some(scratch.path().into()), &repository());
    let Err(error) = error else {
        unreachable!("the directory holds a file that is not of PKITS")
    };
    assert!(matches!(&error, Error::NotACache(path) if *path == scratch.path().canonicalize()?));
    let message = error.to_string();
    assert!(message.contains("not of PKITS"), "{message}");
    Ok(())
}

#[test]
fn a_cache_directory_that_holds_only_the_cache_is_accepted() -> TestResult {
    let scratch = Scratch::new()?;
    write(&scratch.path().join(harness::ARCHIVE), b"")?;
    write(&scratch.path().join(harness::DATA).join("certs/A.crt"), b"")?;
    let found = harness::locate(Some(scratch.path().into()), &repository())?;
    assert_eq!(found, scratch.path().canonicalize()?);
    Ok(())
}

#[test]
fn the_unpacked_files_have_a_name_of_their_own() {
    // Not a name as common as "data", which the fetch script would replace.
    assert_eq!(harness::DATA, "PKITS_data");
    assert_eq!(harness::ARCHIVE, "PKITS_data.zip");
}

#[test]
fn a_cache_directory_outside_the_repository_is_accepted() -> TestResult {
    let scratch = Scratch::new()?;
    let found = harness::locate(Some(scratch.path().into()), &repository())?;
    assert_eq!(found, scratch.path().canonicalize()?);
    Ok(())
}

// The checks of the cache.

#[test]
fn a_cache_whose_digests_match_is_accepted() -> TestResult {
    let scratch = Scratch::new()?;
    let source = cache(&scratch)?;
    let data = harness::verify(scratch.path(), &source)?;
    assert_eq!(data, scratch.path().join(harness::DATA));
    Ok(())
}

#[test]
fn a_cache_without_the_archive_is_refused() -> TestResult {
    let scratch = Scratch::new()?;
    let source = cache(&scratch)?;
    let archive = scratch.path().join(harness::ARCHIVE);
    fs::remove_file(&archive)?;
    let error = harness::verify(scratch.path(), &source);
    assert!(matches!(error, Err(Error::Missing(path)) if path == archive));
    Ok(())
}

#[test]
fn a_cache_without_the_data_directory_is_refused() -> TestResult {
    let scratch = Scratch::new()?;
    let source = cache(&scratch)?;
    let data = scratch.path().join(harness::DATA);
    fs::remove_dir_all(&data)?;
    let error = harness::verify(scratch.path(), &source);
    assert!(matches!(error, Err(Error::Missing(path)) if path == data));
    Ok(())
}

#[test]
fn an_archive_with_a_wrong_digest_is_refused() -> TestResult {
    let scratch = Scratch::new()?;
    let source = cache(&scratch)?;
    write(&scratch.path().join(harness::ARCHIVE), b"another archive")?;
    let error = harness::verify(scratch.path(), &source);
    let Err(error) = error else {
        unreachable!("the archive was changed")
    };
    assert!(
        matches!(&error, Error::DigestMismatch { what, expected, actual }
            if what == harness::ARCHIVE
                && *expected == source.archive_sha256
                && *actual == sha256(b"another archive"))
    );
    let message = error.to_string();
    assert!(
        message.contains(&harness::hex(&source.archive_sha256)),
        "{message}"
    );
    assert!(
        message.contains(".github/scripts/pkits-fetch.sh"),
        "{message}"
    );
    Ok(())
}

#[test]
fn a_changed_file_in_the_data_directory_is_refused() -> TestResult {
    let scratch = Scratch::new()?;
    let source = cache(&scratch)?;
    write(
        &scratch.path().join(harness::DATA).join("certs/A.crt"),
        b"First",
    )?;
    let error = harness::verify(scratch.path(), &source);
    assert!(matches!(error, Err(Error::DigestMismatch { what, .. }) if what == harness::DATA));
    Ok(())
}

#[test]
fn an_added_file_in_the_data_directory_is_refused() -> TestResult {
    let scratch = Scratch::new()?;
    let source = cache(&scratch)?;
    write(&scratch.path().join(harness::DATA).join("certs/C.crt"), b"")?;
    let error = harness::verify(scratch.path(), &source);
    assert!(matches!(error, Err(Error::DigestMismatch { what, .. }) if what == harness::DATA));
    Ok(())
}

#[test]
fn the_tree_digest_depends_on_names_and_contents_not_on_the_order_of_creation() -> TestResult {
    let first = Scratch::new()?;
    write(&first.path().join("b/x"), b"1")?;
    write(&first.path().join("a"), b"2")?;
    let second = Scratch::new()?;
    write(&second.path().join("a"), b"2")?;
    write(&second.path().join("b/x"), b"1")?;
    let digest = harness::tree_digest(first.path())?;
    assert_eq!(digest, harness::tree_digest(second.path())?);

    // The definition: for each file, in the byte order of its path with /
    // between components, the path, a zero octet, the length as eight
    // octets, big-endian, and the contents.
    let mut wanted = Sha256::new();
    for (path, contents) in [(&b"a"[..], &b"2"[..]), (b"b/x", b"1")] {
        wanted.update(path);
        wanted.update([0]);
        wanted.update((contents.len() as u64).to_be_bytes());
        wanted.update(contents);
    }
    assert_eq!(digest, <[u8; 32]>::from(wanted.finalize()));

    fs::rename(second.path().join("b/x"), second.path().join("b/y"))?;
    assert_ne!(digest, harness::tree_digest(second.path())?);
    Ok(())
}

#[test]
fn an_empty_directory_does_not_change_the_tree_digest() -> TestResult {
    let scratch = Scratch::new()?;
    write(&scratch.path().join("a"), b"2")?;
    let digest = harness::tree_digest(scratch.path())?;
    fs::create_dir(scratch.path().join("empty"))?;
    assert_eq!(digest, harness::tree_digest(scratch.path())?);
    Ok(())
}

#[cfg(unix)]
#[test]
fn a_symbolic_link_in_the_data_directory_is_refused() -> TestResult {
    let scratch = Scratch::new()?;
    write(&scratch.path().join("a"), b"2")?;
    std::os::unix::fs::symlink(scratch.path().join("a"), scratch.path().join("b"))?;
    let error = harness::tree_digest(scratch.path());
    assert!(matches!(error, Err(Error::NotRegular(path)) if path == scratch.path().join("b")));
    Ok(())
}

#[test]
fn a_case_without_its_message_file_is_named() -> TestResult {
    let scratch = Scratch::new()?;
    let first = &CASES[0];
    let second = &CASES[1];
    write(&scratch.path().join(first.message_file()), b"")?;
    let error = harness::check_cases(scratch.path(), &CASES[..2]);
    assert!(matches!(&error, Err(Error::MissingCase(number)) if *number == second.number));
    write(&scratch.path().join(second.message_file()), b"")?;
    harness::check_cases(scratch.path(), &CASES[..2])?;
    Ok(())
}

#[test]
fn every_error_says_what_to_do() {
    let errors = [
        Error::NotConfigured,
        Error::Missing(PathBuf::from("/x")),
        Error::InsideRepository(PathBuf::from("/x")),
        Error::DigestMismatch {
            what: harness::ARCHIVE.to_owned(),
            expected: [0; 32],
            actual: [1; 32],
        },
        Error::NotRegular(PathBuf::from("/x")),
        Error::MissingCase("4.1.1"),
        Error::NotACache(PathBuf::from("/x")),
        Error::Io(
            PathBuf::from("/x"),
            std::io::Error::from(std::io::ErrorKind::NotFound),
        ),
        Error::Source("reason".to_owned()),
    ];
    for error in errors {
        let message = error.to_string();
        assert!(message.starts_with("PKITS"), "{message}");
        assert!(
            message.contains(".github/scripts/pkits-fetch.sh"),
            "{message}"
        );
        assert_eq!(format!("{error:?}"), message);
    }
}
