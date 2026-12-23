//! The harness of the NIST Public Key Interoperability Test Suite (PKITS).
//!
//! PKITS states no licence, so it is never committed (ADR-0014, ADR-0012).
//! `.github/scripts/pkits-fetch.sh` downloads its archive from NIST into a
//! cache directory outside the repository, checks the SHA-256 digest that
//! `source.txt` records, and unpacks it. The tests find the cache through
//! the environment variable `SIGILLUM_PKITS_DIR`, check the digest of the
//! archive again and the digest of the unpacked files, and read the files
//! only after both match. A cache that is missing, inside the repository,
//! holding other files, or different from the recorded one is an error
//! that says how to get the suite; it never makes a test pass.
//!
//! The tests that need the suite live in the test target `pkits_suite`,
//! which `cargo test` runs only when it is named, and which then fails
//! without the suite. The tests in `pkits.rs` run with every `cargo test`
//! and must stay offline: they check the harness on files that they write.
//!
//! The cache directory holds only:
//!
//! - `PKITS_data.zip`, the archive as downloaded;
//! - `PKITS_data/`, the files unpacked from it;
//! - while the fetch script runs, `PKITS_data.zip.partial` and
//!   `PKITS_data.partial`.

use std::ffi::OsString;
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

use super::cases::{Case, Expected, Section};

/// The recorded source and digests of the suite.
pub const SOURCE: &str = include_str!("source.txt");

/// The environment variable that names the cache directory.
pub const DIR_VARIABLE: &str = "SIGILLUM_PKITS_DIR";

/// The script that fills the cache directory, relative to the root of the
/// repository.
pub const FETCH_SCRIPT: &str = ".github/scripts/pkits-fetch.sh";

/// The name of the archive in the cache directory.
pub const ARCHIVE: &str = "PKITS_data.zip";

/// The name of the directory of the unpacked files in the cache directory.
pub const DATA: &str = "PKITS_data";

/// The entries that a cache directory may hold.
const CACHE_ENTRIES: [&str; 4] = [
    ARCHIVE,
    DATA,
    "PKITS_data.zip.partial",
    "PKITS_data.partial",
];

/// Why the suite cannot be used.
pub enum Error {
    /// `SIGILLUM_PKITS_DIR` is not set, or is empty.
    NotConfigured,
    /// A file or directory that the cache must hold is missing.
    Missing(PathBuf),
    /// The cache directory is inside the repository.
    InsideRepository(PathBuf),
    /// A digest differs from the recorded one.
    DigestMismatch {
        /// What was digested: the archive, or the data directory.
        what: String,
        /// The recorded digest.
        expected: [u8; 32],
        /// The digest computed.
        actual: [u8; 32],
    },
    /// An entry of the data directory that is neither a file nor a
    /// directory, such as a symbolic link.
    NotRegular(PathBuf),
    /// The message file of a case is missing from the data directory.
    MissingCase(&'static str),
    /// The cache directory holds entries other than the archive and the
    /// unpacked files, so it is not a cache that the fetch script filled.
    NotACache(PathBuf),
    /// A file of the cache could not be read.
    Io(PathBuf, std::io::Error),
    /// The recorded source cannot be read.
    Source(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotConfigured => write!(
                f,
                "PKITS is not available: set {DIR_VARIABLE} to a directory outside the repository"
            )?,
            Self::Missing(path) => write!(f, "PKITS: {} is missing", path.display())?,
            Self::InsideRepository(path) => write!(
                f,
                "PKITS: the cache directory {} is inside the repository, where nothing of PKITS may be",
                path.display()
            )?,
            Self::DigestMismatch {
                what,
                expected,
                actual,
            } => write!(
                f,
                "PKITS: the SHA-256 digest of {what} is {}, but {} is recorded",
                hex(actual),
                hex(expected)
            )?,
            Self::NotRegular(path) => write!(
                f,
                "PKITS: {} is neither a file nor a directory",
                path.display()
            )?,
            Self::MissingCase(number) => write!(
                f,
                "PKITS: the message file of case {number} is missing from the data directory"
            )?,
            Self::NotACache(path) => write!(
                f,
                "PKITS: {} holds files that are not of PKITS; choose a new or empty directory",
                path.display()
            )?,
            Self::Io(path, error) => {
                write!(f, "PKITS: {} cannot be read: {error}", path.display())?
            }
            Self::Source(reason) => write!(f, "PKITS: the recorded source is not valid: {reason}")?,
        }
        write!(
            f,
            ". Run {FETCH_SCRIPT} \"${DIR_VARIABLE}\" from the root of the repository to download, check and unpack the suite into the cache directory."
        )
    }
}

impl fmt::Debug for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

impl std::error::Error for Error {}

/// The recorded source and digests of the suite, from `source.txt`.
#[derive(Debug)]
pub struct Source {
    /// The location of the archive.
    pub archive_url: String,
    /// The SHA-256 digest of the archive.
    pub archive_sha256: [u8; 32],
    /// The digest of the unpacked files, as [`tree_digest`] computes it.
    pub tree_sha256: [u8; 32],
}

impl Source {
    /// Reads a source: one key and its value on each line, separated by a
    /// space, with blank lines and lines that begin with `#` ignored. Each
    /// of `archive-url`, `archive-sha256` and `tree-sha256` must appear
    /// once, and no other key.
    pub fn parse(text: &str) -> Result<Self, Error> {
        let mut url = None;
        let mut archive = None;
        let mut tree = None;
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let Some((key, value)) = line.split_once(' ') else {
                return Err(Error::Source(format!("the line {line:?} has no value")));
            };
            let slot = match key {
                "archive-url" => &mut url,
                "archive-sha256" => &mut archive,
                "tree-sha256" => &mut tree,
                _ => return Err(Error::Source(format!("the key {key:?} is not known"))),
            };
            if slot.replace(value.trim().to_owned()).is_some() {
                return Err(Error::Source(format!("the key {key:?} is repeated")));
            }
        }
        let missing = |key: &str| Error::Source(format!("the key {key:?} is missing"));
        Ok(Self {
            archive_url: url.ok_or_else(|| missing("archive-url"))?,
            archive_sha256: digest(&archive.ok_or_else(|| missing("archive-sha256"))?)?,
            tree_sha256: digest(&tree.ok_or_else(|| missing("tree-sha256"))?)?,
        })
    }
}

/// Reads a digest written as 64 lower-case hexadecimal digits.
fn digest(text: &str) -> Result<[u8; 32], Error> {
    let refused = || Error::Source(format!("{text:?} is not 64 lower-case hexadecimal digits"));
    let digits = text.as_bytes();
    if digits.len() != 64 {
        return Err(refused());
    }
    let value = |digit: u8| match digit {
        b'0'..=b'9' => Some(digit - b'0'),
        b'a'..=b'f' => Some(digit - b'a' + 10),
        _ => None,
    };
    let mut out = [0; 32];
    let (pairs, _) = digits.as_chunks::<2>();
    for (byte, &[high, low]) in out.iter_mut().zip(pairs) {
        let (Some(high), Some(low)) = (value(high), value(low)) else {
            return Err(refused());
        };
        *byte = high << 4 | low;
    }
    Ok(out)
}

/// Writes bytes as lower-case hexadecimal digits.
pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Finds the cache directory from the value of `SIGILLUM_PKITS_DIR`: it
/// must be set, name an existing directory that holds nothing but the
/// entries of a cache, and lie outside the repository. Returns its
/// canonical path.
pub fn locate(value: Option<OsString>, repository: &Path) -> Result<PathBuf, Error> {
    let Some(value) = value.filter(|value| !value.is_empty()) else {
        return Err(Error::NotConfigured);
    };
    let path = PathBuf::from(value);
    if !path.is_dir() {
        return Err(Error::Missing(path));
    }
    let path = path
        .canonicalize()
        .map_err(|error| Error::Io(path.clone(), error))?;
    let repository = repository
        .canonicalize()
        .map_err(|error| Error::Io(repository.to_owned(), error))?;
    if path.starts_with(&repository) {
        return Err(Error::InsideRepository(path));
    }
    let entries = fs::read_dir(&path).map_err(|error| Error::Io(path.clone(), error))?;
    for entry in entries {
        let entry = entry.map_err(|error| Error::Io(path.clone(), error))?;
        if !CACHE_ENTRIES.iter().any(|name| entry.file_name() == *name) {
            return Err(Error::NotACache(path));
        }
    }
    Ok(path)
}

/// Checks the cache directory against the recorded source: the digest of
/// the archive, then that of the data directory. Returns the path of the
/// data directory.
pub fn verify(dir: &Path, source: &Source) -> Result<PathBuf, Error> {
    let archive = dir.join(ARCHIVE);
    if !archive.is_file() {
        return Err(Error::Missing(archive));
    }
    let bytes = fs::read(&archive).map_err(|error| Error::Io(archive.clone(), error))?;
    let actual: [u8; 32] = Sha256::digest(&bytes).into();
    if actual != source.archive_sha256 {
        return Err(Error::DigestMismatch {
            what: ARCHIVE.to_owned(),
            expected: source.archive_sha256,
            actual,
        });
    }
    let data = dir.join(DATA);
    if !data.is_dir() {
        return Err(Error::Missing(data));
    }
    let actual = tree_digest(&data)?;
    if actual != source.tree_sha256 {
        return Err(Error::DigestMismatch {
            what: DATA.to_owned(),
            expected: source.tree_sha256,
            actual,
        });
    }
    Ok(data)
}

/// The digest of the files under a directory: SHA-256 over each file, in
/// the byte order of its path relative to the directory, with `/` between
/// components, of the path, a zero octet, the length of the file as eight
/// octets, big-endian, and its contents. Directories add nothing of their
/// own; any other kind of entry, such as a symbolic link, is refused.
pub fn tree_digest(dir: &Path) -> Result<[u8; 32], Error> {
    let mut files = Vec::new();
    collect(dir, "", &mut files)?;
    files.sort();
    let mut hasher = Sha256::new();
    for (name, path) in files {
        let contents = fs::read(&path).map_err(|error| Error::Io(path.clone(), error))?;
        hasher.update(name.as_bytes());
        hasher.update([0]);
        hasher.update((contents.len() as u64).to_be_bytes());
        hasher.update(&contents);
    }
    Ok(hasher.finalize().into())
}

fn collect(dir: &Path, prefix: &str, files: &mut Vec<(String, PathBuf)>) -> Result<(), Error> {
    let entries = fs::read_dir(dir).map_err(|error| Error::Io(dir.to_owned(), error))?;
    for entry in entries {
        let entry = entry.map_err(|error| Error::Io(dir.to_owned(), error))?;
        let path = entry.path();
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            return Err(Error::Io(
                path,
                std::io::Error::new(std::io::ErrorKind::InvalidData, "the name is not UTF-8"),
            ));
        };
        let name = format!("{prefix}{name}");
        let kind = fs::symlink_metadata(&path)
            .map_err(|error| Error::Io(path.clone(), error))?
            .file_type();
        if kind.is_dir() {
            collect(&path, &format!("{name}/"), files)?;
        } else if kind.is_file() {
            files.push((name, path));
        } else {
            return Err(Error::NotRegular(path));
        }
    }
    Ok(())
}

/// Checks that the data directory holds the message file of each case.
pub fn check_cases(data: &Path, cases: &[Case]) -> Result<(), Error> {
    match cases
        .iter()
        .find(|case| !data.join(case.message_file()).is_file())
    {
        Some(case) => Err(Error::MissingCase(case.number)),
        None => Ok(()),
    }
}

/// The listing of the cases by section, with their expected results, and
/// the totals.
pub fn listing(sections: &[Section], cases: &[Case]) -> String {
    let plural = |count: usize| if count == 1 { "case" } else { "cases" };
    let mut out = String::new();
    for section in sections {
        let members: Vec<&Case> = cases
            .iter()
            .filter(|case| case.section() == section.number)
            .collect();
        out.push_str(&format!(
            "{} {} ({} {})\n",
            section.number,
            section.title,
            members.len(),
            plural(members.len())
        ));
        for case in members {
            out.push_str(&format!(
                "  {} {}: {}\n",
                case.number,
                case.title,
                case.expected.word()
            ));
        }
    }
    let valid = cases
        .iter()
        .filter(|case| case.expected == Expected::Valid)
        .count();
    out.push_str(&format!(
        "{} {}: {valid} valid, {} invalid\n",
        cases.len(),
        plural(cases.len()),
        cases.len() - valid
    ));
    out
}
