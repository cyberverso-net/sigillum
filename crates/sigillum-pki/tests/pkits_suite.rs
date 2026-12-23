//! The NIST Public Key Interoperability Test Suite (PKITS) itself: checks
//! the cache that `.github/scripts/pkits-fetch.sh` filled against the
//! recorded digests, checks that it holds every case of the listing, and
//! prints the listing.
//!
//! This target is not run by `cargo test`: `Cargo.toml` sets `test =
//! false` for it, so that the tests run without network. Name it to run
//! it:
//!
//! ```text
//! export SIGILLUM_PKITS_DIR=<a directory outside the repository>
//! .github/scripts/pkits-fetch.sh "$SIGILLUM_PKITS_DIR"
//! cargo test -p sigillum-pki --test pkits_suite -- --nocapture
//! ```
//!
//! Once named, it fails with the steps to get the suite when the cache is
//! not there or does not match; it never passes without the suite.

#[path = "pkits/cases.rs"]
mod cases;
#[path = "pkits/harness.rs"]
mod harness;

use std::path::Path;

use cases::{CASES, SECTIONS};
use harness::Source;

#[test]
fn the_suite_is_the_recorded_one_and_holds_every_case() -> Result<(), harness::Error> {
    let repository = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let dir = harness::locate(std::env::var_os(harness::DIR_VARIABLE), &repository)?;
    let source = Source::parse(harness::SOURCE)?;
    let data = harness::verify(&dir, &source)?;
    harness::check_cases(&data, &CASES)?;
    println!("PKITS from {}", source.archive_url);
    print!("{}", harness::listing(&SECTIONS, &CASES));
    Ok(())
}
