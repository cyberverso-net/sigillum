//! Decodes each certificate whose path is read from standard input, one
//! path per line, with [`Certificate::from_der`] and [`Limits::default`],
//! and prints one line per certificate, its fields separated by tabs:
//!
//! - the path, `accepted`, and the deviations recorded, each as
//!   `Kind@offset`, separated by commas;
//! - or the path, `refused`, the kind of the error and its message.
//!
//! The scheduled workflow `certificates-in-use.yml` runs it over the
//! certificates of the EU trusted lists and of the Mozilla root store. A
//! file that cannot be read ends the run with an error. At most one octet
//! more than the size limit of a certificate is read from a file, so that
//! a larger file is refused as a limit exceeded without being read whole.
//!
//! ```text
//! find certificates -name '*.der' | cargo run --example decode_certificates -p sigillum-pki
//! ```

use std::fs::File;
use std::io::{self, BufRead, BufWriter, Read, Write};

use sigillum_pki::{Certificate, InputKind, Limits};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let limits = Limits::default();
    let most = limits.input_size(InputKind::Certificate).saturating_add(1);
    let mut out = BufWriter::new(io::stdout().lock());
    for line in io::stdin().lock().lines() {
        let path = line?;
        if path.is_empty() {
            continue;
        }
        let mut der = Vec::new();
        File::open(&path)
            .and_then(|file| file.take(most).read_to_end(&mut der))
            .map_err(|error| format!("{path}: {error}"))?;
        match Certificate::from_der(&der, &limits) {
            Ok(certificate) => {
                let records: Vec<String> = certificate
                    .deviations()
                    .iter()
                    .map(|deviation| format!("{:?}@{}", deviation.kind(), deviation.offset()))
                    .collect();
                writeln!(out, "{path}\taccepted\t{}", records.join(","))?;
            }
            Err(error) => {
                writeln!(
                    out,
                    "{path}\trefused\t{:?}\t{}",
                    error.kind(),
                    error.message()
                )?;
            }
        }
    }
    out.flush()?;
    Ok(())
}
