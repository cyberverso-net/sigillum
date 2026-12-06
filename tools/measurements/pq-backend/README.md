# Post-quantum backend measurements

Small Rust programs and scripts that produce the evidence of [ADR-0031](../../../docs/design/adr/0031-post-quantum-backend-crates.md) on the candidate crates for ML-DSA, ML-KEM and SLH-DSA. Each Rust program is a Cargo workspace of its own, outside the sigillum workspace, so that no candidate crate enters the dependency graph of sigillum, its `Cargo.lock`, `cargo deny` or `cargo vet`.

| Program | What it measures | Criterion of ADR-0031 |
| --- | --- | --- |
| `size.sh`, with the package in this directory | The binary size that each candidate adds, for `wasm32-unknown-unknown` and for `aarch64-apple-ios` | 7 |
| `acvp/` | Whether each candidate gives the expected result on the NIST ACVP vectors of the public-key operations | 5 |
| `unsafe.sh`, with `unsafe-count/` | The uses of `unsafe` in the resolved dependency tree of each candidate, as added to `sigillum-pki`, and the generation of `digest` and `der` in it | 1 |
| `graph.sh` | Targets, duplicated crates, `cargo deny` and `cargo vet` with each set of candidates added to a throwaway copy of the repository | 2, 3, 6 |
| `lints/` | Whether the proposed `clippy.toml` entries report every use of a private-key operation | 8 |
| `testpki-demo/`, with `run-testpki-demo.sh` | Whether `ml-dsa` and `ml-kem` work with the `der` 0.7 builders of `sigillum-testpki`, checked by OpenSSL | 3 |

The code is written for sigillum and licensed like the rest of the repository, under Apache-2.0 OR MIT. The crates assessed are resolved by Cargo from crates.io, at the exact versions in each `Cargo.toml`, with the `Cargo.lock` committed beside it.

## Candidates

| Project | ML-DSA (FIPS 204) | ML-KEM (FIPS 203) | SLH-DSA (FIPS 205) |
| --- | --- | --- | --- |
| RustCrypto | `ml-dsa` 0.1.2 | `ml-kem` 0.3.4 | `slh-dsa` 0.2.0 |
| integritychain | `fips204` 0.5.0 | `fips203` 0.5.0 | `fips205` 0.5.0 |
| Cryspen | `libcrux-ml-dsa` 0.0.12 | `libcrux-ml-kem` 0.0.12 | None published |

## Binary size

The protocol of [measurements.md](../../../docs/project/measurements.md), section *Binary size*, measures a stack inside an otherwise empty application. A backend crate is a part of a stack, so this harness applies the row for desktop native code to the target binaries instead: the size of the stripped release binary with and without the crate.

The baseline program computes SHA-512 and SHA3-512 with `sha2` 0.11.1 and `sha3` 0.12.0, the digests that `sigillum-pki` already depends on, so that code shared with them is not counted as added. Each feature then adds the operations that sigillum needs from one candidate and nothing else:

- ML-DSA: verification of pure ML-DSA with an empty context string (RFC 9882, section 3.2), for ML-DSA-44, ML-DSA-65 and ML-DSA-87;
- ML-KEM: decoding and checking the encapsulation key (FIPS 203, section 7.2), then encapsulation, for ML-KEM-512, ML-KEM-768 and ML-KEM-1024;
- SLH-DSA: verification of pure SLH-DSA with an empty context string, for the twelve parameter sets of FIPS 205.

The inputs come from `std::hint::black_box`, so the compiler cannot evaluate the operations at build time. Key generation, signing and decapsulation are never called, so the linker drops them, as it would in a library crate that never calls them. The programs are built, not run. Each input is cut to the length that the parameter set requires; an input of the wrong length would be refused before the operation, and the linker would then drop the code being measured. The tests of the program check that every parameter set of every candidate reaches its operation, and, for SLH-DSA, that the key and signature lengths are those of FIPS 205, Table 2:

```
cargo test --locked --release --target-dir target \
  --features ml-dsa,ml-kem,slh-dsa,fips203,fips204,fips205,libcrux-ml-dsa,libcrux-ml-kem
```

The release profile sets `opt-level = "s"`, `lto = true`, `codegen-units = 1`, `panic = "abort"` and `strip = true`. Default features are off except for `slh-dsa`, whose `alloc` feature alone does not build in 0.2.0; the default features of `slh-dsa` are `alloc` and `pkcs8/alloc`. `libcrux-ml-dsa` and `libcrux-ml-kem` turn on their 128-bit SIMD code in their build scripts on every `aarch64` target, so the iOS figures include it.

The figures are uncompressed sizes. For iOS, the section total is an installed size of the code, before App Store compression and thinning. For `wasm32`, the module file is both what is installed and, without HTTP compression, what is downloaded. No compressed download size is measured.

On `aarch64-apple-ios`, the segments of a Mach-O binary are aligned on 16 KiB pages, so the file size moves in steps of 16,384 bytes. The script therefore also reports the total size of the sections of the binary, without zero-filled sections, as `xcrun size -m` lists them. The section figures are the ones to compare.

```
./size.sh wasm32-unknown-unknown aarch64-apple-ios
```

`size.sh` builds into `target/` beside it, whatever `CARGO_TARGET_DIR` says. The targets must be installed with rustup. The iOS binary is linked, so the build needs Xcode with the iOS SDK. No Android NDK was available, so the Android target was checked by `graph.sh` and not measured.

## ACVP vectors

`acvp/fetch.sh` downloads three vector files from a fixed commit of [ACVP-Server](https://github.com/usnistgov/ACVP-Server), `c719d09ba78c58c8a2083f0967c23fafb2e088bc` of 2026-12-01, and checks their SHA-256 digests. They total about 37 MB. NIST provides them as a public service, under the notice in the README of that repository, which has no licence file; as ADR-0014 requires for test suites without a clear licence, they are not committed.

| File | Groups run |
| --- | --- |
| `ML-DSA-sigVer-FIPS204/internalProjection.json` | External interface with pure ML-DSA and a context string; internal interface with the message; internal interface with the message representative µ. HashML-DSA groups are skipped, because sigillum refuses HashML-DSA |
| `ML-KEM-encapDecap-FIPS203/internalProjection.json` | `encapsulation`, which compares the ciphertext and the shared key for the given randomness; `encapsulationKeyCheck`, the check of FIPS 203, section 7.2. Decapsulation groups are skipped |
| `SLH-DSA-sigVer-FIPS205/internalProjection.json` | External interface with pure SLH-DSA and a context string; internal interface. HashSLH-DSA groups are skipped |

An interface that a crate does not offer by default is not run for it: `libcrux-ml-dsa` 0.0.12 has its internal interface behind its `acvp` feature and no interface for µ, so only its external interface is run. On `aarch64`, the build scripts of the `libcrux` crates turn on their 128-bit SIMD code, so a run on `aarch64-apple-darwin` exercises that code.

`fetch.sh` downloads each file under a temporary name and moves it into place only if its SHA-256 digest matches; on a mismatch it deletes the file and fails. It uses `shasum`, or `sha256sum` where `shasum` is missing. The runner prints the compiler version and the target, recorded by its build script, and the ACVP-Server commit, then one line per candidate and group. It stops on a parameter set it does not know, and exits with status 1 if any test fails.

```
cd acvp
./fetch.sh
cargo run --locked --release --quiet > ../results/2026-12-06/acvp.txt
```

## `unsafe` in the dependency tree

`unsafe.sh <directory> <target>...` makes an unchanged copy of the repository at `HEAD`, with `git archive`, and one copy for each candidate, `ml-dsa`, `ml-kem`, both together, `slh-dsa`, `fips203`, `fips204`, `fips205`, `libcrux-ml-dsa` and `libcrux-ml-kem`, with the candidate added to `sigillum-pki` at an exact version (`=`), with the features of ADR-0031. It prints the tree hash of the copied `HEAD`, which identifies the copy, the commit, for information only, and the Cargo version, then, for each copy and target, runs `unsafe-count`, which:

- takes the tree of `sigillum-pki` from `cargo tree -p sigillum-pki --target <target> -e normal,build --no-dedupe --prefix depth`, with the features that Cargo resolves when it builds `sigillum-pki`, and keeps the part under the candidate;
- marks each crate, by name and version, as absent from the tree of `sigillum-pki` in the unchanged copy, there at build time only, or there at run time, and as build time each crate reached only through a procedural macro or a build dependency; a crate at run time that was absent or at build time only in the unchanged copy is new at run time;
- walks the module tree of the library or procedural macro target of each crate: the root file that `cargo metadata` gives, and every file reached from it by an out-of-line `mod` declaration or by `include!` of a string literal. A declaration is followed to every file its `#[path]` attributes name, plain or inside `cfg_attr`, and also to its default file when it has no `#[path]` or only conditional ones. It follows every `mod` whatever its `cfg`, `cfg(test)` included, and a `mod` written in a `macro_rules!` body, which resolves where the macro expands, is looked for next to the definition and then at the crate root, and one whose name is a macro fragment, such as `mod $name;`, is listed as unresolved. Files that no `mod` reaches, such as fixtures read with `include_str!`, are not counted, symbolic links are not followed, and declarations that cannot be resolved are listed;
- splits each file into tokens with `proc-macro2`, which drops comments and keeps literals whole, and counts every identifier `unsafe`, inside macros too, as a block, function, implementation, trait, `extern` block or other, from the token after it;
- prints the resolved version of the roots and of every crate in the tree, each crate with at least one `unsafe`, the totals for the whole tree, for run time, for new crates and for new crates at run time, the unresolved declarations, and the versions of `digest` and `der` in the tree. A file that cannot be read or tokenised makes it fail.

The count is of occurrences of the keyword, not of lines or of unsafe operations, and a module is counted even when no target compiles it, so it is an upper bound for any one build. The `unsafe` of a procedural macro is mainly in templates that it emits into the crate that uses it: the count is of the templates, not of their expansions. It needs no tool beyond Cargo. The tests of `unsafe-count` run with `cargo test --locked` in its directory.

```
./unsafe.sh /path/to/new/directory aarch64-apple-ios wasm32-unknown-unknown > results/2026-12-06/unsafe.txt
```

## Dependency graph, `cargo deny` and `cargo vet`

`graph.sh <set> <directory>` makes a copy of the repository at `HEAD` in a new directory, with `git archive`, adds one set of candidates, at exact versions (`=`), to the `[dependencies]` of `sigillum-pki` or `sigillum-testpki` in that copy, and runs there:

- `cargo check` of the crate for `wasm32-unknown-unknown`, `aarch64-linux-android`, `aarch64-apple-ios`, `aarch64-apple-darwin`, `x86_64-unknown-linux-gnu` and `x86_64-pc-windows-msvc`, or for the host only for `sigillum-testpki`, which does not build for `wasm32` today;
- `cargo tree -d -p <crate> --target all --all-features`;
- `.github/scripts/check-library-graph.sh`;
- `cargo deny check`;
- `cargo vet --locked`.

The sets are `rustcrypto`, `integritychain` and `cryspen` for `sigillum-pki`, and `testpki-fips`, `testpki-rustcrypto` and `testpki-0.0.4` for `sigillum-testpki`; the script lists the lines it adds for each. The repository itself is not changed. `cargo vet` fetches the imported audits from the network.

```
./graph.sh rustcrypto /path/to/new/directory
```

## Private-key lints

`lints/clippy.toml` holds the entries that ADR-0031, criterion 8, proposes, and `lints/src/lib.rs` has one function for each use of a private-key type or operation, including calls on values whose type is never written. `lints/check.sh` runs `clippy` and fails unless it reports a use in every function, except in the functions whose names end in `_expected_miss`, which document a use the entries cannot report and must stay unreported. It also fails on any other diagnostic, such as the warning for an entry whose path does not resolve. It needs `jq`.

```
lints/check.sh
```

## Test PKI demonstration

`testpki-demo/` uses `ml-dsa` 0.1.2 and `ml-kem` 0.3.4, without their `pkcs8` feature, with the versions of `x509-cert`, `cms`, `der` and `spki` that `sigillum-testpki` uses. It builds an ML-DSA-87 root certificate, an ML-KEM-1024 certificate issued by it with `keyEncipherment` as its only key usage, and a CMS `SignedData` with signed attributes and SHA-512, through a signer adapter of the same shape as `CertSigner`. `run-testpki-demo.sh` runs it and verifies the result with OpenSSL 3.5 or later; the path of the OpenSSL binary may be given as argument. The root signs the `SignedData` itself, so the purpose check of `openssl cms -verify` is turned off.

```
./run-testpki-demo.sh /path/to/openssl
```

## Results of 2026-12-06

Measured on an Apple MacBook Pro (`MacBookPro18,4`), macOS 26.7.3, with rustc 1.100.1, Xcode 27.2, `cargo deny` 0.20.2, `cargo vet` 0.10.3 and OpenSSL 4.1.1. The raw output is in `results/2026-12-06`: `sizes.tsv` from `size.sh`, `acvp.txt` from the runner on `aarch64-apple-darwin`, and `unsafe.txt` from `unsafe.sh`. The figures, and the results of `graph.sh`, `lints/check.sh` and `run-testpki-demo.sh`, are copied into ADR-0031.

A result is reproduced by running the same commands at the same commit with the same toolchain. Another toolchain or another version of Xcode may change the sizes by a small amount.
