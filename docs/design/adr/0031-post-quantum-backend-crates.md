# ADR-0031: Use the RustCrypto crates for ML-DSA and ML-KEM, and choose the SLH-DSA crate before stage C

- **Status:** Proposed
- **Date:** 2026-12-06
- **Issue:** #247

## Context

[ADR-0029](0029-adopt-a-staged-post-quantum-strategy.md), decision 8, leaves the choice of the crates that implement ML-DSA, ML-KEM and SLH-DSA to an ADR that amends [ADR-0010](0010-cryptographic-backend.md). The library needs public-key operations only:

| Operation | Specification | Parameter sets | Stage of ADR-0029 |
| --- | --- | --- | --- |
| ML-DSA verification, pure, with an empty context string | NIST FIPS 204 (August 2024), Algorithm 3; RFC 9881, RFC 9882, section 3.2 | ML-DSA-44, ML-DSA-65, ML-DSA-87 | A |
| Computation of the message representative µ for an external key holder | NIST FIPS 204 (August 2024), Algorithm 7, line 6; RFC 9882, section 5 | As above | B |
| ML-KEM encapsulation, with the encapsulation key check | NIST FIPS 203 (August 2024), section 7.2; RFC 9935; RFC 9936 | ML-KEM-512, ML-KEM-768, ML-KEM-1024 | A |
| SLH-DSA verification, pure | NIST FIPS 205 (August 2024), section 10.3; RFC 9814 | The twelve sets of FIPS 205 | C |

The test PKI must also generate ML-DSA and ML-KEM keys, certificates and a time-stamping authority. `sigillum-testpki` is built on the `der` 0.7 generation of the formats crates ([ADR-0025](0025-build-phase-1-on-der-0-8.md), rule 5), while the library is built on the `der` 0.8 generation.

Issue #247 sets eight criteria, which follow those of ADR-0010:

1. pure Rust, no C or C++ dependency, `unsafe` use stated;
2. builds for every target of [ADR-0002](0002-implement-in-rust.md), `wasm32-unknown-unknown` included, without the standard library where the library crates need that;
3. version, release status and maintenance; compatibility with the `der` 0.8 generation; what `sigillum-testpki` needs;
4. open and past advisories, and whether each concerns public-key operations;
5. the known-answer vectors the crate passes, and whether the ACVP vectors of NIST can be run against it in this repository;
6. licence, `cargo deny` and `cargo vet`;
7. binary size for one mobile target and for `wasm32`;
8. whether the public-key operations can be reached without compiling the private-key operations, and how `clippy.toml` would forbid the latter in library crates.

### Candidates

| Project | ML-DSA | ML-KEM | SLH-DSA |
| --- | --- | --- | --- |
| RustCrypto | `ml-dsa` 0.1.2 | `ml-kem` 0.3.4 | `slh-dsa` 0.2.0 |
| integritychain | `fips204` 0.5.0 | `fips203` 0.5.0 | `fips205` 0.5.0 |
| Cryspen (`libcrux`) | `libcrux-ml-dsa` 0.0.12 | `libcrux-ml-kem` 0.0.12 | None published |

`pqcrypto-mldsa` and `pqcrypto-mlkem` bind the C code of PQClean and fail criterion 1. RustSec also marks them unmaintained (RUSTSEC-2026-0166, RUSTSEC-2026-0161) and lists open advisories without a fix (RUSTSEC-2026-0586, RUSTSEC-2026-0585). `aws-lc-rs` is not part of the decision of ADR-0010, which leaves a provider based on a validated module to a separate ADR if a user needs it. A search of crates.io for `ml-dsa`, `ml-kem`, `slh-dsa`, `fips203`, `fips204`, `dilithium`, `kyber` and `sphincs` found further crates, among them bindings to C code (`oqs`, `pqcrypto-*`). Among the pure Rust crates it found, the candidates above have the most downloads for each algorithm; the others were not assessed.

### Sources

Every statement about a crate below was checked on 2026-12-06 against these sources:

- crates.io: the API of each crate (versions, dates, licences, owners, trusted publisher, declared minimum Rust version) and the published source of each version assessed;
- the repositories: `github.com/RustCrypto/signatures`, `github.com/RustCrypto/KEMs`, `github.com/integritychain/fips203`, `fips204` and `fips205`, `github.com/cryspen/libcrux`, including their GitHub security advisories;
- the RustSec advisory database, `github.com/rustsec/advisory-db` at commit `7720381ba9643c278c87f0a39c94c5e129d1522d` of 2026-12-05;
- `cargo deny` 0.20.2 and `cargo vet` 0.10.3, run on throwaway copies of this repository in which each project's crates were added to `sigillum-pki`, or to `sigillum-testpki` for the test PKI;
- the harness in [`tools/measurements/pq-backend`](../../../tools/measurements/pq-backend/README.md), with rustc 1.100.1: `size.sh` measures the binary size, `acvp/` runs the ACVP vectors, `unsafe.sh` counts `unsafe` over the dependency tree of each candidate for criterion 1, `graph.sh` makes the throwaway copies and runs the checks of criteria 2, 3 and 6 on them, `lints/check.sh` checks the `clippy.toml` entries of criterion 8, and `run-testpki-demo.sh` builds the test PKI demonstration of criterion 3 and verifies it with OpenSSL.

### Criterion 1: pure Rust and `unsafe`

All candidates are pure Rust, without C or C++ code and without build-time code generation from C.

| Crate | `unsafe` in the crate itself |
| --- | --- |
| `ml-dsa` 0.1.2 | None; `unsafe_code = "forbid"` |
| `ml-kem` 0.3.4 | None; `unsafe_code = "deny"` |
| `slh-dsa` 0.2.0 | None, without a lint |
| `fips203`, `fips204`, `fips205` 0.5.0 | None; `deny(unsafe_code)` |
| `libcrux-ml-dsa`, `libcrux-ml-kem` 0.0.12 | `deny(unsafe_code)` at the root, allowed in the SIMD modules: 35 and 50 uses of `unsafe` |

The comparison covers the whole resolved dependency tree of each candidate, as added to `sigillum-pki`, and not only the crate itself. `unsafe.sh` in the harness adds each candidate on its own, at an exact version, to a throwaway copy of the repository, takes its tree from `cargo tree -p sigillum-pki --target <target> -e normal,build --no-dedupe`, keeps the part under the candidate, and compares it with the tree of `sigillum-pki` in an unchanged copy. Its program `unsafe-count` walks the module tree of the library or procedural macro target of each crate in that part: the root file and every file reached from it by an out-of-line `mod` declaration, with every `#[path]` attribute it has, plain or inside `cfg_attr`, or by `include!`. It follows every `mod` whatever its `cfg`, so code for other targets, for other features and in the crate's own `cfg(test)` modules is counted too; files that no `mod` reaches, such as test fixtures read with `include_str!`, are not. It splits each file into tokens with `proc-macro2`, so that comments and literals are left out, and counts every occurrence of the `unsafe` keyword, in macros too, as a block, function, implementation, trait, `extern` block or other, such as `#[unsafe(no_mangle)]`. The figures are therefore an upper bound on the `unsafe` compiled for any one target, and they count keyword occurrences, not unsafe operations. A crate is marked build time when it is reached only through a procedural macro or a build dependency. The `unsafe` of a procedural macro is mainly in templates that it emits into the crate that uses it, where that code then runs: the count is of the templates in its source, not of their expansions. A crate that was in the baseline at build time only and is reached at run time under a candidate is counted as new at run time; no candidate has one. The command was:

```
tools/measurements/pq-backend/unsafe.sh <new directory> aarch64-apple-ios wasm32-unknown-unknown
```

Its output is in `tools/measurements/pq-backend/results/2026-12-06/unsafe.txt`, with the tree hash that identifies the copied repository, the Cargo version, the resolved version of every crate in each tree, and one row per crate with `unsafe`. Summary, for `aarch64-apple-ios`, with `wasm32-unknown-unknown` in brackets where it differs:

| Candidate | Crates in its tree, of which new | Crates with `unsafe`, and uses of `unsafe` | New crates with `unsafe`, and uses | New crates with `unsafe`, with their uses |
| --- | --- | --- | --- | --- |
| `ml-dsa` | 22, 3 (20, 3) | 11, 929 (9, 119) | 0, 0 | None |
| `ml-kem` | 23, 4 (21, 4) | 11, 929 (9, 119) | 0, 0 | None |
| `ml-dsa` and `ml-kem` | 25, 5 (23, 5) | 11, 929 (9, 119) | 0, 0 | None |
| `slh-dsa` | 34, 4 (32, 4) | 20, 1,551 (18, 741) | 2, 498 | `zerocopy` 0.8.63 (490), `zerocopy-derive` 0.8.63 (8, build time) |
| `fips203` | 19, 11 (17, 10) | 11, 991 (9, 183) | 5, 98 (4, 89) | `generic-array` 0.14.7 (78), `cpufeatures` 0.2.17 (9, not on `wasm32`), `keccak` 0.1.6 (5), `block-buffer` 0.10.4 (4), `rand_core` 0.6.4 (2) |
| `fips204` | 18, 11 (16, 10) | 10, 989 (8, 181) | 5, 98 (4, 89) | As `fips203` |
| `fips205` | 20, 12 (18, 11) | 11, 1,018 (9, 210) | 6, 127 (5, 118) | As `fips203`, and `sha2` 0.10.9 (29) |
| `libcrux-ml-dsa` | 14, 9 (14, 10) | 10, 1,151 | 7, 344 (8, 1,143) | `libcrux-intrinsics` 0.0.10 (192), `syn` 3.0.10 (77, build time), `libcrux-ml-dsa` (35), `libcrux-secrets` 0.0.8 (18), `rand` 0.10.3 (16), `libcrux-traits` 0.0.10 (4), `libcrux-platform` 0.0.4 (2); on `wasm32` also `libc` 0.2.191 (799) |
| `libcrux-ml-kem` | 9, 7 (9, 8) | 7, 1,081 | 6, 282 (7, 1,081) | `libcrux-intrinsics` (192), `libcrux-ml-kem` (50), `libcrux-secrets` (18), `rand` (16), `libcrux-traits` (4), `libcrux-platform` (2); on `wasm32` also `libc` (799) |

Where `libc` 0.2.191 is in a tree, it accounts for 799 of the uses: in every tree on iOS, where it is already in the graph of `sigillum-pki` through `cpufeatures` 0.3, and in the `libcrux` trees on `wasm32`, where it is new. Most of them are code for other platforms: a text search finds about 100 of its roughly 800 occurrences in the files that compile for iOS, and the platform selection in its `src/lib.rs` has no branch for `wasm32-unknown-unknown`, where the crate compiles to no bindings. The `libcrux` figures for `wasm32` therefore do not show more `unsafe` compiled on that target than on iOS. Six of the eight uses in `zerocopy-derive` are in the templates it emits. The crates that the RustCrypto candidates share with the library today, such as `hybrid-array`, `cmov`, `keccak` 0.2 and `zeroize`, are counted in the second column and not in the third. `keccak` 0.1.6 has its `unsafe` in assembly for `aarch64`, behind its `asm` feature, which is off; `libcrux-secrets` uses inline assembly on `aarch64`.

The generation of `digest` and `der` in each tree, against [ADR-0025](0025-build-phase-1-on-der-0-8.md), rule 1, which builds the library on `der` 0.8 with `sha2` 0.11 and `sha3` 0.12, that is `digest` 0.11:

| Candidate | `digest` | `der` | Against ADR-0025 |
| --- | --- | --- | --- |
| `ml-dsa`, `ml-kem`, without `pkcs8` | 0.11.3 | None | Same generation |
| `slh-dsa` | 0.11.3 | 0.8.3, through `pkcs8` 0.11, a required dependency | Same generation |
| `fips203`, `fips204`, `fips205` | 0.10.7 | None | Earlier generation of `digest`, beside 0.11 in the library: the two generations that ADR-0025 lists as a disadvantage of keeping `rsa` 0.9 |
| `libcrux-ml-dsa`, `libcrux-ml-kem` | None | None | Independent of both; their own SHA-3 |

The build scripts of `libcrux-ml-dsa` and `libcrux-ml-kem` turn on their 128-bit SIMD code on every `aarch64` target, Android and iOS included, unless an environment variable disables it. Their READMEs state formal verification, with hax and F*, of the portable and AVX2 code for field arithmetic, NTT polynomial arithmetic and serialisation, and, for `libcrux-ml-kem`, of the generic code of the high-level algorithms. The 128-bit SIMD code that runs on `aarch64` is not listed as verified. Their AVX2 code is turned on only for `x86_64`, so the AVX2 modules of `libcrux-ml-dsa` and `libcrux-intrinsics`, which the count of criterion 1 includes, do not compile on `aarch64`.

### Criterion 2: targets

Each project's crates were added to `sigillum-pki` in a throwaway copy of the repository, with default features off, and `cargo check -p sigillum-pki` passed for `wasm32-unknown-unknown`, `aarch64-linux-android`, `aarch64-apple-ios`, `aarch64-apple-darwin`, `x86_64-unknown-linux-gnu` and `x86_64-pc-windows-msvc`. The size harness also links every candidate for `wasm32-unknown-unknown` and `aarch64-apple-ios`. No Android NDK was available, so nothing was linked for Android, and the Linux and Windows targets were checked, not linked. Every candidate is `no_std`.

Two points need care:

- `ml-dsa` turns on `getrandom` in its default features, which does not build for `wasm32-unknown-unknown` without a backend chosen by the application. With default features off, `getrandom` is not in the graph of `sigillum-pki` for that target.
- `slh-dsa` 0.2.0 does not build with `default-features = false` and its `alloc` feature alone: its `alloc` feature does not enable `pkcs8/alloc`, on which its code relies. It builds with its default features, `alloc` and `pkcs8/alloc`, which add no other crate. Inside `sigillum-pki`, the `encoding` feature of `rsa` turns on `pkcs8/alloc`, so the defect is hidden there: the check with `alloc` alone passes.

### Criterion 3: versions, maintenance and generation

| Crate | Version and date | Release history | Minimum Rust | Generation |
| --- | --- | --- | --- | --- |
| `ml-dsa` | 0.1.2, 2026-10-31 | 0.1.0 on 2026-05-17, after twelve release candidates | 1.87 | `der` 0.8: `signature` 3, `pkcs8` 0.11 (optional), `digest` 0.11 |
| `ml-kem` | 0.3.4, 2026-10-31 | 0.3.0 on 2026-04-28 | 1.87 | `der` 0.8: `kem` 0.3, `sha3` 0.12, `rand_core` 0.10, `pkcs8` 0.11 (optional) |
| `slh-dsa` | 0.2.0, 2026-12-03 | First release of the 0.2 series and the first on the `der` 0.8 generation, after six release candidates from 2025-09-13 to 2026-04-28. The earlier releases, 0.1.0 of 2024-08-18 and 0.0.3 of 2025-04-10, use `digest` 0.10 and the earlier generation | 1.87 | `der` 0.8: `signature` 3, `pkcs8` 0.11, `sha2` 0.11 |
| `fips203`, `fips204`, `fips205` | 0.5.0, 2026-10-23 | 0.4 series from 2024 | 1.85 | `digest` 0.10 generation: `sha3` 0.10, `sha2` 0.10 (`fips205`), `rand_core` 0.6 |
| `libcrux-ml-dsa`, `libcrux-ml-kem` | 0.0.12, 2026-11-19 | 0.0.x series; crates of the project pinned to each other with exact versions | Not declared | Independent of RustCrypto; own SHA-3 |

The RustCrypto crates are published through crates.io trusted publishing from their repositories, and owned by Tony Arcieri and a RustCrypto team. Both repositories had commits on 2026-12-05 or 2026-12-06. crates.io counts 239 reverse dependencies for `ml-dsa`, 240 for `ml-kem` and 60 for `slh-dsa`. The `fips` crates have one owner, `integritychain`. The `libcrux` crates are owned by Franziskus Kiefer and a GitHub team of the `celabshq` organisation, with a third person for `libcrux-ml-dsa`. The READMEs of the three RustCrypto crates state that they have never been independently audited.

Added to `sigillum-pki`, the RustCrypto crates bring eight crates into the library graph: `ml-dsa`, `ml-kem`, `module-lattice`, `shake` and `kem` for stage A, and `slh-dsa`, `zerocopy` and `zerocopy-derive` for stage C. They bring no duplicate crate and no release candidate (`cargo tree -d -p sigillum-pki --target all --all-features` prints nothing). The `fips` crates bring a second generation of `sha3`, `sha2`, `digest`, `keccak`, `block-buffer`, `crypto-common`, `cpufeatures` and `rand_core`. The `libcrux` crates bring no duplicate in a normal build, but with `--target all` the graph contains `hax-lib` 0.3.7 and 0.4.2, `uuid` and `getrandom` 0.4, behind `cfg(hax)`, a configuration used only to extract code for proofs. `.github/scripts/check-library-graph.sh` passes with each set.

#### The test PKI on the `der` 0.7 generation

`sigillum-testpki` already signs certificates, CRLs, OCSP responses and timestamp tokens through one adapter, `CertSigner`, which takes the algorithm identifier, the encoded public key and the signature as octets. The `x509-cert` 0.2 builder, the `cms` 0.2 `SignerInfoBuilder` and the `x509-ocsp` 0.2 builder never see the key type. ML-DSA and ML-KEM therefore need, in `sigillum-testpki`:

1. a key type for each parameter set, derived from a seed drawn from `TestRng`, so that keys stay reproducible;
2. the `SubjectPublicKeyInfo` built by hand, with absent parameters (RFC 9881, section 4; RFC 9935, section 4), as `ed25519_spki_der` does today;
3. the private key in the seed form of RFC 9881, section 6, and RFC 9935, section 6, encoded by hand with `der` 0.7, because no candidate of the earlier generation writes it;
4. the object identifiers as constants, because `const-oid` 0.9.6 has none for ML-DSA or ML-KEM;
5. for ML-KEM certificates, the extensions of `Profile::Manual`, which `sigillum-testpki` already uses, with `keyEncipherment` as the only key usage (RFC 9935, section 5).

Two implementations fit the earlier generation:

- `fips204` and `fips203` 0.5.0 use `sha3` 0.10 and `rand_core` 0.6, the versions that `sigillum-testpki` already resolves. Added to a throwaway copy, they compile and add only themselves to `Cargo.lock`. They derive keys from a seed (`keygen_from_seed`) and sign with a given seed (`try_sign_with_seed`), so the output is reproducible. `fips205` would serve SLH-DSA the same way for stage C. Their use keeps the corpus generator on a different implementation from the library's backend.
- `ml-dsa` 0.1.2 and `ml-kem` 0.3.4 without their `pkcs8` feature have no `der` dependency, so they can sit beside the `der` 0.7 crates. The program `testpki-demo` of the harness, with `x509-cert` 0.2.5 and `cms` 0.2.3, the versions of `sigillum-testpki`, builds an ML-DSA-87 root certificate, an ML-KEM-1024 certificate issued by it with `keyEncipherment` as its only key usage, and a CMS `SignedData` with signed attributes and SHA-512, through an adapter of the same shape as `CertSigner`. OpenSSL 4.1.1 verified the ML-KEM certificate against the root (`openssl verify -x509_strict`) and the `SignedData` (`openssl cms -verify`, with the purpose check off because the root signs it).

`ml-dsa` 0.0.4, the last release on the earlier generation, is not suitable: it carries RUSTSEC-2025-0144, which `cargo deny` reports, and the verification advisories GHSA-5x2r-hc65-25f9 and GHSA-h37v-hp6w-2pp8, and its PKCS#8 encoding predates the seed form of RFC 9881. Moving `sigillum-testpki` to the `der` 0.8 generation is not needed for post-quantum keys.

### Criterion 4: advisories

| Crate | Advisory | Operation | Affected | Fixed |
| --- | --- | --- | --- | --- |
| `ml-dsa` | RUSTSEC-2025-0144, GHSA-hcp2-x6j4-29j7, CVE-2026-22705: variable-time division in `Decompose` | Signing (private key) | Before 0.1.0-rc.3 | 0.1.0-rc.3 |
| `ml-dsa` | GHSA-5x2r-hc65-25f9, CVE-2026-24850: signatures with repeated hint indices accepted | Verification | From 0.0.4 to 0.1.0-rc.3 (`>= 0.0.4, < 0.1.0-rc.4`) | 0.1.0-rc.4 |
| `ml-dsa` | GHSA-h37v-hp6w-2pp8: `UseHint` wrong when r0 is 0, valid signatures refused | Verification | Up to 0.1.0-rc.4 (`<= 0.1.0-rc.4`), 0.0.4 included | 0.1.0-rc.5 |
| `ml-kem`, `slh-dsa` | None in RustSec or in the GitHub advisories of their repositories | | | |
| `fips203`, `fips204`, `fips205` | None | | | |
| `libcrux-ml-dsa` | RUSTSEC-2026-0076 (panic in hint decoding), RUSTSEC-2026-0077 (norm of z not checked), RUSTSEC-2026-0125 (AVX2 verification accepts a crafted invalid signature), RUSTSEC-2026-0126 (notice, AVX2 reduction) | Verification | Before 0.0.8 or 0.0.9 | 0.0.8 or 0.0.9 |
| `libcrux-sha3` | RUSTSEC-2026-0074 and RUSTSEC-2026-0207 (wrong incremental SHAKE output), RUSTSEC-2026-0208 (AVX2 SHAKE256 panic) | Hashing in all operations | Before 0.0.8 or 0.0.10 | 0.0.8 or 0.0.10 |
| `libcrux-intrinsics`, `libcrux-secrets` | RUSTSEC-2025-0133 (wrong results on `aarch64`), RUSTSEC-2026-0212 (constant-time select on `aarch64`) | All operations | Before 0.0.4 or 0.0.6 | 0.0.4 or 0.0.6 |

No advisory is open against the versions assessed. The two verification advisories of `ml-dsa` are GitHub advisories that RustSec does not list, so `cargo deny` would not catch a downgrade to an affected release. RUSTSEC-2026-0012, on the optional `asm` feature of `keccak` before 0.1.6, does not concern the release 0.2.2 already in the graph.

ML-KEM encapsulation handles secret values: the randomness m and the shared key. In `ml-kem` 0.3.4, compression multiplies and shifts instead of dividing, so the division timing reported for other Kyber implementations does not arise there. `ml-kem`, `ml-dsa` and `module-lattice` set `clippy::integer_division_remainder_used` to `warn` in their manifests, which reports a new division when their maintainers run `clippy`; lint levels of a dependency have no effect in sigillum's build.

### Criterion 5: test vectors

| Crate | Vectors in its tests |
| --- | --- |
| `ml-dsa` | ACVP `keyGen`, `sigGen` and `sigVer` (internal projection, ACVP-Server commit `65370b8`); Wycheproof `mldsa_*_sign_seed_test` and `mldsa_*_verify_test`; property tests |
| `ml-kem` | ACVP `keyGen` and `encapDecap` (commit `65370b8`); Wycheproof `mlkem_*_encaps_test`, `mlkem_*_keygen_seed_test`, `mlkem_*_semi_expanded_decaps_test` and `mlkem_*_test` |
| `slh-dsa` | ACVP `keyGen`, `sigGen` and `sigVer`; known-answer tests |
| `fips203`, `fips204`, `fips205` | In the published crates: ACVP `keyGen`; CCTV intermediate values (`fips203`); negative tests |
| `libcrux-ml-dsa` | In the published crate: ACVP; Wycheproof signing and verification |

The rows for the RustCrypto crates describe their repositories; their published crates do not include the JSON files. The harness ran the current ACVP vectors, ACVP-Server commit `c719d09ba78c58c8a2083f0967c23fafb2e088bc` of 2026-12-01, against every candidate on `aarch64-apple-darwin`. HashML-DSA and HashSLH-DSA groups, ML-KEM decapsulation groups, and the key generation and signature generation files were not run. On that target the build scripts of the `libcrux` crates turn on their 128-bit SIMD code, so the runs exercised that code and not the portable or AVX2 code.

| Vector set | RustCrypto | integritychain | Cryspen |
| --- | --- | --- | --- |
| ML-DSA `sigVer`, pure with context, 45 tests | 45 of 45 | 45 of 45 | 45 of 45 |
| ML-DSA `sigVer`, internal, 45 tests | 45 of 45 | 45 of 45 | Not run: behind the `acvp` feature |
| ML-DSA `sigVer`, internal with µ, 45 tests | 45 of 45 | 45 of 45 | Not run: no such interface |
| ML-KEM `encapsulation`, 75 tests | 75 of 75 | 75 of 75 | 75 of 75 |
| ML-KEM `encapsulationKeyCheck`, 30 tests | 30 of 30 | 30 of 30 | 30 of 30 |
| SLH-DSA `sigVer`, pure with context, 168 tests | 168 of 168 | 168 of 168 | Not available |
| SLH-DSA `sigVer`, internal, 168 tests | 168 of 168 | 168 of 168 | Not available |

The ACVP vectors can be run in this repository, but not committed. ACVP-Server has no licence file, only a notice in its README. The notice permits use, copying and distribution of "the software", but does not say whether the vector files that the software generates are covered. Under that doubt they are treated as ADR-0014 requires for NIST PKITS, and as decision 2 of the proposed ADR-0030 (#251) applies to these vectors: a fetch step downloads the files from a fixed commit and checks them against recorded SHA-256 digests, as `acvp/fetch.sh` in the harness does. The tests of `sigillum-pki` then read them from disk through its provider, so that they cover sigillum's calls and not only the crate. The files are large (ML-DSA `sigVer` 4.6 MB, ML-KEM `encapDecap` 1.5 MB, SLH-DSA `sigVer` 30.8 MB).

The Wycheproof files `mldsa_{44,65,87}_verify_test.json` and `mlkem_{512,768,1024}_encaps_test.json` are in the upstream commit pinned in `testdata/external/wycheproof/README.md`, under the Apache License 2.0 already recorded there, so they can be committed beside the subset already copied.

### Criterion 6: licence, `cargo deny` and `cargo vet`

| Project | Licence | `cargo deny check` | `cargo vet` |
| --- | --- | --- | --- |
| RustCrypto | Apache-2.0 OR MIT | Passes | Fails on 8 crates: `ml-dsa`, `slh-dsa` (publisher `github:RustCrypto/signatures`, already trusted for 3 crates), `ml-kem`, `module-lattice` (`github:RustCrypto/KEMs`, not yet trusted), `kem` (`github:RustCrypto/traits`, already trusted for 7 crates), `shake` (`github:RustCrypto/XOFs`, not yet trusted), and, for `slh-dsa` only, `zerocopy` and `zerocopy-derive` 0.8.63, now exempted as `safe-to-run` for tooling |
| integritychain | MIT OR Apache-2.0 | Passes | Fails on 8 crates: the three `fips` crates and the earlier-generation crates they bring into the library (`block-buffer` 0.10.4, `generic-array` 0.14.7, `getrandom` 0.2.17, `version_check`, `wasi`), which the current audits and exemptions cover for tooling (`safe-to-run`) only |
| Cryspen | Apache-2.0 | Fails: RUSTSEC-2026-0173, `proc-macro-error2` unmaintained, reached through `hax-lib-macros` 0.3.7 behind `cfg(hax)` | Fails on 62 crate versions. Nine crates of them are in the build graph of a target of ADR-0002: the eight `libcrux` crates and `rand` 0.10. The others appear only in configurations that no such target builds, mainly `cfg(hax)` |

`deny.toml` evaluates every target configuration, so dependencies behind `cfg(hax)` count although no build uses them. For the test PKI, `fips203` and `fips204` in `sigillum-testpki` pass `cargo deny` and fail `cargo vet` on themselves only, for `safe-to-run`; `ml-dsa` 0.1.2 and `ml-kem` 0.3.4 there fail it on five crates (`kem`, `ml-dsa`, `ml-kem`, `module-lattice`, `shake`); `ml-dsa` 0.0.4 fails `cargo deny` on RUSTSEC-2025-0144.

### Criterion 7: binary size

The harness builds a program that computes SHA-512 and SHA3-512 with the crates of `sigillum-pki`, then the same program with the public-key operations of each candidate: verification for every parameter set, and, for ML-KEM, the key check and encapsulation. A test of the harness checks that every parameter set decodes its inputs and reaches the operation, so that no operation is dropped by the linker. It follows the desktop native row of the binary-size protocol of [measurements.md](../../project/measurements.md), the stripped release binary with and without the component, applied to the two targets; the application rows of the protocol measure a whole signing stack and apply to sigillum as a whole. Release profile: `opt-level = "s"`, LTO, one code generation unit, `panic = "abort"`, stripped. Measured on 2026-12-06 on an Apple MacBook Pro (`MacBookPro18,4`), macOS 26.7.3, with rustc 1.100.1 and Xcode 27.2.

Figures are octets added to the baseline, uncompressed. For iOS they are the total size of the Mach-O sections, because the file grows in pages of 16 KiB: an installed size of the code, before App Store compression and thinning. For `wasm32` they are the size of the module file, which is both what is installed and, without HTTP compression, what is downloaded. No compressed download size was measured.

| Added | `wasm32-unknown-unknown` | `aarch64-apple-ios` |
| --- | --- | --- |
| `ml-dsa` | 24,463 | 25,579 |
| `ml-kem` | 18,118 | 21,150 |
| `slh-dsa` | 98,143 | 72,654 |
| `ml-dsa` and `ml-kem` | 41,893 | 44,638 |
| `fips204` | 27,206 | 24,338 |
| `fips203` | 28,739 | 19,302 |
| `fips205` | 82,348 | 63,763 |
| `fips204` and `fips203` | 54,572 | 41,973 |
| `libcrux-ml-dsa` | 125,438 | 98,234 |
| `libcrux-ml-kem` | 83,017 | 65,914 |
| `libcrux-ml-dsa` and `libcrux-ml-kem` | 207,185 | 163,058 |

The baseline itself is 36,359 octets for `wasm32` and 256,188 octets of sections for iOS. The raw output is in `tools/measurements/pq-backend/results/2026-12-06`. For SLH-DSA, `fips205` is smaller than `slh-dsa` by 15,795 octets on `wasm32` and 8,891 octets on iOS. For ML-DSA and ML-KEM, the RustCrypto crates are the smallest on `wasm32`; on iOS the `fips` crates are smaller by about 1 to 3 KB.

### Criterion 8: private-key operations

No candidate puts its private-key operations behind a feature. In each, key generation, signing and decapsulation are compiled with the crate, and the linker removes them when nothing calls them, as the size measurement relies on. The rule of ADR-0010 for `rsa` applies in the same way: library crates are forbidden by lint to name the private-key types and to call the methods that should not be used.

A type entry of `clippy.toml` reports only a path that names the type. A value whose type is inferred escapes it: `let (dk, ek) = MlKem768::generate_keypair();` followed by `dk.decapsulate(&ct)` never writes `DecapsulationKey`, and no type entry reports it. The methods of the traits of the `kem` crate that create or use a decapsulation key are therefore listed as method entries, which match every call whatever the type. One creation path stays unreported: a decapsulation key built through the associated type of `Kem` and a generic constructor of `crypto-common`, as in `<<MlKem768 as Kem>::DecapsulationKey as KeyInit>::new(seed)`, names neither the type nor a listed method. Such a key can only be used through the decapsulation methods, and their entries are the guard. For ML-DSA and SLH-DSA no such path exists in the versions assessed: the generic constructors of `crypto-common` (`Generate`, `KeyInit`) and `TryFrom` need the type written for the call to compile, and a type entry then reports it. The signing traits of `signature` are not listed, because their methods are shared with the other algorithms of the backend; a signing key cannot be obtained without one of the reported paths.

These entries were checked with `clippy` of rustc 1.100.1, in the throwaway crate `lints/` of the harness. Every path resolves: `clippy` warns about a path that does not, as the `allow-invalid` entries of `clippy.toml` show, and `lints/check.sh` fails on that warning or any other diagnostic besides the two lints under test. The crate has 26 functions. One documents the unreported creation path above and must stay unreported; one creates a key that way and decapsulates, and is reported through the decapsulation entry. Each of the other 24 has one use: every method entry of the `kem` traits, called on a value whose type is never written, and, for each key family, the type written directly, through an alias and through a generic constructor, with at least one constructor and one signing or verification method of each group below. The other entries are checked to resolve only. `lints/check.sh` fails unless `clippy` reports a use in each of them; with the method entries of the `kem` traits removed, the seven functions on inferred types are not reported.

| Entry | Kind | Reason |
| --- | --- | --- |
| `ml_dsa::SigningKey`, `ml_dsa::ExpandedSigningKey`, `ml_dsa::ExpandedSigningKeyBytes` | Type | ML-DSA private key |
| `kem::DecapsulationKey`, `ml_kem::DecapsulationKey`, `ml_kem::DecapsulationKey512`, `ml_kem::DecapsulationKey768`, `ml_kem::DecapsulationKey1024`, `ml_kem::ml_kem_512::DecapsulationKey`, `ml_kem::ml_kem_768::DecapsulationKey`, `ml_kem::ml_kem_1024::DecapsulationKey`, `ml_kem::ExpandedDecapsulationKey`, `ml_kem::ml_kem_512::ExpandedDecapsulationKey`, `ml_kem::ml_kem_768::ExpandedDecapsulationKey`, `ml_kem::ml_kem_1024::ExpandedDecapsulationKey` | Type | ML-KEM private key, with each alias, because the lint matches the path used |
| `slh_dsa::SigningKey` | Type | SLH-DSA private key |
| `kem::Kem::generate_keypair`, `kem::Kem::generate_keypair_from_rng`, `kem::FromSeed::from_seed`, `ml_kem::DecapsulationKey::from_seed`, `ml_kem::DecapsulationKey::from_expanded` | Method | ML-KEM key generation; the trait methods return a key whose type need not be written |
| `kem::Decapsulate::decapsulate`, `kem::Decapsulate::decapsulate_slice`, `kem::TryDecapsulate::try_decapsulate`, `kem::TryDecapsulate::try_decapsulate_slice` | Method | ML-KEM decapsulation, on a key whose type need not be written |
| `ml_kem::EncapsulationKey::encapsulate_deterministic` | Method | Encapsulation with randomness given by the caller; library code draws m from a random generator |
| `ml_dsa::SigningKey::from_seed`, `ml_dsa::ExpandedSigningKey::from_seed`, `ml_dsa::ExpandedSigningKey::from_expanded`, `ml_dsa::ExpandedSigningKey::sign_internal`, `sign_randomized`, `sign_mu_randomized`, `sign_deterministic`, `sign_mu_deterministic` | Method | ML-DSA key generation and signing |
| `slh_dsa::SigningKey::new`, `slh_dsa::SigningKey::slh_keygen_internal`, `slh_dsa::SigningKey::slh_sign_internal`, `slh_dsa::SigningKey::try_sign_with_context` | Method | SLH-DSA key generation and signing |
| `ml_dsa::VerifyingKey::verify_internal`, `slh_dsa::VerifyingKey::slh_verify_internal` | Method | The internal interface skips the domain separation of pure signatures; library code verifies with the context string |

The method entries of the RustCrypto types repeat what the type entries already report when the type is written; they keep the rule in force if a later version returns the key from a function whose type need not be written. The `kem` trait entries also cover any other crate that implements those traits; no library crate uses another today. The same approach applies to the alternatives: `fips204` exposes `PrivateKey` and `KG`, `libcrux-ml-dsa` exposes `sign` and `generate_key_pair`.

## Decision

1. **ML-DSA.** Verification and the computation of µ use `ml-dsa`, at 0.1.2 or later, with default features off and the `alloc` feature. Verification calls `VerifyingKey::verify_with_context` with an empty context; µ comes from `VerifyingKey::compute_mu`.
2. **ML-KEM.** Encapsulation uses `ml-kem`, at 0.3.4 or later, with default features off and the `alloc` feature. The encapsulation key is decoded with `EncapsulationKey::new`, which performs the check of FIPS 203, section 7.2. Encapsulation draws m from a random generator that the caller supplies; how the library obtains that generator on each target is decided with the encryption story, as for the ephemeral key of ECDH. The `zeroize` feature is not enabled: in 0.3.4 it clears only decapsulation keys when they are dropped, which the library never holds, and it does not clear m, the shared key or the intermediate values of encapsulation. How the library clears the shared key it receives is decided with the encryption story.
3. **SLH-DSA.** SLH-DSA verification uses `slh-dsa`, chosen provisionally under choice 4 below. Both candidates pass the ACVP vectors. `slh-dsa` is on the library's generation but is larger, adds two crates with `unsafe` (498 uses, 490 of them at run time), its 0.2 series was first released on 2026-12-03, and it has the feature defect of criterion 2; `fips205` is smaller and adds six crates with `unsafe` on iOS (127 uses), but brings the earlier generation into the library. The choice is confirmed or reopened at the start of stage C, under the conditions of choice 4.
4. **Provider.** The crates are called only from the provider of `sigillum-pki` (ADR-0010). They are added in the story that implements stage A, not before, and each later version is adopted under the Dependabot group of the RustCrypto crates.
5. **Private keys.** The story that adds each crate adds its entries of criterion 8 to `clippy.toml`, and checks them again whenever the crate's version changes, as the dated notes of ADR-0025 require for `rsa`. Test code and `sigillum-testpki` may allow them locally.
6. **Vectors.** The tests of `sigillum-pki` run the ACVP vectors of criterion 5 and the Wycheproof vectors for ML-DSA verification and ML-KEM encapsulation. The Wycheproof files are committed with the existing subset. The ACVP files are not committed: a fetch step downloads them from a fixed ACVP-Server commit and checks their SHA-256 digests before the tests, as ADR-0014 requires for NIST PKITS, and the tests themselves read local files only.
7. **Test PKI.** `sigillum-testpki` stays on the `der` 0.7 generation and generates ML-DSA and ML-KEM material through `CertSigner`, with the additions listed under criterion 3. Which implementation it uses is choice 3 below.

ADR-0010 is amended: the backend gains `ml-dsa` and `ml-kem`, and its lint rule extends to their private-key types and to the methods of criterion 8. `slh-dsa` is added to the backend by the story that implements SLH-DSA in stage C, once choice 4 is confirmed.

### Choices left to the maintainer

The best candidate does not meet every criterion as written, two candidates differ in a way that matters for the test PKI, and the SLH-DSA candidates differ in size, generation and the `unsafe` code they bring in:

1. **Criterion 8.** No candidate compiles its public-key operations without its private-key operations. The proposal accepts the arrangement already accepted for `rsa`: the code is compiled, never linked by the library, and forbidden by lint. The alternative is to ask the RustCrypto project for a feature that leaves out signing and decapsulation, and to wait for it.
2. **Criterion 6.** For stage A, `cargo vet` passes only with new entries in `supply-chain/audits.toml`: trusted-publisher entries for `ml-dsa` (`github:RustCrypto/signatures`) and for `kem` (`github:RustCrypto/traits`), under publishers already trusted, and for `ml-kem` and `module-lattice` (`github:RustCrypto/KEMs`) and `shake` (`github:RustCrypto/XOFs`), two publishers not yet trusted.
3. **Test PKI implementation.** `fips204` and `fips203` match the generation of `sigillum-testpki`, add no other crate, and keep the corpus generator on a different implementation from the library, which a shared error would otherwise hide. They have one owner, and each needs a `safe-to-run` entry in `cargo vet`. `ml-dsa` and `ml-kem` without `pkcs8` would put the same implementation on both sides, and bring the `der` 0.8 generation of `signature`, `digest` and `rand_core` into the test tooling beside the earlier one. `fips204` and `fips203` were shown to compile in `sigillum-testpki`; `ml-dsa` and `ml-kem` were shown to produce certificates and a `SignedData` with its builders that OpenSSL verifies. The proposal prefers `fips204` and `fips203`.
4. **SLH-DSA crate, before stage C.** The maintainer chose `slh-dsa` on 2026-12-07, provisionally. The reason is that it keeps one generation of `digest` and `der` in the library, the generation that [ADR-0025](0025-build-phase-1-on-der-0-8.md), rule 1, sets, where `fips205` would bring `digest` 0.10 beside 0.11. The choice is confirmed at the start of stage C only if all three conditions hold, and is otherwise taken again with the criteria of this ADR:
   - the `alloc` feature of `slh-dsa` builds without its default features (criterion 2);
   - `zerocopy` and `zerocopy-derive`, at the versions then resolved, are covered for `cargo vet` as `safe-to-deploy`, through an imported audit, an own audit or an exemption that the maintainer accepts for a library crate;
   - the figures of criteria 4, 5 and 7 are measured again with the harness in `tools/measurements/pq-backend`, on the versions then current.

   The measured differences, at the date of this ADR, are:
   - `slh-dsa` 0.2.0 is on the generation of ADR-0025 (`digest` 0.11.3, `der` 0.8.3). It adds four crates to the library graph, two of them with `unsafe`: `zerocopy` 0.8.63, 490 uses, at run time, and `zerocopy-derive` 0.8.63, 8 uses, at build time, six of them in the templates it emits into the crates that derive its traits. `cargo vet` then needs a trusted-publisher entry for `slh-dsa` and `safe-to-deploy` for `zerocopy` and `zerocopy-derive` 0.8.63, through an imported audit of a later version, an own audit of the difference from 0.8.27, the nearest version that the imported audits cover (about 27,000 inserted lines), or an exemption for a library crate. Its 0.2 series was first released on 2026-12-03, and its `alloc` feature does not build without its default features (criterion 2). It is larger than `fips205` by 15,795 octets on `wasm32` and 8,891 octets of sections on iOS.
   - `fips205` 0.5.0 has no `unsafe` in the crate itself and no advisory. It brings `digest` 0.10.7, the earlier generation, beside 0.11 in the library. It adds 12 crates on iOS and 11 on `wasm32`; six of them on iOS, 127 uses, and five on `wasm32`, 118 uses, contain `unsafe`, all at run time: `generic-array` 0.14.7, `sha2` 0.10.9, `cpufeatures` 0.2.17 (iOS only), `keccak` 0.1.6, `block-buffer` 0.10.4 and `rand_core` 0.6.4. It has one owner. `cargo vet` then needs `safe-to-deploy` for `fips205`, `block-buffer` 0.10.4, `generic-array` 0.14.7, `getrandom` 0.2.17, `version_check` and `wasi`, which the current audits and exemptions cover for tooling only, through audits or exemptions for a library crate.

## Alternatives considered

| Option | Advantages | Disadvantages |
| --- | --- | --- |
| RustCrypto `ml-dsa`, `ml-kem` (chosen), `slh-dsa` (choice 4) | Same generation as the library: no duplicate crate, no release candidate, five new crates for stage A; generation of ADR-0025 (`digest` 0.11, `der` 0.8); no `unsafe` in the three crates, and no new crate with `unsafe` for stage A; smallest ML-DSA and ML-KEM code on `wasm32`; every ACVP `sigVer`, `encapsulation` and `encapsulationKeyCheck` test run passes; µ and the internal interfaces available | Not independently audited; private-key code always compiled; two past verification advisories in 0.0.4 and the release candidates, not in RustSec; two publishers to trust in `cargo vet`; `slh-dsa` larger than `fips205` and adding `zerocopy` and `zerocopy-derive` (498 uses of `unsafe`, 490 of them at run time), its 0.2 series first released on 2026-12-03, with a feature defect |
| integritychain `fips203`, `fips204`, `fips205` (`fips205` is choice 4) | No `unsafe` in the crates themselves, `deny(unsafe_code)`; no advisory; every ACVP test run passes; same generation as `sigillum-testpki`; smallest on iOS, and `fips205` the smaller SLH-DSA crate on both targets | `digest` 0.10, the earlier generation, beside 0.11 in the library, with eight duplicated crates; five new crates with `unsafe` for `fips203` or `fips204` (98 uses on iOS) and six for `fips205` (127 uses); eight crates without `safe-to-deploy` in `cargo vet`, the three `fips` crates among them; one owner; `fips203` and `fips204` larger than the RustCrypto crates on `wasm32`; private-key code always compiled |
| Cryspen `libcrux-ml-dsa`, `libcrux-ml-kem` | Formal verification of field arithmetic, NTT polynomial arithmetic and serialisation in the portable and AVX2 code; every ACVP test run passes, for the external ML-DSA interface and ML-KEM encapsulation, on the 128-bit SIMD code of `aarch64` | No SLH-DSA; six or seven new crates with `unsafe` on iOS (282 and 344 uses, 192 of them in `libcrux-intrinsics`), and `libc` on `wasm32`, where it has no bindings; inline assembly in `libcrux-secrets`; SIMD code on every `aarch64` target, outside the verified parts; nine past advisories, most on verification or on `aarch64`; `cargo deny` fails; 62 crates unvetted; about three to five times the size of RustCrypto; 0.0.x versions without a declared minimum Rust |
| `pqcrypto-mldsa`, `pqcrypto-mlkem` | Wraps the PQClean reference code | C code, against criterion 1 and ADR-0002; unmaintained; open advisories without a fix |
| `aws-lc-rs` | Validated module | Not part of the decision of ADR-0010, which leaves it to a separate ADR; C toolchain for every target, no `wasm32` (ADR-0010, alternatives) |
| Wait for an independently audited crate | Stronger assurance | No date; stage A could not be planned |

## Consequences

- Stage A can be planned on `ml-dsa` and `ml-kem`. Its story adds the two crates to `sigillum-pki`, the `clippy.toml` entries, the `cargo vet` entries the maintainer accepts under choice 2, the Dependabot group entries, and the ACVP and Wycheproof vectors.
- Stage A adds 41,893 octets to a `wasm32` build and 44,638 octets of sections to an iOS build for the cryptography alone, before the CMS and certificate code that uses it.
- `Cargo.toml` of `sigillum-pki` sets `ml-dsa` to 0.1.2 or later, so that a release affected by GHSA-5x2r-hc65-25f9 or GHSA-h37v-hp6w-2pp8, 0.0.4 or a release candidate, cannot be resolved; `cargo deny` does not see these two advisories.
- `sigillum-testpki` gains ML-DSA and ML-KEM key types and the hand-written encodings of criterion 3, with the implementation of choice 3, and needs no move to the `der` 0.8 generation.
- When this ADR is accepted, a dated note is added to ADR-0010 under `## Notes`, and its index row records the amendment.
- At the start of stage C, the provisional choice of `slh-dsa` is checked against the three conditions of choice 4, with a report to RustCrypto of the `alloc` feature defect if it is still present. If a condition is not met, both candidates are assessed again.
- The harness in `tools/measurements/pq-backend` is kept, so that the figures can be measured again when a crate changes.
