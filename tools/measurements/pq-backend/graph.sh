#!/usr/bin/env bash
# Adds one set of candidate crates to a throwaway copy of the repository and
# runs, on that copy, the checks of criteria 2, 3 and 6 of ADR-0031:
# `cargo check` for each target, `cargo tree -d`, the library graph check,
# `cargo deny check` and `cargo vet`. The repository itself is not changed.
# See README.md.
#
# Usage: ./graph.sh <set> <directory>
#
# <set> is one of:
#   rustcrypto      ml-dsa, ml-kem and slh-dsa in sigillum-pki
#   integritychain  fips203, fips204 and fips205 in sigillum-pki
#   cryspen         libcrux-ml-dsa and libcrux-ml-kem in sigillum-pki
#   testpki-fips    fips203 and fips204 in sigillum-testpki
#   testpki-rustcrypto
#                   ml-dsa and ml-kem, without pkcs8, in sigillum-testpki
#   testpki-0.0.4   ml-dsa 0.0.4, the last release on der 0.7, and ml-kem in
#                   sigillum-testpki
# <directory> must not exist; the copy is made there and kept for
# inspection. Every check runs even if an earlier one fails, and the script
# exits with status 1 if any failed.
#
# Requires git, cargo, cargo-deny and cargo-vet, jq for
# .github/scripts/check-library-graph.sh, and, for the library sets, the
# six targets below installed with rustup. cargo vet fetches the imported
# audits from the network.
set -uo pipefail

if [ "$#" -ne 2 ]; then
  echo "Usage: $0 <set> <directory>"
  exit 2
fi
set_name=$1
copy=$2

pki=crates/sigillum-pki/Cargo.toml
testpki=crates/sigillum-testpki/Cargo.toml
case "$set_name" in
  rustcrypto)
    manifest=$pki
    lines='ml-dsa = { version = "=0.1.2", default-features = false, features = ["alloc"] }
ml-kem = { version = "=0.3.4", default-features = false, features = ["alloc"] }
slh-dsa = "=0.2.0"' ;;
  integritychain)
    manifest=$pki
    lines='fips203 = { version = "=0.5.0", default-features = false, features = ["ml-kem-512", "ml-kem-768", "ml-kem-1024"] }
fips204 = { version = "=0.5.0", default-features = false, features = ["ml-dsa-44", "ml-dsa-65", "ml-dsa-87"] }
fips205 = { version = "=0.5.0", default-features = false, features = ["slh-dsa-sha2-128s", "slh-dsa-shake-128s", "slh-dsa-sha2-128f", "slh-dsa-shake-128f", "slh-dsa-sha2-192s", "slh-dsa-shake-192s", "slh-dsa-sha2-192f", "slh-dsa-shake-192f", "slh-dsa-sha2-256s", "slh-dsa-shake-256s", "slh-dsa-sha2-256f", "slh-dsa-shake-256f"] }' ;;
  cryspen)
    manifest=$pki
    lines='libcrux-ml-dsa = { version = "=0.0.12", default-features = false, features = ["mldsa44", "mldsa65", "mldsa87"] }
libcrux-ml-kem = { version = "=0.0.12", default-features = false, features = ["mlkem512", "mlkem768", "mlkem1024"] }' ;;
  testpki-fips)
    manifest=$testpki
    lines='fips203 = { version = "=0.5.0", default-features = false, features = ["ml-kem-512", "ml-kem-768", "ml-kem-1024"] }
fips204 = { version = "=0.5.0", default-features = false, features = ["ml-dsa-44", "ml-dsa-65", "ml-dsa-87"] }' ;;
  testpki-rustcrypto)
    manifest=$testpki
    lines='ml-dsa = { version = "=0.1.2", default-features = false, features = ["alloc"] }
ml-kem = { version = "=0.3.4", default-features = false, features = ["alloc"] }' ;;
  testpki-0.0.4)
    manifest=$testpki
    lines='ml-dsa = { version = "=0.0.4", default-features = false, features = ["alloc", "pkcs8"] }
ml-kem = { version = "=0.3.4", default-features = false, features = ["alloc"] }' ;;
  *)
    echo "Unknown set: $set_name"
    exit 2 ;;
esac

if [ -e "$copy" ]; then
  echo "$copy exists"
  exit 2
fi

repo=$(git -C "$(dirname "$0")" rev-parse --show-toplevel)
mkdir -p "$copy"
git -C "$repo" archive HEAD | tar -x -C "$copy"
cd "$copy" || exit 2

# Insert the dependencies at the end of the [dependencies] table, that is
# before the line `[dev-dependencies]`.
DEPENDENCY_LINES=$lines awk '/^\[dev-dependencies\]$/ { print ENVIRON["DEPENDENCY_LINES"]; print "" } { print }' \
  "$manifest" > "$manifest.new"
mv "$manifest.new" "$manifest"
echo "== $set_name: added to $manifest"
echo "$lines"

# The library must build for every target of ADR-0002. The test PKI is
# tooling, built for the host only: it does not build for wasm32 today.
case "$manifest" in
  "$pki")
    package=sigillum-pki
    targets="wasm32-unknown-unknown aarch64-linux-android aarch64-apple-ios
      aarch64-apple-darwin x86_64-unknown-linux-gnu x86_64-pc-windows-msvc" ;;
  *)
    package=sigillum-testpki
    targets=$(rustc -vV | sed -n 's/^host: //p') ;;
esac

status=0
run() {
  echo "== $*"
  "$@" || { status=1; echo "== failed: $*"; }
}

for target in $targets; do
  run cargo check --quiet -p "$package" --target "$target"
done
run cargo tree -d -p "$package" --target all --all-features
run .github/scripts/check-library-graph.sh
run cargo deny check
run cargo vet --locked
exit "$status"
