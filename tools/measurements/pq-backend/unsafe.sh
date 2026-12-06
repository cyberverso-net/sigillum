#!/usr/bin/env bash
# Counts the `unsafe` keyword in the resolved dependency tree of each
# candidate, as added to sigillum-pki, with the program in unsafe-count/.
# Each candidate is added on its own to a throwaway copy of the repository,
# and its tree is compared with the tree of sigillum-pki in an unchanged
# copy, so that crates already in the library graph are told apart from the
# crates the candidate adds. The repository itself is not changed. See
# README.md and unsafe-count/src/main.rs for the method.
#
# Usage: ./unsafe.sh <directory> <target>...
# Example: ./unsafe.sh /path/to/new/directory aarch64-apple-ios wasm32-unknown-unknown
#
# <directory> must not exist; the copies are made there. Requires git and
# cargo. The output starts with the tree hash of the copy, the commit and
# the Cargo version; for
# each candidate and target it gives the resolved version of the roots and
# of every crate of their tree, so that a later run can be compared with it.
set -euo pipefail

if [ "$#" -lt 2 ]; then
  echo "Usage: $0 <directory> <target>..." >&2
  exit 2
fi
work=$1
shift

if [ -e "$work" ]; then
  echo "$work exists" >&2
  exit 2
fi

here=$(cd "$(dirname "$0")" && pwd)
repo=$(git -C "$here" rev-parse --show-toplevel)
manifest_rel=crates/sigillum-pki/Cargo.toml

(cd "$here/unsafe-count" && cargo build --locked --quiet --release --target-dir target)
count="$here/unsafe-count/target/release/pq-backend-unsafe-count"

copy() {
  mkdir -p "$1"
  git -C "$repo" archive HEAD | tar -x -C "$1"
}

copy "$work/baseline"

# The copies are of the commit at HEAD, not of the working tree.
# The tree hash identifies the copy; the commit is given for information.
echo "repository tree: $(git -C "$repo" rev-parse 'HEAD^{tree}')"
echo "commit: $(git -C "$repo" rev-parse HEAD)"
cargo --version
echo

fips205_sets='"slh-dsa-sha2-128s", "slh-dsa-shake-128s", "slh-dsa-sha2-128f", "slh-dsa-shake-128f", "slh-dsa-sha2-192s", "slh-dsa-shake-192s", "slh-dsa-sha2-192f", "slh-dsa-shake-192f", "slh-dsa-sha2-256s", "slh-dsa-shake-256s", "slh-dsa-sha2-256f", "slh-dsa-shake-256f"'

# Name, roots, dependency lines. The features are those of ADR-0031.
candidates=(
  "ml-dsa|ml-dsa|ml-dsa = { version = \"=0.1.2\", default-features = false, features = [\"alloc\"] }"
  "ml-kem|ml-kem|ml-kem = { version = \"=0.3.4\", default-features = false, features = [\"alloc\"] }"
  "ml-dsa-and-ml-kem|ml-dsa,ml-kem|ml-dsa = { version = \"=0.1.2\", default-features = false, features = [\"alloc\"] }
ml-kem = { version = \"=0.3.4\", default-features = false, features = [\"alloc\"] }"
  "slh-dsa|slh-dsa|slh-dsa = \"=0.2.0\""
  "fips203|fips203|fips203 = { version = \"=0.5.0\", default-features = false, features = [\"ml-kem-512\", \"ml-kem-768\", \"ml-kem-1024\"] }"
  "fips204|fips204|fips204 = { version = \"=0.5.0\", default-features = false, features = [\"ml-dsa-44\", \"ml-dsa-65\", \"ml-dsa-87\"] }"
  "fips205|fips205|fips205 = { version = \"=0.5.0\", default-features = false, features = [$fips205_sets] }"
  "libcrux-ml-dsa|libcrux-ml-dsa|libcrux-ml-dsa = { version = \"=0.0.12\", default-features = false, features = [\"mldsa44\", \"mldsa65\", \"mldsa87\"] }"
  "libcrux-ml-kem|libcrux-ml-kem|libcrux-ml-kem = { version = \"=0.0.12\", default-features = false, features = [\"mlkem512\", \"mlkem768\", \"mlkem1024\"] }"
)

for entry in "${candidates[@]}"; do
  name=${entry%%|*}
  rest=${entry#*|}
  roots=${rest%%|*}
  lines=${rest#*|}
  copy "$work/$name"
  manifest="$work/$name/$manifest_rel"
  DEPENDENCY_LINES=$lines awk '/^\[dev-dependencies\]$/ { print ENVIRON["DEPENDENCY_LINES"]; print "" } { print }' \
    "$manifest" > "$manifest.new"
  mv "$manifest.new" "$manifest"
  for target in "$@"; do
    echo "== $name"
    "$count" "$work/$name" sigillum-pki "$target" "$roots" "$work/baseline"
    echo
  done
done
