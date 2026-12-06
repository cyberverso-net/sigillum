#!/usr/bin/env bash
# Builds the harness once without any candidate crate and once with each,
# for each target given, and prints the size in bytes of every stripped
# release binary and the difference from the baseline. For Mach-O binaries,
# whose segments are aligned on 16 KiB pages, it also prints the total size
# of their sections, without zero-filled sections, and its difference from
# the baseline. See README.md.
#
# Usage: ./size.sh <target>...
# Example: ./size.sh wasm32-unknown-unknown aarch64-apple-ios
#
# The targets must be installed with rustup. Building for aarch64-apple-ios
# needs Xcode with the iOS SDK, because the binary is linked.
set -euo pipefail

cd "$(dirname "$0")"

if [ "$#" -eq 0 ]; then
  echo "Usage: $0 <target>..."
  exit 2
fi

# Each candidate on its own, then the ML-DSA and ML-KEM pair of each project,
# which stage A of ADR-0029 needs together. A comma joins the features of
# one build.
# shellcheck disable=SC2054
features=(ml-dsa ml-kem slh-dsa fips204 fips203 fips205 libcrux-ml-dsa libcrux-ml-kem
  ml-dsa,ml-kem fips204,fips203 libcrux-ml-dsa,libcrux-ml-kem)

# Total size of the sections of a Mach-O binary, without zero-filled ones.
sections() {
  xcrun size -m "$1" | awk '/^\tSection / && !/zero ?fill/ { sum += $3 } END { print sum }'
}

echo "rustc: $(rustc --version)"
echo "cargo: $(cargo --version)"
printf 'target\tbuild\tfile\tfile delta\tsections\tsections delta\n'

for target in "$@"; do
  case "$target" in
    wasm32-*) ext=.wasm ;;
    *) ext= ;;
  esac
  binary="target/$target/release/pq-backend-size$ext"

  base=
  for feature in baseline "${features[@]}"; do
    if [ "$feature" = baseline ]; then
      cargo build --locked --quiet --release --target-dir target --target "$target"
    else
      cargo build --locked --quiet --release --target-dir target --target "$target" --features "$feature"
    fi
    size=$(wc -c < "$binary" | tr -d ' ')
    case "$target" in
      *-apple-*) sections=$(sections "$binary") ;;
      *) sections=- ;;
    esac
    if [ -z "$base" ]; then
      base=$size
      base_sections=$sections
    fi
    if [ "$sections" = - ]; then
      sections_delta=-
    else
      sections_delta=$((sections - base_sections))
    fi
    printf '%s\t%s\t%s\t%s\t%s\t%s\n' "$target" "$feature" "$size" "$((size - base))" \
      "$sections" "$sections_delta"
  done
done
