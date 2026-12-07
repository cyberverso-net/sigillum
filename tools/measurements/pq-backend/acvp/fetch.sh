#!/usr/bin/env bash
# Downloads the ACVP vector files that the runner reads into ./vectors, from
# a fixed commit of github.com/usnistgov/ACVP-Server, and checks their
# SHA-256 digests. Each file is downloaded under a temporary name and moved
# into place only if its digest matches; on a mismatch it is deleted and the
# script fails. The files total about 37 MB and are not committed.
#
# Requires curl, and shasum or sha256sum.
set -euo pipefail

cd "$(dirname "$0")"

# Also in src/main.rs, which prints it.
commit=c719d09ba78c58c8a2083f0967c23fafb2e088bc
base="https://raw.githubusercontent.com/usnistgov/ACVP-Server/$commit/gen-val/json-files"

if command -v shasum >/dev/null; then
  sha256() { shasum -a 256 "$1" | cut -d ' ' -f 1; }
elif command -v sha256sum >/dev/null; then
  sha256() { sha256sum "$1" | cut -d ' ' -f 1; }
else
  echo "This script needs shasum or sha256sum." >&2
  exit 2
fi

mkdir -p vectors
fetch() {
  local source=$1 name=$2 digest=$3
  local partial="vectors/$name.partial"
  rm -f "$partial"
  curl --fail --silent --show-error --location -o "$partial" \
    "$base/$source/internalProjection.json"
  local actual
  actual=$(sha256 "$partial")
  if [ "$actual" != "$digest" ]; then
    rm -f "$partial"
    echo "vectors/$name: SHA-256 $actual, expected $digest" >&2
    exit 1
  fi
  mv "$partial" "vectors/$name"
  echo "vectors/$name: OK"
}

fetch ML-DSA-sigVer-FIPS204 ml-dsa-sigver.json 4854f7925098fab1a5d934ad9d18c7173588257fded326749977630d5fe9173a
fetch ML-KEM-encapDecap-FIPS203 ml-kem-encapdecap.json 42d4cf0816c9998fd43259ffd28773944be096a94dff2140346fa3f6de75f055
fetch SLH-DSA-sigVer-FIPS205 slh-dsa-sigver.json fc63f0985992bad1e68d24a74b3eec2b82199b4a94b06ba7195b61c44ec092d0
