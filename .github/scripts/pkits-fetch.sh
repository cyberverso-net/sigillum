#!/usr/bin/env bash
# Downloads the NIST Public Key Interoperability Test Suite (PKITS) into a
# cache directory outside the repository, checks the SHA-256 digest of its
# archive, and unpacks it. PKITS states no licence, so nothing of it is
# ever committed (ADR-0014).
#
#   pkits-fetch.sh <cache directory> [<source file>]
#
# The source file, crates/sigillum-pki/tests/pkits/source.txt by default,
# records the location of the archive (archive-url) and its digest
# (archive-sha256). The archive is downloaded under a temporary name and
# kept as <cache directory>/PKITS_data.zip only if its digest matches; on
# a mismatch it is deleted and the script fails. It is then unpacked into
# <cache directory>/PKITS_data, which replaces any earlier copy only once
# unpacking has succeeded. An archive already in the cache with the
# recorded digest is not downloaded again.
#
# The cache directory may be new, empty, or a cache that this script
# filled: one that holds anything but PKITS_data.zip, PKITS_data and their
# partial copies is refused, so that nothing else is ever replaced or
# deleted. It must lie outside the repository, by any path: through a
# symbolic link, or in other letters on a file system that ignores case.
#
# The tests of sigillum-pki read the cache through SIGILLUM_PKITS_DIR, and
# check the digests again before reading any file.
#
# curl may use only HTTPS. The tests of this script widen the protocols
# to local files with PKITS_PROTOCOLS, which is read only when
# PKITS_FETCH_TEST is 1 as well, so that neither alone can widen them.
# Requires curl, unzip, and
# shasum or sha256sum. Exits with 2 on a usage error, 1 on any other
# failure.
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
repository=$(cd "$here/../.." && pwd -P)

usage() {
  echo "usage: $0 <cache directory outside the repository> [<source file>]" >&2
  exit 2
}

[ "$#" -ge 1 ] && [ "$#" -le 2 ] && [ -n "$1" ] || usage
cache=$1
source_file=${2:-$repository/crates/sigillum-pki/tests/pkits/source.txt}

if command -v shasum >/dev/null; then
  sha256() { shasum -a 256 "$1" | cut -d ' ' -f 1; }
elif command -v sha256sum >/dev/null; then
  sha256() { sha256sum "$1" | cut -d ' ' -f 1; }
else
  echo "This script needs shasum or sha256sum." >&2
  exit 1
fi

# value <key>: the value of a key of the source file, which must appear
# exactly once.
value() {
  local found
  found=$(awk -v key="$1" '$1 == key { print $2; n++ } END { if (n != 1) exit 1 }' "$source_file") || {
    echo "$source_file: $1 must appear exactly once" >&2
    exit 1
  }
  printf '%s' "$found"
}

[ -f "$source_file" ] || { echo "$source_file: not found" >&2; exit 1; }
url=$(value archive-url)
digest=$(value archive-sha256)
if ! [[ "$digest" =~ ^[0-9a-f]{64}$ ]]; then
  echo "$source_file: archive-sha256 is not 64 lower-case hexadecimal digits" >&2
  exit 1
fi

# The cache must lie outside the repository. Its parent must exist, so
# that its path without symbolic links is known before anything is
# created. The path is then compared with the repository by identity, on
# each of its directories, since pwd -P keeps the letters as typed on a
# file system that ignores case.
parent=$(dirname "$cache")
[ -d "$parent" ] || { echo "$parent: not a directory" >&2; exit 1; }
cache="$(cd "$parent" && pwd -P)/$(basename "$cache")"
if [ -d "$cache" ]; then
  cache=$(cd "$cache" && pwd -P)
fi
ancestor=$cache
while :; do
  if [ "$ancestor" -ef "$repository" ]; then
    echo "$cache: inside the repository, where nothing of PKITS may be; choose a directory outside it" >&2
    exit 1
  fi
  [ "$ancestor" != / ] || break
  ancestor=$(dirname "$ancestor")
done

# Only a cache that this script filled is written to.
if [ -e "$cache" ]; then
  [ -d "$cache" ] || { echo "$cache: not a directory" >&2; exit 1; }
  foreign=$(cd "$cache" && find . -mindepth 1 -maxdepth 1 \
    ! -name PKITS_data.zip ! -name PKITS_data ! -name PKITS_data.zip.partial ! -name PKITS_data.partial)
  if [ -n "$foreign" ]; then
    echo "$cache: holds files that are not of PKITS; choose a new or empty directory" >&2
    exit 1
  fi
fi
mkdir -p "$cache"

archive="$cache/PKITS_data.zip"
if [ -f "$archive" ] && [ "$(sha256 "$archive")" = "$digest" ]; then
  echo "$archive: already present, SHA-256 OK"
else
  partial="$archive.partial"
  rm -f "$partial"
  protocols='=https'
  if [ "${PKITS_FETCH_TEST:-}" = 1 ] && [ -n "${PKITS_PROTOCOLS:-}" ]; then
    protocols=$PKITS_PROTOCOLS
  fi
  curl --fail --silent --show-error --location --connect-timeout 20 --max-time 300 \
    --proto "$protocols" --proto-redir "$protocols" --max-filesize 67108864 \
    --output "$partial" -- "$url" || {
    status=$?
    rm -f "$partial"
    echo "$url: not downloaded, curl exit $status" >&2
    exit 1
  }
  actual=$(sha256 "$partial")
  if [ "$actual" != "$digest" ]; then
    rm -f "$partial"
    echo "$url: SHA-256 $actual, expected $digest" >&2
    exit 1
  fi
  mv "$partial" "$archive"
  echo "$archive: downloaded, SHA-256 OK"
fi

# unzip runs only on an archive whose digest matched the recorded one. The
# tests check the unpacked files again against their recorded digest, and
# the computation of that digest refuses symbolic links.
unpacked="$cache/PKITS_data.partial"
rm -rf "$unpacked"
unzip -q "$archive" -d "$unpacked"
rm -rf "$cache/PKITS_data"
mv "$unpacked" "$cache/PKITS_data"
echo "$cache/PKITS_data: unpacked, $(find "$cache/PKITS_data" -type f | wc -l | tr -d ' ') files"
