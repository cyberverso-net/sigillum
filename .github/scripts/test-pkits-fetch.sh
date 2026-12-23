#!/usr/bin/env bash
# Tests pkits-fetch.sh offline, on archives that it writes and serves to
# curl as local files: an archive with the recorded digest is kept and
# unpacked, one with another digest is refused and leaves nothing, an
# archive already in the cache is not downloaded again, a new unpacking
# replaces the old one, a cache inside the repository, by any spelling of
# its path, a directory that holds other files, and a source file without
# a valid digest are refused, the protocol is HTTPS unless the tests widen
# it, and a usage error exits with 2. Each refusal is checked by its
# message, so that it cannot pass for another reason.
#
# Requires python3 to write the archives, besides what pkits-fetch.sh
# needs.
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
script="$here/pkits-fetch.sh"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
export PKITS_PROTOCOLS='=file' PKITS_FETCH_TEST=1
failures=0

if command -v shasum >/dev/null; then
  sha256() { shasum -a 256 "$1" | cut -d ' ' -f 1; }
else
  sha256() { sha256sum "$1" | cut -d ' ' -f 1; }
fi

# archive <path> <name=contents>...: writes a ZIP archive.
archive() {
  local path=$1
  shift
  python3 -I -c '
import sys, zipfile
with zipfile.ZipFile(sys.argv[1], "w") as z:
    for entry in sys.argv[2:]:
        name, contents = entry.split("=", 1)
        z.writestr(name, contents)
' "$path" "$@"
}

# source <path> <url> <digest>: writes a source file.
source_file() {
  printf '# test\narchive-url %s\narchive-sha256 %s\ntree-sha256 %s\n' "$2" "$3" "$3" > "$1"
}

pass() { echo "ok: $1"; }
fail() {
  echo "FAIL: $1" >&2
  failures=$((failures + 1))
}

# run <name> <wanted exit code> <argument>...: runs the script, keeping its
# output in $work/out.
run() {
  local name=$1 wanted=$2 code=0
  shift 2
  "$script" "$@" > "$work/out" 2>&1 || code=$?
  if [ "$code" -ne "$wanted" ]; then
    fail "$name: exit code $code, wanted $wanted"
    sed 's/^/  /' "$work/out" >&2
    return 1
  fi
  pass "$name"
}

# refused <name> <message> <argument>...: runs the script, which must
# exit with 1 and write the message.
refused() {
  local name=$1 message=$2
  shift 2
  if run "$name" 1 "$@"; then
    if grep -qF -- "$message" "$work/out"; then
      pass "$name: says \"$message\""
    else
      fail "$name: does not say \"$message\""
      sed 's/^/  /' "$work/out" >&2
    fi
  fi
}

archive "$work/good.zip" "certs/A.crt=first" "smime/SignedValidTest1.eml=second"
archive "$work/other.zip" "certs/A.crt=changed"
good=$(sha256 "$work/good.zip")
source_file "$work/good.source" "file://$work/good.zip" "$good"
source_file "$work/wrong.source" "file://$work/other.zip" "$good"

# An archive with the recorded digest.
if run "an archive with the recorded digest is kept and unpacked" 0 "$work/cache" "$work/good.source"; then
  if cmp -s "$work/cache/PKITS_data.zip" "$work/good.zip" \
    && [ "$(cat "$work/cache/PKITS_data/certs/A.crt")" = first ] \
    && [ "$(cat "$work/cache/PKITS_data/smime/SignedValidTest1.eml")" = second ] \
    && [ "$(cd "$work/cache" && find . -mindepth 1 -maxdepth 1 | sort | tr '\n' ' ')" = "./PKITS_data ./PKITS_data.zip " ]; then
    pass "the cache holds the archive and its files, and nothing else"
  else
    fail "the cache holds the archive and its files, and nothing else"
  fi
fi

# A second run uses the archive in the cache, and unpacks it again over
# a changed copy.
mkdir -p "$work/cache/PKITS_data"
echo extra > "$work/cache/PKITS_data/extra"
mv "$work/good.zip" "$work/good.zip.kept"
if run "an archive already in the cache is not downloaded again" 0 "$work/cache" "$work/good.source"; then
  if grep -q "already present" "$work/out" && [ ! -e "$work/cache/PKITS_data/extra" ] \
    && [ "$(cat "$work/cache/PKITS_data/certs/A.crt")" = first ]; then
    pass "a new unpacking replaces the old one"
  else
    fail "a new unpacking replaces the old one"
  fi
fi

# An archive with another digest.
refused "an archive with another digest is refused" \
  "SHA-256 $(sha256 "$work/other.zip"), expected $good" "$work/refused" "$work/wrong.source"
if [ -z "$(find "$work/refused" -mindepth 1)" ]; then
  pass "a refused archive leaves nothing in the cache"
else
  fail "a refused archive leaves nothing in the cache"
fi

# A cache whose archive no longer matches is downloaded again, and
# refused when the download does not match either.
echo damaged > "$work/cache/PKITS_data.zip"
refused "a damaged archive in the cache is downloaded again" "expected $good" \
  "$work/cache" "$work/wrong.source"

# A directory that holds anything but the cache is never written to.
mv "$work/good.zip.kept" "$work/good.zip"
mkdir -p "$work/home/data"
echo mine > "$work/home/data/file"
refused "a directory that holds other files is refused" "holds files that are not of PKITS" \
  "$work/home" "$work/good.source"
if [ "$(cat "$work/home/data/file")" = mine ] && [ "$(cd "$work/home" && find . -mindepth 1 -maxdepth 1)" = ./data ]; then
  pass "a refused directory is left as it was"
else
  fail "a refused directory is left as it was"
fi
mkdir -p "$work/empty"
run "an existing empty directory is accepted" 0 "$work/empty" "$work/good.source" || true

# A cache inside the repository, by its own path, through a symbolic link
# to the repository or to a directory in it, and, where the file system
# ignores letter case, by a path in other letters.
repository=$(cd "$here/../.." && pwd -P)
inside() {
  local name=$1 path=$2
  refused "$name" "inside the repository" "$path" "$work/good.source"
  if [ -e "$repository/target/pkits-test" ]; then
    fail "$name: the cache is not created"
    rm -rf "$repository/target/pkits-test"
  else
    pass "$name: the cache is not created"
  fi
}
mkdir -p "$repository/target"
inside "a cache inside the repository is refused" "$repository/target/pkits-test"
ln -s "$repository" "$work/repository-link"
inside "a cache through a link to the repository is refused" "$work/repository-link/target/pkits-test"
ln -s "$repository/target" "$work/target-link"
inside "a cache through a link into the repository is refused" "$work/target-link/pkits-test"
other_case=$(printf %s "$repository" | tr '[:lower:][:upper:]' '[:upper:][:lower:]')
if [ "$other_case" != "$repository" ] && [ -d "$other_case" ] && [ "$other_case" -ef "$repository" ]; then
  inside "a cache inside the repository in other letters is refused" "$other_case/target/pkits-test"
else
  echo "skipped: the file system distinguishes letter case, so no other spelling of the repository exists"
fi

# Refusals of the source file and of the arguments.
printf 'archive-url file://%s/good.zip\n' "$work" > "$work/nodigest.source"
refused "a source file without a digest is refused" "archive-sha256 must appear exactly once" \
  "$work/cache2" "$work/nodigest.source"
printf 'archive-url file://x\narchive-sha256 %s\n' "$(printf %s "$good" | tr a-f A-F)" > "$work/upper.source"
refused "a digest in upper case is refused" "archive-sha256 is not 64 lower-case hexadecimal digits" \
  "$work/cache2" "$work/upper.source"
source_file "$work/twice.source" "file://$work/other.zip" "$good"
printf 'archive-url file://x\n' >> "$work/twice.source"
refused "a repeated key is refused" "archive-url must appear exactly once" \
  "$work/cache2" "$work/twice.source"
refused "a parent directory that does not exist is refused" "not a directory" \
  "$work/absent/cache" "$work/good.source"
run "no cache directory is a usage error" 2 || true
run "an empty cache directory is a usage error" 2 "" || true
run "three arguments are a usage error" 2 a b c || true

# The protocol is HTTPS only, unless the tests widen it: PKITS_PROTOCOLS
# alone does not.
unset PKITS_FETCH_TEST
refused "a file location is refused without PKITS_FETCH_TEST" "not downloaded, curl exit" \
  "$work/cache3" "$work/wrong.source"
if [ ! -e "$work/cache3/PKITS_data.zip.partial" ]; then
  pass "a failed download leaves no partial file"
else
  fail "a failed download leaves no partial file"
fi

if [ "$failures" -ne 0 ]; then
  echo "$failures case(s) failed" >&2
  exit 1
fi
echo "every case passed"
