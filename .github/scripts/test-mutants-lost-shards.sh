#!/usr/bin/env bash
# Tests mutants-lost-shards.sh: the shards of a run of <count> whose
# artefact is not among the names given on standard input.
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
failures=0
scratch=$(mktemp)
trap 'rm -f "$scratch"' EXIT

# expect <name> <wanted exit code> <wanted output> <count> [<artefact name>...]
expect() {
  local name=$1 wanted_code=$2 wanted=$3 count=$4 code=0 output
  shift 4
  output=$(printf '%s\n' "$@" | "$here/mutants-lost-shards.sh" "$count" 2> "$scratch") || code=$?
  if [ "$code" -ne "$wanted_code" ] || { [ "$wanted_code" -eq 0 ] && { [ "$output" != "$wanted" ] || [ -s "$scratch" ]; }; }; then
    echo "FAILED: $name: exit code $code, output '$output', wanted $wanted_code and '$wanted'"
    failures=$((failures + 1))
  else
    echo "ok: $name"
  fi
}

all=(mutants-out-shard-0 mutants-out-shard-1 mutants-out-shard-2 mutants-out-shard-3)
expect "every shard reported" 0 "[]" 4 "${all[@]}"
expect "two shards lost" 0 "[1,3]" 4 mutants-out-shard-0 mutants-out-shard-2
expect "every shard lost" 0 "[0,1,2,3]" 4
expect "the order of the names does not matter" 0 "[0]" 4 mutants-out-shard-3 mutants-out-shard-1 mutants-out-shard-2
expect "other artefacts are ignored" 0 "[2]" 3 mutants-out-shard-0 coverage mutants-out-shard-1
expect "a name is matched whole" 0 "[1]" 2 mutants-out-shard-0 mutants-out-shard-10 xmutants-out-shard-1
expect "the indices of a run of eight" 0 "[2,4]" 8 \
  mutants-out-shard-0 mutants-out-shard-1 mutants-out-shard-3 mutants-out-shard-5 mutants-out-shard-6 mutants-out-shard-7
expect "a count that is not a number" 2 "" x
expect "a count of zero" 2 "" 0
code=0
"$here/mutants-lost-shards.sh" < /dev/null > /dev/null 2>&1 || code=$?
if [ "$code" -ne 2 ]; then
  echo "FAILED: no count: exit code $code, wanted 2"
  failures=$((failures + 1))
else
  echo "ok: no count"
fi

if [ "$failures" -ne 0 ]; then
  echo "$failures case(s) failed"
  exit 1
fi
echo "every case passed"
