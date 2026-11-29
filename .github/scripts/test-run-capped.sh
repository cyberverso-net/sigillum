#!/usr/bin/env bash
# Tests run-capped.sh: a program within the cap runs and keeps its exit
# code, one that allocates beyond it fails, a process it starts inherits
# the cap, and a usage error exits with 2. Linux only: macOS does not
# enforce a cap on virtual memory.
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
if [ "$(uname -s)" != Linux ]; then
  echo "skipped: the cap on virtual memory needs Linux"
  exit 0
fi
failures=0

# expect <name> <wanted exit code, or "fails"> <cap in KiB> <program> [<argument>...]
expect() {
  local name=$1 wanted=$2 cap=$3 code=0
  shift 3
  MEMORY_CAP_KIB=$cap "$here/run-capped.sh" "$@" > /dev/null 2>&1 || code=$?
  if { [ "$wanted" = fails ] && [ "$code" -eq 0 ]; } || { [ "$wanted" != fails ] && [ "$code" -ne "$wanted" ]; }; then
    echo "FAIL: $name: exit code $code, wanted $wanted" >&2
    failures=$((failures + 1))
  else
    echo "ok: $name"
  fi
}

# 512 MiB of cap; python3 allocates 16 MiB, then 1 GiB.
cap=524288
expect "a program within the cap runs" 0 "$cap" python3 -c 'bytearray(16 << 20)'
expect "its exit code is kept" 3 "$cap" python3 -c 'raise SystemExit(3)'
expect "an allocation beyond the cap fails" fails "$cap" python3 -c 'bytearray(1 << 30)'
expect "a process that it starts inherits the cap" fails "$cap" bash -c "python3 -c 'bytearray(1 << 30)'"
expect "no cap is a usage error" 2 "" true
expect "a cap that is not a number is a usage error" 2 "512M" true
code=0
MEMORY_CAP_KIB=$cap "$here/run-capped.sh" > /dev/null 2>&1 || code=$?
if [ "$code" -eq 2 ]; then echo "ok: no program is a usage error"; else
  echo "FAIL: no program is a usage error: exit code $code" >&2
  failures=$((failures + 1))
fi

if [ "$failures" -ne 0 ]; then
  echo "$failures case(s) failed" >&2
  exit 1
fi
echo "every case passed"
