#!/usr/bin/env bash
# Runs a program under a cap on its virtual memory, which every process it
# starts inherits: mutants-shards.yml makes it the runner of the test
# binaries (CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER), so that a mutant
# that allocates without bound fails its test process instead of taking
# the memory of the runner. It is a safeguard, not a fix: the code that the
# mutant reaches is bounded in its own right.
#
# Usage: MEMORY_CAP_KIB=<KiB> run-capped.sh <program> [<argument>...]
#
# Exits with the exit code of the program, or 2 on a usage error.
set -euo pipefail

if [ "$#" -lt 1 ] || ! [[ "${MEMORY_CAP_KIB:-}" =~ ^[1-9][0-9]*$ ]]; then
  echo "usage: MEMORY_CAP_KIB=<KiB> run-capped.sh <program> [<argument>...]" >&2
  exit 2
fi
ulimit -v "$MEMORY_CAP_KIB"
exec "$@"
