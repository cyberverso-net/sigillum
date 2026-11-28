#!/usr/bin/env bash
# Prints, as a JSON array, the indices of the shards of a mutation run of
# <count> shards whose artefact, mutants-out-shard-<index>, is not among
# the artefact names read from standard input, one per line. mutants.yml
# runs those shards once more.
#
# Usage: mutants-lost-shards.sh <count> < names
#
# Exits with 0, or 2 on a usage error.
set -euo pipefail

if [ "$#" -ne 1 ] || ! [[ "$1" =~ ^[1-9][0-9]*$ ]]; then
  echo "usage: mutants-lost-shards.sh <count of shards> < artefact names" >&2
  exit 2
fi
count=$1
names=$(cat)
lost=()
for ((index = 0; index < count; index++)); do
  grep -qxF "mutants-out-shard-$index" <<< "$names" || lost+=("$index")
done
echo "[$(IFS=,; echo "${lost[*]}")]"
