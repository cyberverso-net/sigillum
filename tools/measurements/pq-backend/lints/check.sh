#!/usr/bin/env bash
# Runs clippy on src/lib.rs with the entries of clippy.toml and checks that:
#
# - every function of src/lib.rs contains at least one reported use of a
#   disallowed type or method, except the functions whose names end in
#   `_expected_miss`, which document a use that the entries cannot report
#   and must contain none;
# - clippy emits no other warning or error, so that an entry whose path does
#   not resolve ("does not refer to a reachable function") fails the check.
#
# Prints the functions and the lints reported in each. Requires cargo with
# clippy and jq. See ../README.md.
set -euo pipefail

cd "$(dirname "$0")"

# Force clippy to run again, since a change to clippy.toml alone does not.
touch src/lib.rs
messages=$(cargo clippy --locked --quiet --message-format=json 2>/dev/null |
  jq -c 'select(.reason == "compiler-message") | .message')

status=0

# Any diagnostic other than the two lints under test fails the check.
others=$(echo "$messages" | jq -r 'select(.code.code != "clippy::disallowed_types"
    and .code.code != "clippy::disallowed_methods") | .rendered')
if [ -n "$others" ]; then
  echo "Other diagnostics:"
  echo "$others"
  status=1
fi

# Line numbers of the disallowed_types and disallowed_methods warnings.
lines=$(echo "$messages" | jq -r 'select(.code.code == "clippy::disallowed_types"
    or .code.code == "clippy::disallowed_methods")
  | "\(.spans[0].line_start) \(.code.code | sub("clippy::"; ""))"')

# Assign each warning to the function whose definition precedes it.
while read -r start name; do
  end=$(awk -v s="$start" 'NR > s && /^fn / { print NR - 1; exit } END { print NR }' src/lib.rs | head -1)
  found=$(echo "$lines" | awk -v s="$start" -v e="$end" '$1 >= s && $1 <= e { print $2 }' | sort -u | paste -sd, -)
  case "$name" in
    *_expected_miss)
      if [ -n "$found" ]; then
        status=1
        found="$found, REPORTED BUT EXPECTED TO BE MISSED"
      else
        found="not reported, as expected"
      fi ;;
    *)
      if [ -z "$found" ]; then
        status=1
        found="NOT REPORTED"
      fi ;;
  esac
  printf '%s\t%s\n' "$name" "$found"
done < <(awk '/^fn / { name = $2; sub(/[<(].*/, "", name); print NR, name }' src/lib.rs)
exit "$status"
