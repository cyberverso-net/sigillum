#!/usr/bin/env bash
# Tests processes.sh with a stand-in for ps whose output is not sorted, as on
# Linux, where procps does not sort by CPU use.
# usage: test-processes.sh
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
cleanup() {
    local status=$?
    rm -rf "$work"
    exit "$status"
}
trap cleanup EXIT

cat > "$work/ps" <<'PS'
#!/usr/bin/env bash
case "$*" in
    *pcpu=*) header=false ;;
    *) header=true ;;
esac
if $header; then echo " %CPU %MEM COMM"; fi
for line in "1.0 0.1 /usr/bin/one" "45.5 2.0 /usr/lib/two words" "3.0 0.1 three" "12.0 0.3 four" \
    "0.5 0.1 five" "9.9 0.1 six" "100.2 1.0 seven" "2.0 0.1 eight" "7.0 0.1 nine" "0.0 0.0 ten"; do
    if $header; then echo "$line"; else echo "$line" | awk '{ $2 = ""; sub(/  /, " "); print }'; fi
done
PS
chmod +x "$work/ps"
export PATH="$work:$PATH"

# Bash 3.2 ends the script with status 0 when the file to source is missing.
if [ ! -f "$here/processes.sh" ]; then
    echo "FAILED: processes.sh is missing"
    exit 1
fi
# shellcheck source=processes.sh
. "$here/processes.sh"

failures=0
check() {
    if [ "$2" = "$3" ]; then
        echo "ok: $1"
    else
        echo "FAILED: $1"
        echo "expected:"
        echo "$3"
        echo "got:"
        echo "$2"
        failures=$((failures + 1))
    fi
}

check "the busiest processes by CPU, highest first, at most eight" "$(busiest_by_cpu)" "100.2 seven
45.5 /usr/lib/two words
12.0 four
9.9 six
7.0 nine
3.0 three
2.0 eight
1.0 /usr/bin/one"

check "with memory: the header, then the seven busiest" "$(busiest_with_memory)" " %CPU %MEM COMM
100.2 1.0 seven
45.5 2.0 /usr/lib/two words
12.0 0.3 four
9.9 0.1 six
7.0 0.1 nine
3.0 0.1 three
2.0 0.1 eight"

if [ "$failures" -gt 0 ]; then
    echo "$failures case(s) failed."
    exit 1
fi
echo "All cases passed."
