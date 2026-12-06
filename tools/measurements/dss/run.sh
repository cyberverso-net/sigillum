#!/usr/bin/env bash
# Runs one measurement session of DSS on a JVM, following
# docs/project/measurements.md: the inputs, the saved states for assemble,
# one fresh JVM per operation and input size for the series of runs, then 5
# fresh JVMs per operation and input size for the peak memory of one call.
# Build first with "mvn -B verify". The machine must be quiet: nothing else
# heavy may run.
#
# usage: run.sh <output directory>
# The Java launcher is $JAVA, or java on the PATH.
set -euo pipefail

if [ "$#" -ne 1 ]; then
    echo "usage: run.sh <output directory>" >&2
    exit 2
fi
here=$(cd "$(dirname "$0")" && pwd)
# shellcheck source=processes.sh
. "$here/processes.sh"
testdata=$(cd "$here/../../../testdata" && pwd)
jar=$here/target/dss-measurements.jar
java=${JAVA:-java}
out=$1
if [ -e "$out" ]; then
    echo "run.sh: $out exists" >&2
    exit 1
fi
if [ ! -f "$jar" ]; then
    echo "run.sh: build the harness first with mvn -B verify" >&2
    exit 1
fi

# The heap settings and the garbage collector, which the results record. The
# initial heap is pinned, so that it does not depend on the memory of the machine.
jvm_options=(-Xms512m -Xmx2g -XX:+UseG1GC)

mkdir -p "$out/inputs"

# The load is recorded with the results. The busiest processes, with the full
# paths of their programs, go to a temporary file outside the repository, to
# be checked by the person measuring.
processes=$(mktemp "${TMPDIR:-/tmp}/dss-measurements-processes.XXXXXX")

# The one-minute load average, on macOS and on Linux.
load() {
    uptime | sed 's/.*load averages*: *//; s/,/ /g' | awk '{print $1}'
}

# The busiest processes at the start go to the results by program name only,
# without paths, so without user or host names. Names that match the extended
# regular expression $PROCESS_NAME_FILTER, if set, are shown as "(other)".
busiest() {
    busiest_by_cpu | while read -r cpu command; do
        name=${command##*/}
        if [ -n "${PROCESS_NAME_FILTER:-}" ] && grep -Eiq -- "$PROCESS_NAME_FILTER" <<< "$name"; then
            name="(other)"
        fi
        echo "$cpu $name"
    done || true
}

# With $QUIET_LOAD set, for example to 3, each JVM waits until the one-minute
# load is below it and no process uses more than 20% of a CPU, for at most
# 10 minutes; otherwise the session stops. Waits are recorded.
quiet() {
    [ -n "${QUIET_LOAD:-}" ] || return 0
    local waited=0 busy
    while :; do
        busy=$(ps -Ao pcpu=,comm= | awk '$1 > 20' || true)
        if awk -v load="$(load)" -v limit="$QUIET_LOAD" 'BEGIN { exit !(load < limit) }' && [ -z "$busy" ]; then
            if [ "$waited" -gt 0 ]; then
                echo "== waited $waited s for a quiet machine before $1" >> "$out/conditions.txt"
            fi
            return 0
        fi
        if [ "$waited" -ge 600 ]; then
            echo "run.sh: the machine was not quiet within 10 minutes before $1" >&2
            busiest_with_memory >> "$processes"
            exit 1
        fi
        sleep 15
        waited=$((waited + 15))
    done
}

conditions() {
    {
        echo "== $1, $(date -u +%Y-%m-%dT%H:%M:%SZ)"
        uptime
    } >> "$out/conditions.txt"
    {
        echo "== $1, $(date -u +%Y-%m-%dT%H:%M:%SZ)"
        busiest_with_memory
    } >> "$processes"
}

{
    # The state of the harness, without the results that sessions add under results/.
    if commit=$(git -C "$here" rev-parse HEAD 2> /dev/null) \
        && changes=$(git -C "$here" status --porcelain -- . ':(exclude)results' 2> /dev/null); then
        echo "harness: $commit${changes:+ with local changes}"
    else
        echo "harness: unknown"
    fi
    echo "jvm options: ${jvm_options[*]}"
    "$java" -version 2>&1
    uname -srvm
    case $(uname) in
        Darwin)
            sw_vers
            sysctl -n hw.model machdep.cpu.brand_string hw.memsize hw.ncpu
            ;;
        Linux)
            grep -m 1 'model name' /proc/cpuinfo || true
            grep MemTotal /proc/meminfo
            nproc
            ;;
    esac
} > "$out/environment.txt" 2>&1

conditions start
echo "Busiest processes at the start, % CPU and program:" >> "$out/conditions.txt"
busiest >> "$out/conditions.txt"
"$java" "${jvm_options[@]}" -jar "$jar" inputs --out "$out/inputs" > "$out/inputs/SHA256SUMS"

# The prepared state and signature value of assemble come from a separate process.
for size in 1mb 20mb; do
    for format in pades cades; do
        "$java" "${jvm_options[@]}" -jar "$jar" state --format "$format" \
            --document "$out/inputs/input-$size.pdf" --testdata "$testdata" --out "$out/inputs/$format-$size.state"
    done
done

for size in 1mb 20mb; do
    for operation in pades-prepare pades-assemble cades-prepare cades-assemble; do
        state=()
        case $operation in
            *-assemble) state=(--state "$out/inputs/${operation%-assemble}-$size.state") ;;
        esac
        quiet "$operation, $size"
        "$java" "${jvm_options[@]}" -jar "$jar" measure --operation "$operation" \
            --document "$out/inputs/input-$size.pdf" ${state[@]+"${state[@]}"} --testdata "$testdata" \
            --out "$out/$operation-$size"
        conditions "after $operation, $size"
    done
done
# The peak memory of one call: 5 fresh JVMs per operation and input size.
for size in 1mb 20mb; do
    for operation in pades-prepare pades-assemble cades-prepare cades-assemble; do
        state=()
        case $operation in
            *-assemble) state=(--state "$out/inputs/${operation%-assemble}-$size.state") ;;
        esac
        for repetition in 1 2 3 4 5; do
            quiet "a single call of $operation, $size"
            "$java" "${jvm_options[@]}" -jar "$jar" single --operation "$operation" \
                --document "$out/inputs/input-$size.pdf" ${state[@]+"${state[@]}"} --testdata "$testdata" \
                --out "$out/single-$operation-$size-$repetition"
        done
        conditions "after the single calls of $operation, $size"
    done
done
conditions end

# The saved states hold the prepared revisions of DSS, 1 MB and 20 MB; the inputs are regenerated.
rm -f "$out"/inputs/*.state "$out"/inputs/*.pdf
echo "run.sh: session written to $out; busiest processes in $processes"
