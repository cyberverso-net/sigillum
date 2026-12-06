# shellcheck shell=bash
# Readings of the busiest processes, sourced by run.sh and test-processes.sh.
# ps sorts by CPU use on macOS with -r, but on Linux -r of procps selects the
# running processes instead, so the output of ps is sorted here, by the CPU
# column, highest first.

# The eight busiest processes: % CPU and program, without a header.
busiest_by_cpu() {
    # head closes the pipe early, which pipefail would report as a failure.
    ps -Ao pcpu=,comm= | LC_ALL=C sort -k1,1 -rn | head -n 8 || true
}

# The header of ps, then the seven busiest processes: % CPU, % memory and program.
busiest_with_memory() {
    ps -Ao pcpu,pmem,comm | {
        IFS= read -r header
        echo "$header"
        LC_ALL=C sort -k1,1 -rn
    } | head -n 8 || true
}
