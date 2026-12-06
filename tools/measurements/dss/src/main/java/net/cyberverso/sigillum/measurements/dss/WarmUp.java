package net.cyberverso.sigillum.measurements.dss;

import java.util.ArrayList;
import java.util.List;

/**
 * The warm-up rule of the measurement protocol for a JVM
 * (docs/project/measurements.md, "Latency"): warm-up runs continue until the
 * median of the last 20 runs is within 2% of that of the previous 20, and stop
 * after 2,000 runs at most.
 *
 * @param window the number of runs in each of the two windows compared
 * @param tolerance the largest relative difference of the two medians, 0.02 for 2%
 * @param maxRuns the largest number of warm-up runs
 */
record WarmUp(int window, double tolerance, int maxRuns) {

    /** The rule of the protocol. */
    static final WarmUp PROTOCOL = new WarmUp(20, 0.02, 2000);

    /**
     * Checks the parameters.
     *
     * @throws IllegalArgumentException if a window is empty, the tolerance is negative, or the
     *         limit does not allow two windows
     */
    WarmUp {
        if (window < 1 || tolerance < 0 || maxRuns < 2 * window) {
            throw new IllegalArgumentException("invalid warm-up rule: window " + window + ", tolerance "
                    + tolerance + ", at most " + maxRuns + " runs");
        }
    }

    /**
     * The warm-up runs made.
     *
     * @param runs the duration of every run, in nanoseconds, in order
     * @param settled whether the rule was met before the limit
     */
    record Result(List<Long> runs, boolean settled) {

        /** Copies the runs. */
        Result {
            runs = List.copyOf(runs);
        }
    }

    /** One run of the operation, timed. */
    @FunctionalInterface
    interface TimedRun {

        /**
         * Runs the operation once.
         *
         * @return the duration of the timed section, in nanoseconds
         * @throws Exception if the operation fails
         */
        long time() throws Exception;
    }

    /**
     * Reports whether a series of runs meets the rule: the median of the last
     * window is within the tolerance of that of the window before it.
     *
     * @param runs the durations so far, in order
     * @return {@code true} if the runs have settled
     */
    boolean settled(List<Long> runs) {
        int size = runs.size();
        if (size < 2 * window) {
            return false;
        }
        double last = Statistics.median(toArray(runs.subList(size - window, size)));
        double previous = Statistics.median(toArray(runs.subList(size - 2 * window, size - window)));
        return Math.abs(last - previous) <= tolerance * previous;
    }

    /**
     * Runs the operation until the runs settle or the limit is reached.
     *
     * @param run the operation
     * @return the runs made
     * @throws Exception if the operation fails
     */
    Result run(TimedRun run) throws Exception {
        List<Long> runs = new ArrayList<>();
        while (runs.size() < maxRuns) {
            runs.add(run.time());
            if (settled(runs)) {
                return new Result(runs, true);
            }
        }
        return new Result(runs, false);
    }

    private static long[] toArray(List<Long> runs) {
        return runs.stream().mapToLong(Long::longValue).toArray();
    }
}
