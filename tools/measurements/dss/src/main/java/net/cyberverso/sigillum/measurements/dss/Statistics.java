package net.cyberverso.sigillum.measurements.dss;

import java.util.Arrays;

/**
 * The latency figures of the measurement protocol (docs/project/measurements.md,
 * "Latency"): the median, the 95th percentile by the nearest-rank method, the
 * minimum, the maximum and the interquartile range.
 *
 * <p>The median of an even count is the mean of the two middle values. The
 * protocol names no method for the quartiles, so they use the nearest-rank
 * method of the 95th percentile.
 */
final class Statistics {

    private Statistics() {
    }

    /**
     * The figures of one series of runs, in nanoseconds.
     *
     * @param count the number of runs
     * @param median the median
     * @param p95 the 95th percentile by the nearest-rank method
     * @param min the minimum
     * @param max the maximum
     * @param q1 the first quartile by the nearest-rank method
     * @param q3 the third quartile by the nearest-rank method
     */
    record Summary(int count, double median, long p95, long min, long max, long q1, long q3) {

        /** Returns the interquartile range, the third quartile less the first. */
        long interquartileRange() {
            return q3 - q1;
        }
    }

    /**
     * Summarises a series of runs.
     *
     * @param values the durations, in any order; the array is not changed
     * @return the figures
     * @throws IllegalArgumentException if the series is empty
     */
    static Summary summarise(long[] values) {
        long[] sorted = sorted(values);
        return new Summary(sorted.length, medianOfSorted(sorted), nearestRank(sorted, 95), sorted[0],
                sorted[sorted.length - 1], nearestRank(sorted, 25), nearestRank(sorted, 75));
    }

    /**
     * Returns the median of a series.
     *
     * @param values the values, in any order; the array is not changed
     * @return the median
     * @throws IllegalArgumentException if the series is empty
     */
    static double median(long[] values) {
        return medianOfSorted(sorted(values));
    }

    /**
     * Returns the percentile of a sorted series by the nearest-rank method: the
     * value of rank ceil(percent / 100 * n), counted from 1.
     *
     * @param sorted the values in ascending order, at least one
     * @param percent the percentile, from 1 to 100
     * @return the value at that rank
     * @throws IllegalArgumentException if the percentile is out of range or the series is empty
     */
    static long nearestRank(long[] sorted, int percent) {
        if (percent < 1 || percent > 100) {
            throw new IllegalArgumentException("the percentile must be from 1 to 100: " + percent);
        }
        if (sorted.length == 0) {
            throw new IllegalArgumentException("no values");
        }
        // ceil(percent * n / 100) in integers.
        int rank = (int) ((percent * (long) sorted.length + 99) / 100);
        return sorted[rank - 1];
    }

    private static long[] sorted(long[] values) {
        if (values.length == 0) {
            throw new IllegalArgumentException("no values");
        }
        long[] sorted = values.clone();
        Arrays.sort(sorted);
        return sorted;
    }

    private static double medianOfSorted(long[] sorted) {
        int middle = sorted.length / 2;
        if (sorted.length % 2 == 1) {
            return sorted[middle];
        }
        return (sorted[middle - 1] + (double) sorted[middle]) / 2;
    }
}
