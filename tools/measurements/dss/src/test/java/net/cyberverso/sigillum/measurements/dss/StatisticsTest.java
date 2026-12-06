package net.cyberverso.sigillum.measurements.dss;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import org.junit.jupiter.api.Test;

class StatisticsTest {

    @Test
    void theMedianOfAnOddCountIsTheMiddleValue() {
        assertEquals(3.0, Statistics.median(new long[] {5, 1, 3}));
    }

    @Test
    void theMedianOfAnEvenCountIsTheMeanOfTheTwoMiddleValues() {
        assertEquals(2.5, Statistics.median(new long[] {4, 1, 3, 2}));
    }

    @Test
    void theNearestRankIsTheSmallestValueWithAtLeastThatShareAtOrBelowIt() {
        long[] sorted = new long[100];
        for (int i = 0; i < sorted.length; i++) {
            sorted[i] = i + 1;
        }
        assertEquals(95, Statistics.nearestRank(sorted, 95));
        assertEquals(25, Statistics.nearestRank(sorted, 25));
        assertEquals(100, Statistics.nearestRank(sorted, 100));
        // 30 runs: rank ceil(0.95 * 30) = 29.
        long[] thirty = new long[30];
        for (int i = 0; i < thirty.length; i++) {
            thirty[i] = 10 * (i + 1);
        }
        assertEquals(290, Statistics.nearestRank(thirty, 95));
        assertEquals(80, Statistics.nearestRank(thirty, 25));
        assertEquals(230, Statistics.nearestRank(thirty, 75));
    }

    @Test
    void theNearestRankRefusesPercentilesOutsideTheRange() {
        long[] sorted = {1, 2};
        assertThrows(IllegalArgumentException.class, () -> Statistics.nearestRank(sorted, 0));
        assertThrows(IllegalArgumentException.class, () -> Statistics.nearestRank(sorted, 101));
    }

    @Test
    void theSummaryHasTheFiguresOfTheProtocol() {
        long[] values = new long[100];
        for (int i = 0; i < values.length; i++) {
            // In reverse, so that the summary must sort.
            values[i] = 1000 - 10L * i;
        }
        Statistics.Summary summary = Statistics.summarise(values);
        assertEquals(100, summary.count());
        assertEquals(10, summary.min());
        assertEquals(1000, summary.max());
        assertEquals(505.0, summary.median());
        assertEquals(950, summary.p95());
        assertEquals(250, summary.q1());
        assertEquals(750, summary.q3());
        assertEquals(500, summary.interquartileRange());
        // The input is not changed.
        assertEquals(1000, values[0]);
    }

    @Test
    void anEmptySeriesHasNoSummary() {
        assertThrows(IllegalArgumentException.class, () -> Statistics.summarise(new long[0]));
        assertThrows(IllegalArgumentException.class, () -> Statistics.median(new long[0]));
    }
}
