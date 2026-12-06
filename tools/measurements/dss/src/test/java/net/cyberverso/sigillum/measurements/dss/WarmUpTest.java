package net.cyberverso.sigillum.measurements.dss;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;

class WarmUpTest {

    @Test
    void theProtocolComparesTwoWindowsOfTwentyRunsWithinTwoPerCentAndStopsAtTwoThousand() {
        assertEquals(20, WarmUp.PROTOCOL.window());
        assertEquals(0.02, WarmUp.PROTOCOL.tolerance());
        assertEquals(2000, WarmUp.PROTOCOL.maxRuns());
    }

    @Test
    void fewerThanTwoWindowsHaveNotSettled() {
        List<Long> runs = constant(39, 100);
        assertFalse(WarmUp.PROTOCOL.settled(runs));
        runs.add(100L);
        assertTrue(WarmUp.PROTOCOL.settled(runs));
    }

    @Test
    void theLastWindowMustBeWithinTwoPerCentOfThePreviousOne() {
        List<Long> runs = constant(20, 1000);
        runs.addAll(constant(20, 1020));
        assertTrue(WarmUp.PROTOCOL.settled(runs), "2% exactly");
        runs = constant(20, 1000);
        runs.addAll(constant(20, 1021));
        assertFalse(WarmUp.PROTOCOL.settled(runs), "above 2%");
        runs = constant(20, 1000);
        runs.addAll(constant(20, 979));
        assertFalse(WarmUp.PROTOCOL.settled(runs), "faster by more than 2%");
    }

    @Test
    void onlyTheLastFortyRunsCount() {
        List<Long> runs = constant(100, 5000);
        runs.addAll(constant(40, 1000));
        assertTrue(WarmUp.PROTOCOL.settled(runs));
    }

    @Test
    void theWarmUpRunsUntilSettled() throws Exception {
        // 30 runs of 1000 ns, then 100 ns.
        int[] count = {0};
        WarmUp.Result result = WarmUp.PROTOCOL.run(() -> ++count[0] <= 30 ? 1000 : 100);
        assertTrue(result.settled());
        // The previous window, runs 22 to 41, first has a median of 100 ns
        // with 11 runs of 100 ns, at run 61.
        assertEquals(61, result.runs().size());
        assertEquals(61, count[0]);
    }

    @Test
    void aWarmUpThatDoesNotSettleStopsAtTheLimit() throws Exception {
        WarmUp small = new WarmUp(2, 0.02, 10);
        long[] next = {1000};
        WarmUp.Result result = small.run(() -> next[0] += 100);
        assertFalse(result.settled());
        assertEquals(10, result.runs().size());
    }

    @Test
    void theParametersAreChecked() {
        assertThrows(IllegalArgumentException.class, () -> new WarmUp(0, 0.02, 10));
        assertThrows(IllegalArgumentException.class, () -> new WarmUp(2, -0.1, 10));
        assertThrows(IllegalArgumentException.class, () -> new WarmUp(5, 0.02, 9));
    }

    private static List<Long> constant(int count, long value) {
        List<Long> runs = new ArrayList<>();
        for (int i = 0; i < count; i++) {
            runs.add(value);
        }
        return runs;
    }
}
