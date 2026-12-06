package net.cyberverso.sigillum.measurements.dss;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;

class HeapPeakTest {

    @Test
    void thePeakIncludesHeapThatAGarbageCollectionFreed() {
        long block = 32L * 1024 * 1024;
        try (HeapPeak peak = HeapPeak.start()) {
            long base = peak.peakBytes();
            List<byte[]> held = new ArrayList<>();
            for (int i = 0; i < 4; i++) {
                held.add(new byte[(int) block]);
            }
            assertEquals(4, held.size());
            held.clear();
            System.gc();
            assertTrue(peak.peakBytes() >= base + 3 * block, "peak " + peak.peakBytes() + " from " + base);
        }
    }

    @Test
    void thePeakSurvivesSuccessiveCollectionsBeforeTheirNotifications() {
        // Two collections in a row: only the last one is kept by the
        // collector, so the peak before the first must come from its
        // notification, which arrives asynchronously.
        long block = 32L * 1024 * 1024;
        for (int attempt = 0; attempt < 5; attempt++) {
            try (HeapPeak peak = HeapPeak.start()) {
                long base = peak.peakBytes();
                List<byte[]> held = new ArrayList<>();
                for (int i = 0; i < 4; i++) {
                    held.add(new byte[(int) block]);
                }
                assertEquals(4, held.size());
                held.clear();
                System.gc();
                System.gc();
                long reported = peak.peakBytes();
                assertTrue(reported >= base + 3 * block, "attempt " + attempt + ": peak " + reported + " from " + base);
            }
        }
    }

    @Test
    void aNotificationOfACollectionBeforeTheStartIsLeftOut() {
        // A collection that ended before the start may be notified after it.
        long huge = 1L << 40;
        try (HeapPeak peak = HeapPeak.start()) {
            String collector = peak.collectors().iterator().next();
            peak.notified(collector, peak.startId(collector), huge);
            assertTrue(peak.peakBytes() < huge, "a collection before the interval counted");
        }
    }

    @Test
    void aNotificationOfACollectionInTheIntervalCounts() {
        long huge = 1L << 40;
        try (HeapPeak peak = HeapPeak.start()) {
            String collector = peak.collectors().iterator().next();
            peak.notified(collector, peak.startId(collector) + 1, huge);
            assertEquals(huge, peak.peakBytes());
        }
    }

    @Test
    void thePeakNeverFallsBelowTheHeapInUse() {
        try (HeapPeak peak = HeapPeak.start()) {
            assertTrue(peak.peakBytes() > 0);
            assertTrue(peak.peakBytes() >= HeapPeak.heapUsed() - 16L * 1024 * 1024);
        }
    }
}
