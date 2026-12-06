package net.cyberverso.sigillum.measurements.dss;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class MemoryCounterTest {

    private static final String STATUS = """
            Name:\tjava
            VmPeak:\t 5000000 kB
            VmSize:\t 4000000 kB
            VmHWM:\t  123456 kB
            VmRSS:\t  100000 kB
            Threads:\t20
            """;

    @Test
    void theLinuxCounterIsVmHwmInBytes() {
        assertEquals(123_456L * 1024, MemoryCounter.parseVmHwm(STATUS));
    }

    @Test
    void aStatusWithoutVmHwmIsAnError() {
        assertThrows(IllegalArgumentException.class, () -> MemoryCounter.parseVmHwm("Name:\tjava\nVmRSS:\t1 kB\n"));
        assertThrows(IllegalArgumentException.class, () -> MemoryCounter.parseVmHwm("VmHWM:\t12 MB\n"));
    }

    @Test
    void theLinuxCounterReadsTheStatusFile(@TempDir Path directory) throws IOException {
        Path status = directory.resolve("status");
        Files.writeString(status, STATUS);
        MemoryCounter counter = MemoryCounter.linux(status);
        assertEquals("VmHWM", counter.name());
        assertEquals(123_456L * 1024, counter.peakBytes());
    }

    @Test
    void theCounterIsChosenByPlatform() {
        assertEquals("VmHWM", MemoryCounter.forOperatingSystem("Linux").name());
        // Choosing and naming the macOS counter loads nothing native, so it works on every host.
        MemoryCounter mac = MemoryCounter.forOperatingSystem("Mac OS X");
        assertEquals("ledger_phys_footprint_peak", mac.name());
        assertFalse(((MemoryCounter.MacFootprint) mac).initialised());
        assertThrows(UnsupportedOperationException.class, () -> MemoryCounter.forOperatingSystem("Windows 11"));
    }

    @Test
    void theCounterOfThisPlatformIsAPeakThatGrowsWithTouchedMemory() throws IOException, InterruptedException {
        String os = System.getProperty("os.name");
        assumeTrue(os.equals("Linux") || os.equals("Mac OS X"), "a platform of the protocol");
        // In the JVM of the tests, earlier tests may have touched enough heap
        // that new allocations reuse resident pages, and the peak need not
        // grow. A fresh JVM with a small initial heap has not touched them.
        Path java = Path.of(System.getProperty("java.home"), "bin", "java");
        Process probe = new ProcessBuilder(java.toString(), "-Xms16m", "-Xmx512m", "-XX:+UseG1GC", "-cp",
                System.getProperty("java.class.path"), MemoryCounterProbe.class.getName())
                .redirectErrorStream(true).start();
        String output = new String(probe.getInputStream().readAllBytes(), StandardCharsets.UTF_8)
                .trim();
        assertEquals(0, probe.waitFor(), output);
        String[] readings = output.lines().reduce((first, second) -> second).orElseThrow().split(" ");
        long before = Long.parseLong(readings[0]);
        long after = Long.parseLong(readings[1]);
        assertTrue(before > 10L * 1024 * 1024, "a JVM uses more than 10 MiB: " + before);
        assertTrue(after >= before + 200L * 1024 * 1024, before + " then " + after);
        assertEquals("1", readings[2]);
    }
}
