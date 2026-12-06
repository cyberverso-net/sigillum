package net.cyberverso.sigillum.measurements.dss;

import java.io.IOException;

/**
 * Run by {@link MemoryCounterTest} in a fresh JVM with a small initial heap:
 * reads the counter of the platform, touches 256 MiB of new memory, and reads
 * it again. It prints the two readings, in bytes, on one line.
 */
final class MemoryCounterProbe {

    private MemoryCounterProbe() {
    }

    public static void main(String[] arguments) throws IOException {
        MemoryCounter counter = MemoryCounter.forOperatingSystem(System.getProperty("os.name"));
        long before = counter.peakBytes();
        byte[] touched = new byte[256 * 1024 * 1024];
        for (int i = 0; i < touched.length; i += 4096) {
            touched[i] = 1;
        }
        long after = counter.peakBytes();
        System.out.println(before + " " + after + " " + touched[4096]);
    }
}
