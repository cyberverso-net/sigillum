package net.cyberverso.sigillum.measurements.dss;

import com.sun.jna.Library;
import com.sun.jna.Memory;
import com.sun.jna.Native;
import com.sun.jna.NativeLibrary;
import com.sun.jna.ptr.IntByReference;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * The high-water-mark counter of peak memory that the measurement protocol
 * names for each platform (docs/project/measurements.md, "Peak memory"), read
 * inside the process.
 *
 * <ul>
 * <li>Linux: {@code VmHWM} in {@code /proc/self/status}, the peak resident set.</li>
 * <li>macOS: {@code ledger_phys_footprint_peak} from {@code task_info} with
 * {@code TASK_VM_INFO}, the peak of the physical footprint.</li>
 * </ul>
 */
interface MemoryCounter {

    /**
     * Returns the name of the counter, as the protocol names it.
     *
     * @return the name
     */
    String name();

    /**
     * Reads the counter.
     *
     * @return the peak, in bytes
     * @throws IOException if the counter cannot be read
     */
    long peakBytes() throws IOException;

    /**
     * Returns the counter of an operating system.
     *
     * @param name the name of the operating system, as the system property {@code os.name} gives it
     * @return the counter
     * @throws UnsupportedOperationException if the protocol names no counter for it
     */
    static MemoryCounter forOperatingSystem(String name) {
        return switch (name) {
            case "Linux" -> linux(Path.of("/proc/self/status"));
            case "Mac OS X" -> new MacFootprint();
            default -> throw new UnsupportedOperationException("the protocol names no memory counter for " + name);
        };
    }

    /**
     * Returns the Linux counter, read from a status file.
     *
     * @param status the status file of the process, {@code /proc/self/status}
     * @return the counter
     */
    static MemoryCounter linux(Path status) {
        return new MemoryCounter() {
            @Override
            public String name() {
                return "VmHWM";
            }

            @Override
            public long peakBytes() throws IOException {
                return parseVmHwm(Files.readString(status));
            }
        };
    }

    /**
     * Reads {@code VmHWM} from the content of a Linux status file, where the
     * kernel gives it in kB, that is in units of 1024 bytes.
     *
     * @param status the content of the file
     * @return the peak resident set in bytes
     * @throws IllegalArgumentException if the content has no {@code VmHWM} line in kB
     */
    static long parseVmHwm(String status) {
        Matcher line = Pattern.compile("(?m)^VmHWM:\\s+(\\d+) kB$").matcher(status);
        if (!line.find()) {
            throw new IllegalArgumentException("no VmHWM line in kB");
        }
        return Long.parseLong(line.group(1)) * 1024;
    }

    /**
     * The macOS counter. The layout of {@code task_vm_info} comes from
     * {@code mach/task_info.h} of the macOS SDK, which packs it on 4 bytes:
     * {@code ledger_phys_footprint_peak} is at byte offset 168, from revision 3
     * of the structure, whose count is 84 natural words.
     */
    final class MacFootprint implements MemoryCounter {

        /** {@code TASK_VM_INFO}. */
        private static final int TASK_VM_INFO = 22;
        /** {@code TASK_VM_INFO_COUNT} of the SDK, in natural words of 4 bytes. */
        private static final int TASK_VM_INFO_COUNT = 93;
        /** {@code TASK_VM_INFO_REV3_COUNT}, the first revision with the peak. */
        private static final int TASK_VM_INFO_REV3_COUNT = 84;
        /** The offset of {@code ledger_phys_footprint_peak}. */
        private static final int PEAK_OFFSET = 168;

        /** The C library of macOS. */
        interface LibC extends Library {
            int task_info(int task, int flavor, Memory info, IntByReference count);
        }

        // Loaded on the first reading, so that the counter can be chosen and named on any host.
        private LibC libc;
        private int task;
        private Memory info;

        /** Reports whether the C library has been loaded, which happens on the first reading only. */
        boolean initialised() {
            return libc != null;
        }

        private void initialise() {
            if (libc == null) {
                LibC loaded = Native.load("c", LibC.class);
                // mach_task_self() is a macro that reads this global variable.
                task = NativeLibrary.getInstance("c").getGlobalVariableAddress("mach_task_self_").getInt(0);
                info = new Memory(TASK_VM_INFO_COUNT * 4L);
                libc = loaded;
            }
        }

        @Override
        public String name() {
            return "ledger_phys_footprint_peak";
        }

        @Override
        public long peakBytes() throws IOException {
            initialise();
            IntByReference count = new IntByReference(TASK_VM_INFO_COUNT);
            int result = libc.task_info(task, TASK_VM_INFO, info, count);
            if (result != 0) {
                throw new IOException("task_info failed with kern_return_t " + result);
            }
            if (count.getValue() < TASK_VM_INFO_REV3_COUNT) {
                throw new IOException("task_info returned revision count " + count.getValue()
                        + ", without ledger_phys_footprint_peak");
            }
            return info.getLong(PEAK_OFFSET);
        }
    }
}
