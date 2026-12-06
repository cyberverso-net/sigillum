package net.cyberverso.sigillum.measurements.dss;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.TreeMap;
import java.util.stream.Stream;

/**
 * The tables of results in Markdown, in the order of the protocol: PAdES
 * before CAdES, prepare before assemble, 1 MB before 20 MB. Durations are in
 * milliseconds and memory in mebibytes (MiB, 1,048,576 bytes).
 */
final class Report {

    private static final double MILLISECOND = 1_000_000.0;
    private static final double MEBIBYTE = 1024.0 * 1024.0;

    /** The difference of two session medians above which the protocol asks for the cause, in per cent. */
    static final double THRESHOLD = 10.0;

    private Report() {
    }

    /**
     * Returns the difference of the second value from the first, relative to the first.
     *
     * @param first the value of the first session
     * @param second the value of the second session
     * @return the absolute difference, in per cent of the first value
     */
    static double difference(double first, double second) {
        return Math.abs(second - first) / first * 100.0;
    }

    /**
     * Reads the measurements of a session: every subdirectory that holds a summary.
     *
     * @param directory the directory of the session
     * @return the summaries of the series of runs and of the single calls, in the order of their directories;
     *     each table selects and orders the ones it shows
     * @throws IOException if a directory cannot be read
     */
    static List<Map<String, String>> readSession(Path directory) throws IOException {
        List<Map<String, String>> session = new ArrayList<>();
        try (Stream<Path> children = Files.list(directory)) {
            for (Path child : children.sorted().toList()) {
                if (Files.isRegularFile(child.resolve(ResultFile.SUMMARY))) {
                    session.add(ResultFile.read(child));
                }
            }
        }
        return session;
    }

    /**
     * Returns the latency figures of a session.
     *
     * @param session the summaries
     * @return the table
     */
    static String figures(List<Map<String, String>> session) {
        StringBuilder table = new StringBuilder("| Operation | Input | Median (ms) | 95th percentile (ms) | Minimum (ms) "
                + "| Maximum (ms) | Interquartile range (ms) | Cold call (ms) | Warm-up runs | Settled |\n"
                + "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |\n");
        for (Map<String, String> summary : ordered(session)) {
            table.append(row(label(summary), size(summary), ms(summary, "median.ns"), ms(summary, "p95.ns"),
                    ms(summary, "min.ns"), ms(summary, "max.ns"), ms(summary, "iqr.ns"), ms(summary, "cold.ns"),
                    summary.get("warmup.runs"), Boolean.parseBoolean(summary.get("warmup.settled")) ? "yes" : "no"));
        }
        return table.toString();
    }

    /**
     * Returns the start-up time of the JVM of each measurement of a session.
     *
     * @param session the summaries
     * @return the table
     */
    static String startup(List<Map<String, String>> session) {
        StringBuilder table = new StringBuilder("| Operation | Input | JVM start-up (ms) |\n| --- | --- | --- |\n");
        for (Map<String, String> summary : ordered(session)) {
            table.append(row(label(summary), size(summary), ms(summary, "startup.ns")));
        }
        return table.toString();
    }

    /**
     * Returns the memory readings of a session.
     *
     * @param session the summaries
     * @return the table
     */
    static String memory(List<Map<String, String>> session) {
        StringBuilder table = new StringBuilder("| Operation | Input | Counter before (MiB) | Counter after (MiB) "
                + "| Difference (MiB) | Peak heap use (MiB) |\n| --- | --- | --- | --- | --- | --- |\n");
        for (Map<String, String> summary : ordered(session)) {
            table.append(row(label(summary), size(summary), mib(summary, "memory.before"),
                    mib(summary, "memory.after"), mib(summary, "memory.difference"), mib(summary, "heap.peak")));
        }
        return table.toString();
    }

    /**
     * Returns the single-call peaks of a session: for each operation and
     * input, the number of processes, the median of the counter before the
     * call, and the median, minimum and maximum of the peak after it.
     *
     * @param session the summaries; series of runs are left out
     * @return the table
     */
    static String singleCall(List<Map<String, String>> session) {
        Map<String, List<Map<String, String>>> groups = new TreeMap<>();
        for (Map<String, String> summary : session) {
            if (singleCall(summary)) {
                String key = String.format(Locale.ROOT, "%d-%020d", Operation.fromId(summary.get("operation"))
                        .ordinal(), Long.parseLong(summary.get("document.size")));
                groups.computeIfAbsent(key, k -> new ArrayList<>()).add(summary);
            }
        }
        StringBuilder table = new StringBuilder("| Operation | Input | Processes | Before the call, median (MiB) "
                + "| Peak, median (MiB) | Peak, minimum (MiB) | Peak, maximum (MiB) |\n"
                + "| --- | --- | --- | --- | --- | --- | --- |\n");
        for (List<Map<String, String>> group : groups.values()) {
            long[] before = group.stream().mapToLong(summary -> Long.parseLong(summary.get("memory.before")))
                    .toArray();
            long[] peak = group.stream().mapToLong(summary -> Long.parseLong(summary.get("memory.after"))).toArray();
            Statistics.Summary peaks = Statistics.summarise(peak);
            table.append(row(label(group.get(0)), size(group.get(0)), Integer.toString(group.size()),
                    mib(Statistics.median(before)), mib(peaks.median()), mib(peaks.min()), mib(peaks.max())));
        }
        return table.toString();
    }

    private static String mib(double bytes) {
        return String.format(Locale.ROOT, "%.1f", bytes / MEBIBYTE);
    }

    /**
     * Compares the medians of two sessions.
     *
     * @param first the summaries of the first session
     * @param second the summaries of the second session
     * @return the table
     * @throws IllegalArgumentException if a measurement of one session is missing from the other
     */
    static String comparison(List<Map<String, String>> first, List<Map<String, String>> second) {
        first = ordered(first);
        second = ordered(second);
        if (first.size() != second.size()) {
            throw new IllegalArgumentException("the sessions have " + first.size() + " and " + second.size()
                    + " measurements");
        }
        StringBuilder table = new StringBuilder("| Operation | Input | Median, session 1 (ms) "
                + "| Median, session 2 (ms) | Difference (%) | Above 10% |\n| --- | --- | --- | --- | --- | --- |\n");
        for (Map<String, String> one : ordered(first)) {
            Map<String, String> two = second.stream()
                    .filter(other -> other.get("operation").equals(one.get("operation"))
                            && other.get("document.size").equals(one.get("document.size")))
                    .findFirst().orElseThrow(() -> new IllegalArgumentException(
                            "no " + one.get("operation") + " of " + one.get("document.size") + " bytes in session 2"));
            double difference = difference(Double.parseDouble(one.get("median.ns")),
                    Double.parseDouble(two.get("median.ns")));
            table.append(row(label(one), size(one), ms(one, "median.ns"), ms(two, "median.ns"),
                    String.format(Locale.ROOT, "%.1f", difference), difference > THRESHOLD ? "yes" : "no"));
        }
        return table.toString();
    }

    private static boolean singleCall(Map<String, String> summary) {
        return "single-call".equals(summary.get("kind"));
    }

    /** The series of runs of a session, in the order of the protocol; summaries without a kind are series. */
    private static List<Map<String, String>> ordered(List<Map<String, String>> session) {
        return session.stream().filter(summary -> !singleCall(summary)).sorted(Comparator
                .comparing((Map<String, String> summary) -> Operation.fromId(summary.get("operation")).ordinal())
                .thenComparing(summary -> Long.parseLong(summary.get("document.size")))).toList();
    }

    private static String label(Map<String, String> summary) {
        return switch (Operation.fromId(summary.get("operation"))) {
            case PADES_PREPARE -> "PAdES prepare";
            case PADES_ASSEMBLE -> "PAdES assemble";
            case CADES_PREPARE -> "CAdES detached prepare";
            case CADES_ASSEMBLE -> "CAdES detached assemble";
        };
    }

    private static String size(Map<String, String> summary) {
        long size = Long.parseLong(summary.get("document.size"));
        if (size == InputDocument.ONE_MB) {
            return "1 MB";
        }
        if (size == InputDocument.TWENTY_MB) {
            return "20 MB";
        }
        return size + " bytes";
    }

    private static String ms(Map<String, String> summary, String key) {
        return String.format(Locale.ROOT, "%.2f", Double.parseDouble(summary.get(key)) / MILLISECOND);
    }

    private static String mib(Map<String, String> summary, String key) {
        return String.format(Locale.ROOT, "%.1f", Double.parseDouble(summary.get(key)) / MEBIBYTE);
    }

    private static String row(String... cells) {
        return "| " + String.join(" | ", cells) + " |\n";
    }
}
