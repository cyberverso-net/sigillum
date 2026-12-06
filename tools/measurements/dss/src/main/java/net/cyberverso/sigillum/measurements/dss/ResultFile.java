package net.cyberverso.sigillum.measurements.dss;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

/**
 * The output of one measurement in its directory: the figures and readings in
 * {@value #SUMMARY}, one {@code key=value} line per figure in sorted order,
 * and the duration of every run in {@value #RUNS}, as the protocol asks for
 * under "Reproducing a result".
 */
final class ResultFile {

    /** The file of figures and readings. */
    static final String SUMMARY = "summary.properties";

    /** The file of every run. */
    static final String RUNS = "runs.csv";

    private ResultFile() {
    }

    /**
     * Writes a result and its context, such as the versions and settings of
     * the JVM, to a directory, which is created if needed.
     *
     * @param directory the directory
     * @param result the result
     * @param context further values, one line each
     * @throws IllegalArgumentException if a value has several lines or a context key is that of a figure
     * @throws IOException if the files cannot be written
     */
    static void write(Path directory, Measurement.Result result, Map<String, String> context) throws IOException {
        Map<String, String> summary = new TreeMap<>();
        summary.put("kind", "series");
        summary.put("operation", result.operation().id());
        summary.put("document.size", Long.toString(result.documentSize()));
        summary.put("document.sha256", result.documentSha256());
        summary.put("cold.ns", Long.toString(result.coldNanos()));
        summary.put("warmup.runs", Integer.toString(result.warmUp().runs().size()));
        summary.put("warmup.settled", Boolean.toString(result.warmUp().settled()));
        Statistics.Summary figures = result.summary();
        summary.put("timed.runs", Integer.toString(figures.count()));
        summary.put("median.ns", Double.toString(figures.median()));
        summary.put("p95.ns", Long.toString(figures.p95()));
        summary.put("min.ns", Long.toString(figures.min()));
        summary.put("max.ns", Long.toString(figures.max()));
        summary.put("q1.ns", Long.toString(figures.q1()));
        summary.put("q3.ns", Long.toString(figures.q3()));
        summary.put("iqr.ns", Long.toString(figures.interquartileRange()));
        summary.put("memory.counter", result.memoryCounter());
        summary.put("memory.before", Long.toString(result.memoryBefore()));
        summary.put("memory.after", Long.toString(result.memoryAfter()));
        summary.put("memory.difference", Long.toString(result.memoryAfter() - result.memoryBefore()));
        summary.put("heap.peak", Long.toString(result.heapPeak()));
        summary.put("output.sha256", result.outputSha256());
        summary.put("output.size", Integer.toString(result.outputSize()));
        List<String> lines = lines(summary, context);

        List<String> runs = new ArrayList<>();
        runs.add("phase,index,nanoseconds");
        runs.add("cold,1," + result.coldNanos());
        List<Long> warm = result.warmUp().runs();
        for (int i = 0; i < warm.size(); i++) {
            runs.add("warm-up," + (i + 1) + "," + warm.get(i));
        }
        long[] timed = result.timed();
        for (int i = 0; i < timed.length; i++) {
            runs.add("timed," + (i + 1) + "," + timed[i]);
        }
        Files.createDirectories(directory);
        Files.write(directory.resolve(RUNS), runs, StandardCharsets.UTF_8);
        Files.write(directory.resolve(SUMMARY), lines, StandardCharsets.UTF_8);
    }

    /**
     * Writes a single-call measurement and its context to a directory, which
     * is created if needed. Its summary has the kind {@code single-call}.
     *
     * @param directory the directory
     * @param result the readings
     * @param context further values, one line each
     * @throws IllegalArgumentException if a value has several lines or a context key is that of a reading
     * @throws IOException if the files cannot be written
     */
    static void writeSingle(Path directory, SingleCall.Result result, Map<String, String> context)
            throws IOException {
        Map<String, String> summary = new TreeMap<>();
        summary.put("kind", "single-call");
        summary.put("operation", result.operation().id());
        summary.put("document.size", Long.toString(result.documentSize()));
        summary.put("document.sha256", result.documentSha256());
        summary.put("call.ns", Long.toString(result.callNanos()));
        summary.put("memory.counter", result.memoryCounter());
        summary.put("memory.before", Long.toString(result.memoryBefore()));
        summary.put("memory.after", Long.toString(result.memoryAfter()));
        summary.put("heap.peak", Long.toString(result.heapPeak()));
        summary.put("output.sha256", result.outputSha256());
        summary.put("output.size", Integer.toString(result.outputSize()));
        List<String> lines = lines(summary, context);
        Files.createDirectories(directory);
        Files.write(directory.resolve(RUNS), List.of("phase,index,nanoseconds", "single,1," + result.callNanos()),
                StandardCharsets.UTF_8);
        Files.write(directory.resolve(SUMMARY), lines, StandardCharsets.UTF_8);
    }

    private static List<String> lines(Map<String, String> summary, Map<String, String> context) {
        for (Map.Entry<String, String> entry : context.entrySet()) {
            if (summary.containsKey(entry.getKey())) {
                throw new IllegalArgumentException("the context may not replace " + entry.getKey());
            }
            summary.put(entry.getKey(), entry.getValue());
        }
        List<String> lines = new ArrayList<>();
        for (Map.Entry<String, String> entry : summary.entrySet()) {
            if (entry.getValue().contains("\n") || entry.getValue().contains("\r") || entry.getKey().contains("=")) {
                throw new IllegalArgumentException("not one line: " + entry.getKey());
            }
            lines.add(entry.getKey() + "=" + entry.getValue());
        }
        return lines;
    }

    /**
     * Reads the figures and readings of a measurement.
     *
     * @param directory the directory of the measurement
     * @return the values by key
     * @throws IOException if the summary cannot be read
     */
    static Map<String, String> read(Path directory) throws IOException {
        Path file = directory.resolve(SUMMARY);
        if (!Files.isRegularFile(file)) {
            throw new NoSuchFileException(file.toString(), null, "no summary of a measurement");
        }
        Map<String, String> values = new TreeMap<>();
        for (String line : Files.readAllLines(file, StandardCharsets.UTF_8)) {
            int equals = line.indexOf('=');
            if (equals < 1) {
                throw new IOException(file + ": not a key=value line: " + line);
            }
            values.put(line.substring(0, equals), line.substring(equals + 1));
        }
        return values;
    }
}
