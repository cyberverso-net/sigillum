package net.cyberverso.sigillum.measurements.dss;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class ReportTest {

    @Test
    void theDifferenceIsRelativeToTheFirstSession() {
        assertEquals(10.0, Report.difference(100.0, 110.0), 1e-9);
        assertEquals(10.0, Report.difference(100.0, 90.0), 1e-9);
        assertEquals(0.0, Report.difference(5.0, 5.0), 1e-9);
    }

    @Test
    void theComparisonListsBothMediansAndMarksDifferencesAboveTenPerCent() {
        List<Map<String, String>> first = List.of(summary("pades-prepare", 1_000_000, "10000000.0"),
                summary("cades-prepare", 20_000_000, "200000000.0"));
        List<Map<String, String>> second = List.of(summary("pades-prepare", 1_000_000, "10500000.0"),
                summary("cades-prepare", 20_000_000, "230000000.0"));
        String table = Report.comparison(first, second);
        assertTrue(table.contains("| PAdES prepare | 1 MB | 10.00 | 10.50 | 5.0 | no |"), table);
        assertTrue(table.contains("| CAdES detached prepare | 20 MB | 200.00 | 230.00 | 15.0 | yes |"), table);
        // In the order of the protocol: PAdES before CAdES, 1 MB before 20 MB.
        assertTrue(table.indexOf("PAdES prepare") < table.indexOf("CAdES detached prepare"));
    }

    @Test
    void aMeasurementMissingFromOneSessionIsAnError() {
        List<Map<String, String>> first = List.of(summary("pades-prepare", 1_000_000, "1.0"));
        assertThrows(IllegalArgumentException.class, () -> Report.comparison(first, List.of()));
    }

    @Test
    void theFiguresOfASessionAreInMilliseconds() {
        Map<String, String> one = summary("pades-assemble", 1_000_000, "2500000.0");
        String table = Report.figures(List.of(one));
        assertTrue(table.contains("| PAdES assemble | 1 MB | 2.50 | 3.00 | 1.00 | 4.00 | 0.50 | 9.00 | 40 | yes |"),
                table);
    }

    @Test
    void theStartUpOfEachJvmIsInMilliseconds() {
        Map<String, String> one = summary("pades-prepare", 20_000_000, "1.0");
        one.put("startup.ns", "41500000");
        assertTrue(Report.startup(List.of(one)).contains("| PAdES prepare | 20 MB | 41.50 |"));
    }

    @Test
    void theMemoryFiguresAreInMebibytes() {
        Map<String, String> one = summary("cades-assemble", 20_000_000, "1.0");
        String table = Report.memory(List.of(one));
        assertTrue(table.contains("| CAdES detached assemble | 20 MB | 100.0 | 150.0 | 50.0 | 64.0 |"), table);
    }

    @Test
    void theSingleCallPeaksAreTheMedianOfTheirRepetitions() {
        List<Map<String, String>> session = List.of(single("pades-prepare", 1_000_000, 300, 100),
                single("pades-prepare", 1_000_000, 100, 90), single("pades-prepare", 1_000_000, 200, 110),
                summary("pades-prepare", 1_000_000, "1.0"));
        String table = Report.singleCall(session);
        assertTrue(table.contains("| PAdES prepare | 1 MB | 3 | 100.0 | 200.0 | 100.0 | 300.0 |"), table);
        // The single calls stay out of the tables of the series of runs.
        assertEquals(1, Report.figures(session).lines().filter(line -> line.startsWith("| PAdES")).count());
    }

    @Test
    void theSessionsAreReadFromTheirDirectories(@TempDir Path root) throws IOException {
        Path one = root.resolve("pades-prepare-1mb");
        Files.createDirectories(one);
        ResultFile.write(one, ResultFileTest.result(), Map.of());
        Files.createDirectories(root.resolve("inputs"));
        List<Map<String, String>> session = Report.readSession(root);
        assertEquals(1, session.size());
        assertEquals("cades-prepare", session.get(0).get("operation"));
    }

    @Test
    void theSingleCallsOfASessionDirectoryReachTheirTable(@TempDir Path root) throws IOException {
        // ResultFileTest.result() is a series of CAdES detached prepare at 1 MB.
        Path series = root.resolve("cades-prepare-1mb");
        Files.createDirectories(series);
        // The JVM context that Cli adds to every series.
        ResultFile.write(series, ResultFileTest.result(), Map.of("startup.ns", "32000000"));
        for (int repetition = 1; repetition <= 2; repetition++) {
            Path directory = root.resolve("single-pades-prepare-1mb-" + repetition);
            Files.createDirectories(directory);
            List<String> lines = single("pades-prepare", 1_000_000, 200, 100).entrySet().stream()
                    .map(entry -> entry.getKey() + "=" + entry.getValue()).sorted().toList();
            Files.write(directory.resolve(ResultFile.SUMMARY), lines);
        }
        List<Map<String, String>> session = Report.readSession(root);
        String table = Report.singleCall(session);
        assertTrue(table.contains("| PAdES prepare | 1 MB | 2 | 100.0 | 200.0 | 200.0 | 200.0 |"), table);
        // The series of runs stays the only row of the other tables, and the
        // comparison counts only series.
        assertEquals(1, rows(Report.figures(session)));
        assertEquals(1, rows(Report.startup(session)));
        assertEquals(1, rows(Report.memory(session)));
        assertEquals(1, rows(Report.comparison(session, session)));
    }

    private static long rows(String table) {
        return table.lines().filter(line -> line.startsWith("| PAdES") || line.startsWith("| CAdES")).count();
    }

    static Map<String, String> single(String operation, long size, long afterMib, long beforeMib) {
        Map<String, String> summary = new HashMap<>();
        summary.put("kind", "single-call");
        summary.put("operation", operation);
        summary.put("document.size", Long.toString(size));
        summary.put("memory.before", Long.toString(beforeMib * 1024 * 1024));
        summary.put("memory.after", Long.toString(afterMib * 1024 * 1024));
        summary.put("heap.peak", "0");
        summary.put("call.ns", "1");
        return summary;
    }

    static Map<String, String> summary(String operation, long size, String median) {
        Map<String, String> summary = new HashMap<>();
        summary.put("kind", "series");
        summary.put("operation", operation);
        summary.put("document.size", Long.toString(size));
        summary.put("median.ns", median);
        summary.put("p95.ns", "3000000");
        summary.put("min.ns", "1000000");
        summary.put("max.ns", "4000000");
        summary.put("iqr.ns", "500000");
        summary.put("cold.ns", "9000000");
        summary.put("warmup.runs", "40");
        summary.put("warmup.settled", "true");
        summary.put("memory.before", Long.toString(100L * 1024 * 1024));
        summary.put("memory.after", Long.toString(150L * 1024 * 1024));
        summary.put("memory.difference", Long.toString(50L * 1024 * 1024));
        summary.put("heap.peak", Long.toString(64L * 1024 * 1024));
        return summary;
    }
}
