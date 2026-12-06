package net.cyberverso.sigillum.measurements.dss;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class ResultFileTest {

    static Measurement.Result result() {
        long[] timed = {300, 100, 200};
        return new Measurement.Result(Operation.CADES_PREPARE, 1_000_000, "aa", 9000,
                new WarmUp.Result(List.of(500L, 400L), true), timed, Statistics.summarise(timed), 10, 30, "VmHWM",
                77, "bb", 120);
    }

    @Test
    void theSummaryIsWrittenInSortedLinesAndReadBack(@TempDir Path directory) throws IOException {
        ResultFile.write(directory, result(), Map.of("startup.ns", "42000000", "java.version", "21.0.13"));
        List<String> lines = Files.readAllLines(directory.resolve(ResultFile.SUMMARY));
        assertEquals(lines.stream().sorted().toList(), lines);
        Map<String, String> read = ResultFile.read(directory);
        assertEquals("cades-prepare", read.get("operation"));
        assertEquals("1000000", read.get("document.size"));
        assertEquals("9000", read.get("cold.ns"));
        assertEquals("2", read.get("warmup.runs"));
        assertEquals("true", read.get("warmup.settled"));
        assertEquals("3", read.get("timed.runs"));
        assertEquals("200.0", read.get("median.ns"));
        assertEquals("300", read.get("p95.ns"));
        assertEquals("100", read.get("min.ns"));
        assertEquals("300", read.get("max.ns"));
        assertEquals("200", read.get("iqr.ns"));
        assertEquals("10", read.get("memory.before"));
        assertEquals("30", read.get("memory.after"));
        assertEquals("20", read.get("memory.difference"));
        assertEquals("VmHWM", read.get("memory.counter"));
        assertEquals("77", read.get("heap.peak"));
        assertEquals("bb", read.get("output.sha256"));
        assertEquals("42000000", read.get("startup.ns"));
        assertEquals("21.0.13", read.get("java.version"));
        assertEquals("series", read.get("kind"));
    }

    @Test
    void aSingleCallIsWrittenWithItsKind(@TempDir Path directory) throws IOException {
        SingleCall.Result single = new SingleCall.Result(Operation.PADES_ASSEMBLE, 1_000_000, "aa", 7000, 100,
                900, "VmHWM", 400, "bb", 12);
        ResultFile.writeSingle(directory, single, Map.of("startup.ns", "1"));
        Map<String, String> read = ResultFile.read(directory);
        assertEquals("single-call", read.get("kind"));
        assertEquals("pades-assemble", read.get("operation"));
        assertEquals("7000", read.get("call.ns"));
        assertEquals("100", read.get("memory.before"));
        assertEquals("900", read.get("memory.after"));
        assertEquals("400", read.get("heap.peak"));
        assertEquals("bb", read.get("output.sha256"));
        assertEquals("1", read.get("startup.ns"));
        assertEquals(List.of("phase,index,nanoseconds", "single,1,7000"),
                Files.readAllLines(directory.resolve(ResultFile.RUNS)));
    }

    @Test
    void everyRunIsKeptInOrder(@TempDir Path directory) throws IOException {
        ResultFile.write(directory, result(), Map.of());
        assertEquals(List.of("phase,index,nanoseconds", "cold,1,9000", "warm-up,1,500", "warm-up,2,400",
                "timed,1,300", "timed,2,100", "timed,3,200"), Files.readAllLines(directory.resolve(ResultFile.RUNS)));
    }

    @Test
    void aValueOnSeveralLinesIsRefused(@TempDir Path directory) {
        Map<String, String> context = new TreeMap<>();
        context.put("jvm.arguments", "a\nb");
        assertThrows(IllegalArgumentException.class, () -> ResultFile.write(directory, result(), context));
    }

    @Test
    void aContextKeyMayNotReplaceAFigure(@TempDir Path directory) {
        assertThrows(IllegalArgumentException.class,
                () -> ResultFile.write(directory, result(), Map.of("median.ns", "1")));
    }

    @Test
    void aDirectoryWithoutASummaryIsAnError(@TempDir Path directory) {
        assertThrows(IOException.class, () -> ResultFile.read(directory));
    }

    @Test
    void theSummaryNamesTheOutputDirectory(@TempDir Path directory) throws IOException {
        ResultFile.write(directory, result(), Map.of());
        assertTrue(Files.isRegularFile(directory.resolve("summary.properties")));
        assertTrue(Files.isRegularFile(directory.resolve("runs.csv")));
    }
}
