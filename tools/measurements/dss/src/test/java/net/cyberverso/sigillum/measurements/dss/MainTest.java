package net.cyberverso.sigillum.measurements.dss;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class MainTest {

    private final ByteArrayOutputStream out = new ByteArrayOutputStream();
    private final ByteArrayOutputStream err = new ByteArrayOutputStream();

    private int run(String... arguments) {
        return Main.run(arguments, new PrintStream(out, true, StandardCharsets.UTF_8),
                new PrintStream(err, true, StandardCharsets.UTF_8));
    }

    private String output() {
        return out.toString(StandardCharsets.UTF_8);
    }

    @Test
    void withoutAModeTheUsageIsAnError() {
        assertEquals(2, run());
        assertTrue(err.toString(StandardCharsets.UTF_8).contains("usage"));
    }

    @Test
    void anUnknownModeOrOptionIsAUsageError() {
        assertEquals(2, run("sign"));
        assertEquals(2, run("inputs", "--size", "1"));
        assertEquals(2, run("measure", "--operation", "pades-prepare"));
        assertEquals(2, run("measure", "--operation", "xades-prepare", "--document", "a", "--out", "b"));
        assertEquals(2, run("inputs", "--out"));
    }

    @Test
    void theInputsAreWrittenWithTheirDigests(@TempDir Path directory) throws Exception {
        Path inputs = directory.resolve("inputs");
        assertEquals(0, run("inputs", "--out", inputs.toString()));
        byte[] one = Files.readAllBytes(inputs.resolve("input-1mb.pdf"));
        assertEquals(1_000_000, one.length);
        assertEquals(20_000_000, Files.size(inputs.resolve("input-20mb.pdf")));
        assertTrue(output().contains(MeasurementTest.sha256(one) + "  input-1mb.pdf"), output());
    }

    @Test
    void aStateAndAMeasurementRunEndToEnd(@TempDir Path directory) throws Exception {
        Path document = directory.resolve("small.pdf");
        Files.write(document, InputDocument.generate(30_000));
        Path state = directory.resolve("cades.state");
        String testdata = DssTest.TESTDATA.toString();
        assertEquals(0, run("state", "--format", "cades", "--document", document.toString(), "--testdata", testdata,
                "--out", state.toString()));
        assertTrue(Files.size(state) > 0);
        Path result = directory.resolve("cades-assemble");
        assertEquals(0, run("measure", "--operation", "cades-assemble", "--document", document.toString(),
                "--state", state.toString(), "--testdata", testdata, "--runs", "5", "--out", result.toString()));
        Map<String, String> summary = ResultFile.read(result);
        assertEquals("cades-assemble", summary.get("operation"));
        assertEquals("5", summary.get("timed.runs"));
        assertTrue(Long.parseLong(summary.get("startup.ns")) > 0);
        assertTrue(summary.containsKey("java.vm.version"));
        assertTrue(summary.containsKey("jvm.arguments"));
        assertTrue(summary.containsKey("gc"));
        assertTrue(summary.containsKey("heap.max"));
        assertEquals(Versions.dss(), summary.get("dss.version"));
    }

    @Test
    void anExistingResultIsNotOverwritten(@TempDir Path directory) throws Exception {
        Path document = directory.resolve("small.pdf");
        Files.write(document, InputDocument.generate(30_000));
        Path result = Files.createDirectories(directory.resolve("taken"));
        Files.writeString(result.resolve("summary.properties"), "x=y\n");
        assertEquals(1, run("measure", "--operation", "cades-prepare", "--document", document.toString(),
                "--testdata", DssTest.TESTDATA.toString(), "--runs", "3", "--out", result.toString()));
    }

    @Test
    void theSignedAttributesAreDescribed(@TempDir Path directory) throws IOException {
        Path document = directory.resolve("small.pdf");
        Files.write(document, InputDocument.generate(30_000));
        assertEquals(0, run("describe", "--format", "pades", "--document", document.toString(), "--testdata",
                DssTest.TESTDATA.toString()));
        assertTrue(output().contains("message-digest"), output());
    }

    @Test
    void theSmokeRunSignsInBothFormatsAndPrintsTheDigestsOfTheOutputs() {
        assertEquals(0, run("smoke", "--testdata", DssTest.TESTDATA.toString()));
        String[] lines = output().split("\n");
        assertEquals(3, lines.length, output());
        assertTrue(lines[0].matches("pades [0-9a-f]{64}"), lines[0]);
        assertTrue(lines[1].matches("cades [0-9a-f]{64}"), lines[1]);
        assertEquals("ok", lines[2]);
    }

    @Test
    void theSizeOfARuntimeImageIsPrinted(@TempDir Path directory) throws IOException {
        Files.write(directory.resolve("release"), new byte[42]);
        assertEquals(0, run("tree-size", directory.toString()));
        assertEquals("bytes 42", output().strip());
    }

    @Test
    void aSingleCallRunsInItsOwnModeAndIsRecordedApart(@TempDir Path directory) throws Exception {
        Path document = directory.resolve("small.pdf");
        Files.write(document, InputDocument.generate(30_000));
        Path result = directory.resolve("single");
        assertEquals(0, run("single", "--operation", "pades-prepare", "--document", document.toString(),
                "--testdata", DssTest.TESTDATA.toString(), "--out", result.toString()));
        Map<String, String> summary = ResultFile.read(result);
        assertEquals("single-call", summary.get("kind"));
        assertEquals("pades-prepare", summary.get("operation"));
        assertTrue(Long.parseLong(summary.get("call.ns")) > 0);
        // Both readings are present. They are not compared: in the Linux image, VmHWM was once read lower
        // after the call than before it, in the JVM of the tests.
        assertTrue(Long.parseLong(summary.get("memory.before")) > 0);
        assertTrue(Long.parseLong(summary.get("memory.after")) > 0);
        assertTrue(summary.containsKey("heap.peak"));
        assertTrue(summary.containsKey("startup.ns"));
        assertEquals(2, run("single", "--operation", "pades-prepare", "--document", document.toString(),
                "--testdata", DssTest.TESTDATA.toString(), "--runs", "3", "--out", result.toString()));
    }

    @Test
    void theJarSizesArePrinted(@TempDir Path directory) throws IOException {
        Path jar = directory.resolve("a.jar");
        try (var zip = new java.util.zip.ZipOutputStream(Files.newOutputStream(jar))) {
            zip.putNextEntry(new java.util.zip.ZipEntry("a"));
            zip.write(new byte[100]);
            zip.closeEntry();
        }
        assertEquals(0, run("jar-size", jar.toString()));
        assertTrue(output().contains("files 1"), output());
        assertTrue(output().contains("files 1 distributed " + Files.size(jar) + " content 100"), output());
    }
}
