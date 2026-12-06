package net.cyberverso.sigillum.measurements.dss;

import eu.europa.esig.dss.model.DSSDocument;
import eu.europa.esig.dss.model.InMemoryDocument;
import eu.europa.esig.dss.model.ToBeSigned;
import eu.europa.esig.dss.signature.AbstractSignatureParameters;
import java.io.IOException;
import java.io.InputStream;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;

/**
 * One measurement of the protocol (docs/project/measurements.md, "Metrics"):
 * one operation on one input, in a process that does nothing else.
 *
 * <p>The order is that of the protocol. The inputs are in memory, and, for
 * assemble, the saved state is loaded. The memory counter is read and the
 * heap peak starts. The cold call is the first call of the operation. The
 * warm-up runs follow until they settle, then the timed runs. The heap peak
 * and the memory counter are read after the last run.
 *
 * <p>Only the call of DSS is timed, with {@link System#nanoTime()}. Before
 * each run, outside the timed section, the harness makes a new document
 * object over the same bytes, because DSS keeps the digests that it computes
 * in the document object, and new parameters for prepare or a fresh copy of
 * the loaded state for assemble, because DSS keeps its state in the
 * parameters and clears it after assemble. After each run, also outside the
 * timed section, the harness checks that the output is the same as that of
 * the cold call.
 */
final class Measurement {

    /**
     * The name of the input document given to DSS. DSS derives the file
     * identifier of the PAdES revision from it (ISO 32000-1:2008, clause
     * 14.4), so it is the same in every run.
     */
    static final String DOCUMENT_NAME = "input.pdf";

    private Measurement() {
    }

    /**
     * The figures and readings of one measurement.
     *
     * @param operation the operation
     * @param documentSize the size of the input document, in bytes
     * @param documentSha256 the SHA-256 digest of the input document, in hexadecimal
     * @param coldNanos the duration of the cold call
     * @param warmUp the warm-up runs
     * @param timed the durations of the timed runs, in order
     * @param summary the figures of the timed runs
     * @param memoryBefore the memory counter before the cold call, in bytes
     * @param memoryAfter the memory counter after the last run, in bytes
     * @param memoryCounter the name of the memory counter
     * @param heapPeak the peak heap use from before the cold call to after the last run, in bytes
     * @param outputSha256 the SHA-256 digest of the output, in hexadecimal
     * @param outputSize the size of the output, in bytes
     */
    record Result(Operation operation, long documentSize, String documentSha256, long coldNanos,
            WarmUp.Result warmUp, long[] timed, Statistics.Summary summary, long memoryBefore, long memoryAfter,
            String memoryCounter, long heapPeak, String outputSha256, int outputSize) {
    }

    /**
     * Returns the number of timed runs that the protocol asks for: 100 for
     * the 1 MB document, 30 for the 20 MB document.
     *
     * @param size the size of the input document, in bytes
     * @return the number of timed runs
     */
    static int timedRuns(long size) {
        return size >= InputDocument.TWENTY_MB ? 30 : 100;
    }

    /** One run, ready to be timed: its inputs are made. */
    interface Prepared {
        /** Runs the call of DSS, the only timed section, and returns its output. */
        Object call();
    }

    /**
     * Runs a measurement.
     *
     * @param operation the operation
     * @param document the input document
     * @param state the saved state, for assemble only
     * @param timedRuns the number of timed runs
     * @param warmUp the warm-up rule
     * @param dss the configured DSS
     * @param counter the memory counter
     * @return the result
     * @throws IllegalArgumentException if a state is given for prepare, or is missing, of another format or of
     *         another document for assemble
     * @throws IllegalStateException if the output of a run differs from that of the cold call
     * @throws Exception if DSS or the counter fails
     */
    static Result run(Operation operation, byte[] document, byte[] state, int timedRuns, WarmUp warmUp, Dss dss,
            MemoryCounter counter) throws Exception {
        if (timedRuns < 1) {
            throw new IllegalArgumentException("at least one timed run: " + timedRuns);
        }
        // The first run is made ready with the state that was checked, loaded
        // once, before the first reading.
        PreparedState checked = checkInputs(operation, document, state);
        Prepared first = prepare(operation, document, checked, dss);
        long memoryBefore = counter.peakBytes();
        try (HeapPeak heap = HeapPeak.start()) {
            long start = System.nanoTime();
            Object coldOutput = first.call();
            long coldNanos = System.nanoTime() - start;
            Output expected = Output.of(coldOutput);
            String outputSha256 = expected.sha256();

            WarmUp.Result warm = warmUp.run(() -> timedRun(operation, document, state, dss, outputSha256));
            long[] timed = new long[timedRuns];
            for (int i = 0; i < timedRuns; i++) {
                timed[i] = timedRun(operation, document, state, dss, outputSha256);
            }
            long heapPeak = heap.peakBytes();
            long memoryAfter = counter.peakBytes();
            return new Result(operation, document.length, sha256(document), coldNanos, warm, timed,
                    Statistics.summarise(timed), memoryBefore, memoryAfter, counter.name(), heapPeak, outputSha256,
                    expected.size());
        }
    }

    /**
     * Checks that a run gave the output of the cold call.
     *
     * @param operation the operation
     * @param expected the SHA-256 digest of the output of the cold call
     * @param actual the SHA-256 digest of the output of the run
     * @throws IllegalStateException if the two differ
     */
    static void requireSameOutput(Operation operation, String expected, String actual) {
        if (!actual.equals(expected)) {
            throw new IllegalStateException(operation.id() + " gave another output than the cold call");
        }
    }

    private static long timedRun(Operation operation, byte[] document, byte[] state, Dss dss, String expected)
            throws IOException {
        Prepared prepared = prepare(operation, document, state, dss);
        long start = System.nanoTime();
        Object output = prepared.call();
        long nanos = System.nanoTime() - start;
        requireSameOutput(operation, expected, Output.of(output).sha256());
        return nanos;
    }

    /**
     * Checks the inputs of a measurement: a saved state for assemble only, of
     * the format of the operation, prepared from the document.
     *
     * @param operation the operation
     * @param document the input document
     * @param state the saved state, or {@code null}
     * @return the loaded state, or {@code null} for prepare
     * @throws IllegalArgumentException if the inputs do not fit
     * @throws IOException if the state cannot be loaded
     */
    static PreparedState checkInputs(Operation operation, byte[] document, byte[] state) throws IOException {
        if (operation.assemble() != (state != null)) {
            throw new IllegalArgumentException(operation.assemble() ? operation.id() + " needs a saved state"
                    : operation.id() + " takes no saved state");
        }
        if (state != null) {
            PreparedState loaded = PreparedState.load(state);
            if (loaded.format() != operation.format()) {
                throw new IllegalArgumentException("the saved state is not of " + operation.format().id());
            }
            if (!loaded.isFor(document)) {
                throw new IllegalArgumentException("the saved state was prepared from another document");
            }
            return loaded;
        }
        return null;
    }

    /**
     * Makes one run ready: a new document object over the bytes, and new
     * parameters for prepare or a fresh copy of the saved state for assemble.
     */
    static Prepared prepare(Operation operation, byte[] document, byte[] state, Dss dss) throws IOException {
        return prepare(operation, document, operation.assemble() ? PreparedState.load(state) : null, dss);
    }

    /**
     * Makes one run ready with a state already loaded: a new document object
     * over the bytes, and new parameters for prepare or the given state for
     * assemble. DSS clears the state at the end of assemble, so a loaded state
     * serves one run only.
     */
    static Prepared prepare(Operation operation, byte[] document, PreparedState loaded, Dss dss) {
        Format format = operation.format();
        DSSDocument input = new InMemoryDocument(document, DOCUMENT_NAME);
        if (operation.assemble()) {
            return () -> dss.assemble(format, input, loaded.parameters(), loaded.value());
        }
        AbstractSignatureParameters<?> parameters = dss.parameters(format);
        return () -> dss.prepare(format, input, parameters);
    }

    /**
     * The digest and size of an output: the data to be signed of prepare, or
     * the document of assemble, read as a stream so that it is not copied.
     */
    record Output(String sha256, int size) {

        static Output of(Object output) throws IOException {
            if (output instanceof ToBeSigned data) {
                return new Output(Measurement.sha256(data.getBytes()), data.getBytes().length);
            }
            MessageDigest digest = newSha256();
            int size = 0;
            byte[] buffer = new byte[64 * 1024];
            try (InputStream in = ((DSSDocument) output).openStream()) {
                for (int read = in.read(buffer); read >= 0; read = in.read(buffer)) {
                    digest.update(buffer, 0, read);
                    size += read;
                }
            }
            return new Output(HexFormat.of().formatHex(digest.digest()), size);
        }
    }

    /**
     * Returns the SHA-256 digest of bytes in hexadecimal.
     *
     * @param data the bytes
     * @return the digest
     */
    static String sha256(byte[] data) {
        return HexFormat.of().formatHex(newSha256().digest(data));
    }

    private static MessageDigest newSha256() {
        try {
            return MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 is required of every Java platform", e);
        }
    }
}
