package net.cyberverso.sigillum.measurements.dss;

/**
 * The single-call memory measurement of the protocol
 * (docs/project/measurements.md, "Peak memory of one call"): a fresh process
 * runs one operation once, and the peak memory of the process is read after
 * the call.
 *
 * <p>The inputs, and for assemble the saved state, are loaded first, as for a
 * series of runs. The memory counter is read before the call, for
 * information, and after it: the second reading is the peak of the whole
 * process up to the end of the call. The digest of the output is computed
 * only after both readings, so that the harness adds nothing to the peak.
 */
final class SingleCall {

    private SingleCall() {
    }

    /**
     * The readings of one single-call measurement.
     *
     * @param operation the operation
     * @param documentSize the size of the input document, in bytes
     * @param documentSha256 the SHA-256 digest of the input document, in hexadecimal
     * @param callNanos the duration of the call
     * @param memoryBefore the memory counter before the call, in bytes
     * @param memoryAfter the memory counter after the call, the peak of the process, in bytes
     * @param memoryCounter the name of the memory counter
     * @param heapPeak the peak heap use from before the call to after it, in bytes
     * @param outputSha256 the SHA-256 digest of the output, in hexadecimal
     * @param outputSize the size of the output, in bytes
     */
    record Result(Operation operation, long documentSize, String documentSha256, long callNanos, long memoryBefore,
            long memoryAfter, String memoryCounter, long heapPeak, String outputSha256, int outputSize) {
    }

    /**
     * Runs one call.
     *
     * @param operation the operation
     * @param document the input document
     * @param state the saved state, for assemble only
     * @param dss the configured DSS
     * @param counter the memory counter
     * @return the readings
     * @throws IllegalArgumentException if the state does not fit the operation and the document
     * @throws Exception if DSS or the counter fails
     */
    static Result run(Operation operation, byte[] document, byte[] state, Dss dss, MemoryCounter counter)
            throws Exception {
        // The state checked is the one used: a second copy loaded before the
        // first reading would raise the peak, which the counter keeps.
        PreparedState loaded = Measurement.checkInputs(operation, document, state);
        Measurement.Prepared prepared = Measurement.prepare(operation, document, loaded, dss);
        long memoryBefore = counter.peakBytes();
        Object output;
        long callNanos;
        long heapPeak;
        try (HeapPeak heap = HeapPeak.start()) {
            long start = System.nanoTime();
            output = prepared.call();
            callNanos = System.nanoTime() - start;
            heapPeak = heap.peakBytes();
        }
        long memoryAfter = counter.peakBytes();
        Measurement.Output digest = Measurement.Output.of(output);
        return new Result(operation, document.length, Measurement.sha256(document), callNanos, memoryBefore,
                memoryAfter, counter.name(), heapPeak, digest.sha256(), digest.size());
    }
}
