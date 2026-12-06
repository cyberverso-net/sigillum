package net.cyberverso.sigillum.measurements.dss;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import eu.europa.esig.dss.model.InMemoryDocument;
import eu.europa.esig.dss.model.SignatureValue;
import eu.europa.esig.dss.signature.AbstractSignatureParameters;
import java.io.IOException;
import java.security.MessageDigest;
import java.util.HexFormat;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

class MeasurementTest {

    private static Dss dss;
    private static byte[] pdf;

    /** A counter that rises by 1000 bytes on every reading. */
    private static final class RisingCounter implements MemoryCounter {
        private long value = 5000;

        @Override
        public String name() {
            return "test";
        }

        @Override
        public long peakBytes() {
            value += 1000;
            return value;
        }
    }

    @BeforeAll
    static void load() throws IOException {
        dss = Dss.load(DssTest.TESTDATA);
        pdf = InputDocument.generate(50_000);
    }

    @Test
    void theRunCountsOfTheProtocolDependOnTheSize() {
        assertEquals(100, Measurement.timedRuns(InputDocument.ONE_MB));
        assertEquals(30, Measurement.timedRuns(InputDocument.TWENTY_MB));
    }

    @Test
    void aPrepareMeasurementHasAColdCallAWarmUpAndTheTimedRuns() throws Exception {
        Measurement.Result result = Measurement.run(Operation.PADES_PREPARE, pdf, null, 7, WarmUp.PROTOCOL, dss,
                new RisingCounter());
        assertEquals(Operation.PADES_PREPARE, result.operation());
        assertTrue(result.coldNanos() > 0);
        assertTrue(result.warmUp().runs().size() >= 40);
        assertEquals(7, result.timed().length);
        assertEquals(7, result.summary().count());
        assertTrue(result.summary().min() > 0);
        // The counter is read once before the cold call and once after the last timed run.
        assertEquals(6000, result.memoryBefore());
        assertEquals(7000, result.memoryAfter());
        assertEquals("test", result.memoryCounter());
        assertTrue(result.heapPeak() > 0);
        byte[] expected = dss.prepare(Format.PADES, new InMemoryDocument(pdf, Measurement.DOCUMENT_NAME), dss.parameters(Format.PADES)).getBytes();
        assertEquals(sha256(expected), result.outputSha256());
        assertEquals(expected.length, result.outputSize());
        assertEquals(sha256(pdf), result.documentSha256());
    }

    @Test
    void anAssembleMeasurementReusesTheLoadedStateForEveryRun() throws Exception {
        for (Format format : Format.values()) {
            AbstractSignatureParameters<?> parameters = dss.parameters(format);
            SignatureValue value = dss.sign(dss.prepare(format, new InMemoryDocument(pdf, Measurement.DOCUMENT_NAME), parameters));
            byte[] state = PreparedState.of(format, pdf, parameters, value).save();
            Operation operation = format == Format.PADES ? Operation.PADES_ASSEMBLE : Operation.CADES_ASSEMBLE;
            Measurement.Result result = Measurement.run(operation, pdf, state, 3, new WarmUp(2, 0.5, 20), dss,
                    new RisingCounter());
            assertEquals(3, result.timed().length);
            PreparedState loaded = PreparedState.load(state);
            byte[] expected = DssTest.bytes(dss.assemble(format, new InMemoryDocument(pdf, Measurement.DOCUMENT_NAME), loaded.parameters(),
                    loaded.value()));
            assertEquals(sha256(expected), result.outputSha256(), format.name());
        }
    }

    @Test
    void theStateIsLoadedOncePerRunAndNotTwiceBeforeTheFirstReading() throws Exception {
        AbstractSignatureParameters<?> parameters = dss.parameters(Format.CADES);
        SignatureValue value = dss.sign(dss.prepare(Format.CADES, new InMemoryDocument(pdf, Measurement.DOCUMENT_NAME), parameters));
        byte[] state = PreparedState.of(Format.CADES, pdf, parameters, value).save();
        int before = PreparedState.loads();
        Measurement.Result result = Measurement.run(Operation.CADES_ASSEMBLE, pdf, state, 3, new WarmUp(2, 0.5, 20),
                dss, new RisingCounter());
        // One load for the checked state, which the cold call uses, then one per warm-up and timed run.
        assertEquals(1 + result.warmUp().runs().size() + 3, PreparedState.loads() - before);
    }

    @Test
    void theStateIsRequiredForAssembleAndRefusedForPrepare() throws Exception {
        assertThrows(IllegalArgumentException.class, () -> Measurement.run(Operation.CADES_ASSEMBLE, pdf, null, 3,
                WarmUp.PROTOCOL, dss, new RisingCounter()));
        AbstractSignatureParameters<?> parameters = dss.parameters(Format.CADES);
        SignatureValue value = dss.sign(dss.prepare(Format.CADES, new InMemoryDocument(pdf, Measurement.DOCUMENT_NAME), parameters));
        byte[] state = PreparedState.of(Format.CADES, pdf, parameters, value).save();
        assertThrows(IllegalArgumentException.class, () -> Measurement.run(Operation.CADES_PREPARE, pdf, state, 3,
                WarmUp.PROTOCOL, dss, new RisingCounter()));
        // A state of the other format is refused too.
        assertThrows(IllegalArgumentException.class, () -> Measurement.run(Operation.PADES_ASSEMBLE, pdf, state, 3,
                WarmUp.PROTOCOL, dss, new RisingCounter()));
    }

    @Test
    void aStatePreparedFromAnotherDocumentIsRefused() throws Exception {
        byte[] other = InputDocument.generate(60_000);
        for (Format format : Format.values()) {
            AbstractSignatureParameters<?> parameters = dss.parameters(format);
            SignatureValue value = dss.sign(dss.prepare(format, new InMemoryDocument(other,
                    Measurement.DOCUMENT_NAME), parameters));
            byte[] state = PreparedState.of(format, other, parameters, value).save();
            Operation operation = format == Format.PADES ? Operation.PADES_ASSEMBLE : Operation.CADES_ASSEMBLE;
            RisingCounter counter = new RisingCounter();
            IllegalArgumentException refused = assertThrows(IllegalArgumentException.class,
                    () -> Measurement.run(operation, pdf, state, 3, WarmUp.PROTOCOL, dss, counter));
            assertTrue(refused.getMessage().contains("another document"), refused.getMessage());
            // Refused before the first reading of the counter.
            assertEquals(5000, counter.value);
        }
    }

    @Test
    void anOutputThatDiffersFromTheColdCallStopsTheMeasurement() {
        Measurement.requireSameOutput(Operation.PADES_PREPARE, "aa", "aa");
        IllegalStateException differs = assertThrows(IllegalStateException.class,
                () -> Measurement.requireSameOutput(Operation.PADES_PREPARE, "aa", "bb"));
        assertTrue(differs.getMessage().contains("pades-prepare"));
    }

    @Test
    void theOperationsAreNamedAsInTheProtocol() {
        assertEquals(Operation.PADES_PREPARE, Operation.fromId("pades-prepare"));
        assertEquals(Operation.CADES_ASSEMBLE, Operation.fromId("cades-assemble"));
        assertEquals("cades-prepare", Operation.CADES_PREPARE.id());
        assertEquals(Format.CADES, Operation.CADES_PREPARE.format());
        assertTrue(Operation.PADES_ASSEMBLE.assemble());
        assertThrows(IllegalArgumentException.class, () -> Operation.fromId("xades-prepare"));
    }

    static String sha256(byte[] data) throws Exception {
        return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(data));
    }
}
