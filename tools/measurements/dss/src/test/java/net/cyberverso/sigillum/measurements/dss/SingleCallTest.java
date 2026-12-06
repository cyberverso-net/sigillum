package net.cyberverso.sigillum.measurements.dss;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import eu.europa.esig.dss.model.InMemoryDocument;
import eu.europa.esig.dss.model.SignatureValue;
import eu.europa.esig.dss.signature.AbstractSignatureParameters;
import java.io.IOException;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

class SingleCallTest {

    private static Dss dss;
    private static byte[] pdf;

    /** A counter that rises by 1000 bytes on every reading, and counts them. */
    private static final class CountingCounter implements MemoryCounter {
        private long value = 5000;
        private int readings;

        @Override
        public String name() {
            return "test";
        }

        @Override
        public long peakBytes() {
            readings++;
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
    void oneCallBetweenTwoReadings() throws Exception {
        CountingCounter counter = new CountingCounter();
        SingleCall.Result result = SingleCall.run(Operation.CADES_PREPARE, pdf, null, dss, counter);
        assertEquals(2, counter.readings);
        assertEquals(6000, result.memoryBefore());
        assertEquals(7000, result.memoryAfter());
        assertEquals("test", result.memoryCounter());
        assertTrue(result.callNanos() > 0);
        assertTrue(result.heapPeak() > 0);
        assertEquals(pdf.length, result.documentSize());
        assertEquals(Measurement.sha256(pdf), result.documentSha256());
        byte[] expected = dss.prepare(Format.CADES, new InMemoryDocument(pdf, Measurement.DOCUMENT_NAME),
                dss.parameters(Format.CADES)).getBytes();
        assertEquals(Measurement.sha256(expected), result.outputSha256());
        assertEquals(expected.length, result.outputSize());
    }

    @Test
    void anAssembleCallUsesTheLoadedState() throws Exception {
        AbstractSignatureParameters<?> parameters = dss.parameters(Format.PADES);
        SignatureValue value = dss.sign(dss.prepare(Format.PADES, new InMemoryDocument(pdf,
                Measurement.DOCUMENT_NAME), parameters));
        byte[] state = PreparedState.of(Format.PADES, pdf, parameters, value).save();
        SingleCall.Result result = SingleCall.run(Operation.PADES_ASSEMBLE, pdf, state, dss, new CountingCounter());
        PreparedState loaded = PreparedState.load(state);
        byte[] expected = DssTest.bytes(dss.assemble(Format.PADES, new InMemoryDocument(pdf,
                Measurement.DOCUMENT_NAME), loaded.parameters(), loaded.value()));
        assertEquals(Measurement.sha256(expected), result.outputSha256());
    }

    @Test
    void theStateIsLoadedOnceBeforeTheCall() throws Exception {
        // The counter of the process is a high-water mark, so a second copy of
        // the state loaded before the first reading would raise the peak.
        AbstractSignatureParameters<?> parameters = dss.parameters(Format.PADES);
        SignatureValue value = dss.sign(dss.prepare(Format.PADES, new InMemoryDocument(pdf,
                Measurement.DOCUMENT_NAME), parameters));
        byte[] state = PreparedState.of(Format.PADES, pdf, parameters, value).save();
        int before = PreparedState.loads();
        SingleCall.run(Operation.PADES_ASSEMBLE, pdf, state, dss, new CountingCounter());
        assertEquals(1, PreparedState.loads() - before);
    }

    @Test
    void theStateIsCheckedAsForASeries() throws Exception {
        CountingCounter counter = new CountingCounter();
        assertThrows(IllegalArgumentException.class,
                () -> SingleCall.run(Operation.PADES_ASSEMBLE, pdf, null, dss, counter));
        byte[] other = InputDocument.generate(60_000);
        AbstractSignatureParameters<?> parameters = dss.parameters(Format.CADES);
        SignatureValue value = dss.sign(dss.prepare(Format.CADES, new InMemoryDocument(other,
                Measurement.DOCUMENT_NAME), parameters));
        byte[] state = PreparedState.of(Format.CADES, other, parameters, value).save();
        assertThrows(IllegalArgumentException.class,
                () -> SingleCall.run(Operation.CADES_ASSEMBLE, pdf, state, dss, counter));
        assertEquals(0, counter.readings);
    }
}
