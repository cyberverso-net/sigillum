package net.cyberverso.sigillum.measurements.dss;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import eu.europa.esig.dss.model.InMemoryDocument;
import eu.europa.esig.dss.model.SignatureValue;
import eu.europa.esig.dss.signature.AbstractSignatureParameters;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.ObjectOutputStream;
import java.util.Arrays;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

class PreparedStateTest {

    private static Dss dss;

    @BeforeAll
    static void load() throws IOException {
        dss = Dss.load(DssTest.TESTDATA);
    }

    @Test
    void theStateNamesItsDocument() throws Exception {
        byte[] pdf = InputDocument.generate(40_000);
        PreparedState loaded = PreparedState.load(state(Format.CADES, pdf));
        assertEquals(Measurement.sha256(pdf), loaded.documentSha256());
        assertEquals(pdf.length, loaded.documentSize());
        assertTrue(loaded.isFor(pdf));
        assertTrue(!loaded.isFor(InputDocument.generate(40_001)));
    }

    @Test
    void theLargestRealStateLoads() throws Exception {
        // The PAdES state of the 20 MB input holds the whole prepared revision.
        byte[] pdf = InputDocument.generate(InputDocument.TWENTY_MB);
        byte[] saved = state(Format.PADES, pdf);
        assertTrue(saved.length > 20_000_000);
        assertTrue(PreparedState.load(saved).isFor(pdf));
    }

    @Test
    void anArrayLongerThanTheStateIsRefusedBeforeItIsAllocated() throws Exception {
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        bytes.writeBytes(magic());
        try (ObjectOutputStream out = new ObjectOutputStream(bytes)) {
            out.writeUTF("pades");
            out.writeUTF("00");
            out.writeLong(1);
            out.writeObject(new byte[] {7});
        }
        byte[] saved = bytes.toByteArray();
        // The length of the array, just before its single byte, now claims Integer.MAX_VALUE.
        int length = saved.length - 5;
        assertEquals(1, saved[length + 3]);
        saved[length] = 0x7f;
        saved[length + 1] = (byte) 0xff;
        saved[length + 2] = (byte) 0xff;
        saved[length + 3] = (byte) 0xff;
        assertThrows(IOException.class, () -> PreparedState.load(saved));
    }

    @Test
    void aTruncatedOrForeignStateIsRefused() throws Exception {
        byte[] saved = state(Format.CADES, InputDocument.generate(40_000));
        assertThrows(IOException.class, () -> PreparedState.load(Arrays.copyOf(saved, saved.length / 2)));
        byte[] wrong = saved.clone();
        wrong[0] ^= 1;
        assertThrows(IOException.class, () -> PreparedState.load(wrong));
    }

    private static byte[] magic() throws Exception {
        java.lang.reflect.Field field = PreparedState.class.getDeclaredField("MAGIC");
        field.setAccessible(true);
        return (byte[]) field.get(null);
    }

    private static byte[] state(Format format, byte[] pdf) throws IOException {
        AbstractSignatureParameters<?> parameters = dss.parameters(format);
        SignatureValue value = dss.sign(dss.prepare(format, new InMemoryDocument(pdf, Measurement.DOCUMENT_NAME),
                parameters));
        return PreparedState.of(format, pdf, parameters, value).save();
    }
}
