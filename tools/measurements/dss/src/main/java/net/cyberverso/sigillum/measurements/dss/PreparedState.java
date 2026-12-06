package net.cyberverso.sigillum.measurements.dss;

import eu.europa.esig.dss.model.SignatureValue;
import eu.europa.esig.dss.signature.AbstractSignatureParameters;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.ObjectInputFilter;
import java.io.ObjectInputStream;
import java.io.ObjectOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * The state that the prepare step leaves for the assemble step, with the
 * signature value, saved so that another process can load it.
 *
 * <p>DSS keeps its state in the signature parameters, which are
 * {@link java.io.Serializable}. For PAdES they hold the digest and the
 * prepared revision of the document ({@code PdfSignatureCache}); for CAdES,
 * the parameters only. The state is saved with Java object serialisation, so
 * it can be loaded only by the same DSS version. It names the document from
 * which it was prepared, by size and SHA-256 digest, so that it is never
 * assembled with another document.
 *
 * <p>A saved state is read with limits: only classes of DSS, of Bouncy Castle
 * and of the Java platform, including its X.509 certificates and time zones;
 * no array longer than the saved state itself; at most 64 levels of nesting
 * and 100,000 object references. A state beyond them is refused with an
 * {@link IOException} before anything is allocated for it.
 *
 * @param format the format of the signature
 * @param documentSha256 the SHA-256 digest of the document, in hexadecimal
 * @param documentSize the size of the document, in bytes
 * @param parameters the parameters that hold the state of DSS
 * @param value the signature value of the data to be signed
 */
record PreparedState(Format format, String documentSha256, long documentSize,
        AbstractSignatureParameters<?> parameters, SignatureValue value) {

    private static final byte[] MAGIC = "sigillum DSS prepared state 2\n".getBytes(StandardCharsets.US_ASCII);

    /** The largest number of object references in a saved state; the real states hold a few hundred. */
    private static final int MAX_REFERENCES = 100_000;

    /**
     * Creates the state of a document.
     *
     * @param format the format of the signature
     * @param document the document from which the state was prepared
     * @param parameters the parameters that hold the state of DSS
     * @param value the signature value
     * @return the state
     */
    static PreparedState of(Format format, byte[] document, AbstractSignatureParameters<?> parameters,
            SignatureValue value) {
        return new PreparedState(format, Measurement.sha256(document), document.length, parameters, value);
    }

    /**
     * Reports whether the state was prepared from a document.
     *
     * @param document the document
     * @return {@code true} if the size and digest of the document are those of the state
     */
    boolean isFor(byte[] document) {
        return document.length == documentSize && Measurement.sha256(document).equals(documentSha256);
    }

    /**
     * Saves the state.
     *
     * @return the saved state
     * @throws IOException if DSS holds something that cannot be saved
     */
    byte[] save() throws IOException {
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        bytes.writeBytes(MAGIC);
        try (ObjectOutputStream out = new ObjectOutputStream(bytes)) {
            out.writeUTF(format.id());
            out.writeUTF(documentSha256);
            out.writeLong(documentSize);
            out.writeObject(parameters);
            out.writeObject(value);
        }
        return bytes.toByteArray();
    }

    /** The number of states loaded in this process, for the tests of the measurements. */
    private static final AtomicInteger LOADS = new AtomicInteger();

    /**
     * Returns the number of states loaded in this process so far.
     *
     * @return the number of calls of {@link #load(byte[])}
     */
    static int loads() {
        return LOADS.get();
    }

    /**
     * Loads a saved state.
     *
     * @param saved the saved state
     * @return the state
     * @throws IOException if the bytes are not a saved state, or exceed the limits
     */
    static PreparedState load(byte[] saved) throws IOException {
        LOADS.incrementAndGet();
        if (saved.length < MAGIC.length || !Arrays.equals(saved, 0, MAGIC.length, MAGIC, 0, MAGIC.length)) {
            throw new IOException("not a saved state of this harness");
        }
        ObjectInputFilter filter = ObjectInputFilter.Config.createFilter("maxarray=" + saved.length
                + ";maxbytes=" + saved.length + ";maxdepth=64;maxrefs=" + MAX_REFERENCES
                + ";eu.europa.esig.dss.**;org.bouncycastle.**;java.**;sun.security.x509.*;sun.util.calendar.ZoneInfo;!*");
        try (ObjectInputStream in = new ObjectInputStream(
                new ByteArrayInputStream(saved, MAGIC.length, saved.length - MAGIC.length))) {
            in.setObjectInputFilter(filter);
            Format format = Format.fromId(in.readUTF());
            String documentSha256 = in.readUTF();
            long documentSize = in.readLong();
            AbstractSignatureParameters<?> parameters = (AbstractSignatureParameters<?>) in.readObject();
            SignatureValue value = (SignatureValue) in.readObject();
            return new PreparedState(format, documentSha256, documentSize, parameters, value);
        } catch (ClassNotFoundException | ClassCastException | IllegalArgumentException e) {
            throw new IOException("the saved state cannot be loaded: " + e.getMessage(), e);
        }
    }
}
