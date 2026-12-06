package net.cyberverso.sigillum.measurements.dss;

import eu.europa.esig.dss.model.DSSDocument;
import eu.europa.esig.dss.model.InMemoryDocument;
import eu.europa.esig.dss.model.SignatureValue;
import eu.europa.esig.dss.signature.AbstractSignatureParameters;
import java.io.IOException;
import java.io.InputStream;
import java.util.ArrayList;
import java.util.List;
import org.apache.pdfbox.Loader;
import org.apache.pdfbox.pdmodel.PDDocument;
import org.apache.pdfbox.pdmodel.interactive.digitalsignature.PDSignature;
import org.bouncycastle.cms.CMSException;
import org.bouncycastle.cms.CMSProcessableByteArray;
import org.bouncycastle.cms.CMSSignedData;

/**
 * Checks outside any measurement: one signature in each format through the
 * same path as the measurements, used to find the minimal set of JAR files,
 * and the signed attributes that each format produces.
 */
final class Smoke {

    private Smoke() {
    }

    /**
     * Prepares, signs, saves and loads the state, and assembles, once per
     * format on the 1 MB input, as the measurements do.
     *
     * @param dss the configured DSS
     * @return one line per format, with the SHA-256 digest of its output, which is the same on every run
     * @throws IOException if a step fails or gives no output
     */
    static List<String> run(Dss dss) throws IOException {
        byte[] document = InputDocument.generate(InputDocument.ONE_MB);
        List<String> digests = new ArrayList<>();
        for (Format format : Format.values()) {
            byte[] signed = sign(dss, format, document);
            if (signed.length == 0) {
                throw new IOException(format.id() + " gave an empty signature");
            }
            digests.add(format.id() + " " + Measurement.sha256(signed));
        }
        return digests;
    }

    /**
     * Returns the names of the signed attributes of a signature, in their order.
     *
     * @param dss the configured DSS
     * @param format the format
     * @param document the document to sign
     * @return the names
     * @throws IOException if the signature cannot be made or read
     */
    static List<String> signedAttributes(Dss dss, Format format, byte[] document) throws IOException {
        byte[] signed = sign(dss, format, document);
        try {
            if (format == Format.CADES) {
                return SignedAttributes.names(new CMSSignedData(new CMSProcessableByteArray(document), signed));
            }
            try (PDDocument pdf = Loader.loadPDF(signed)) {
                PDSignature signature = pdf.getLastSignatureDictionary();
                return SignedAttributes.names(new CMSSignedData(SignedAttributes.fromPdfContents(signature.getContents())));
            }
        } catch (CMSException e) {
            throw new IOException("the signature cannot be read: " + e.getMessage(), e);
        }
    }

    private static byte[] sign(Dss dss, Format format, byte[] document) throws IOException {
        AbstractSignatureParameters<?> parameters = dss.parameters(format);
        SignatureValue value = dss.sign(dss.prepare(format, new InMemoryDocument(document, Measurement.DOCUMENT_NAME), parameters));
        PreparedState state = PreparedState.load(PreparedState.of(format, document, parameters, value).save());
        DSSDocument signed = dss.assemble(format, new InMemoryDocument(document, Measurement.DOCUMENT_NAME), state.parameters(),
                state.value());
        try (InputStream in = signed.openStream()) {
            return in.readAllBytes();
        }
    }
}
