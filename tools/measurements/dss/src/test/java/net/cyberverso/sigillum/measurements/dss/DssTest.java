package net.cyberverso.sigillum.measurements.dss;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import eu.europa.esig.dss.model.DSSDocument;
import eu.europa.esig.dss.model.InMemoryDocument;
import eu.europa.esig.dss.model.SignatureValue;
import eu.europa.esig.dss.pades.PAdESSignatureParameters;
import eu.europa.esig.dss.signature.AbstractSignatureParameters;
import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Path;
import java.security.cert.X509Certificate;
import java.util.Arrays;
import java.util.Date;
import java.util.List;
import org.apache.pdfbox.Loader;
import org.apache.pdfbox.pdmodel.PDDocument;
import org.apache.pdfbox.pdmodel.interactive.digitalsignature.PDSignature;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cms.CMSProcessableByteArray;
import org.bouncycastle.cms.CMSSignedData;
import org.bouncycastle.cms.SignerInformation;
import org.bouncycastle.cms.jcajce.JcaSimpleSignerInfoVerifierBuilder;
import org.bouncycastle.asn1.cms.Attribute;
import org.bouncycastle.asn1.cms.CMSAttributes;
import org.bouncycastle.asn1.cms.Time;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

class DssTest {

    static final Path TESTDATA = Path.of("../../../testdata");

    private static Dss dss;
    private static byte[] pdf;

    @BeforeAll
    static void load() throws IOException {
        dss = Dss.load(TESTDATA);
        pdf = InputDocument.generate(100_000);
    }

    @Test
    void theSignerIsTheP256SignerOfTheTestPkiWithItsChain() {
        X509Certificate certificate = dss.signingCertificate().getCertificate();
        assertEquals("CN=sigillum test signer P-256,O=sigillum test PKI",
                certificate.getSubjectX500Principal().getName());
        assertEquals(2, dss.chain().size());
        assertEquals(Dss.SIGNING_TIME, Date.from(java.time.Instant.parse("2029-12-16T10:00:00Z")));
    }

    @ParameterizedTest
    @EnumSource(Format.class)
    void theDataToBeSignedAreTheSameOnEveryPrepare(Format format) {
        byte[] first = dss.prepare(format, document(), dss.parameters(format)).getBytes();
        byte[] second = dss.prepare(format, document(), dss.parameters(format)).getBytes();
        assertArrayEquals(first, second);
    }

    @ParameterizedTest
    @EnumSource(Format.class)
    void theSignatureValueIsDeterministicEcdsa(Format format) {
        var data = dss.prepare(format, document(), dss.parameters(format));
        SignatureValue one = dss.sign(data);
        SignatureValue two = dss.sign(data);
        assertArrayEquals(one.getValue(), two.getValue());
        assertEquals("ECDSA_SHA256", one.getAlgorithm().name());
    }

    @ParameterizedTest
    @EnumSource(Format.class)
    void theStateSurvivesSavingAndLoadingAndGivesTheSameSignature(Format format) throws Exception {
        AbstractSignatureParameters<?> parameters = dss.parameters(format);
        SignatureValue value = dss.sign(dss.prepare(format, document(), parameters));
        byte[] saved = PreparedState.of(format, pdf, parameters, value).save();

        PreparedState loaded = PreparedState.load(saved);
        assertEquals(format, loaded.format());
        assertArrayEquals(value.getValue(), loaded.value().getValue());
        byte[] fromLoaded = bytes(dss.assemble(format, document(), loaded.parameters(), loaded.value()));
        byte[] direct = bytes(dss.assemble(format, document(), parameters, value));
        assertArrayEquals(direct, fromLoaded);
        verify(format, fromLoaded);
    }

    @Test
    void thePadesStateHoldsThePreparedRevisionOfDss() throws Exception {
        PAdESSignatureParameters parameters = (PAdESSignatureParameters) dss.parameters(Format.PADES);
        assertNull(parameters.getPdfSignatureCache().getToBeSignedDocument());
        SignatureValue value = dss.sign(dss.prepare(Format.PADES, document(), parameters));
        PreparedState loaded = PreparedState.load(PreparedState.of(Format.PADES, pdf, parameters, value).save());
        PAdESSignatureParameters restored = (PAdESSignatureParameters) loaded.parameters();
        assertNotNull(restored.getPdfSignatureCache().getMessageDigest());
        assertNotNull(restored.getPdfSignatureCache().getToBeSignedDocument());
    }

    @Test
    void assemblingConsumesTheStateOfDss() {
        PAdESSignatureParameters parameters = (PAdESSignatureParameters) dss.parameters(Format.PADES);
        SignatureValue value = dss.sign(dss.prepare(Format.PADES, document(), parameters));
        dss.assemble(Format.PADES, document(), parameters, value);
        // DSS clears its cache after signing, so a timed assemble run needs a fresh copy of the state.
        assertNull(parameters.getPdfSignatureCache().getToBeSignedDocument());
    }

    @Test
    void aStateFileOfAnotherKindIsRefused() {
        assertThrows(IOException.class, () -> PreparedState.load(new byte[] {1, 2, 3}));
        assertThrows(IOException.class, () -> PreparedState.load(new byte[0]));
    }

    @ParameterizedTest
    @EnumSource(Format.class)
    void theSignaturesAreBaselineBWithTheExpectedSignedAttributes(Format format) throws Exception {
        AbstractSignatureParameters<?> parameters = dss.parameters(format);
        SignatureValue value = dss.sign(dss.prepare(format, document(), parameters));
        byte[] signed = bytes(dss.assemble(format, document(), parameters, value));
        SignerInformation signer = verify(format, signed);
        List<String> names = SignedAttributes.names(cms(format, signed));
        if (format == Format.CADES) {
            assertTrue(names.containsAll(List.of("content-type", "signing-time", "message-digest",
                    "signing-certificate-v2")), names.toString());
            Attribute time = signer.getSignedAttributes().get(CMSAttributes.signingTime);
            assertEquals(Dss.SIGNING_TIME, Time.getInstance(time.getAttrValues().getObjectAt(0)).getDate());
        } else {
            // PAdES carries the signing time in the signature dictionary
            // (ETSI EN 319 142-1 V1.2.1, clause 6.3, table 1).
            assertFalse(names.contains("signing-time"));
            assertTrue(names.containsAll(List.of("content-type", "message-digest", "signing-certificate-v2")));
        }
    }

    @Test
    void theAttributeNamesAreKnownOrGivenAsObjectIdentifiers() {
        assertEquals("content-type", SignedAttributes.name("1.2.840.113549.1.9.3"));
        assertEquals("1.2.3.4", SignedAttributes.name("1.2.3.4"));
    }

    private static DSSDocument document() {
        return new InMemoryDocument(pdf, "measurement.pdf");
    }

    static byte[] bytes(DSSDocument document) throws IOException {
        try (InputStream in = document.openStream()) {
            return in.readAllBytes();
        }
    }

    /** Checks the signature value against the signing certificate, and returns the signer. */
    private static SignerInformation verify(Format format, byte[] signed) throws Exception {
        CMSSignedData cms = cms(format, signed);
        SignerInformation signer = cms.getSignerInfos().getSigners().iterator().next();
        X509CertificateHolder certificate = new X509CertificateHolder(dss.signingCertificate().getEncoded());
        assertTrue(signer.verify(new JcaSimpleSignerInfoVerifierBuilder().build(certificate)));
        return signer;
    }

    static CMSSignedData cms(Format format, byte[] signed) throws Exception {
        if (format == Format.CADES) {
            return new CMSSignedData(new CMSProcessableByteArray(pdf), signed);
        }
        try (PDDocument document = Loader.loadPDF(signed)) {
            PDSignature signature = document.getLastSignatureDictionary();
            int[] range = signature.getByteRange();
            byte[] content = new byte[range[1] + range[3]];
            System.arraycopy(signed, range[0], content, 0, range[1]);
            System.arraycopy(signed, range[2], content, range[1], range[3]);
            assertTrue(Arrays.equals(pdf, 0, pdf.length, content, 0, pdf.length), "the original revision is kept");
            return new CMSSignedData(new CMSProcessableByteArray(content),
                    SignedAttributes.fromPdfContents(signature.getContents()));
        }
    }
}
