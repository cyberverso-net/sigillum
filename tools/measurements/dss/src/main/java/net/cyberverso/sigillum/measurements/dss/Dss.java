package net.cyberverso.sigillum.measurements.dss;

import eu.europa.esig.dss.cades.CAdESSignatureParameters;
import eu.europa.esig.dss.cades.signature.CAdESService;
import eu.europa.esig.dss.enumerations.DigestAlgorithm;
import eu.europa.esig.dss.enumerations.EncryptionAlgorithm;
import eu.europa.esig.dss.enumerations.SignatureAlgorithm;
import eu.europa.esig.dss.enumerations.SignatureLevel;
import eu.europa.esig.dss.enumerations.SignaturePackaging;
import eu.europa.esig.dss.model.DSSDocument;
import eu.europa.esig.dss.model.SignatureValue;
import eu.europa.esig.dss.model.ToBeSigned;
import eu.europa.esig.dss.model.x509.CertificateToken;
import eu.europa.esig.dss.pades.PAdESSignatureParameters;
import eu.europa.esig.dss.pades.signature.PAdESService;
import eu.europa.esig.dss.signature.AbstractSignatureParameters;
import eu.europa.esig.dss.spi.DSSUtils;
import eu.europa.esig.dss.spi.validation.CommonCertificateVerifier;
import java.io.IOException;
import java.io.InputStream;
import java.io.StringReader;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.Signature;
import java.security.spec.PKCS8EncodedKeySpec;
import java.time.Instant;
import java.util.Date;
import java.util.List;
import java.util.TimeZone;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.util.io.pem.PemObject;
import org.bouncycastle.util.io.pem.PemReader;

/**
 * The two steps of signing with DSS, configured as the protocol fixes them
 * (docs/project/measurements.md, "Fixed parameters"): baseline B-B, ECDSA
 * P-256 with SHA-256, the signer {@code pki/signer-p256} of the test PKI with
 * its chain, and a fixed signing time.
 *
 * <p>DSS splits signing into {@code getDataToSign}, the prepare step, and
 * {@code signDocument}, the assemble step. Between the two, DSS keeps its
 * state in the signature parameters: for PAdES, the digest and the prepared
 * revision of the document; for CAdES, nothing that it reuses. The private-key
 * operation happens outside DSS, in {@link #sign(ToBeSigned)}.
 *
 * <p>DSS is configured for B-B only: the certificate verifier has no source
 * of certificates, revocation data or timestamps, so DSS cannot access the
 * network.
 */
final class Dss {

    /** The signing time of every signature: the planned signing time of the signed corpus. */
    static final Date SIGNING_TIME = Date.from(Instant.parse("2029-12-16T10:00:00Z"));

    private final CertificateToken signingCertificate;
    private final List<CertificateToken> chain;
    private final PrivateKey key;
    private final BouncyCastleProvider provider = new BouncyCastleProvider();
    private final PAdESService pades;
    private final CAdESService cades;

    private Dss(CertificateToken signingCertificate, List<CertificateToken> chain, PrivateKey key) {
        this.signingCertificate = signingCertificate;
        this.chain = List.copyOf(chain);
        this.key = key;
        // B-B only: no AIA source, and no revocation or timestamp source.
        CommonCertificateVerifier verifier = new CommonCertificateVerifier(true);
        pades = new PAdESService(verifier);
        cades = new CAdESService(verifier);
    }

    /**
     * Loads the signer {@code pki/signer-p256} of the test PKI, with the chain
     * {@code pki/ca-ecdsa} and {@code pki/root-ca}.
     *
     * @param testdata the directory {@code testdata} of the repository
     * @return the configured DSS
     * @throws IOException if a file cannot be read
     */
    static Dss load(Path testdata) throws IOException {
        CertificateToken signer = certificate(testdata.resolve("pki/signer-p256.pem"));
        List<CertificateToken> chain = List.of(certificate(testdata.resolve("pki/ca-ecdsa.pem")),
                certificate(testdata.resolve("pki/root-ca.pem")));
        return new Dss(signer, chain, privateKey(testdata.resolve("pki/keys/signer-p256.test-key.pem")));
    }

    /** Returns the signing certificate. */
    CertificateToken signingCertificate() {
        return signingCertificate;
    }

    /** Returns the certificates above the signing certificate. */
    List<CertificateToken> chain() {
        return chain;
    }

    /**
     * Creates new signature parameters for a format, without state.
     *
     * @param format the format
     * @return the parameters
     */
    AbstractSignatureParameters<?> parameters(Format format) {
        return switch (format) {
            case PADES -> {
                PAdESSignatureParameters parameters = new PAdESSignatureParameters();
                common(parameters, SignatureLevel.PAdES_BASELINE_B);
                // The signing time of the signature dictionary (ISO 32000-1:2008, clause 12.8.1, M) in UTC.
                parameters.setSigningTimeZone(TimeZone.getTimeZone("UTC"));
                yield parameters;
            }
            case CADES -> {
                CAdESSignatureParameters parameters = new CAdESSignatureParameters();
                common(parameters, SignatureLevel.CAdES_BASELINE_B);
                parameters.setSignaturePackaging(SignaturePackaging.DETACHED);
                yield parameters;
            }
        };
    }

    private void common(AbstractSignatureParameters<?> parameters, SignatureLevel level) {
        parameters.setSignatureLevel(level);
        parameters.setSigningCertificate(signingCertificate);
        parameters.setCertificateChain(chain);
        parameters.setEncryptionAlgorithm(EncryptionAlgorithm.ECDSA);
        parameters.setDigestAlgorithm(DigestAlgorithm.SHA256);
        parameters.bLevel().setSigningDate(SIGNING_TIME);
    }

    /**
     * Runs the prepare step: DSS computes the data to be signed and keeps its
     * state in the parameters.
     *
     * @param format the format
     * @param document the document to sign
     * @param parameters parameters of the format, from {@link #parameters(Format)}
     * @return the data to be signed
     */
    ToBeSigned prepare(Format format, DSSDocument document, AbstractSignatureParameters<?> parameters) {
        return switch (format) {
            case PADES -> pades.getDataToSign(document, (PAdESSignatureParameters) parameters);
            case CADES -> cades.getDataToSign(document, (CAdESSignatureParameters) parameters);
        };
    }

    /**
     * Signs the data to be signed with the test key, by ECDSA with the
     * deterministic nonces of RFC 6979, so that the signature value is the
     * same on every run.
     *
     * @param data the data to be signed, as DSS gives them
     * @return the signature value
     */
    SignatureValue sign(ToBeSigned data) {
        try {
            Signature signature = Signature.getInstance("SHA256withECDDSA", provider);
            signature.initSign(key);
            signature.update(data.getBytes());
            return new SignatureValue(SignatureAlgorithm.ECDSA_SHA256, signature.sign());
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("the test key cannot sign: " + e.getMessage(), e);
        }
    }

    /**
     * Runs the assemble step: DSS builds the signature from the state in the
     * parameters and the signature value. DSS clears its state at the end.
     *
     * @param format the format
     * @param document the document to sign
     * @param parameters the parameters that hold the state of the prepare step
     * @param value the signature value
     * @return the signed PDF document for PAdES, the detached signature for CAdES
     */
    DSSDocument assemble(Format format, DSSDocument document, AbstractSignatureParameters<?> parameters,
            SignatureValue value) {
        return switch (format) {
            case PADES -> pades.signDocument(document, (PAdESSignatureParameters) parameters, value);
            case CADES -> cades.signDocument(document, (CAdESSignatureParameters) parameters, value);
        };
    }

    private static CertificateToken certificate(Path file) throws IOException {
        try (InputStream in = Files.newInputStream(file)) {
            return DSSUtils.loadCertificate(in);
        }
    }

    private static PrivateKey privateKey(Path file) throws IOException {
        try (PemReader reader = new PemReader(new StringReader(Files.readString(file)))) {
            PemObject object = reader.readPemObject();
            if (object == null || !object.getType().equals("PRIVATE KEY")) {
                throw new IOException(file + ": not a PKCS#8 PEM block labelled PRIVATE KEY");
            }
            return KeyFactory.getInstance("EC").generatePrivate(new PKCS8EncodedKeySpec(object.getContent()));
        } catch (GeneralSecurityException e) {
            throw new IOException(file + ": not an EC private key: " + e.getMessage(), e);
        }
    }
}
