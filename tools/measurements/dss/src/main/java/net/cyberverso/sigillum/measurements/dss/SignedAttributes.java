package net.cyberverso.sigillum.measurements.dss;

import java.io.IOException;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import org.bouncycastle.asn1.ASN1EncodableVector;
import org.bouncycastle.asn1.ASN1InputStream;
import org.bouncycastle.asn1.cms.ContentInfo;
import org.bouncycastle.asn1.cms.Attribute;
import org.bouncycastle.cms.CMSSignedData;
import org.bouncycastle.cms.SignerInformation;

/**
 * The signed attributes of a signature, which the protocol records so that the
 * work done by each stack can be compared (docs/project/measurements.md,
 * "Fixed parameters").
 */
final class SignedAttributes {

    private static final Map<String, String> NAMES = Map.of(
            "1.2.840.113549.1.9.3", "content-type",
            "1.2.840.113549.1.9.4", "message-digest",
            "1.2.840.113549.1.9.5", "signing-time",
            "1.2.840.113549.1.9.16.2.47", "signing-certificate-v2",
            "0.4.0.1733.2.1", "mime-type");

    private SignedAttributes() {
    }

    /**
     * Returns the names of the signed attributes of the first signer, in their order.
     *
     * @param cms the signature
     * @return the names, or the object identifiers of attributes without a known name
     */
    static List<String> names(CMSSignedData cms) {
        SignerInformation signer = cms.getSignerInfos().getSigners().iterator().next();
        List<String> names = new ArrayList<>();
        ASN1EncodableVector attributes = signer.getSignedAttributes().toASN1EncodableVector();
        for (int i = 0; i < attributes.size(); i++) {
            names.add(name(Attribute.getInstance(attributes.get(i)).getAttrType().getId()));
        }
        return names;
    }

    /**
     * Reads the signature of the {@code Contents} entry of a PDF signature
     * dictionary (ISO 32000-1:2008, clause 12.8.1), which holds the DER
     * encoding followed by zero bytes up to the reserved length.
     *
     * @param contents the value of the entry
     * @return the content information of the signature
     * @throws IOException if the value does not start with a DER encoding
     */
    static ContentInfo fromPdfContents(byte[] contents) throws IOException {
        try (ASN1InputStream in = new ASN1InputStream(contents)) {
            return ContentInfo.getInstance(in.readObject());
        } catch (IllegalArgumentException e) {
            throw new IOException("not a CMS content information: " + e.getMessage(), e);
        }
    }

    /**
     * Names an attribute: content-type, message-digest and signing-time of RFC
     * 5652, sections 11.1 to 11.3, signing-certificate-v2 of RFC 5035, section
     * 3, and mime-type of ETSI EN 319 122-1 V1.3.1, clause 5.2.4.2.
     *
     * @param oid the object identifier of the attribute type
     * @return the name, or the object identifier when it has no known name
     */
    static String name(String oid) {
        return NAMES.getOrDefault(oid, oid);
    }
}
