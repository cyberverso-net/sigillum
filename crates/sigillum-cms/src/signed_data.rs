//! `SignerInfo` and `SignedData` in a `ContentInfo` (RFC 5652, sections 3,
//! 5.1, 5.2 and 5.3; ETSI EN 319 122-1 V1.3.1, clauses 4.3 to 4.6).

use sigillum_pki::{
    Certificate, DigestAlgorithm, Error, ErrorKind, Limits, PublicKey, PublicKeyType,
    SignatureAlgorithm,
};

use crate::attributes::{SignedAttributes, types};
use crate::encoding::{
    INTEGER, OCTET_STRING, SEQUENCE, SET, constructed, context, known_oid, set_of, tlv,
};

/// `id-signedData` (RFC 5652, section 5.1).
const ID_SIGNED_DATA: &str = "1.2.840.113549.1.7.2";

/// The DER of the INTEGER 1, the `CMSVersion` of a `SignerInfo` whose
/// `sid` is an `issuerAndSerialNumber` (RFC 5652, section 5.3), and of a
/// `SignedData` with such signers, `id-data` and X.509 certificates only
/// (RFC 5652, section 5.1; ETSI EN 319 122-1 V1.3.1, clause 4.4).
const VERSION_1: [u8; 3] = [INTEGER, 0x01, 0x01];

const DECODED_ATTRIBUTES: &str =
    "decoded signed attributes cannot make a SignerInfo; they are built again from the inputs";
const OTHER_CERTIFICATE: &str =
    "the signing certificate is not the one that the signed attributes refer to";
const DIGEST_MISMATCH: &str =
    "the digest algorithm of the signed attributes is not that of the signature algorithm";
const KEY_MISMATCH: &str =
    "the key of the signing certificate does not match the signature algorithm";
const EMPTY_SIGNATURE: &str = "the signature value is empty";
const ALGORITHM_NOT_SUPPORTED: &str = "the signature algorithm is not supported";
const DUPLICATE_SIGNER: &str = "a SignerInfo is given twice";
const NO_SIGNER: &str = "a SignedData needs at least one signer";
const MISSING_CERTIFICATE: &str = "the certificate of a signer is missing from the certificates";
const CONTENT_MISMATCH: &str = "the content does not have the message digest of a signer";

/// Whether the signed content is carried in the `SignedData` (RFC 5652,
/// section 5.2; ETSI EN 319 122-1 V1.3.1, clause 4.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum EncapsulatedContent<'a> {
    /// An enveloping signature: the content is carried as `eContent`.
    Enveloping(&'a [u8]),
    /// A detached signature: `eContent` is absent, and the content is kept
    /// apart.
    Detached,
}

/// The `SignerInfo` of one signer (RFC 5652, section 5.3).
///
/// The `SignedData` data model holds any number of signers, as decision 7
/// of ADR-0029 requires: [`signed_data`] takes a list of them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignerInfo {
    der: Vec<u8>,
    digest_algorithm: DigestAlgorithm,
    message_digest: Vec<u8>,
    signing_certificate: Vec<u8>,
}

impl SignerInfo {
    /// Builds the `SignerInfo` of one signer, version 1:
    ///
    /// - `sid` is the `issuerAndSerialNumber` of `signing_certificate`,
    ///   copied from the octets it was decoded from;
    /// - `digestAlgorithm` is the digest algorithm with which
    ///   `signed_attributes` were built;
    /// - `signedAttrs` holds `signed_attributes` under the IMPLICIT `[0]`
    ///   tag;
    /// - `signatureAlgorithm` is `signature_algorithm`, encoded by
    ///   [`SignatureAlgorithm::to_der`];
    /// - `signature` is `signature`, in the form that CMS requires, for
    ///   ECDSA a DER `ECDSA-Sig-Value` (RFC 5753, section 2.1.1). The value
    ///   is not verified here: the format crates verify it before they call
    ///   this function (ADR-0017, rule 1);
    /// - `unsignedAttrs` is absent.
    ///
    /// # Errors
    ///
    /// - [`ErrorKind::NotSupported`] for an excluded signature algorithm,
    ///   and for a key that [`PublicKey::from_der`] does not support.
    /// - [`ErrorKind::InvalidInput`] when `signed_attributes` were decoded
    ///   rather than built, when they refer to another certificate than
    ///   `signing_certificate`, when their digest algorithm is not that of
    ///   `signature_algorithm` or, for Ed25519, a digest algorithm other
    ///   than SHA-512 (RFC 8419, section 3.1), when the key of `signing_certificate` is of another
    ///   type than `signature_algorithm` uses, and when `signature` is
    ///   empty.
    pub fn new(
        signing_certificate: &Certificate,
        signature_algorithm: SignatureAlgorithm,
        signed_attributes: &SignedAttributes,
        signature: &[u8],
    ) -> Result<Self, Error> {
        if !signature_algorithm.is_supported() {
            return Err(Error::new(ErrorKind::NotSupported, ALGORITHM_NOT_SUPPORTED));
        }
        let origin = signed_attributes
            .origin()
            .ok_or_else(|| invalid(DECODED_ATTRIBUTES))?;
        if origin.signing_certificate != signing_certificate.as_der() {
            return Err(invalid(OTHER_CERTIFICATE));
        }
        let digest_algorithm = origin.digest_algorithm;
        let expected = signature_algorithm
            .digest_algorithm()?
            .unwrap_or(DigestAlgorithm::Sha512);
        if digest_algorithm != expected {
            return Err(invalid(DIGEST_MISMATCH));
        }
        check_key(signing_certificate, signature_algorithm)?;
        if signature.is_empty() {
            return Err(invalid(EMPTY_SIGNATURE));
        }
        let sid = constructed(
            SEQUENCE,
            &[
                signing_certificate.issuer().as_der(),
                &tlv(INTEGER, signing_certificate.serial_number())?,
            ],
        )?;
        let attributes = signed_attributes.as_der();
        // The same contents under the IMPLICIT [0] tag, constructed.
        let mut signed = attributes.to_vec();
        if let Some(first) = signed.first_mut() {
            *first = context(0);
        }
        let der = constructed(
            SEQUENCE,
            &[
                &VERSION_1,
                &sid,
                &digest_algorithm.to_der()?,
                &signed,
                &signature_algorithm.to_der()?,
                &tlv(OCTET_STRING, signature)?,
            ],
        )?;
        Ok(Self {
            der,
            digest_algorithm,
            message_digest: origin.message_digest.clone(),
            signing_certificate: origin.signing_certificate.clone(),
        })
    }

    /// Returns the DER of the `SignerInfo`.
    #[must_use]
    pub fn as_der(&self) -> &[u8] {
        &self.der
    }

    /// Returns the digest algorithm of the signer, its `digestAlgorithm`.
    #[must_use]
    pub const fn digest_algorithm(&self) -> DigestAlgorithm {
        self.digest_algorithm
    }
}

fn invalid(message: &'static str) -> Error {
    Error::new(ErrorKind::InvalidInput, message)
}

/// Checks that the key of `certificate` is of the type that `algorithm`
/// uses.
fn check_key(certificate: &Certificate, algorithm: SignatureAlgorithm) -> Result<(), Error> {
    let key = PublicKey::from_der(certificate.subject_public_key_info(), &Limits::default())?;
    let matches = matches!(
        (algorithm, key.key_type()),
        (
            SignatureAlgorithm::RsaPkcs1v15(_) | SignatureAlgorithm::RsaPss(_),
            PublicKeyType::Rsa { .. }
        ) | (SignatureAlgorithm::Ecdsa(_), PublicKeyType::Ec(_))
            | (SignatureAlgorithm::Ed25519, PublicKeyType::Ed25519)
    );
    if matches {
        Ok(())
    } else {
        Err(invalid(KEY_MISMATCH))
    }
}

/// Builds a `ContentInfo` holding a `SignedData` (RFC 5652, sections 3
/// and 5.1), and returns its DER.
///
/// - `version` is 1 (RFC 5652, section 5.1; ETSI EN 319 122-1 V1.3.1,
///   clause 4.4);
/// - `digestAlgorithms` holds the digest algorithm of each signer, once;
/// - `encapContentInfo` has the content type `id-data`, and the content
///   as `eContent` for an enveloping signature, none for a detached one;
/// - `certificates` holds `certificates`, each once, as the octets they
///   were decoded from. It must hold the certificate of each signer
///   (ETSI EN 319 122-1 V1.3.1, clause 6.3, requirements a and e);
/// - `crls` is absent;
/// - `signerInfos` holds `signers`.
///
/// The sets are written in the order of DER (ITU-T X.690 (02/2021),
/// clause 11.6), so the order of `signers` and `certificates` does not
/// change the output.
///
/// # Errors
///
/// [`ErrorKind::InvalidInput`] when `signers` is empty (ETSI EN 319 122-1
/// V1.3.1, clause 4.6), when a signer is given twice, when the certificate
/// of a signer is not among
/// `certificates`, and, for an enveloping signature, when the digest of
/// the content is not the message digest of each signer (RFC 5652,
/// section 11.2; threat C1).
pub fn signed_data(
    content: EncapsulatedContent<'_>,
    signers: &[SignerInfo],
    certificates: &[Certificate],
) -> Result<Vec<u8>, Error> {
    if signers.is_empty() {
        return Err(invalid(NO_SIGNER));
    }
    for (index, signer) in signers.iter().enumerate() {
        if signers[..index].iter().any(|other| other.der == signer.der) {
            return Err(invalid(DUPLICATE_SIGNER));
        }
        if !certificates
            .iter()
            .any(|c| c.as_der() == signer.signing_certificate)
        {
            return Err(invalid(MISSING_CERTIFICATE));
        }
        if let EncapsulatedContent::Enveloping(content) = content
            && signer.digest_algorithm.digest(content)? != signer.message_digest
        {
            return Err(invalid(CONTENT_MISMATCH));
        }
    }
    let mut digests = signers
        .iter()
        .map(|s| s.digest_algorithm.to_der())
        .collect::<Result<Vec<_>, _>>()?;
    digests.sort();
    digests.dedup();
    let mut certificates: Vec<Vec<u8>> = certificates.iter().map(|c| c.as_der().to_vec()).collect();
    certificates.sort();
    certificates.dedup();
    let content_type = known_oid(types::ID_DATA)?;
    let encapsulated = match content {
        EncapsulatedContent::Enveloping(content) => constructed(
            SEQUENCE,
            &[
                &content_type,
                &tlv(context(0), &tlv(OCTET_STRING, content)?)?,
            ],
        )?,
        EncapsulatedContent::Detached => constructed(SEQUENCE, &[&content_type])?,
    };
    let signed_data = constructed(
        SEQUENCE,
        &[
            &VERSION_1,
            &set_of(SET, digests)?,
            &encapsulated,
            &set_of(context(0), certificates)?,
            &set_of(SET, signers.iter().map(|s| s.der.clone()).collect())?,
        ],
    )?;
    constructed(
        SEQUENCE,
        &[&known_oid(ID_SIGNED_DATA)?, &tlv(context(0), &signed_data)?],
    )
}
