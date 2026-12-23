//! The `SignedData` of #146: the encapsulated content for enveloping and
//! detached signatures, the `SignerInfo` of each signer, and the checks
//! that keep its parts consistent.
//!
//! The output is read back with `cms`, which this crate does not use to
//! write it, so that the two check each other.

mod corpus;

use cms::cert::CertificateChoices;
use cms::content_info::{CmsVersion, ContentInfo};
use cms::signed_data::{SignedData, SignerIdentifier};
use corpus::{TestResult, certificate, certificate_der};
use der::{Decode, Encode, Tagged};
use sigillum_cms::{
    CertificateReference, EncapsulatedContent, OptionalAttributes, SignedAttributes, SignerInfo,
    signed_data,
};
use sigillum_pki::{Certificate, DigestAlgorithm, ErrorKind, Limits, SignatureAlgorithm, UnixTime};

const ID_DATA: &str = "1.2.840.113549.1.7.1";
const ID_SIGNED_DATA: &str = "1.2.840.113549.1.7.2";
const CONTENT: &[u8] = b"The content of the document.";
/// 2026-12-23T10:20:30Z.
const SIGNING_SECONDS: u64 = 1_798_021_230;

fn attributes_for(
    signer: &Certificate,
    digest: DigestAlgorithm,
    content: &[u8],
) -> Result<SignedAttributes, Box<dyn std::error::Error>> {
    Ok(SignedAttributes::build(
        &digest.digest(content)?,
        digest,
        Some(UnixTime::from_seconds(SIGNING_SECONDS)?),
        signer,
        CertificateReference::new(digest),
        &OptionalAttributes::new(),
    )?)
}

/// A `SignerInfo` with a stand-in signature value: these tests check the
/// structure, and the value is verified by the format crates.
fn signer_info(
    name: &str,
    algorithm: SignatureAlgorithm,
    digest: DigestAlgorithm,
) -> Result<(Certificate, SignedAttributes, SignerInfo), Box<dyn std::error::Error>> {
    let signer = certificate(name)?;
    let attributes = attributes_for(&signer, digest, CONTENT)?;
    let info = SignerInfo::new(&signer, algorithm, &attributes, &[0x5A; 64])?;
    Ok((signer, attributes, info))
}

fn decode(der: &[u8]) -> Result<SignedData, Box<dyn std::error::Error>> {
    let info = ContentInfo::from_der(der)?;
    assert_eq!(info.content_type.to_string(), ID_SIGNED_DATA);
    Ok(info.content.decode_as::<SignedData>()?)
}

fn kind<T>(result: Result<T, sigillum_pki::Error>) -> Option<ErrorKind> {
    result.err().map(|e| e.kind())
}

// Criterion 4.

#[test]
fn an_enveloping_signature_carries_the_content() -> TestResult {
    let (signer, attributes, info) = signer_info(
        "signer-p256",
        SignatureAlgorithm::Ecdsa(DigestAlgorithm::Sha256),
        DigestAlgorithm::Sha256,
    )?;
    let der = signed_data(
        EncapsulatedContent::Enveloping(CONTENT),
        std::slice::from_ref(&info),
        std::slice::from_ref(&signer),
    )?;
    let data = decode(&der)?;
    // RFC 5652, section 5.1: version 1, since every SignerInfo is version
    // 1, the content type is id-data and only X.509 certificates are
    // present.
    assert_eq!(data.version, CmsVersion::V1);
    assert_eq!(data.encap_content_info.econtent_type.to_string(), ID_DATA);
    let econtent = data.encap_content_info.econtent.ok_or("no eContent")?;
    assert_eq!(econtent.tag(), der::Tag::OctetString);
    assert_eq!(econtent.value(), CONTENT);
    assert!(data.crls.is_none());

    // The digest algorithms of the signers.
    let digests: Vec<Vec<u8>> = data
        .digest_algorithms
        .iter()
        .map(Encode::to_der)
        .collect::<Result<_, _>>()?;
    assert_eq!(digests, [DigestAlgorithm::Sha256.to_der()?]);

    // The certificate, as given.
    let certificates = data.certificates.ok_or("no certificates")?;
    let certificates: Vec<Vec<u8>> = certificates
        .0
        .iter()
        .map(|choice| match choice {
            CertificateChoices::Certificate(c) => c.to_der(),
            CertificateChoices::Other(_) => Err(der::ErrorKind::Failed.into()),
        })
        .collect::<Result<_, _>>()?;
    assert_eq!(certificates, [certificate_der("signer-p256")?]);

    // The SignerInfo.
    let infos = data.signer_infos.0.into_vec();
    assert_eq!(infos.len(), 1);
    assert_eq!(infos[0].to_der()?, info.as_der());
    let decoded = &infos[0];
    assert_eq!(decoded.version, CmsVersion::V1);
    match &decoded.sid {
        SignerIdentifier::IssuerAndSerialNumber(id) => {
            assert_eq!(id.issuer.to_der()?, signer.issuer().as_der());
            assert_eq!(id.serial_number.as_bytes(), signer.serial_number());
        }
        SignerIdentifier::SubjectKeyIdentifier(_) => return Err("not issuer and serial".into()),
    }
    assert_eq!(
        decoded.digest_alg.to_der()?,
        DigestAlgorithm::Sha256.to_der()?
    );
    assert_eq!(
        decoded.signature_algorithm.to_der()?,
        SignatureAlgorithm::Ecdsa(DigestAlgorithm::Sha256).to_der()?
    );
    assert_eq!(decoded.signature.as_bytes(), &[0x5A; 64]);
    assert!(decoded.unsigned_attrs.is_none());
    // The signed attributes, under [0] IMPLICIT, are those signed under
    // the SET tag (RFC 5652, section 5.4).
    let signed = decoded
        .signed_attrs
        .as_ref()
        .ok_or("no signed attributes")?;
    assert_eq!(signed.to_der()?, attributes.as_der());
    Ok(())
}

#[test]
fn a_detached_signature_has_no_econtent() -> TestResult {
    let (signer, _, info) = signer_info(
        "signer-p256",
        SignatureAlgorithm::Ecdsa(DigestAlgorithm::Sha256),
        DigestAlgorithm::Sha256,
    )?;
    let der = signed_data(
        EncapsulatedContent::Detached,
        std::slice::from_ref(&info),
        std::slice::from_ref(&signer),
    )?;
    let data = decode(&der)?;
    assert_eq!(data.encap_content_info.econtent_type.to_string(), ID_DATA);
    assert!(data.encap_content_info.econtent.is_none());
    Ok(())
}

#[test]
fn the_output_is_der_and_does_not_change_between_calls() -> TestResult {
    let (signer, _, info) = signer_info(
        "signer-p256",
        SignatureAlgorithm::Ecdsa(DigestAlgorithm::Sha256),
        DigestAlgorithm::Sha256,
    )?;
    let first = signed_data(
        EncapsulatedContent::Enveloping(CONTENT),
        std::slice::from_ref(&info),
        std::slice::from_ref(&signer),
    )?;
    let (signer, _, info) = signer_info(
        "signer-p256",
        SignatureAlgorithm::Ecdsa(DigestAlgorithm::Sha256),
        DigestAlgorithm::Sha256,
    )?;
    let second = signed_data(
        EncapsulatedContent::Enveloping(CONTENT),
        std::slice::from_ref(&info),
        std::slice::from_ref(&signer),
    )?;
    assert_eq!(first, second);
    assert_eq!(ContentInfo::from_der(&first)?.to_der()?, first);
    sigillum_pki::der_walk::check(&first, &Limits::default())?;
    Ok(())
}

#[test]
fn several_signers_are_written_in_one_signed_data() -> TestResult {
    // ADR-0029, decision 7: the model does not assume a single SignerInfo.
    let (p256, _, first) = signer_info(
        "signer-p256",
        SignatureAlgorithm::Ecdsa(DigestAlgorithm::Sha256),
        DigestAlgorithm::Sha256,
    )?;
    let (p384, _, second) = signer_info(
        "signer-p384",
        SignatureAlgorithm::Ecdsa(DigestAlgorithm::Sha384),
        DigestAlgorithm::Sha384,
    )?;
    let der = signed_data(
        EncapsulatedContent::Enveloping(CONTENT),
        &[first.clone(), second.clone()],
        &[p256.clone(), p384.clone()],
    )?;
    let data = decode(&der)?;
    assert_eq!(data.signer_infos.0.len(), 2);
    let mut digests: Vec<Vec<u8>> = data
        .digest_algorithms
        .iter()
        .map(Encode::to_der)
        .collect::<Result<_, _>>()?;
    let mut expected = vec![
        DigestAlgorithm::Sha256.to_der()?,
        DigestAlgorithm::Sha384.to_der()?,
    ];
    expected.sort();
    assert_eq!(digests, expected);
    digests.dedup();
    assert_eq!(digests.len(), 2);
    assert_eq!(data.certificates.ok_or("no certificates")?.0.len(), 2);
    // The order of the arguments does not change the output.
    let swapped = signed_data(
        EncapsulatedContent::Enveloping(CONTENT),
        &[second, first],
        &[p384, p256],
    )?;
    assert_eq!(swapped, der);
    Ok(())
}

#[test]
fn signers_with_one_digest_algorithm_name_it_once() -> TestResult {
    let (p256, _, first) = signer_info(
        "signer-p256",
        SignatureAlgorithm::Ecdsa(DigestAlgorithm::Sha256),
        DigestAlgorithm::Sha256,
    )?;
    let (rsa, _, second) = signer_info(
        "signer-rsa-3072",
        SignatureAlgorithm::RsaPkcs1v15(DigestAlgorithm::Sha256),
        DigestAlgorithm::Sha256,
    )?;
    let der = signed_data(
        EncapsulatedContent::Detached,
        &[first, second],
        &[p256.clone(), rsa, p256],
    )?;
    let data = decode(&der)?;
    assert_eq!(data.digest_algorithms.len(), 1);
    // The certificate given twice is written once (ETSI EN 319 122-1
    // V1.3.1, clause 6.3, requirement e).
    assert_eq!(data.certificates.ok_or("no certificates")?.0.len(), 2);
    Ok(())
}

#[test]
fn ed25519_uses_sha_512_as_its_digest_algorithm() -> TestResult {
    // RFC 8419, section 3.1.
    let (signer, _, info) = signer_info(
        "signer-ed25519",
        SignatureAlgorithm::Ed25519,
        DigestAlgorithm::Sha512,
    )?;
    assert_eq!(info.digest_algorithm(), DigestAlgorithm::Sha512);
    let data = decode(&signed_data(
        EncapsulatedContent::Detached,
        std::slice::from_ref(&info),
        std::slice::from_ref(&signer),
    )?)?;
    let infos = data.signer_infos.0.into_vec();
    assert_eq!(
        infos[0].digest_alg.to_der()?,
        DigestAlgorithm::Sha512.to_der()?
    );
    assert_eq!(
        infos[0].signature_algorithm.to_der()?,
        SignatureAlgorithm::Ed25519.to_der()?
    );
    let other = attributes_for(&signer, DigestAlgorithm::Sha256, CONTENT)?;
    assert_eq!(
        kind(SignerInfo::new(
            &signer,
            SignatureAlgorithm::Ed25519,
            &other,
            &[0; 64]
        )),
        Some(ErrorKind::InvalidInput)
    );
    Ok(())
}

#[test]
fn every_signature_algorithm_in_scope_builds_with_its_corpus_certificate() -> TestResult {
    let cases = [
        (
            "signer-p256",
            SignatureAlgorithm::Ecdsa(DigestAlgorithm::Sha256),
            DigestAlgorithm::Sha256,
        ),
        (
            "signer-p384",
            SignatureAlgorithm::Ecdsa(DigestAlgorithm::Sha384),
            DigestAlgorithm::Sha384,
        ),
        (
            "signer-p521",
            SignatureAlgorithm::Ecdsa(DigestAlgorithm::Sha512),
            DigestAlgorithm::Sha512,
        ),
        (
            "signer-p256",
            SignatureAlgorithm::Ecdsa(DigestAlgorithm::Sha3_256),
            DigestAlgorithm::Sha3_256,
        ),
        (
            "signer-rsa-3072",
            SignatureAlgorithm::RsaPkcs1v15(DigestAlgorithm::Sha256),
            DigestAlgorithm::Sha256,
        ),
        (
            "signer-rsa-sha3-256",
            SignatureAlgorithm::RsaPkcs1v15(DigestAlgorithm::Sha3_256),
            DigestAlgorithm::Sha3_256,
        ),
        (
            "signer-rsa-pss-sha256",
            SignatureAlgorithm::RsaPss(DigestAlgorithm::Sha256),
            DigestAlgorithm::Sha256,
        ),
        (
            "signer-rsa-pss-sha384",
            SignatureAlgorithm::RsaPss(DigestAlgorithm::Sha384),
            DigestAlgorithm::Sha384,
        ),
        (
            "signer-ed25519",
            SignatureAlgorithm::Ed25519,
            DigestAlgorithm::Sha512,
        ),
    ];
    for (name, algorithm, digest) in cases {
        let (signer, _, info) = signer_info(name, algorithm, digest)?;
        let data = decode(&signed_data(
            EncapsulatedContent::Enveloping(CONTENT),
            std::slice::from_ref(&info),
            std::slice::from_ref(&signer),
        )?)?;
        let infos = data.signer_infos.0.into_vec();
        assert_eq!(infos[0].signature_algorithm.to_der()?, algorithm.to_der()?);
    }
    Ok(())
}

// The checks that keep the parts consistent.

#[test]
fn a_digest_algorithm_other_than_that_of_the_signature_is_invalid_input() -> TestResult {
    // ADR-0026, decision 1: one digest algorithm computes the
    // message-digest attribute and the digest of the signed attributes.
    let signer = certificate("signer-p384")?;
    let attributes = attributes_for(&signer, DigestAlgorithm::Sha256, CONTENT)?;
    assert_eq!(
        kind(SignerInfo::new(
            &signer,
            SignatureAlgorithm::Ecdsa(DigestAlgorithm::Sha384),
            &attributes,
            &[0; 96],
        )),
        Some(ErrorKind::InvalidInput)
    );
    Ok(())
}

#[test]
fn a_key_of_another_type_than_the_algorithm_is_invalid_input() -> TestResult {
    let signer = certificate("signer-p256")?;
    let attributes = attributes_for(&signer, DigestAlgorithm::Sha256, CONTENT)?;
    for algorithm in [
        SignatureAlgorithm::RsaPkcs1v15(DigestAlgorithm::Sha256),
        SignatureAlgorithm::RsaPss(DigestAlgorithm::Sha256),
    ] {
        assert_eq!(
            kind(SignerInfo::new(&signer, algorithm, &attributes, &[0; 64])),
            Some(ErrorKind::InvalidInput)
        );
    }
    let rsa = certificate("signer-rsa-3072")?;
    let attributes = attributes_for(&rsa, DigestAlgorithm::Sha256, CONTENT)?;
    assert_eq!(
        kind(SignerInfo::new(
            &rsa,
            SignatureAlgorithm::Ecdsa(DigestAlgorithm::Sha256),
            &attributes,
            &[0; 64]
        )),
        Some(ErrorKind::InvalidInput)
    );
    Ok(())
}

#[test]
fn a_certificate_other_than_the_one_referred_to_is_invalid_input() -> TestResult {
    let referred = certificate("signer-p256")?;
    let other = certificate("signer-p256-revoked")?;
    let attributes = attributes_for(&referred, DigestAlgorithm::Sha256, CONTENT)?;
    assert_eq!(
        kind(SignerInfo::new(
            &other,
            SignatureAlgorithm::Ecdsa(DigestAlgorithm::Sha256),
            &attributes,
            &[0; 64]
        )),
        Some(ErrorKind::InvalidInput)
    );
    Ok(())
}

#[test]
fn decoded_attributes_do_not_make_a_signer_info() -> TestResult {
    let signer = certificate("signer-p256")?;
    let attributes = attributes_for(&signer, DigestAlgorithm::Sha256, CONTENT)?;
    let decoded = SignedAttributes::from_der(attributes.as_der(), &Limits::default())?;
    assert_eq!(
        kind(SignerInfo::new(
            &signer,
            SignatureAlgorithm::Ecdsa(DigestAlgorithm::Sha256),
            &decoded,
            &[0; 64]
        )),
        Some(ErrorKind::InvalidInput)
    );
    Ok(())
}

#[test]
fn an_empty_signature_value_is_invalid_input() -> TestResult {
    let signer = certificate("signer-p256")?;
    let attributes = attributes_for(&signer, DigestAlgorithm::Sha256, CONTENT)?;
    assert_eq!(
        kind(SignerInfo::new(
            &signer,
            SignatureAlgorithm::Ecdsa(DigestAlgorithm::Sha256),
            &attributes,
            &[]
        )),
        Some(ErrorKind::InvalidInput)
    );
    Ok(())
}

#[test]
fn an_excluded_signature_algorithm_is_not_supported() -> TestResult {
    let signer = certificate("signer-p256")?;
    let attributes = attributes_for(&signer, DigestAlgorithm::Sha256, CONTENT)?;
    assert_eq!(
        kind(SignerInfo::new(
            &signer,
            SignatureAlgorithm::Ecdsa(DigestAlgorithm::Sha1),
            &attributes,
            &[0; 64]
        )),
        Some(ErrorKind::NotSupported)
    );
    Ok(())
}

#[test]
fn no_signer_is_invalid_input() -> TestResult {
    // ETSI EN 319 122-1 V1.3.1, clause 4.6: no degenerate case.
    let signer = certificate("signer-p256")?;
    assert_eq!(
        kind(signed_data(
            EncapsulatedContent::Enveloping(CONTENT),
            &[],
            std::slice::from_ref(&signer)
        )),
        Some(ErrorKind::InvalidInput)
    );
    Ok(())
}

#[test]
fn a_signing_certificate_missing_from_the_certificates_is_invalid_input() -> TestResult {
    // ETSI EN 319 122-1 V1.3.1, clause 6.3, requirement a.
    let (_, _, info) = signer_info(
        "signer-p256",
        SignatureAlgorithm::Ecdsa(DigestAlgorithm::Sha256),
        DigestAlgorithm::Sha256,
    )?;
    let other = certificate("signer-p384")?;
    assert_eq!(
        kind(signed_data(
            EncapsulatedContent::Enveloping(CONTENT),
            std::slice::from_ref(&info),
            std::slice::from_ref(&other)
        )),
        Some(ErrorKind::InvalidInput)
    );
    assert_eq!(
        kind(signed_data(
            EncapsulatedContent::Enveloping(CONTENT),
            std::slice::from_ref(&info),
            &[]
        )),
        Some(ErrorKind::InvalidInput)
    );
    Ok(())
}

#[test]
fn content_whose_digest_is_not_the_message_digest_is_invalid_input() -> TestResult {
    // Threat C1: the message-digest attribute must be that of the content
    // carried (RFC 5652, section 11.2).
    let (signer, _, info) = signer_info(
        "signer-p256",
        SignatureAlgorithm::Ecdsa(DigestAlgorithm::Sha256),
        DigestAlgorithm::Sha256,
    )?;
    assert_eq!(
        kind(signed_data(
            EncapsulatedContent::Enveloping(b"Another content."),
            std::slice::from_ref(&info),
            std::slice::from_ref(&signer)
        )),
        Some(ErrorKind::InvalidInput)
    );
    Ok(())
}

#[test]
fn a_signer_info_given_twice_is_invalid_input() -> TestResult {
    let (signer, _, info) = signer_info(
        "signer-p256",
        SignatureAlgorithm::Ecdsa(DigestAlgorithm::Sha256),
        DigestAlgorithm::Sha256,
    )?;
    assert_eq!(
        kind(signed_data(
            EncapsulatedContent::Enveloping(CONTENT),
            &[info.clone(), info],
            std::slice::from_ref(&signer)
        )),
        Some(ErrorKind::InvalidInput)
    );
    Ok(())
}
