//! The signed attributes of #146: the attributes required at every level,
//! their DER encoding as a sorted SET, the optional attributes and the
//! refusal of a content-time-stamp attribute.
//!
//! The values are read back with `der` and `x509-cert`, which this crate
//! does not use to write them, so that the two check each other.

mod corpus;

use corpus::{TestResult, certificate};
use der::asn1::{Any, SetOfVec};
use der::{Decode, Encode, Tag, Tagged};
use proptest::prelude::*;
use sigillum_cms::{
    CertificateReference, ContentHints, OptionalAttributes, SignedAttributes, SignerLocation,
};
use sigillum_pki::{DigestAlgorithm, ErrorKind, InputKind, Limits, ObjectIdentifier, UnixTime};
use x509_cert::attr::Attribute;

const CONTENT_TYPE: &str = "1.2.840.113549.1.9.3";
const MESSAGE_DIGEST: &str = "1.2.840.113549.1.9.4";
const SIGNING_TIME: &str = "1.2.840.113549.1.9.5";
const SIGNING_CERTIFICATE_V2: &str = "1.2.840.113549.1.9.16.2.47";
const COMMITMENT_TYPE: &str = "1.2.840.113549.1.9.16.2.16";
const CONTENT_HINTS: &str = "1.2.840.113549.1.9.16.2.4";
const SIGNER_LOCATION: &str = "1.2.840.113549.1.9.16.2.17";
const ID_DATA: &str = "1.2.840.113549.1.7.1";
/// `id-cti-ets-proofOfOrigin` (ETSI TS 119 172-1 V1.1.1, annex B).
const PROOF_OF_ORIGIN: &str = "1.2.840.113549.1.9.16.6.1";

/// 2026-12-23T10:20:30Z.
const SIGNING_SECONDS: u64 = 1_798_021_230;

fn oid(text: &str) -> Result<ObjectIdentifier, Box<dyn std::error::Error>> {
    Ok(ObjectIdentifier::known(text).ok_or("not a known identifier")?)
}

fn oid_der(text: &str) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let contents = oid(text)?.as_contents().to_vec();
    let mut der = vec![0x06, u8::try_from(contents.len())?];
    der.extend_from_slice(&contents);
    Ok(der)
}

fn build(
    reference: CertificateReference,
    optional: &OptionalAttributes,
) -> Result<SignedAttributes, Box<dyn std::error::Error>> {
    let signer = certificate("signer-p256")?;
    let digest = DigestAlgorithm::Sha256.digest(b"content")?;
    Ok(SignedAttributes::build(
        &digest,
        DigestAlgorithm::Sha256,
        Some(UnixTime::from_seconds(SIGNING_SECONDS)?),
        &signer,
        reference,
        optional,
    )?)
}

fn plain() -> Result<SignedAttributes, Box<dyn std::error::Error>> {
    build(
        CertificateReference::new(DigestAlgorithm::Sha256),
        &OptionalAttributes::new(),
    )
}

/// The attributes as `x509-cert` decodes them.
fn decoded(attributes: &SignedAttributes) -> Result<Vec<Attribute>, Box<dyn std::error::Error>> {
    let set = SetOfVec::<Attribute>::from_der(attributes.as_der())?;
    Ok(set.into_vec())
}

/// The DER of the single value of the attribute `text`.
fn single_value(
    attributes: &SignedAttributes,
    text: &str,
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let wanted = oid(text)?;
    let attribute = attributes
        .attributes()
        .iter()
        .find(|a| *a.attribute_type() == wanted)
        .ok_or("attribute missing")?;
    match attribute.values() {
        [value] => Ok(value.clone()),
        _ => Err("not exactly one value".into()),
    }
}

/// The attribute types, in the order of their contents octets, so that
/// sets of types compare equal. The order of the encoding is checked
/// against `der` in criterion 2.
fn types(attributes: &SignedAttributes) -> Vec<ObjectIdentifier> {
    let mut types: Vec<ObjectIdentifier> = attributes
        .attributes()
        .iter()
        .map(|a| a.attribute_type().clone())
        .collect();
    types.sort_by(|a, b| a.as_contents().cmp(b.as_contents()));
    types
}

fn sorted_types(texts: &[&str]) -> Result<Vec<ObjectIdentifier>, Box<dyn std::error::Error>> {
    let mut ders = Vec::new();
    for text in texts {
        ders.push((oid_der(text)?, oid(text)?));
    }
    ders.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(ders.into_iter().map(|(_, o)| o).collect())
}

// Criterion 1.

#[test]
fn the_required_attributes_are_present_once_each() -> TestResult {
    let attributes = plain()?;
    assert_eq!(
        types(&attributes),
        sorted_types(&[
            CONTENT_TYPE,
            MESSAGE_DIGEST,
            SIGNING_TIME,
            SIGNING_CERTIFICATE_V2
        ])?
    );
    for attribute in attributes.attributes() {
        assert_eq!(attribute.values().len(), 1);
    }
    Ok(())
}

#[test]
fn the_content_type_is_id_data() -> TestResult {
    assert_eq!(single_value(&plain()?, CONTENT_TYPE)?, oid_der(ID_DATA)?);
    Ok(())
}

#[test]
fn the_message_digest_is_the_digest_given() -> TestResult {
    let digest = DigestAlgorithm::Sha256.digest(b"content")?;
    let mut expected = vec![0x04, 32];
    expected.extend_from_slice(&digest);
    assert_eq!(single_value(&plain()?, MESSAGE_DIGEST)?, expected);
    Ok(())
}

#[test]
fn the_signing_time_is_a_utc_time_until_2049() -> TestResult {
    assert_eq!(
        single_value(&plain()?, SIGNING_TIME)?,
        [&[0x17, 13][..], b"261223102030Z"].concat()
    );
    Ok(())
}

fn signing_time_at(seconds: u64) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let signer = certificate("signer-p256")?;
    let attributes = SignedAttributes::build(
        &[0; 32],
        DigestAlgorithm::Sha256,
        Some(UnixTime::from_seconds(seconds)?),
        &signer,
        CertificateReference::new(DigestAlgorithm::Sha256),
        &OptionalAttributes::new(),
    )?;
    single_value(&attributes, SIGNING_TIME)
}

#[test]
fn the_signing_time_follows_rfc_5652_section_11_3() -> TestResult {
    // 1970-01-01T00:00:00Z, midnight written as 000000.
    assert_eq!(
        signing_time_at(0)?,
        [&[0x17, 13][..], b"700101000000Z"].concat()
    );
    // 2049-12-31T23:59:59Z, the last UTCTime.
    assert_eq!(
        signing_time_at(2_524_607_999)?,
        [&[0x17, 13][..], b"491231235959Z"].concat()
    );
    // 2050-01-01T00:00:00Z, the first GeneralizedTime.
    assert_eq!(
        signing_time_at(2_524_608_000)?,
        [&[0x18, 15][..], b"20500101000000Z"].concat()
    );
    // 2024-02-29T12:00:00Z, a leap day.
    assert_eq!(
        signing_time_at(1_709_208_000)?,
        [&[0x17, 13][..], b"240229120000Z"].concat()
    );
    // 9999-12-31T23:59:59Z, the last time.
    assert_eq!(
        signing_time_at(UnixTime::MAX_SECONDS)?,
        [&[0x18, 15][..], b"99991231235959Z"].concat()
    );
    Ok(())
}

/// The components of the one `ESSCertIDv2` of the attribute, as values.
fn ess_cert_id(attributes: &SignedAttributes) -> Result<Vec<Any>, Box<dyn std::error::Error>> {
    let value = single_value(attributes, SIGNING_CERTIFICATE_V2)?;
    // SigningCertificateV2 ::= SEQUENCE { certs SEQUENCE OF ESSCertIDv2,
    // policies ... OPTIONAL }; policies shall not be used (ETSI EN 319
    // 122-1 V1.3.1, clause 5.2.2.3).
    let outer = Vec::<Any>::from_der(&value)?;
    assert_eq!(outer.len(), 1, "policies must be absent");
    let certs = Vec::<Any>::from_der(&outer[0].to_der()?)?;
    assert_eq!(certs.len(), 1, "one certificate only");
    Ok(Vec::<Any>::from_der(&certs[0].to_der()?)?)
}

#[test]
fn the_signing_certificate_is_referred_to_by_its_sha_256_digest() -> TestResult {
    let signer = certificate("signer-p256")?;
    let fields = ess_cert_id(&plain()?)?;
    // hashAlgorithm is SHA-256, its DEFAULT, so it is left out, and
    // issuerSerial is not asked for.
    assert_eq!(fields.len(), 1);
    assert_eq!(fields[0].tag(), Tag::OctetString);
    assert_eq!(
        fields[0].value(),
        DigestAlgorithm::Sha256.digest(signer.as_der())?.as_slice()
    );
    Ok(())
}

#[test]
fn another_digest_algorithm_is_written_out() -> TestResult {
    let signer = certificate("signer-p256")?;
    for digest in [
        DigestAlgorithm::Sha384,
        DigestAlgorithm::Sha512,
        DigestAlgorithm::Sha3_256,
        DigestAlgorithm::Sha3_384,
        DigestAlgorithm::Sha3_512,
    ] {
        let attributes = build(
            CertificateReference::new(digest),
            &OptionalAttributes::new(),
        )?;
        let fields = ess_cert_id(&attributes)?;
        assert_eq!(fields.len(), 2);
        assert_eq!(fields[0].to_der()?, digest.to_der()?);
        assert_eq!(
            fields[1].value(),
            digest.digest(signer.as_der())?.as_slice()
        );
    }
    Ok(())
}

#[test]
fn issuer_serial_is_never_written() -> TestResult {
    // ETSI EN 319 122-1 V1.3.1, clause 6.3, requirement g); RFC 5035,
    // section 3, lets it be omitted when the SignerInfo carries
    // issuerAndSerialNumber, as every SignerInfo of sigillum does.
    for digest in [DigestAlgorithm::Sha256, DigestAlgorithm::Sha512] {
        let attributes = build(CertificateReference::new(digest), &everything()?)?;
        let fields = ess_cert_id(&attributes)?;
        // hashAlgorithm, when it is not the DEFAULT, then certHash, and
        // nothing after it.
        let expected = usize::from(digest != DigestAlgorithm::Sha256) + 1;
        assert_eq!(fields.len(), expected);
        assert_eq!(fields.last().map(Tagged::tag), Some(Tag::OctetString));
    }
    Ok(())
}

/// The signed attributes of `plain`, with the signing time `signing_time`.
fn with_time(
    signing_time: Option<UnixTime>,
) -> Result<SignedAttributes, Box<dyn std::error::Error>> {
    let signer = certificate("signer-p256")?;
    Ok(SignedAttributes::build(
        &DigestAlgorithm::Sha256.digest(b"content")?,
        DigestAlgorithm::Sha256,
        signing_time,
        &signer,
        CertificateReference::new(DigestAlgorithm::Sha256),
        &OptionalAttributes::new(),
    )?)
}

#[test]
fn the_signing_time_is_written_only_when_given() -> TestResult {
    // ETSI EN 319 142-1 V1.2.1, clause 6.3, Table 1: no signing-time
    // attribute in the CMS signature of PAdES.
    let without = with_time(None)?;
    assert_eq!(
        types(&without),
        sorted_types(&[CONTENT_TYPE, MESSAGE_DIGEST, SIGNING_CERTIFICATE_V2])?
    );
    let decoded = SignedAttributes::from_der(without.as_der(), &Limits::default())?;
    assert_eq!(decoded.attributes(), without.attributes());
    // ETSI EN 319 122-1 V1.3.1, clause 6.3, Table 1: present in CAdES.
    let with = with_time(Some(UnixTime::from_seconds(SIGNING_SECONDS)?))?;
    assert_eq!(
        types(&with),
        sorted_types(&[
            CONTENT_TYPE,
            MESSAGE_DIGEST,
            SIGNING_TIME,
            SIGNING_CERTIFICATE_V2
        ])?
    );
    // The other attributes are the same bytes.
    let others = |attributes: &SignedAttributes| -> Vec<_> {
        attributes
            .attributes()
            .iter()
            .filter(|a| oid(SIGNING_TIME).ok().as_ref() != Some(a.attribute_type()))
            .cloned()
            .collect()
    };
    assert_eq!(others(&with), others(&without));
    Ok(())
}

#[test]
fn a_message_digest_of_the_wrong_length_is_invalid_input() -> TestResult {
    let signer = certificate("signer-p256")?;
    for len in [0, 31, 33, 48] {
        let result = SignedAttributes::build(
            &vec![0; len],
            DigestAlgorithm::Sha256,
            Some(UnixTime::from_seconds(SIGNING_SECONDS)?),
            &signer,
            CertificateReference::new(DigestAlgorithm::Sha256),
            &OptionalAttributes::new(),
        );
        assert_eq!(
            result.map(|_| ()).map_err(|e| e.kind()),
            Err(ErrorKind::InvalidInput)
        );
    }
    Ok(())
}

#[test]
fn sha_1_is_not_supported_for_either_digest() -> TestResult {
    let signer = certificate("signer-p256")?;
    let time = Some(UnixTime::from_seconds(SIGNING_SECONDS)?);
    let message = SignedAttributes::build(
        &[0; 20],
        DigestAlgorithm::Sha1,
        time,
        &signer,
        CertificateReference::new(DigestAlgorithm::Sha256),
        &OptionalAttributes::new(),
    );
    assert_eq!(
        message.map(|_| ()).map_err(|e| e.kind()),
        Err(ErrorKind::NotSupported)
    );
    let reference = SignedAttributes::build(
        &[0; 32],
        DigestAlgorithm::Sha256,
        time,
        &signer,
        CertificateReference::new(DigestAlgorithm::Sha1),
        &OptionalAttributes::new(),
    );
    assert_eq!(
        reference.map(|_| ()).map_err(|e| e.kind()),
        Err(ErrorKind::NotSupported)
    );
    Ok(())
}

// Criterion 2.

#[test]
fn the_bytes_signed_are_a_der_set_that_encodes_again_to_the_same_bytes() -> TestResult {
    let attributes = build(
        CertificateReference::new(DigestAlgorithm::Sha384),
        &everything()?,
    )?;
    let der = attributes.as_der();
    // RFC 5652, section 5.4: the EXPLICIT SET OF tag, not [0].
    assert_eq!(der[0], 0x31);
    let set = SetOfVec::<Attribute>::from_der(der)?;
    assert_eq!(set.to_der()?, der);
    // The components in ascending order of their encodings (ITU-T X.690
    // (02/2021), clause 11.6).
    let encodings: Vec<Vec<u8>> = set.iter().map(Encode::to_der).collect::<Result<_, _>>()?;
    assert!(encodings.windows(2).all(|w| w[0] <= w[1]));
    Ok(())
}

#[test]
fn the_decoder_gives_back_the_attributes_and_the_bytes() -> TestResult {
    let attributes = build(
        CertificateReference::new(DigestAlgorithm::Sha256),
        &everything()?,
    )?;
    let decoded = SignedAttributes::from_der(attributes.as_der(), &Limits::default())?;
    assert_eq!(decoded.as_der(), attributes.as_der());
    assert_eq!(decoded.attributes(), attributes.attributes());
    let by_x509 = decoded_types(&attributes)?;
    let in_order: Vec<ObjectIdentifier> = attributes
        .attributes()
        .iter()
        .map(|a| a.attribute_type().clone())
        .collect();
    assert_eq!(by_x509, in_order);
    Ok(())
}

fn decoded_types(
    attributes: &SignedAttributes,
) -> Result<Vec<ObjectIdentifier>, Box<dyn std::error::Error>> {
    decoded(attributes)?
        .iter()
        .map(|a| Ok(ObjectIdentifier::from_contents(a.oid.as_bytes())?))
        .collect()
}

fn refusal(der: &[u8]) -> Option<ErrorKind> {
    SignedAttributes::from_der(der, &Limits::default())
        .err()
        .map(|e| e.kind())
}

/// The attributes message-digest, with an empty OCTET STRING, and
/// content-type, with `id-data`, written by hand, in the order of DER:
/// the encoding of the first is shorter, `30 0F` against `30 18`.
fn hand_written() -> Result<(Vec<u8>, Vec<u8>), Box<dyn std::error::Error>> {
    let message_digest = attribute(&oid_der(MESSAGE_DIGEST)?, &[vec![0x04, 0x00]])?;
    let content_type = attribute(&oid_der(CONTENT_TYPE)?, &[oid_der(ID_DATA)?])?;
    assert!(message_digest < content_type);
    Ok((message_digest, content_type))
}

fn header(tag: u8, len: usize) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    if len < 0x80 {
        return Ok(vec![tag, u8::try_from(len)?]);
    }
    let octets: Vec<u8> = u32::try_from(len)?
        .to_be_bytes()
        .into_iter()
        .skip_while(|&octet| octet == 0)
        .collect();
    Ok([vec![tag, 0x80 | u8::try_from(octets.len())?], octets].concat())
}

fn wrap(tag: u8, contents: &[u8]) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    Ok([header(tag, contents.len())?, contents.to_vec()].concat())
}

fn attribute(oid: &[u8], values: &[Vec<u8>]) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let set = wrap(0x31, &values.concat())?;
    wrap(0x30, &[oid.to_vec(), set].concat())
}

#[test]
fn the_decoder_accepts_a_sorted_set_written_by_hand() -> TestResult {
    let (first, second) = hand_written()?;
    let der = wrap(0x31, &[first, second].concat())?;
    let decoded = SignedAttributes::from_der(&der, &Limits::default())?;
    assert_eq!(decoded.as_der(), der.as_slice());
    assert_eq!(decoded.attributes().len(), 2);
    assert_eq!(
        decoded.attributes()[1].attribute_type(),
        &oid(CONTENT_TYPE)?
    );
    assert_eq!(decoded.attributes()[1].values(), &[oid_der(ID_DATA)?]);
    Ok(())
}

#[test]
fn the_decoder_refuses_what_is_not_der() -> TestResult {
    let (first, second) = hand_written()?;
    // Out of order.
    let unsorted = wrap(0x31, &[second.clone(), first.clone()].concat())?;
    assert_eq!(refusal(&unsorted), Some(ErrorKind::Malformed));
    // The IMPLICIT [0] of SignerInfo instead of the SET tag.
    let implicit = wrap(0xA0, &[first.clone(), second.clone()].concat())?;
    assert_eq!(refusal(&implicit), Some(ErrorKind::Malformed));
    // A length in the long form where the short one suffices.
    let contents = [first.clone(), second.clone()].concat();
    let long = [vec![0x31, 0x81, u8::try_from(contents.len())?], contents].concat();
    assert_eq!(refusal(&long), Some(ErrorKind::Malformed));
    // Trailing octets.
    let mut trailing = wrap(0x31, &[first.clone(), second.clone()].concat())?;
    trailing.push(0);
    assert_eq!(refusal(&trailing), Some(ErrorKind::Malformed));
    // The indefinite form.
    let indefinite = [vec![0x31, 0x80], first.clone(), second.clone(), vec![0, 0]].concat();
    assert_eq!(refusal(&indefinite), Some(ErrorKind::Malformed));
    // An empty set: SignedAttributes ::= SET SIZE (1..MAX) OF Attribute.
    assert_eq!(refusal(&[0x31, 0x00]), Some(ErrorKind::Malformed));
    // An attribute without values: attrValues SET OF AttributeValue is
    // SIZE (1..MAX) in RFC 5652, section 5.3.
    let empty_values = wrap(0x31, &attribute(&oid_der(CONTENT_TYPE)?, &[])?)?;
    assert_eq!(refusal(&empty_values), Some(ErrorKind::Malformed));
    // Values of one attribute out of order.
    let values = attribute(
        &oid_der(CONTENT_TYPE)?,
        &[oid_der(SIGNING_TIME)?, oid_der(ID_DATA)?],
    )?;
    assert_eq!(refusal(&wrap(0x31, &values)?), Some(ErrorKind::Malformed));
    // Not a set at all, and nothing.
    assert_eq!(refusal(&[0x04, 0x00]), Some(ErrorKind::Malformed));
    assert_eq!(refusal(&[]), Some(ErrorKind::Malformed));
    Ok(())
}

#[test]
fn the_decoder_refuses_an_object_identifier_it_does_not_support() -> TestResult {
    // An arc of 2^32 (ADR-0024, rule 4).
    let large = vec![0x06, 0x06, 0x2A, 0x90, 0x80, 0x80, 0x80, 0x00];
    let der = wrap(0x31, &attribute(&large, &[vec![0x05, 0x00]])?)?;
    assert_eq!(refusal(&der), Some(ErrorKind::NotSupported));
    Ok(())
}

#[test]
fn the_decoder_honours_the_limits() -> TestResult {
    let attributes = plain()?;
    let small = Limits::default().with_input_size(sigillum_pki::InputKind::Document, 16)?;
    assert_eq!(
        SignedAttributes::from_der(attributes.as_der(), &small)
            .err()
            .map(|e| e.kind()),
        Some(ErrorKind::LimitExceeded)
    );
    let shallow = Limits::default().with_depth(sigillum_pki::EncodingKind::Der, 2)?;
    assert_eq!(
        SignedAttributes::from_der(attributes.as_der(), &shallow)
            .err()
            .map(|e| e.kind()),
        Some(ErrorKind::LimitExceeded)
    );
    Ok(())
}

// Criterion 3.

fn everything() -> Result<OptionalAttributes, Box<dyn std::error::Error>> {
    Ok(OptionalAttributes::new()
        .with_commitment_type(oid(PROOF_OF_ORIGIN)?)
        .with_content_hints(ContentHints::new(oid(ID_DATA)?).with_description("application/pdf"))
        .with_signer_location(
            SignerLocation::new()
                .with_country("IT")
                .with_locality("Roma")
                .with_postal_address(["Via del Corso 1", "00186 Roma"]),
        ))
}

#[test]
fn no_optional_attribute_is_written_unless_asked_for() -> TestResult {
    let attributes = plain()?;
    for text in [COMMITMENT_TYPE, CONTENT_HINTS, SIGNER_LOCATION] {
        assert!(!types(&attributes).contains(&oid(text)?));
    }
    Ok(())
}

#[test]
fn each_optional_attribute_is_written_alone_when_asked_for() -> TestResult {
    let reference = CertificateReference::new(DigestAlgorithm::Sha256);
    let cases = [
        (
            OptionalAttributes::new().with_commitment_type(oid(PROOF_OF_ORIGIN)?),
            COMMITMENT_TYPE,
        ),
        (
            OptionalAttributes::new().with_content_hints(ContentHints::new(oid(ID_DATA)?)),
            CONTENT_HINTS,
        ),
        (
            OptionalAttributes::new()
                .with_signer_location(SignerLocation::new().with_country("IT")),
            SIGNER_LOCATION,
        ),
    ];
    for (optional, text) in cases {
        let attributes = build(reference, &optional)?;
        assert_eq!(
            types(&attributes),
            sorted_types(&[
                CONTENT_TYPE,
                MESSAGE_DIGEST,
                SIGNING_TIME,
                SIGNING_CERTIFICATE_V2,
                text
            ])?
        );
    }
    Ok(())
}

#[test]
fn the_commitment_type_is_a_commitment_type_indication_without_qualifiers() -> TestResult {
    let attributes = build(
        CertificateReference::new(DigestAlgorithm::Sha256),
        &OptionalAttributes::new().with_commitment_type(oid(PROOF_OF_ORIGIN)?),
    )?;
    assert_eq!(
        single_value(&attributes, COMMITMENT_TYPE)?,
        wrap(0x30, &oid_der(PROOF_OF_ORIGIN)?)?
    );
    Ok(())
}

#[test]
fn content_hints_hold_the_description_before_the_content_type() -> TestResult {
    let with = build(
        CertificateReference::new(DigestAlgorithm::Sha256),
        &OptionalAttributes::new()
            .with_content_hints(ContentHints::new(oid(ID_DATA)?).with_description("text/plain")),
    )?;
    assert_eq!(
        single_value(&with, CONTENT_HINTS)?,
        wrap(
            0x30,
            &[wrap(0x0C, b"text/plain")?, oid_der(ID_DATA)?].concat()
        )?
    );
    let without = build(
        CertificateReference::new(DigestAlgorithm::Sha256),
        &OptionalAttributes::new().with_content_hints(ContentHints::new(oid(ID_DATA)?)),
    )?;
    assert_eq!(
        single_value(&without, CONTENT_HINTS)?,
        wrap(0x30, &oid_der(ID_DATA)?)?
    );
    Ok(())
}

#[test]
fn the_signer_location_holds_the_fields_given_with_explicit_tags() -> TestResult {
    let attributes = build(
        CertificateReference::new(DigestAlgorithm::Sha256),
        &everything()?,
    )?;
    let expected = wrap(
        0x30,
        &[
            wrap(0xA0, &wrap(0x0C, b"IT")?)?,
            wrap(0xA1, &wrap(0x0C, b"Roma")?)?,
            wrap(
                0xA2,
                &wrap(
                    0x30,
                    &[wrap(0x0C, b"Via del Corso 1")?, wrap(0x0C, b"00186 Roma")?].concat(),
                )?,
            )?,
        ]
        .concat(),
    )?;
    assert_eq!(single_value(&attributes, SIGNER_LOCATION)?, expected);
    let locality_only = build(
        CertificateReference::new(DigestAlgorithm::Sha256),
        &OptionalAttributes::new()
            .with_signer_location(SignerLocation::new().with_locality("Roma")),
    )?;
    assert_eq!(
        single_value(&locality_only, SIGNER_LOCATION)?,
        wrap(0x30, &wrap(0xA1, &wrap(0x0C, b"Roma")?)?)?
    );
    Ok(())
}

fn refused(optional: OptionalAttributes) -> Result<Option<ErrorKind>, Box<dyn std::error::Error>> {
    Ok(build(
        CertificateReference::new(DigestAlgorithm::Sha256),
        &optional,
    )
    .err()
    .and_then(|e| e.downcast_ref::<sigillum_pki::Error>().map(|e| e.kind())))
}

#[test]
fn optional_attributes_outside_their_syntax_are_invalid_input() -> TestResult {
    let invalid = Some(ErrorKind::InvalidInput);
    // At least one field of SignerLocation shall be present.
    assert_eq!(
        refused(OptionalAttributes::new().with_signer_location(SignerLocation::new()))?,
        invalid
    );
    // PostalAddress ::= SEQUENCE SIZE(1..6) OF DirectoryString.
    let seven = ["1", "2", "3", "4", "5", "6", "7"];
    assert_eq!(
        refused(
            OptionalAttributes::new()
                .with_signer_location(SignerLocation::new().with_postal_address(seven))
        )?,
        invalid
    );
    let six = ["1", "2", "3", "4", "5", "6"];
    assert_eq!(
        refused(
            OptionalAttributes::new()
                .with_signer_location(SignerLocation::new().with_postal_address(six))
        )?,
        None
    );
    // DirectoryString is SIZE (1..MAX).
    for location in [
        SignerLocation::new().with_country(""),
        SignerLocation::new().with_locality(""),
        SignerLocation::new().with_postal_address(["a", ""]),
    ] {
        assert_eq!(
            refused(OptionalAttributes::new().with_signer_location(location))?,
            invalid
        );
    }
    // contentDescription UTF8String (SIZE (1..MAX)) (RFC 2634, section 2.9).
    assert_eq!(
        refused(
            OptionalAttributes::new()
                .with_content_hints(ContentHints::new(oid(ID_DATA)?).with_description(""))
        )?,
        invalid
    );
    Ok(())
}

// Criterion 5.

#[test]
fn a_content_time_stamp_is_not_supported() -> TestResult {
    assert_eq!(
        refused(OptionalAttributes::new().with_content_time_stamp())?,
        Some(ErrorKind::NotSupported)
    );
    assert_eq!(
        refused(everything()?.with_content_time_stamp())?,
        Some(ErrorKind::NotSupported)
    );
    Ok(())
}

// Re-encoding over generated inputs.

/// Characters of one, two and three octets in UTF-8.
const CHARACTERS: &[char] = &['a', 'Z', '0', ' ', '-', 'à', 'é', 'ü', '€', '中'];

fn text() -> impl Strategy<Value = String> {
    proptest::collection::vec(proptest::sample::select(CHARACTERS), 1..40)
        .prop_map(|characters| characters.into_iter().collect())
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    #[test]
    fn generated_attributes_encode_again_to_the_same_bytes(
        seconds in 0..=UnixTime::MAX_SECONDS,
        digest in prop::sample::select(vec![
            DigestAlgorithm::Sha256, DigestAlgorithm::Sha384, DigestAlgorithm::Sha512,
            DigestAlgorithm::Sha3_256, DigestAlgorithm::Sha3_384, DigestAlgorithm::Sha3_512,
        ]),
        with_signing_time in any::<bool>(),
        country in proptest::option::of(text()),
        locality in proptest::option::of(text()),
        lines in proptest::collection::vec(text(), 0..=6),
        description in proptest::option::of(text()),
        commitment in any::<bool>(),
        content in proptest::collection::vec(any::<u8>(), 0..64),
    ) {
        let check = || -> TestResult {
            let signer = certificate("signer-p384")?;
            let reference = CertificateReference::new(digest);
            let mut optional = OptionalAttributes::new();
            if commitment {
                optional = optional.with_commitment_type(oid(PROOF_OF_ORIGIN)?);
            }
            if let Some(description) = description.clone() {
                optional = optional.with_content_hints(
                    ContentHints::new(oid(ID_DATA)?).with_description(description),
                );
            }
            let mut location = SignerLocation::new();
            if !lines.is_empty() {
                location = location.with_postal_address(lines.clone());
            }
            if let Some(country) = country.clone() {
                location = location.with_country(country);
            }
            if let Some(locality) = locality.clone() {
                location = location.with_locality(locality);
            }
            let any_field = country.is_some() || locality.is_some() || !lines.is_empty();
            if any_field {
                optional = optional.with_signer_location(location);
            }
            let attributes = SignedAttributes::build(
                &digest.digest(&content)?,
                digest,
                with_signing_time.then(|| UnixTime::from_seconds(seconds)).transpose()?,
                &signer,
                reference,
                &optional,
            )?;
            let set = SetOfVec::<Attribute>::from_der(attributes.as_der())?;
            assert_eq!(set.to_der()?, attributes.as_der());
            let decoded = SignedAttributes::from_der(attributes.as_der(), &Limits::default())?;
            assert_eq!(decoded.as_der(), attributes.as_der());
            assert_eq!(decoded.attributes(), attributes.attributes());
            Ok(())
        };
        prop_assert!(check().is_ok(), "{:?}", check().err().map(|e| e.to_string()));
    }
}

// The seeds of the fuzz target.

#[test]
fn the_fuzz_seeds_decode_as_their_readme_describes() -> TestResult {
    let seeds =
        std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fuzz/seeds/signed_attributes");
    let read = |name: &str| std::fs::read(seeds.join(name));
    let every = SignedAttributes::from_der(&read("every-attribute.der")?, &Limits::default())?;
    assert_eq!(every.attributes().len(), 7);
    let (first, second) = hand_written()?;
    assert_eq!(
        read("two-attributes.der")?,
        wrap(0x31, &[first, second].concat())?
    );
    assert!(SignedAttributes::from_der(&read("two-attributes.der")?, &Limits::default()).is_ok());
    for name in ["unsorted.der", "implicit-tag.der", "empty-values.der"] {
        assert_eq!(refusal(&read(name)?), Some(ErrorKind::Malformed), "{name}");
    }
    // The signed attributes of an earlier build, with issuerSerial.
    assert_eq!(
        refusal(&read("issuer-serial.der")?),
        Some(ErrorKind::NotSupported)
    );
    for name in [
        "generalized-time.der",
        "sha384-reference.der",
        "sha256-null.der",
        "signer-location-printable.der",
    ] {
        assert_eq!(refusal(&read(name)?), None, "{name}");
    }
    for name in [
        "signer-location-bmp.der",
        "policies.der",
        "commitment-qualifiers.der",
    ] {
        assert_eq!(
            refusal(&read(name)?),
            Some(ErrorKind::NotSupported),
            "{name}"
        );
    }
    // The signing time of 2051 is a GeneralizedTime.
    let late = SignedAttributes::from_der(&read("generalized-time.der")?, &Limits::default())?;
    let signing_time = oid(SIGNING_TIME)?;
    assert!(
        late.attributes().iter().any(|a| {
            a.attribute_type() == &signing_time && a.values()[0].first() == Some(&0x18)
        })
    );
    Ok(())
}

// The values that the decoder reads, each to its structure.

const SHA_256: &str = "2.16.840.1.101.3.4.2.1";

/// A set holding one attribute of type `text` with `values`, and the
/// content-type and message-digest attributes that RFC 5652, section 5.3,
/// requires, unless `text` is one of them.
fn set_with(text: &str, values: &[Vec<u8>]) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let mut attributes = vec![attribute(&oid_der(text)?, values)?];
    if text != CONTENT_TYPE {
        attributes.push(attribute(&oid_der(CONTENT_TYPE)?, &[oid_der(ID_DATA)?])?);
    }
    if text != MESSAGE_DIGEST {
        attributes.push(attribute(&oid_der(MESSAGE_DIGEST)?, &[vec![0x04, 0x00]])?);
    }
    attributes.sort();
    wrap(0x31, &attributes.concat())
}

fn value_refusal(
    text: &str,
    value: &[u8],
) -> Result<Option<ErrorKind>, Box<dyn std::error::Error>> {
    Ok(refusal(&set_with(text, &[value.to_vec()])?))
}

fn malformed_values(text: &str, values: &[&[u8]]) -> TestResult {
    for value in values {
        assert_eq!(
            value_refusal(text, value)?,
            Some(ErrorKind::Malformed),
            "{text}: {value:02X?}"
        );
    }
    Ok(())
}

fn accepted_values(text: &str, values: &[&[u8]]) -> TestResult {
    for value in values {
        assert_eq!(value_refusal(text, value)?, None, "{text}: {value:02X?}");
    }
    Ok(())
}

#[test]
fn a_content_type_value_must_be_a_der_object_identifier() -> TestResult {
    malformed_values(
        CONTENT_TYPE,
        &[
            // Not an OBJECT IDENTIFIER: a SEQUENCE.
            &[0x30, 0x04, 0x02, 0x81, 0x01, 0x05],
            // Not an OBJECT IDENTIFIER: a BOOLEAN.
            &[0x01, 0x01, 0x01],
            // Not an OBJECT IDENTIFIER: an INTEGER.
            &[0x02, 0x02, 0x00, 0x05],
            // Not an OBJECT IDENTIFIER: a UTCTime.
            &[0x17, 0x01, 0x41],
            // An object identifier with a leading 0x80 octet.
            &[0x06, 0x03, 0x2A, 0x80, 0x01],
            // An empty object identifier.
            &[0x06, 0x00],
        ],
    )?;
    accepted_values(CONTENT_TYPE, &[&oid_der(ID_DATA)?])
}

#[test]
fn a_message_digest_value_must_be_an_octet_string() -> TestResult {
    malformed_values(
        MESSAGE_DIGEST,
        &[
            &[0x05, 0x00],
            // A constructed OCTET STRING, which DER forbids.
            &[0x24, 0x02, 0x04, 0x00],
            &[0x02, 0x01, 0x05],
        ],
    )?;
    accepted_values(MESSAGE_DIGEST, &[&[0x04, 0x00], &[0x04, 0x02, 0xAB, 0xCD]])
}

#[test]
fn a_signing_time_follows_rfc_5652_section_11_3() -> TestResult {
    let utc = |text: &[u8]| [&[0x17, u8::try_from(text.len()).unwrap_or(0)][..], text].concat();
    let generalized =
        |text: &[u8]| [&[0x18, u8::try_from(text.len()).unwrap_or(0)][..], text].concat();
    malformed_values(
        SIGNING_TIME,
        &[
            &[0x17, 0x01, 0x41],
            &utc(b"2612231020Z"),
            &utc(b"261223102030"),
            &utc(b"261223102030+0100"),
            &utc(b"261323102030Z"),
            &utc(b"260230102030Z"),
            &utc(b"261223242030Z"),
            &utc(b"261223106030Z"),
            &utc(b"261223102060Z"),
            &utc(b"26122310203aZ"),
            // Day 00 and month 00.
            &utc(b"261200102030Z"),
            &utc(b"260023102030Z"),
            &generalized(b"20501200102030Z"),
            &generalized(b"20500023102030Z"),
            // A date from 1950 to 2049 as a GeneralizedTime.
            &generalized(b"20261223102030Z"),
            // The last second that must be a UTCTime (RFC 5652,
            // section 11.3).
            &generalized(b"20491231235959Z"),
            &generalized(b"19500101000000Z"),
            // Fractions of a second.
            &generalized(b"20501223102030.5Z"),
            &generalized(b"2050122310203Z"),
            &oid_der(ID_DATA)?,
        ],
    )?;
    accepted_values(
        SIGNING_TIME,
        &[
            &utc(b"261223102030Z"),
            &utc(b"500101000000Z"),
            &utc(b"491231235959Z"),
            &utc(b"240229000000Z"),
            &generalized(b"20500101000000Z"),
            &generalized(b"99991231235959Z"),
            &generalized(b"21000228000000Z"),
        ],
    )?;
    malformed_values(SIGNING_TIME, &[&generalized(b"21000229000000Z")])
}

fn ess(fields: &[Vec<u8>]) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let id = wrap(0x30, &fields.concat())?;
    wrap(0x30, &wrap(0x30, &id)?)
}

#[test]
fn a_signing_certificate_v2_value_is_read_to_its_structure() -> TestResult {
    let hash = wrap(0x04, &[0x11; 32])?;
    let sha256 = wrap(0x30, &oid_der(SHA_256)?)?;
    let sha384 = DigestAlgorithm::Sha384.to_der()?;
    let signer = certificate("signer-p256")?;
    let issuer_serial = wrap(
        0x30,
        &[
            wrap(0x30, &wrap(0xA4, signer.issuer().as_der())?)?,
            wrap(0x02, signer.serial_number())?,
        ]
        .concat(),
    )?;
    accepted_values(
        SIGNING_CERTIFICATE_V2,
        &[
            &ess(std::slice::from_ref(&hash))?,
            &ess(&[sha384.clone(), wrap(0x04, &[0x11; 48])?])?,
        ],
    )?;
    // issuerSerial is not written, and not read (ETSI EN 319 122-1 V1.3.1,
    // clause 6.3, requirement g).
    assert_eq!(
        value_refusal(
            SIGNING_CERTIFICATE_V2,
            &ess(&[hash.clone(), issuer_serial])?
        )?,
        Some(ErrorKind::NotSupported)
    );
    let bad_serial = wrap(
        0x30,
        &[
            wrap(0x30, &wrap(0xA4, signer.issuer().as_der())?)?,
            vec![0x02, 0x02, 0x00, 0x05],
        ]
        .concat(),
    )?;
    malformed_values(
        SIGNING_CERTIFICATE_V2,
        &[
            // SHA-256 written out, although it is the DEFAULT (ITU-T X.690
            // (02/2021), clause 11.5).
            &ess(&[sha256, hash.clone()])?,
            // No certificate.
            &wrap(0x30, &wrap(0x30, &[])?)?,
            // No certHash.
            &ess(&[])?,
            &ess(&[hash.clone(), bad_serial])?,
            &ess(&[hash.clone(), hash.clone()])?,
            &[0x30, 0x00],
        ],
    )?;
    // The policies field shall not be used (ETSI EN 319 122-1 V1.3.1,
    // clause 5.2.2.3).
    let with_policies = wrap(
        0x30,
        &[
            wrap(0x30, &wrap(0x30, &hash)?)?,
            wrap(0x30, &wrap(0x30, &oid_der("2.5.29.32.0")?)?)?,
        ]
        .concat(),
    )?;
    assert_eq!(
        value_refusal(SIGNING_CERTIFICATE_V2, &with_policies)?,
        Some(ErrorKind::NotSupported)
    );
    Ok(())
}

#[test]
fn the_optional_attributes_are_read_to_their_structure() -> TestResult {
    let utf8 = |text: &[u8]| wrap(0x0C, text);
    accepted_values(COMMITMENT_TYPE, &[&wrap(0x30, &oid_der(PROOF_OF_ORIGIN)?)?])?;
    malformed_values(
        COMMITMENT_TYPE,
        &[&[0x30, 0x00], &oid_der(PROOF_OF_ORIGIN)?],
    )?;
    let qualified = wrap(
        0x30,
        &[
            oid_der(PROOF_OF_ORIGIN)?,
            wrap(0x30, &wrap(0x30, &oid_der(ID_DATA)?)?)?,
        ]
        .concat(),
    )?;
    assert_eq!(
        value_refusal(COMMITMENT_TYPE, &qualified)?,
        Some(ErrorKind::NotSupported)
    );

    accepted_values(
        CONTENT_HINTS,
        &[
            &wrap(0x30, &oid_der(ID_DATA)?)?,
            &wrap(0x30, &[utf8(b"text/plain")?, oid_der(ID_DATA)?].concat())?,
        ],
    )?;
    malformed_values(
        CONTENT_HINTS,
        &[
            &wrap(0x30, &[utf8(b"")?, oid_der(ID_DATA)?].concat())?,
            &wrap(0x30, &[utf8(&[0xFF])?, oid_der(ID_DATA)?].concat())?,
            &wrap(0x30, &utf8(b"text/plain")?)?,
            &[0x30, 0x00],
        ],
    )?;

    let printable = |text: &[u8]| wrap(0x13, text);
    accepted_values(
        SIGNER_LOCATION,
        &[
            &wrap(0x30, &wrap(0xA0, &utf8(b"IT")?)?)?,
            &wrap(0x30, &wrap(0xA0, &printable(b"IT")?)?)?,
            &wrap(0x30, &wrap(0xA2, &wrap(0x30, &utf8(b"Via")?)?)?)?,
        ],
    )?;
    let seven = utf8(b"1")?.repeat(7);
    malformed_values(
        SIGNER_LOCATION,
        &[
            // At least one field shall be present.
            &[0x30, 0x00],
            &wrap(0x30, &wrap(0xA0, &utf8(b"")?)?)?,
            &wrap(0x30, &wrap(0xA0, &printable(b"I*")?)?)?,
            &wrap(0x30, &wrap(0xA2, &wrap(0x30, &[])?)?)?,
            &wrap(0x30, &wrap(0xA2, &wrap(0x30, &seven)?)?)?,
            // Fields out of order.
            &wrap(
                0x30,
                &[wrap(0xA1, &utf8(b"Roma")?)?, wrap(0xA0, &utf8(b"IT")?)?].concat(),
            )?,
            // An IMPLICIT tag instead of the EXPLICIT one of annex D.
            &wrap(0x30, &[0x80, 0x02, b'I', b'T'])?,
        ],
    )?;
    // A DirectoryString as a BMPString is not supported.
    assert_eq!(
        value_refusal(
            SIGNER_LOCATION,
            &wrap(0x30, &wrap(0xA0, &wrap(0x1E, &[0, b'I', 0, b'T'])?)?)?
        )?,
        Some(ErrorKind::NotSupported)
    );
    Ok(())
}

#[test]
fn an_attribute_type_that_is_not_read_is_not_supported() -> TestResult {
    // mime-type (ETSI EN 319 122-1 V1.3.1, clause 5.2.4.2), not written by
    // sigillum.
    assert_eq!(
        value_refusal("0.4.0.1733.2.1", &utf8_value(b"text/plain")?)?,
        Some(ErrorKind::NotSupported)
    );
    Ok(())
}

fn utf8_value(text: &[u8]) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    wrap(0x0C, text)
}

#[test]
fn single_valued_attributes_with_several_values_are_malformed() -> TestResult {
    // RFC 5652, sections 11.1, 11.2 and 11.3; RFC 5035, section 3; ETSI EN
    // 319 122-1 V1.3.1, clauses 5.2.3 and 5.2.5; RFC 2634, section 1.3.4.
    let hash = wrap(0x04, &[0x11; 32])?;
    let cases: Vec<(&str, Vec<u8>, Vec<u8>)> = vec![
        (CONTENT_TYPE, oid_der(ID_DATA)?, oid_der(PROOF_OF_ORIGIN)?),
        (MESSAGE_DIGEST, vec![0x04, 0x00], vec![0x04, 0x01, 0x00]),
        (
            SIGNING_TIME,
            wrap(0x17, b"261223102030Z")?,
            wrap(0x17, b"261223102031Z")?,
        ),
        (
            SIGNING_CERTIFICATE_V2,
            ess(std::slice::from_ref(&hash))?,
            ess(&[wrap(0x04, &[0x22; 32])?])?,
        ),
        (
            COMMITMENT_TYPE,
            wrap(0x30, &oid_der(PROOF_OF_ORIGIN)?)?,
            wrap(0x30, &oid_der(ID_DATA)?)?,
        ),
        (
            CONTENT_HINTS,
            wrap(0x30, &oid_der(ID_DATA)?)?,
            wrap(0x30, &oid_der(PROOF_OF_ORIGIN)?)?,
        ),
        (
            SIGNER_LOCATION,
            wrap(0x30, &wrap(0xA0, &utf8_value(b"IT")?)?)?,
            wrap(0x30, &wrap(0xA0, &utf8_value(b"FR")?)?)?,
        ),
    ];
    for (text, a, b) in cases {
        let mut values = [a, b];
        values.sort();
        assert_eq!(
            refusal(&set_with(text, &values)?),
            Some(ErrorKind::Malformed),
            "{text}"
        );
    }
    Ok(())
}

#[test]
fn an_attribute_type_given_twice_is_malformed() -> TestResult {
    let first = attribute(&oid_der(MESSAGE_DIGEST)?, &[vec![0x04, 0x00]])?;
    let second = attribute(&oid_der(MESSAGE_DIGEST)?, &[vec![0x04, 0x01, 0x00]])?;
    let mut both = [first, second];
    both.sort();
    assert_eq!(
        refusal(&wrap(0x31, &both.concat())?),
        Some(ErrorKind::Malformed)
    );
    Ok(())
}

#[test]
fn a_malformed_value_is_found_after_one_that_is_not_supported() -> TestResult {
    // The refusal as not supported waits until every value has been read.
    let unsupported = attribute(&oid_der("0.4.0.1733.2.1")?, &[utf8_value(b"x")?])?;
    let bad = attribute(&oid_der(CONTENT_TYPE)?, &[vec![0x01, 0x01, 0x01]])?;
    let mut both = [unsupported, bad];
    both.sort();
    assert_eq!(
        refusal(&wrap(0x31, &both.concat())?),
        Some(ErrorKind::Malformed)
    );
    Ok(())
}

const SHA_384: &str = "2.16.840.1.101.3.4.2.2";
const SHA_512: &str = "2.16.840.1.101.3.4.2.3";
const COMMON_NAME: &str = "2.5.4.3";

#[test]
fn an_ess_cert_id_v2_accepts_sha_2_with_absent_or_null_parameters() -> TestResult {
    // RFC 5754, section 2: implementations accept SHA-2 algorithm
    // identifiers with absent and with NULL parameters. Only `{id-sha256}`
    // with absent parameters is the DEFAULT of RFC 5035, section 4.
    let hash = wrap(0x04, &[0x11; 32])?;
    let absent =
        |text: &str| -> Result<Vec<u8>, Box<dyn std::error::Error>> { wrap(0x30, &oid_der(text)?) };
    let null = |text: &str| -> Result<Vec<u8>, Box<dyn std::error::Error>> {
        wrap(0x30, &[oid_der(text)?, vec![0x05, 0x00]].concat())
    };
    let hash_384 = wrap(0x04, &[0x11; 48])?;
    let hash_512 = wrap(0x04, &[0x11; 64])?;
    accepted_values(
        SIGNING_CERTIFICATE_V2,
        &[
            &ess(&[null(SHA_256)?, hash.clone()])?,
            &ess(&[null(SHA_384)?, hash_384.clone()])?,
            &ess(&[null(SHA_512)?, hash_512.clone()])?,
            &ess(&[absent(SHA_384)?, hash_384])?,
            &ess(&[absent(SHA_512)?, hash_512])?,
        ],
    )?;
    malformed_values(SIGNING_CERTIFICATE_V2, &[&ess(&[absent(SHA_256)?, hash])?])
}

/// A signing-certificate-v2 value with one `ESSCertIDv2` whose
/// `issuerSerial` holds `names` as its GeneralNames contents and `serial`
/// after them.
fn ess_with_issuer_serial(
    names: &[u8],
    serial: &[u8],
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let issuer_serial = wrap(0x30, &[wrap(0x30, names)?, serial.to_vec()].concat())?;
    ess(&[wrap(0x04, &[0x11; 32])?, issuer_serial])
}

/// A Name of one RDN with one common name whose value is `value`.
fn name_with(value: &[u8]) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let pair = wrap(0x30, &[oid_der(COMMON_NAME)?, value.to_vec()].concat())?;
    wrap(0x30, &wrap(0x31, &pair)?)
}

#[test]
fn an_ess_cert_id_v2_with_issuer_serial_is_not_supported() -> TestResult {
    // ETSI EN 319 122-1 V1.3.1, clause 6.3, requirement g): the
    // issuerSerial field should not be included. The issuer name is not
    // read, so a name in any form, of a certificate or not, is refused as
    // not supported once the structure around it has been read.
    let signer = certificate("signer-p256")?;
    let serial = wrap(0x02, signer.serial_number())?;
    let directory_name = |name: &[u8]| wrap(0xA4, name);
    for value in [
        ess_with_issuer_serial(&directory_name(signer.issuer().as_der())?, &serial)?,
        ess(&[
            DigestAlgorithm::Sha384.to_der()?,
            wrap(0x04, &[0x11; 48])?,
            wrap(
                0x30,
                &[
                    wrap(0x30, &directory_name(signer.issuer().as_der())?)?,
                    serial.clone(),
                ]
                .concat(),
            )?,
        ])?,
        // A PrintableString with a character outside its set.
        ess_with_issuer_serial(
            &directory_name(&name_with(&[0x13, 0x02, b'A', b'*'])?)?,
            &serial,
        )?,
        // A BMPString of an odd number of octets, and a UniversalString.
        ess_with_issuer_serial(&directory_name(&name_with(&[0x1E, 0x01, 0x41])?)?, &serial)?,
        ess_with_issuer_serial(
            &directory_name(&name_with(&[0x1C, 0x04, 0x00, 0x00, 0x00, 0x41])?)?,
            &serial,
        )?,
        // An empty RelativeDistinguishedName.
        ess_with_issuer_serial(&directory_name(&[0x30, 0x02, 0x31, 0x00])?, &serial)?,
        // A primitive [4], and another choice of GeneralName.
        ess_with_issuer_serial(&[0x84, 0x00], &serial)?,
        ess_with_issuer_serial(&wrap(0x86, b"https://example.test")?, &serial)?,
        // Two names.
        ess_with_issuer_serial(
            &[
                directory_name(signer.issuer().as_der())?,
                directory_name(signer.issuer().as_der())?,
            ]
            .concat(),
            &serial,
        )?,
    ] {
        assert_eq!(
            value_refusal(SIGNING_CERTIFICATE_V2, &value)?,
            Some(ErrorKind::NotSupported),
            "{value:02X?}"
        );
    }
    let name = directory_name(signer.issuer().as_der())?;
    malformed_values(
        SIGNING_CERTIFICATE_V2,
        &[
            // A serial number with a leading zero octet, or empty.
            &ess_with_issuer_serial(&name, &[0x02, 0x02, 0x00, 0x05])?,
            &ess_with_issuer_serial(&name, &[0x02, 0x00])?,
            // No serial number.
            &ess_with_issuer_serial(&name, &[])?,
            // A serial number that is not an INTEGER.
            &ess_with_issuer_serial(&name, &[0x04, 0x01, 0x05])?,
            // A field after the serial number.
            &ess_with_issuer_serial(&name, &[0x02, 0x01, 0x05, 0x05, 0x00])?,
            // GeneralNames ::= SEQUENCE SIZE (1..MAX) OF GeneralName.
            &ess_with_issuer_serial(&[], &[0x02, 0x01, 0x05])?,
            // A length in the long form inside the issuer name, and a tag
            // number below 31 in the high tag number form.
            &ess_with_issuer_serial(
                &directory_name(&name_with(&[0x30, 0x04, 0x04, 0x81, 0x01, 0x41])?)?,
                &serial,
            )?,
            &ess_with_issuer_serial(
                &directory_name(&name_with(&[0x1F, 0x1E, 0x01, 0x41])?)?,
                &serial,
            )?,
            // A field after issuerSerial.
            &ess(&[
                wrap(0x04, &[0x11; 32])?,
                wrap(0x30, &[wrap(0x30, &name)?, serial.clone()].concat())?,
                vec![0x05, 0x00],
            ])?,
        ],
    )?;
    // The refusal as not supported waits until the whole set has been
    // read, so a malformed value after it is refused as malformed.
    let with_serial = attribute(
        &oid_der(SIGNING_CERTIFICATE_V2)?,
        &[ess_with_issuer_serial(&name, &serial)?],
    )?;
    let bad = attribute(&oid_der(CONTENT_TYPE)?, &[vec![0x01, 0x01, 0x01]])?;
    let mut both = [with_serial, bad];
    both.sort();
    assert_eq!(
        refusal(&wrap(0x31, &both.concat())?),
        Some(ErrorKind::Malformed)
    );
    Ok(())
}

#[test]
fn the_lengths_of_nested_fields_are_checked() -> TestResult {
    let ess_hash = |hash: &[u8]| ess(&[hash.to_vec()]);
    let issuer_serial_field = |serial: &[u8]| -> Result<Vec<u8>, Box<dyn std::error::Error>> {
        let signer = certificate("signer-p256")?;
        let issuer_serial = wrap(
            0x30,
            &[
                wrap(0x30, &wrap(0xA4, signer.issuer().as_der())?)?,
                serial.to_vec(),
            ]
            .concat(),
        )?;
        ess(&[wrap(0x04, &[0x11; 32])?, issuer_serial])
    };
    malformed_values(
        SIGNING_CERTIFICATE_V2,
        &[
            // certHash with a long form length below 0x80.
            &ess_hash(&[0x04, 0x81, 0x01, 0x00])?,
            // certHash with a leading zero octet of length.
            &ess_hash(&[&[0x04, 0x82, 0x00, 0x81][..], &[0; 0x81][..]].concat())?,
            // certHash with the indefinite form, refused by the length
            // walk before the value is read.
            &ess_hash(&[0x04, 0x80, 0x00, 0x00])?,
            // certHash with more than four octets of length, refused by
            // the length walk before the value is read.
            &ess_hash(&[0x04, 0x85, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00])?,
            // certHash under a tag in the high tag number form.
            &ess_hash(&[0x1F, 0x24, 0x01, 0x00])?,
            // An IssuerSerial serial number with a long form length.
            &issuer_serial_field(&[0x02, 0x81, 0x01, 0x05])?,
        ],
    )?;
    let utf8 = |text: &[u8]| wrap(0x0C, text);
    malformed_values(
        SIGNER_LOCATION,
        &[
            // A line of the postal address with a long form length.
            &wrap(0x30, &wrap(0xA2, &wrap(0x30, &[0x0C, 0x81, 0x01, b'V'])?)?)?,
            &wrap(0x30, &wrap(0xA0, &[0x0C, 0x82, 0x00, 0x02, b'I', b'T'])?)?,
        ],
    )?;
    malformed_values(
        CONTENT_HINTS,
        &[
            // A description with a long form length.
            &wrap(
                0x30,
                &[vec![0x0C, 0x81, 0x01, b't'], oid_der(ID_DATA)?].concat(),
            )?,
            &wrap(
                0x30,
                &[vec![0x1F, 0x0C, 0x01, b't'], oid_der(ID_DATA)?].concat(),
            )?,
        ],
    )?;
    accepted_values(
        CONTENT_HINTS,
        &[&wrap(0x30, &[utf8(b"t")?, oid_der(ID_DATA)?].concat())?],
    )
}

#[test]
fn signing_times_at_the_edges_of_the_calendar() -> TestResult {
    let utc = |text: &[u8]| wrap(0x17, text);
    accepted_values(SIGNING_TIME, &[&utc(b"000229120000Z")?])?;
    malformed_values(
        SIGNING_TIME,
        &[
            &utc(b"260431120000Z")?,
            &utc(b"260631120000Z")?,
            &utc(b"260931120000Z")?,
            &utc(b"261131120000Z")?,
            // A constructed UTCTime, which DER forbids.
            &wrap(0x37, &utc(b"261223102030Z")?)?,
        ],
    )
}

const MD5: &str = "1.2.840.113549.2.5";
const SHA_1: &str = "1.3.14.3.2.26";

#[test]
fn an_ess_cert_id_v2_refuses_the_digest_algorithms_that_build_refuses() -> TestResult {
    // A certHash of the length of SHA-1, 20 octets; MD5 is excluded, so the
    // length of its certHash is not checked.
    let hash = wrap(0x04, &[0x11; 20])?;
    let with = |text: &str, parameters: &[u8]| -> Result<Vec<u8>, Box<dyn std::error::Error>> {
        ess(&[
            wrap(0x30, &[oid_der(text)?, parameters.to_vec()].concat())?,
            hash.clone(),
        ])
    };
    // A certHash of another length than that of SHA-1 is malformed.
    let long = ess(&[
        wrap(0x30, &[oid_der(SHA_1)?, vec![0x05, 0x00]].concat())?,
        wrap(0x04, &[0x11; 32])?,
    ])?;
    assert_eq!(
        value_refusal(SIGNING_CERTIFICATE_V2, &long)?,
        Some(ErrorKind::Malformed)
    );
    for (value, expected) in [
        (with(MD5, &[])?, ErrorKind::NotSupported),
        (with(MD5, &[0x05, 0x00])?, ErrorKind::NotSupported),
        (with(MD5, &[0x01, 0x01, 0x01])?, ErrorKind::NotSupported),
        (with(SHA_1, &[0x05, 0x00])?, ErrorKind::NotSupported),
        (with(SHA_1, &[])?, ErrorKind::NotSupported),
    ] {
        assert_eq!(
            value_refusal(SIGNING_CERTIFICATE_V2, &value)?,
            Some(expected),
            "{value:02X?}"
        );
    }
    Ok(())
}

#[test]
fn a_tag_number_whose_first_subsequent_octet_is_0x80_is_malformed() -> TestResult {
    // ITU-T X.690 (02/2021), clause 8.1.2.4.2 c).
    malformed_values(
        CONTENT_HINTS,
        &[&wrap(
            0x30,
            &[vec![0x1F, 0x80, 0x3F, 0x00], oid_der(ID_DATA)?].concat(),
        )?],
    )
}

#[test]
fn a_generalized_time_before_1950_is_not_supported() -> TestResult {
    // RFC 5652, section 11.3, writes such times as a GeneralizedTime, but
    // sigillum writes no time before 1970.
    let generalized = |text: &[u8]| wrap(0x18, text);
    for text in [
        &b"00000101000000Z"[..],
        b"19491231235959Z",
        b"18000101000000Z",
    ] {
        assert_eq!(
            value_refusal(SIGNING_TIME, &generalized(text)?)?,
            Some(ErrorKind::NotSupported),
            "{text:?}"
        );
    }
    // A date that does not exist is still malformed.
    assert_eq!(
        value_refusal(SIGNING_TIME, &generalized(b"19000229000000Z")?)?,
        Some(ErrorKind::Malformed)
    );
    Ok(())
}

#[test]
fn many_values_of_a_single_valued_attribute_are_malformed() -> TestResult {
    // A second value is refused as soon as it is read, before the others
    // are decoded or kept. The element count limit is raised to its
    // maximum, so that it is not met first.
    let wide = Limits::default().with_collection_elements(Limits::MAXIMUM_COLLECTION_ELEMENTS)?;
    let refusal = |der: &[u8]| {
        SignedAttributes::from_der(der, &wide)
            .err()
            .map(|e| e.kind())
    };
    let count = 50_000;
    let values = [0x04, 0x00].repeat(count);
    let set = wrap(
        0x31,
        &wrap(
            0x30,
            &[oid_der(CONTENT_TYPE)?, wrap(0x31, &values)?].concat(),
        )?,
    )?;
    assert_eq!(refusal(&set), Some(ErrorKind::Malformed));
    // Many values of a type that is not read are not supported.
    let set = set_with("0.4.0.1733.2.1", &vec![vec![0x04, 0x00]; count])?;
    assert_eq!(refusal(&set), Some(ErrorKind::NotSupported));
    // Many attributes of a type that is not read, then a malformed value.
    let unread = attribute(&oid_der("0.4.0.1733.2.1")?, &[vec![0x04, 0x00]])?;
    let bad = attribute(&oid_der("0.4.0.1733.2.2")?, &[vec![0x04, 0x81, 0x01, 0x00]])?;
    let set = wrap(0x31, &[unread.repeat(count), bad].concat())?;
    assert_eq!(refusal(&set), Some(ErrorKind::Malformed));
    // Under the default limit, the count is met first.
    assert_eq!(
        SignedAttributes::from_der(&set, &Limits::default())
            .err()
            .map(|e| e.kind()),
        Some(ErrorKind::LimitExceeded)
    );
    Ok(())
}

#[test]
fn the_limits_of_the_caller_bound_an_ess_cert_id_v2() -> TestResult {
    let value = ess(&[DigestAlgorithm::Sha384.to_der()?, wrap(0x04, &[0x11; 48])?])?;
    let set = set_with(SIGNING_CERTIFICATE_V2, &[value])?;
    assert!(SignedAttributes::from_der(&set, &Limits::default()).is_ok());
    let limits = Limits::default().with_input_size(InputKind::AlgorithmIdentifier, 8)?;
    assert_eq!(
        SignedAttributes::from_der(&set, &limits)
            .err()
            .map(|e| e.kind()),
        Some(ErrorKind::LimitExceeded)
    );
    Ok(())
}

#[test]
fn an_ess_cert_id_v2_without_cert_hash_is_malformed_whatever_its_algorithm() -> TestResult {
    let sha_1 = wrap(0x30, &[oid_der(SHA_1)?, vec![0x05, 0x00]].concat())?;
    malformed_values(
        SIGNING_CERTIFICATE_V2,
        &[&ess(std::slice::from_ref(&sha_1))?],
    )?;
    // The structure is read before the algorithm is refused, whatever the
    // field that breaks it.
    let signer = certificate("signer-p256")?;
    let bad_serial = wrap(
        0x30,
        &[
            wrap(0x30, &wrap(0xA4, signer.issuer().as_der())?)?,
            vec![0x02, 0x02, 0x00, 0x05],
        ]
        .concat(),
    )?;
    malformed_values(
        SIGNING_CERTIFICATE_V2,
        &[&ess(&[sha_1, wrap(0x04, &[0x11; 20])?, bad_serial])?],
    )
}

#[test]
fn many_ess_cert_ids_are_read_one_at_a_time() -> TestResult {
    // As many minimal ESSCertIDv2 as the largest element count limit
    // admits, each with a certHash of SHA-256, the DEFAULT.
    let maximum = Limits::MAXIMUM_COLLECTION_ELEMENTS;
    let id = wrap(0x30, &wrap(0x04, &[0x11; 32])?)?;
    let ids = id.repeat(usize::try_from(maximum)?);
    let value = wrap(0x30, &wrap(0x30, &ids)?)?;
    let set = set_with(SIGNING_CERTIFICATE_V2, std::slice::from_ref(&value))?;
    let wide = Limits::default().with_collection_elements(maximum)?;
    let decoded = SignedAttributes::from_der(&set, &wide)?;
    let signing_certificate = oid(SIGNING_CERTIFICATE_V2)?;
    let kept: Vec<_> = decoded
        .attributes()
        .iter()
        .filter(|a| a.attribute_type() == &signing_certificate)
        .collect();
    assert_eq!(kept.len(), 1);
    assert_eq!(kept[0].values(), [value]);
    assert_eq!(refusal(&set), Some(ErrorKind::LimitExceeded));
    Ok(())
}

#[test]
fn a_postal_address_of_many_lines_is_malformed() -> TestResult {
    let lines = [0x0C, 0x01, b'x'].repeat(100_000);
    let value = wrap(0x30, &wrap(0xA2, &wrap(0x30, &lines)?)?)?;
    malformed_values(SIGNER_LOCATION, &[&value])
}

#[test]
fn a_signer_location_is_read_to_its_end_before_a_string_is_not_supported() -> TestResult {
    let bmp = wrap(0xA0, &[0x1E, 0x04, 0x00, b'I', 0x00, b'T'])?;
    let utf8 = |text: &[u8]| wrap(0x0C, text);
    // A supported BMPString alone is not supported.
    assert_eq!(
        value_refusal(SIGNER_LOCATION, &wrap(0x30, &bmp)?)?,
        Some(ErrorKind::NotSupported)
    );
    malformed_values(
        SIGNER_LOCATION,
        &[
            // The same field twice after a BMPString.
            &wrap(0x30, &[bmp.clone(), bmp.clone()].concat())?,
            // A field out of order after a BMPString.
            &wrap(
                0x30,
                &[
                    wrap(0xA1, &utf8(b"Roma")?)?,
                    wrap(0xA0, &[0x1E, 0x02, 0x00, b'I'])?,
                ]
                .concat(),
            )?,
            &wrap(
                0x30,
                &[
                    bmp.clone(),
                    wrap(0xA2, &wrap(0x30, &utf8(b"1")?.repeat(7))?)?,
                ]
                .concat(),
            )?,
            // A BMPString of an odd number of octets.
            &wrap(0x30, &wrap(0xA0, &[0x1E, 0x03, 0x00, b'I', 0x00])?)?,
            // A BMPString with a surrogate code unit.
            &wrap(0x30, &wrap(0xA0, &[0x1E, 0x02, 0xD8, 0x00])?)?,
            // An empty BMPString.
            &wrap(0x30, &wrap(0xA0, &[0x1E, 0x00])?)?,
        ],
    )
}

// The element count limit of `Limits` (ADR-0024; threat P2): each SET OF
// and SEQUENCE OF read from the input is counted on its own.

fn counted(der: &[u8], elements: u32) -> Result<Option<ErrorKind>, Box<dyn std::error::Error>> {
    let limits = Limits::default().with_collection_elements(elements)?;
    Ok(SignedAttributes::from_der(der, &limits)
        .err()
        .map(|e| e.kind()))
}

fn sorted_set(mut attributes: Vec<Vec<u8>>) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    attributes.sort();
    wrap(0x31, &attributes.concat())
}

#[test]
fn the_attributes_of_the_set_are_counted() -> TestResult {
    let (message_digest, content_type) = hand_written()?;
    let signing_time = attribute(&oid_der(SIGNING_TIME)?, &[wrap(0x17, b"261223102030Z")?])?;
    let hints = attribute(&oid_der(CONTENT_HINTS)?, &[wrap(0x30, &oid_der(ID_DATA)?)?])?;
    let three = sorted_set(vec![
        message_digest.clone(),
        content_type.clone(),
        signing_time.clone(),
    ])?;
    let four = sorted_set(vec![message_digest, content_type, signing_time, hints])?;
    assert_eq!(counted(&three, 3)?, None);
    assert_eq!(counted(&four, 3)?, Some(ErrorKind::LimitExceeded));
    assert_eq!(counted(&four, 4)?, None);
    // Attributes of types that are not read count too, and the limit is
    // met before the refusal as not supported.
    let mime = |text: &[u8]| -> Result<Vec<u8>, Box<dyn std::error::Error>> {
        attribute(&oid_der("0.4.0.1733.2.1")?, &[utf8_value(text)?])
    };
    let (message_digest, content_type) = hand_written()?;
    let required = vec![message_digest, content_type];
    let one = sorted_set([required.clone(), vec![mime(b"a")?]].concat())?;
    let two = sorted_set([required, vec![mime(b"a")?, mime(b"b")?]].concat())?;
    assert_eq!(counted(&one, 3)?, Some(ErrorKind::NotSupported));
    assert_eq!(counted(&two, 3)?, Some(ErrorKind::LimitExceeded));
    // No attribute at all with a limit of zero.
    assert_eq!(counted(&three, 0)?, Some(ErrorKind::LimitExceeded));
    Ok(())
}

#[test]
fn the_values_of_an_attribute_are_counted() -> TestResult {
    // A type that is read has one value, and a second is malformed, unless
    // the limit is met first. The message-digest attribute, with two values,
    // comes first in the set, before content-type.
    let one = set_with(MESSAGE_DIGEST, &[vec![0x04, 0x00]])?;
    let two = set_with(MESSAGE_DIGEST, &[vec![0x04, 0x00], vec![0x04, 0x01, 0x00]])?;
    assert_eq!(counted(&one, 2)?, None);
    assert_eq!(counted(&two, 1)?, Some(ErrorKind::LimitExceeded));
    assert_eq!(counted(&two, 2)?, Some(ErrorKind::Malformed));
    // The values of a type that is not read are walked and counted.
    let values = |count: usize| -> Result<Vec<u8>, Box<dyn std::error::Error>> {
        set_with("0.4.0.1733.2.1", &vec![utf8_value(b"x")?; count])
    };
    assert_eq!(counted(&values(3)?, 3)?, Some(ErrorKind::NotSupported));
    assert_eq!(counted(&values(4)?, 3)?, Some(ErrorKind::LimitExceeded));
    Ok(())
}

#[test]
fn the_default_limit_admits_256_components() -> TestResult {
    assert_eq!(Limits::default().collection_elements(), 256);
    let values = |count: usize| -> Result<Vec<u8>, Box<dyn std::error::Error>> {
        set_with("0.4.0.1733.2.1", &vec![utf8_value(b"x")?; count])
    };
    assert_eq!(refusal(&values(256)?), Some(ErrorKind::NotSupported));
    assert_eq!(refusal(&values(257)?), Some(ErrorKind::LimitExceeded));
    // What `build` writes, every optional attribute included, is read
    // under the default limit.
    let attributes = build(
        CertificateReference::new(DigestAlgorithm::Sha256),
        &everything()?,
    )?;
    assert!(SignedAttributes::from_der(attributes.as_der(), &Limits::default()).is_ok());
    Ok(())
}

#[test]
fn the_ess_cert_ids_of_signing_certificate_v2_are_counted() -> TestResult {
    let id = wrap(0x30, &wrap(0x04, &[0x11; 32])?)?;
    let certs = |count: usize| -> Result<Vec<u8>, Box<dyn std::error::Error>> {
        let value = wrap(0x30, &wrap(0x30, &id.repeat(count))?)?;
        set_with(SIGNING_CERTIFICATE_V2, &[value])
    };
    assert_eq!(counted(&certs(3)?, 3)?, None);
    assert_eq!(counted(&certs(4)?, 3)?, Some(ErrorKind::LimitExceeded));
    Ok(())
}

#[test]
fn the_policies_of_signing_certificate_v2_are_counted() -> TestResult {
    let certs = wrap(0x30, &wrap(0x30, &wrap(0x04, &[0x11; 32])?)?)?;
    let policy = wrap(0x30, &oid_der("2.5.29.32.0")?)?;
    let with = |count: usize| -> Result<Vec<u8>, Box<dyn std::error::Error>> {
        let policies = wrap(0x30, &policy.repeat(count))?;
        set_with(
            SIGNING_CERTIFICATE_V2,
            &[wrap(0x30, &[certs.clone(), policies].concat())?],
        )
    };
    assert_eq!(counted(&with(3)?, 3)?, Some(ErrorKind::NotSupported));
    assert_eq!(counted(&with(4)?, 3)?, Some(ErrorKind::LimitExceeded));
    Ok(())
}

#[test]
fn the_names_of_an_issuer_serial_are_counted() -> TestResult {
    let signer = certificate("signer-p256")?;
    let serial = wrap(0x02, signer.serial_number())?;
    let name = wrap(0xA4, signer.issuer().as_der())?;
    let with = |count: usize| -> Result<Vec<u8>, Box<dyn std::error::Error>> {
        set_with(
            SIGNING_CERTIFICATE_V2,
            &[ess_with_issuer_serial(&name.repeat(count), &serial)?],
        )
    };
    assert_eq!(counted(&with(3)?, 3)?, Some(ErrorKind::NotSupported));
    assert_eq!(counted(&with(4)?, 3)?, Some(ErrorKind::LimitExceeded));
    Ok(())
}

#[test]
fn the_commitment_type_qualifiers_are_counted() -> TestResult {
    let qualifier = wrap(0x30, &oid_der(ID_DATA)?)?;
    let with = |count: usize| -> Result<Vec<u8>, Box<dyn std::error::Error>> {
        let value = wrap(
            0x30,
            &[
                oid_der(PROOF_OF_ORIGIN)?,
                wrap(0x30, &qualifier.repeat(count))?,
            ]
            .concat(),
        )?;
        set_with(COMMITMENT_TYPE, &[value])
    };
    assert_eq!(counted(&with(3)?, 3)?, Some(ErrorKind::NotSupported));
    assert_eq!(counted(&with(4)?, 3)?, Some(ErrorKind::LimitExceeded));
    Ok(())
}

#[test]
fn the_lines_of_a_postal_address_are_counted() -> TestResult {
    let with = |count: usize| -> Result<Vec<u8>, Box<dyn std::error::Error>> {
        let lines = wrap(0x30, &utf8_value(b"1")?.repeat(count))?;
        set_with(SIGNER_LOCATION, &[wrap(0x30, &wrap(0xA2, &lines)?)?])
    };
    assert_eq!(counted(&with(3)?, 3)?, None);
    assert_eq!(counted(&with(4)?, 3)?, Some(ErrorKind::LimitExceeded));
    // Under the default limit, the bound of six lines of clause 5.2.5
    // applies.
    assert_eq!(refusal(&with(6)?), None);
    assert_eq!(refusal(&with(7)?), Some(ErrorKind::Malformed));
    Ok(())
}

// RFC 5652, section 5.3, and ETSI EN 319 122-1 V1.3.1, clause 6.3.

#[test]
fn an_attribute_type_that_is_not_read_may_have_no_values() -> TestResult {
    // RFC 5652, section 5.3, sets no size on attrValues; the rule of one
    // value belongs to each type that is read.
    assert_eq!(
        refusal(&set_with("1.2.3.4", &[])?),
        Some(ErrorKind::NotSupported)
    );
    // A type that is read, with no value, is still malformed.
    assert_eq!(
        refusal(&set_with(SIGNING_TIME, &[])?),
        Some(ErrorKind::Malformed)
    );
    Ok(())
}

#[test]
fn the_content_type_and_the_message_digest_are_required() -> TestResult {
    // signedAttrs "MUST contain, at a minimum" both (RFC 5652, section 5.3).
    let (message_digest, content_type) = hand_written()?;
    let signing_time = attribute(&oid_der(SIGNING_TIME)?, &[wrap(0x17, b"261223102030Z")?])?;
    let unread = attribute(&oid_der("1.2.3.4")?, &[vec![0x05, 0x00]])?;
    for attributes in [
        vec![message_digest.clone()],
        vec![content_type.clone()],
        vec![signing_time.clone()],
        vec![message_digest.clone(), signing_time.clone()],
        vec![content_type.clone(), signing_time],
        // Malformed before not supported.
        vec![unread.clone()],
        vec![content_type.clone(), unread],
    ] {
        assert_eq!(
            refusal(&sorted_set(attributes)?),
            Some(ErrorKind::Malformed)
        );
    }
    assert_eq!(
        refusal(&sorted_set(vec![message_digest, content_type])?),
        None
    );
    Ok(())
}

#[test]
fn a_content_type_other_than_id_data_is_not_supported() -> TestResult {
    // ETSI EN 319 122-1 V1.3.1, clause 6.3, requirement f): "The
    // content-type attribute shall have value id-data".
    assert_eq!(
        value_refusal(CONTENT_TYPE, &oid_der(PROOF_OF_ORIGIN)?)?,
        Some(ErrorKind::NotSupported)
    );
    assert_eq!(value_refusal(CONTENT_TYPE, &oid_der(ID_DATA)?)?, None);
    Ok(())
}

#[test]
fn the_cert_hash_has_the_length_of_its_algorithm() -> TestResult {
    let null = |text: &str| -> Result<Vec<u8>, Box<dyn std::error::Error>> {
        wrap(0x30, &[oid_der(text)?, vec![0x05, 0x00]].concat())
    };
    let hash = |len: usize| wrap(0x04, &vec![0x11; len]);
    accepted_values(
        SIGNING_CERTIFICATE_V2,
        &[
            &ess(&[hash(32)?])?,
            &ess(&[DigestAlgorithm::Sha384.to_der()?, hash(48)?])?,
            &ess(&[null(SHA_512)?, hash(64)?])?,
        ],
    )?;
    malformed_values(
        SIGNING_CERTIFICATE_V2,
        &[
            // SHA-256, the DEFAULT.
            &ess(&[hash(0)?])?,
            &ess(&[hash(31)?])?,
            &ess(&[hash(48)?])?,
            &ess(&[DigestAlgorithm::Sha384.to_der()?, hash(32)?])?,
            &ess(&[null(SHA_256)?, hash(33)?])?,
            &ess(&[null(SHA_512)?, hash(48)?])?,
        ],
    )
}

#[test]
fn signed_attributes_compare_by_their_bytes() -> TestResult {
    let built = plain()?;
    let decoded = SignedAttributes::from_der(built.as_der(), &Limits::default())?;
    assert_eq!(decoded, built);
    let (message_digest, content_type) = hand_written()?;
    let other = SignedAttributes::from_der(
        &sorted_set(vec![message_digest, content_type])?,
        &Limits::default(),
    )?;
    assert_ne!(other, built);
    Ok(())
}

#[test]
fn an_explicitly_empty_postal_address_is_invalid_input() -> TestResult {
    let location = SignerLocation::new()
        .with_country("IT")
        .with_postal_address(Vec::<String>::new());
    assert_eq!(
        refused(OptionalAttributes::new().with_signer_location(location))?,
        Some(ErrorKind::InvalidInput)
    );
    Ok(())
}
