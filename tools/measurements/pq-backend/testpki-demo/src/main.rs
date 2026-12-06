//! Builds, with the `der` 0.7 generation of `sigillum-testpki`:
//!
//! - an ML-DSA-87 root certificate;
//! - an ML-KEM-1024 certificate issued by it, with key identifiers and
//!   `keyEncipherment` as its only key usage (RFC 9935, section 5);
//! - a CMS `SignedData` with signed attributes and SHA-512, signed by the
//!   root, as a time-stamping authority signs a token.
//!
//! The signer is an adapter of the same shape as `CertSigner` in
//! `sigillum-testpki`: the builders see an algorithm identifier, an encoded
//! public key and signature octets, never the key type. Keys come from
//! fixed seeds, and the validity period is fixed. The files are written to the directory given as argument,
//! and `../run-testpki-demo.sh` verifies them with OpenSSL.

use std::{path::PathBuf, str::FromStr, time::Duration};

use der::{
    Decode, Encode,
    asn1::{BitString, ObjectIdentifier, UtcTime},
    referenced::OwnedToRef,
};
use spki::{
    AlgorithmIdentifierOwned, DynSignatureAlgorithmIdentifier, EncodePublicKey,
    SignatureBitStringEncoding, SubjectPublicKeyInfoOwned,
};
use x509_cert::{
    builder::{Builder, CertificateBuilder, Profile},
    ext::pkix::{AuthorityKeyIdentifier, KeyUsage, KeyUsages, SubjectKeyIdentifier},
    name::Name,
    serial_number::SerialNumber,
    time::{Time, Validity},
};

/// id-ml-dsa-87, RFC 9881, section 2.
const ID_ML_DSA_87: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.19");
/// id-alg-ml-kem-1024, RFC 9935, section 3.
const ID_ML_KEM_1024: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.4.3");

/// `SubjectPublicKeyInfo` with absent parameters (RFC 9881, section 4;
/// RFC 9935, section 4).
fn spki(oid: ObjectIdentifier, key: &[u8]) -> SubjectPublicKeyInfoOwned {
    SubjectPublicKeyInfoOwned {
        algorithm: AlgorithmIdentifierOwned {
            oid,
            parameters: None,
        },
        subject_public_key: BitString::from_bytes(key).expect("key fits a BIT STRING"),
    }
}

/// An encoded `SubjectPublicKeyInfo`, as the builders want it.
#[derive(Clone)]
struct PublicKey(SubjectPublicKeyInfoOwned);

impl EncodePublicKey for PublicKey {
    fn to_public_key_der(&self) -> spki::Result<der::Document> {
        Ok(der::Document::encode_msg(&self.0)?)
    }
}

/// Signature octets.
#[derive(Clone)]
struct Sig(Vec<u8>);

impl SignatureBitStringEncoding for Sig {
    fn to_bitstring(&self) -> der::Result<BitString> {
        BitString::from_bytes(&self.0)
    }
}

impl signature::SignatureEncoding for Sig {
    type Repr = Vec<u8>;
}

impl TryFrom<&[u8]> for Sig {
    type Error = signature::Error;

    fn try_from(bytes: &[u8]) -> Result<Self, Self::Error> {
        Ok(Sig(bytes.to_vec()))
    }
}

impl From<Sig> for Vec<u8> {
    fn from(sig: Sig) -> Vec<u8> {
        sig.0
    }
}

/// ML-DSA-87 signer: pure ML-DSA, empty context, deterministic variant.
struct MlDsa87Signer {
    key: ml_dsa::SigningKey<ml_dsa::MlDsa87>,
    public: PublicKey,
}

impl MlDsa87Signer {
    fn from_seed(seed: [u8; 32]) -> Self {
        let key = ml_dsa::SigningKey::<ml_dsa::MlDsa87>::from_seed(&seed.into());
        let encoded = key.expanded_key().verifying_key().encode();
        Self {
            key,
            public: PublicKey(spki(ID_ML_DSA_87, &encoded)),
        }
    }
}

impl signature::Keypair for MlDsa87Signer {
    type VerifyingKey = PublicKey;

    fn verifying_key(&self) -> PublicKey {
        self.public.clone()
    }
}

impl DynSignatureAlgorithmIdentifier for MlDsa87Signer {
    fn signature_algorithm_identifier(&self) -> spki::Result<AlgorithmIdentifierOwned> {
        Ok(AlgorithmIdentifierOwned {
            oid: ID_ML_DSA_87,
            parameters: None,
        })
    }
}

impl signature::Signer<Sig> for MlDsa87Signer {
    fn try_sign(&self, message: &[u8]) -> Result<Sig, signature::Error> {
        let sig = self
            .key
            .expanded_key()
            .sign_deterministic(message, &[])
            .map_err(|_| signature::Error::new())?;
        Ok(Sig(sig.encode().to_vec()))
    }
}

fn main() {
    let out = PathBuf::from(
        std::env::args()
            .nth(1)
            .expect("usage: testpki-demo <directory>"),
    );
    std::fs::create_dir_all(&out).expect("output directory");
    // A fixed validity, as the test PKI ties every time field to its
    // validation time: from 2026-01-01T00:00:00Z for ten years.
    let not_before = Duration::from_secs(1_767_225_600);
    let validity = Validity {
        not_before: Time::UtcTime(UtcTime::from_unix_duration(not_before).expect("time")),
        // UTCTime, as RFC 5280, section 4.1.2.5, requires before 2050.
        not_after: Time::UtcTime(
            UtcTime::from_unix_duration(not_before + Duration::from_secs(10 * 365 * 86_400))
                .expect("time"),
        ),
    };

    // Root certificate.
    let ca = MlDsa87Signer::from_seed([7; 32]);
    let ca_name = Name::from_str("CN=ML-DSA-87 test root").expect("name");
    let root = CertificateBuilder::new(
        Profile::Root,
        SerialNumber::from(1u32),
        validity.clone(),
        ca_name.clone(),
        ca.public.0.clone(),
        &ca,
    )
    .expect("root builder")
    .build::<Sig>()
    .expect("root certificate");
    std::fs::write(out.join("root.der"), root.to_der().expect("encode")).expect("write");

    // ML-KEM-1024 certificate, keyEncipherment only.
    let dk = ml_kem::DecapsulationKey1024::from_seed([9; 64].into());
    let ek = ml_kem::KeyExport::to_bytes(dk.encapsulation_key());
    let recipient_spki = spki(ID_ML_KEM_1024, &ek);
    let mut builder = CertificateBuilder::new(
        Profile::Manual {
            issuer: Some(ca_name),
        },
        SerialNumber::from(2u32),
        validity,
        Name::from_str("CN=ML-KEM-1024 test recipient").expect("name"),
        recipient_spki.clone(),
        &ca,
    )
    .expect("recipient builder");
    builder
        .add_extension(
            &AuthorityKeyIdentifier::try_from(ca.public.0.owned_to_ref()).expect("key identifier"),
        )
        .expect("authority key identifier");
    builder
        .add_extension(
            &SubjectKeyIdentifier::try_from(recipient_spki.owned_to_ref()).expect("key identifier"),
        )
        .expect("subject key identifier");
    builder
        .add_extension(&KeyUsage(KeyUsages::KeyEncipherment.into()))
        .expect("key usage");
    let recipient = builder.build::<Sig>().expect("recipient certificate");
    std::fs::write(
        out.join("recipient.der"),
        recipient.to_der().expect("encode"),
    )
    .expect("write");

    // SignedData with signed attributes and SHA-512.
    let content = cms::signed_data::EncapsulatedContentInfo {
        econtent_type: const_oid::db::rfc5911::ID_DATA,
        econtent: Some(
            der::Any::new(der::Tag::OctetString, b"test content".to_vec()).expect("content"),
        ),
    };
    let sid = cms::signed_data::SignerIdentifier::IssuerAndSerialNumber(
        cms::cert::IssuerAndSerialNumber {
            issuer: root.tbs_certificate.issuer.clone(),
            serial_number: root.tbs_certificate.serial_number.clone(),
        },
    );
    let sha512 = AlgorithmIdentifierOwned {
        oid: const_oid::db::rfc5912::ID_SHA_512,
        parameters: None,
    };
    let signer_info =
        cms::builder::SignerInfoBuilder::new(&ca, sid, sha512.clone(), &content, None)
            .expect("signer info builder");
    let signed = cms::builder::SignedDataBuilder::new(&content)
        .add_digest_algorithm(sha512)
        .expect("digest algorithm")
        .add_certificate(cms::cert::CertificateChoices::Certificate(root.clone()))
        .expect("certificate")
        .add_signer_info::<MlDsa87Signer, Sig>(signer_info)
        .expect("signer info")
        .build()
        .expect("signed data");
    std::fs::write(out.join("signed.der"), signed.to_der().expect("encode")).expect("write");

    // The decoded certificate must round-trip.
    let decoded =
        x509_cert::Certificate::from_der(&recipient.to_der().expect("encode")).expect("decode");
    assert_eq!(decoded, recipient);
}
