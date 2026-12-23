//! The certificates of the test PKI.
//!
//! One root CA issues one CA per signature family: RSA PKCS#1 v1.5,
//! RSASSA-PSS, ECDSA and Ed25519, and a second ECDSA CA with a P-521 key. Each family CA issues end-entity signing
//! certificates. The ECDSA CA also issues the timestamping authority, the
//! OCSP responder and the validity and misconfiguration cases. Every time
//! is an offset from the fixed validation time of the manifest.
//!
//! One end-entity certificate per family is revoked before the planned
//! signing time, and one ECDSA certificate after it. The CRLs of
//! [`super::crl`] record these revocations.
//!
//! A name-constrained CA, `ca-name-constraints`, issues two end entities:
//! one whose names are all within its name constraints and one whose
//! names all violate them (RFC 5280, section 4.2.1.10).

use time::{Duration, OffsetDateTime};
use x509_cert::ext::pkix::crl::CrlReason;

use super::PkiError;
use super::keys::{KeyType, SMALL_ORDER_ED25519, SignatureAlgorithm};
use crate::manifest::{Divergence, Indication, OpensslResult};
use KeyType::{Ed25519, P256, P384, P521, Rsa};
use SignatureAlgorithm as Sig;

/// What a certificate is for, which fixes its extensions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    /// The self-signed root CA.
    Root,
    /// A CA that issues end-entity certificates.
    IssuingCa,
    /// A CA certificate whose basic constraints do not assert cA.
    CaWithoutCaFlag,
    /// A CA certificate without the basic constraints extension.
    CaWithoutBasicConstraints,
    /// An end-entity signing certificate, with the `nonRepudiation` key usage.
    Signer,
    /// An end-entity signing certificate without the `nonRepudiation` key usage.
    SignerWithoutNonRepudiation,
    /// An end-entity signing certificate with a critical extension that no
    /// implementation knows, [`super::issue::UNKNOWN_CRITICAL_EXTENSION`].
    SignerWithUnknownCriticalExtension,
    /// An end-entity signing certificate with a policy identifier whose
    /// last arc is 2^28, [`super::issue::LARGE_ARC_POLICIES`], which
    /// sigillum supports since `const-oid` 0.10.3.
    SignerWithLargePolicyArc,
    /// An end-entity signing certificate with a key purpose whose last arc
    /// is 2^32 - 1, [`super::issue::LARGEST_ARC_PURPOSES`]: the boundary of
    /// DIV-2.
    SignerWithLargestPurposeArc,
    /// An end-entity signing certificate with a key purpose whose last arc
    /// is 2^32, [`super::issue::TOO_LARGE_ARC_PURPOSES`]: the DIV-2
    /// fixture.
    SignerWithTooLargePurposeArc,
    /// A timestamping authority.
    TimeStamping,
    /// A delegated OCSP responder.
    OcspSigning,
    /// A CA that issues end-entity certificates, with the critical name
    /// constraints of [`super::issue::name_constraints`] (RFC 5280,
    /// section 4.2.1.10).
    NameConstrainedCa,
    /// An end-entity signing certificate, with the `nonRepudiation` key
    /// usage, whose subject alternative names,
    /// [`super::issue::WITHIN_NAME_CONSTRAINTS`], and subject are within the
    /// name constraints of its issuer.
    SignerWithinNameConstraints,
    /// An end-entity signing certificate, with the `nonRepudiation` key
    /// usage, whose subject alternative names,
    /// [`super::issue::OUTSIDE_NAME_CONSTRAINTS`], and subject violate the
    /// name constraints of its issuer.
    SignerOutsideNameConstraints,
}

/// The string type of the common name in the subject of a certificate.
/// The organisation is always a UTF8String.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommonNameType {
    /// A UTF8String, as in every subject but one.
    Utf8String,
    /// A PrintableString, for the CA of DIV-20, [`STRING_TYPE_CA`].
    PrintableString,
}

/// An offset from the validation time, in calendar years and then days.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Offset {
    /// Calendar years.
    pub years: i32,
    /// Days added after the years.
    pub days: i64,
}

impl Offset {
    /// An offset of whole calendar years.
    pub const fn years(years: i32) -> Self {
        Self { years, days: 0 }
    }

    /// An offset of whole days.
    pub const fn days(days: i64) -> Self {
        Self { years: 0, days }
    }

    /// The time at this offset from `time`.
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::Time`] if the result does not exist or is out of range.
    pub fn from(self, time: OffsetDateTime) -> Result<OffsetDateTime, PkiError> {
        let year = time.year().checked_add(self.years).ok_or(PkiError::Time)?;
        // Duration::days panics when the seconds overflow, so the days are
        // converted with a checked multiplication.
        let seconds = self.days.checked_mul(86_400).ok_or(PkiError::Time)?;
        time.replace_year(year)
            .ok()
            .and_then(|t| t.checked_add(Duration::seconds(seconds)))
            .ok_or(PkiError::Time)
    }
}

/// The planned signing time of the signed corpus, 30 days before the
/// validation time. The revocations of the test PKI are placed before or
/// after it, for the B-T and B-LT cases of later stories.
pub const PLANNED_SIGNING_TIME: Offset = Offset::days(-30);

/// The revocation of a certificate, as the CRL of its issuer records it
/// (RFC 5280, section 5.1.2.6).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Revocation {
    /// The revocation date, from the validation time.
    pub date: Offset,
    /// The reason code (RFC 5280, section 5.3.1).
    pub reason: CrlReason,
}

/// A revocation 60 days before the validation time, and so before the
/// planned signing time, for key compromise.
const REVOKED_BEFORE_SIGNING: Revocation = Revocation {
    date: Offset::days(-60),
    reason: CrlReason::KeyCompromise,
};

/// A revocation 10 days before the validation time, after the planned
/// signing time, for key compromise.
const REVOKED_AFTER_SIGNING: Revocation = Revocation {
    date: Offset::days(-10),
    reason: CrlReason::KeyCompromise,
};

/// The result expected from DSS for a certificate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExpectedDss {
    /// The indication.
    pub indication: Indication,
    /// The sub-indication, if any.
    pub sub_indication: Option<&'static str>,
}

/// The specification of one certificate and its key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CertSpec {
    /// The name of the certificate and its key, used in paths, identifiers
    /// and URIs.
    pub name: &'static str,
    /// The common name of the subject.
    pub common_name: &'static str,
    /// The string type of the common name of the subject.
    pub common_name_type: CommonNameType,
    /// The type of the subject key.
    pub key: KeyType,
    /// The name of the issuer, or `None` for the self-signed root.
    pub issuer: Option<&'static str>,
    /// The algorithm the issuer signs with.
    pub algorithm: SignatureAlgorithm,
    /// The serial number, unique in the test PKI.
    pub serial: u16,
    /// What the certificate is for.
    pub role: Role,
    /// `notBefore`, from the validation time.
    pub not_before: Offset,
    /// `notAfter`, from the validation time.
    pub not_after: Offset,
    /// Why the certificate exists, for the manifest.
    pub purpose: &'static str,
    /// The result expected from OpenSSL.
    pub expected_openssl: OpensslResult,
    /// The result expected from DSS.
    pub expected_dss: ExpectedDss,
    /// Remarks for the manifest.
    pub notes: Option<&'static str>,
    /// The revocation of the certificate, or `None` if it is not revoked.
    pub revocation: Option<Revocation>,
    /// The result that DSS gives in place of `expected_dss`, recorded as a
    /// divergence, or `None` when DSS gives the expected result.
    pub dss_divergence: Option<DssDivergence>,
    /// The subject public key, given as its 32 octets in place of the key
    /// derived from the name, for an Ed25519 key that no private key
    /// matches: [`super::keys::SMALL_ORDER_ED25519`]. Such a certificate
    /// has no private-key file.
    pub fixed_public_key: Option<[u8; 32]>,
    /// Whether DSS rejects the certificate, being unable to load it, in
    /// place of `expected_dss`.
    pub dss_rejects: bool,
    /// The common name written in the issuer field, in place of the
    /// subject of the issuer's certificate, which is otherwise copied octet
    /// for octet: [`NON_ASCII_CASE_ISSUER`], for the case (a) of DIV-19,
    /// and [`STRING_TYPE_CA`], for DIV-20. It is written as a UTF8String.
    /// The certificate is still signed by its issuer.
    pub issuer_common_name: Option<&'static str>,
}

/// A result of DSS that differs from the expected one, with the entry of
/// `docs/design/divergences.md` that records it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DssDivergence {
    /// The identifier of the entry, such as `DIV-5`.
    pub entry: &'static str,
    /// The result that DSS gives.
    pub result: ExpectedDss,
}

impl DssDivergence {
    /// The divergence as the manifest records it.
    pub fn to_manifest(self) -> Divergence {
        Divergence {
            entry: self.entry.to_owned(),
            indication: self.result.indication,
            sub_indication: self.result.sub_indication.map(str::to_owned),
        }
    }
}

/// DIV-5 of `docs/design/divergences.md`: for an expired certificate whose
/// revocation data show no status after it expired, DSS 6.5.1 gives
/// OUT_OF_BOUNDS_NOT_REVOKED where OUT_OF_BOUNDS_NO_POE is predicted.
pub const DIV_5: DssDivergence = DssDivergence {
    entry: "DIV-5",
    result: ExpectedDss {
        indication: Indication::Indeterminate,
        sub_indication: Some("OUT_OF_BOUNDS_NOT_REVOKED"),
    },
};

/// The common name of `pki/ca-non-ascii-case`, a UTF8String that ends in
/// U+00C4 LATIN CAPITAL LETTER A WITH DIAERESIS.
pub const NON_ASCII_CASE_CA: &str = "sigillum test CA \u{c4}";

/// The common name in the issuer field of
/// `pki/signer-under-ca-non-ascii-case`: [`NON_ASCII_CASE_CA`] with
/// U+00E4 LATIN SMALL LETTER A WITH DIAERESIS in place of U+00C4, to which
/// table B.2 of RFC 3454 maps it (ADR-0032; DIV-19, case (a)).
pub const NON_ASCII_CASE_ISSUER: &str = "sigillum test CA \u{e4}";

/// The common name of `pki/ca-after-unicode-3-2`, a UTF8String that ends
/// in U+20B9 INDIAN RUPEE SIGN, assigned in Unicode 6.0 and so in table
/// A.1 of RFC 3454 (ADR-0032; DIV-19, case (b)).
pub const AFTER_UNICODE_3_2_CA: &str = "sigillum test CA \u{20b9}";

/// ETSI EN 319 102-1 V1.4.1, clause 5.2.6.4, step 2 a): no prospective
/// certificate chain can be built, so the X.509 validation returns
/// INDETERMINATE with NO_CERTIFICATE_CHAIN_FOUND. A prospective chain
/// satisfies conditions (a) to (c) of RFC 5280, section 6.1 (clause 3.1),
/// and condition (a) compares the issuer name of each certificate with
/// the subject of the one above it, as section 7.1 sets.
///
/// It is the prediction from the standard for
/// `pki/signer-under-ca-after-unicode-3-2`, whose names cannot be
/// prepared, and the result that DSS 6.5.1 gives for
/// `pki/signer-under-ca-non-ascii-case` in the `validate-certificate` mode
/// of `tools/dss-oracle`, where the CA is an adjunct certificate, as run
/// 48281573691 of the fixture verification with DSS showed. By the
/// sources of DSS 6.5.1, it looks up the issuer by the encoding of the
/// issuer name and finds none.
/// With the CA carried in a signed document, DSS would find it by its
/// signature and build the chain.
pub const NO_CHAIN: ExpectedDss = ExpectedDss {
    indication: Indication::Indeterminate,
    sub_indication: Some("NO_CERTIFICATE_CHAIN_FOUND"),
};

/// DIV-19 of `docs/design/divergences.md`, case (a): for
/// `pki/signer-under-ca-non-ascii-case`, whose names RFC 5280, section
/// 7.1, makes equal, DSS 6.5.1 gives [`NO_CHAIN`] where a valid path is
/// predicted, in the `validate-certificate` mode with the CA as an adjunct
/// certificate, as run 48281573691 of the fixture verification with DSS
/// showed.
pub const DIV_19_NON_ASCII_CASE: DssDivergence = DssDivergence {
    entry: "DIV-19",
    result: NO_CHAIN,
};

/// DIV-19 of `docs/design/divergences.md`, case (b): for
/// `pki/signer-under-ca-after-unicode-3-2`, whose names cannot be
/// prepared, DSS 6.5.1 gives PASSED where [`NO_CHAIN`] is predicted, as
/// run 48281573691 of the fixture verification with DSS showed. By its
/// sources, it compares the identical encodings.
pub const DIV_19_AFTER_UNICODE_3_2: DssDivergence = DssDivergence {
    entry: "DIV-19",
    result: PASSED,
};

/// The common name of `pki/ca-string-type`, written as a PrintableString
/// in its subject and as a UTF8String in the issuer name of
/// `pki/signer-under-ca-string-type` (DIV-20). Its characters are in
/// U+0020 to U+007E and in table 10 of ITU-T X.680 (02/2021), clause 41.4,
/// so ADR-0032, decision 3, compares the two values with the string type
/// ignored, as RFC 5280, section 7.1, requires.
pub const STRING_TYPE_CA: &str = "sigillum test CA string type";

/// DIV-20 of `docs/design/divergences.md`: for
/// `pki/signer-under-ca-string-type`, whose names differ only in the
/// string type of an ASCII value and which RFC 5280, section 7.1, makes
/// equal, DSS 6.5.1 gives [`NO_CHAIN`] where a valid path is predicted,
/// in the `validate-certificate` mode with the CA as an adjunct
/// certificate, as run 51417706563 of the fixture verification with DSS
/// showed. By its sources, it looks up the issuer by the encoding of the
/// issuer name.
pub const DIV_20_STRING_TYPE: DssDivergence = DssDivergence {
    entry: "DIV-20",
    result: NO_CHAIN,
};

const PASSED: ExpectedDss = ExpectedDss {
    indication: Indication::Passed,
    sub_indication: None,
};

/// DIV-21 of `docs/design/divergences.md`: for
/// `pki/signer-outside-name-constraints`, whose names violate the name
/// constraints of its CA, DSS 6.5.1 is predicted to give PASSED, with a
/// warning, where the standard gives [`CHAIN_FAILURE`]. By its sources, DSS
/// checks name constraints at the level WARN of its policies, which the
/// aligned policy of ADR-0023 keeps. The prediction is to be confirmed by
/// the fixture verification with DSS.
pub const DIV_21: DssDivergence = DssDivergence {
    entry: "DIV-21",
    result: PASSED,
};

/// ETSI EN 319 102-1 V1.4.1, clause 5.2.6.4, step 7: the validation time is
/// after the validity period of the certificate, and no revocation data
/// shows its status after it expired (NOTE 8).
const OUT_OF_BOUNDS: ExpectedDss = ExpectedDss {
    indication: Indication::Indeterminate,
    sub_indication: Some("OUT_OF_BOUNDS_NO_POE"),
};

/// ETSI EN 319 102-1 V1.4.1, clause 5.2.6.4, step 8: the issuer of the
/// revocation data has expired at the validation time. Step 4 does not
/// check its validity at that time (NOTE 6).
const REVOCATION_OUT_OF_BOUNDS: ExpectedDss = ExpectedDss {
    indication: Indication::Indeterminate,
    sub_indication: Some("REVOCATION_OUT_OF_BOUNDS_NO_POE"),
};

/// ETSI EN 319 102-1 V1.4.1, clause 5.2.6.4, step 4 e): the path validation
/// of RFC 5280, section 6.1 fails for another reason than revocation.
const CHAIN_FAILURE: ExpectedDss = ExpectedDss {
    indication: Indication::Indeterminate,
    sub_indication: Some("CERTIFICATE_CHAIN_GENERAL_FAILURE"),
};

/// ETSI EN 319 102-1 V1.4.1, clause 5.2.6.4, step 4 b): the path
/// validation finds the certificate revoked.
const REVOKED: ExpectedDss = ExpectedDss {
    indication: Indication::Indeterminate,
    sub_indication: Some("REVOKED_NO_POE"),
};

/// An end-entity signing certificate, valid from one year before to two
/// years after the validation time.
pub(super) const fn signer(
    name: &'static str,
    common_name: &'static str,
    key: KeyType,
    issuer: &'static str,
    algorithm: SignatureAlgorithm,
    serial: u16,
    purpose: &'static str,
) -> CertSpec {
    CertSpec {
        name,
        common_name,
        common_name_type: CommonNameType::Utf8String,
        key,
        issuer: Some(issuer),
        algorithm,
        serial,
        role: Role::Signer,
        not_before: Offset::years(-1),
        not_after: Offset::years(2),
        purpose,
        expected_openssl: OpensslResult::Verified,
        expected_dss: PASSED,
        notes: None,
        revocation: None,
        dss_divergence: None,
        fixed_public_key: None,
        dss_rejects: false,
        issuer_common_name: None,
    }
}

/// An end-entity signing certificate revoked by its issuer, whose
/// validation therefore fails at the validation time.
pub(super) const fn revoked(revocation: Revocation, spec: CertSpec) -> CertSpec {
    CertSpec {
        revocation: Some(revocation),
        expected_openssl: OpensslResult::Rejected,
        expected_dss: REVOKED,
        ..spec
    }
}

/// A CA certificate issued by the root, valid from two years before to
/// five years after the validation time.
pub(super) const fn ca(
    name: &'static str,
    common_name: &'static str,
    key: KeyType,
    serial: u16,
    purpose: &'static str,
) -> CertSpec {
    CertSpec {
        role: Role::IssuingCa,
        not_before: Offset::years(-2),
        not_after: Offset::years(5),
        ..signer(
            name,
            common_name,
            key,
            "root-ca",
            Sig::RsaPkcs1Sha256,
            serial,
            purpose,
        )
    }
}

/// Every certificate of the test PKI, each issuer before the certificates
/// it issues.
pub const CERTIFICATES: [CertSpec; 45] = [
    CertSpec {
        issuer: None,
        role: Role::Root,
        not_before: Offset::years(-3),
        not_after: Offset::years(10),
        ..ca(
            "root-ca",
            "sigillum test root CA",
            Rsa(3072),
            0x0001,
            "Self-signed root CA of the test PKI, with an RSA 3072-bit key, the trust anchor of every chain.",
        )
    },
    ca(
        "ca-rsa",
        "sigillum test RSA PKCS#1 v1.5 CA",
        Rsa(3072),
        0x0101,
        "Issuing CA of the RSA PKCS#1 v1.5 family, with an RSA 3072-bit key.",
    ),
    ca(
        "ca-rsa-pss",
        "sigillum test RSASSA-PSS CA",
        Rsa(3072),
        0x0102,
        "Issuing CA of the RSASSA-PSS family, with an RSA 3072-bit key that signs with RSASSA-PSS.",
    ),
    ca(
        "ca-ecdsa",
        "sigillum test ECDSA CA",
        P384,
        0x0103,
        "Issuing CA of the ECDSA family, with a P-384 key that signs with ECDSA and SHA-384.",
    ),
    ca(
        "ca-ecdsa-p521",
        "sigillum test ECDSA P-521 CA",
        P521,
        0x0108,
        "Second issuing CA of the ECDSA family, with a P-521 key that signs with ECDSA and SHA-512.",
    ),
    ca(
        "ca-ed25519",
        "sigillum test Ed25519 CA",
        Ed25519,
        0x0104,
        "Issuing CA of the Ed25519 family.",
    ),
    // The only RSA key below 3000 bits, the key of the legacy-key-size
    // documents of the signed corpus (issue #156).
    CertSpec {
        notes: Some(
            "Its key is 2048 bits, the only RSA key of the test PKI below 3000 bits. The legacy-key-size case is the signed documents of the signer rsa, signed/*-rsa, made with this key; their notes give the reasoning and the result of DSS. The X.509 validation of this certificate checks the signature of its issuer, made with a 3072-bit key, so DSS 6.5.1 gives PASSED without the warning on the key size that it gives for those documents.",
        ),
        ..signer(
            "signer-rsa-2048",
            "sigillum test signer RSA 2048",
            Rsa(2048),
            "ca-rsa",
            Sig::RsaPkcs1Sha256,
            0x1001,
            "End-entity signing certificate with an RSA 2048-bit key, signed with RSA PKCS#1 v1.5 and SHA-256, the key of the legacy-key-size documents.",
        )
    },
    signer(
        "signer-rsa-3072",
        "sigillum test signer RSA 3072",
        Rsa(3072),
        "ca-rsa",
        Sig::RsaPkcs1Sha256,
        0x1002,
        "End-entity signing certificate with an RSA 3072-bit key, signed with RSA PKCS#1 v1.5 and SHA-256.",
    ),
    signer(
        "signer-rsa-sha3-256",
        "sigillum test signer RSA SHA3-256",
        Rsa(3072),
        "ca-rsa",
        Sig::RsaPkcs1Sha3_256,
        0x1003,
        "End-entity signing certificate with an RSA 3072-bit key, signed with RSA PKCS#1 v1.5 and SHA3-256.",
    ),
    signer(
        "signer-rsa-pss-sha256",
        "sigillum test signer RSASSA-PSS SHA-256",
        Rsa(3072),
        "ca-rsa-pss",
        Sig::RsaPssSha256,
        0x1101,
        "End-entity signing certificate with an RSA 3072-bit key, signed with RSASSA-PSS and SHA-256.",
    ),
    signer(
        "signer-rsa-pss-sha384",
        "sigillum test signer RSASSA-PSS SHA-384",
        Rsa(3072),
        "ca-rsa-pss",
        Sig::RsaPssSha384,
        0x1102,
        "End-entity signing certificate with an RSA 3072-bit key, signed with RSASSA-PSS and SHA-384.",
    ),
    signer(
        "signer-p256",
        "sigillum test signer P-256",
        P256,
        "ca-ecdsa",
        Sig::EcdsaSha384,
        0x1201,
        "End-entity signing certificate with an ECDSA P-256 key.",
    ),
    signer(
        "signer-p384",
        "sigillum test signer P-384",
        P384,
        "ca-ecdsa",
        Sig::EcdsaSha384,
        0x1202,
        "End-entity signing certificate with an ECDSA P-384 key.",
    ),
    signer(
        "signer-p521",
        "sigillum test signer P-521",
        P521,
        "ca-ecdsa-p521",
        Sig::EcdsaSha512,
        0x1203,
        "End-entity signing certificate with an ECDSA P-521 key, signed with ECDSA on P-521 and SHA-512.",
    ),
    signer(
        "signer-ed25519",
        "sigillum test signer Ed25519",
        Ed25519,
        "ca-ed25519",
        Sig::Ed25519,
        0x1301,
        "End-entity signing certificate with an Ed25519 key.",
    ),
    CertSpec {
        role: Role::TimeStamping,
        ..signer(
            "tsa",
            "sigillum test timestamping authority",
            P256,
            "ca-ecdsa",
            Sig::EcdsaSha384,
            0x1204,
            "Timestamping authority certificate, with the critical extended key usage id-kp-timeStamping.",
        )
    },
    CertSpec {
        role: Role::OcspSigning,
        ..signer(
            "ocsp-responder",
            "sigillum test OCSP responder",
            P256,
            "ca-ecdsa",
            Sig::EcdsaSha384,
            0x1205,
            "Delegated OCSP responder of the ECDSA CA, with id-kp-OCSPSigning and id-pkix-ocsp-nocheck.",
        )
    },
    CertSpec {
        not_after: Offset::days(-1),
        expected_openssl: OpensslResult::Rejected,
        expected_dss: OUT_OF_BOUNDS,
        dss_divergence: Some(DIV_5),
        notes: Some(
            "Its revocation data, crl/ca-ecdsa and ocsp/signer-expired, were issued at the instant it expired, within its validity, because notAfter is inclusive (RFC 5280, section 4.1.2.5). Neither carries expiredCertsOnCRL or archiveCutoff, so neither shows its status after it expired, as ETSI EN 319 102-1 V1.4.1, clause 5.2.6.4, NOTE 8, describes for a certificate known not to have been revoked. Step 7 then gives OUT_OF_BOUNDS_NO_POE. DSS 6.5.1 gives OUT_OF_BOUNDS_NOT_REVOKED, a class 2 divergence recorded as DIV-5 in docs/design/divergences.md.",
        ),
        ..signer(
            "signer-expired",
            "sigillum test signer expired",
            P256,
            "ca-ecdsa",
            Sig::EcdsaSha384,
            0x1206,
            "End-entity signing certificate that expired one day before the validation time.",
        )
    },
    CertSpec {
        not_before: Offset::days(1),
        not_after: Offset::years(1),
        expected_openssl: OpensslResult::Rejected,
        // Revocation data issued before notBefore, the issuance date of the
        // certificate (ETSI EN 319 102-1 V1.4.1, clauses 5.5.4 and
        // 5.6.2.4.4), is not known to contain revocation status information
        // about it (clause 5.2.6.4, step 4), so step 4 e) applies before the
        // validity period is checked in step 7.
        expected_dss: CHAIN_FAILURE,
        notes: Some(
            "Its revocation data, crl/ca-ecdsa and ocsp/signer-not-yet-valid, were issued two days before its notBefore, which ETSI EN 319 102-1 V1.4.1 takes as its issuance date (clauses 5.5.4 and 5.6.2.4.4). Neither is known to contain revocation status information about the certificate, which clause 5.2.6.4, step 4, requires of the revocation data it uses. The path validation therefore cannot show that the certificate is not revoked (RFC 5280, section 6.1.3, step (a)(3)), and step 4 e) gives CERTIFICATE_CHAIN_GENERAL_FAILURE before step 7 checks the validity period. DSS 6.5.1 gives this result through its RevocationAfterCertificateIssuance constraint: the revocation data was issued before the issuance time of the certificate.",
        ),
        ..signer(
            "signer-not-yet-valid",
            "sigillum test signer not yet valid",
            P256,
            "ca-ecdsa",
            Sig::EcdsaSha384,
            0x1207,
            "End-entity signing certificate that becomes valid one day after the validation time.",
        )
    },
    CertSpec {
        not_before: Offset::years(-3),
        not_after: Offset::days(-1),
        expected_openssl: OpensslResult::Rejected,
        expected_dss: OUT_OF_BOUNDS,
        dss_divergence: Some(DIV_5),
        notes: Some(
            "Its revocation data, crl/root-ca, was issued at the instant it expired, within its validity, because notAfter is inclusive (RFC 5280, section 4.1.2.5). The CRL carries no expiredCertsOnCRL, so it does not show its status after it expired, as ETSI EN 319 102-1 V1.4.1, clause 5.2.6.4, NOTE 8, describes for a certificate known not to have been revoked. Step 7 then gives OUT_OF_BOUNDS_NO_POE. DSS 6.5.1 gives OUT_OF_BOUNDS_NOT_REVOKED, a class 2 divergence recorded as DIV-5 in docs/design/divergences.md.",
        ),
        ..ca(
            "ca-expired",
            "sigillum test expired CA",
            P256,
            0x0105,
            "Intermediate CA that expired one day before the validation time.",
        )
    },
    CertSpec {
        expected_openssl: OpensslResult::Rejected,
        expected_dss: REVOCATION_OUT_OF_BOUNDS,
        notes: Some(
            "Its issuer pki/ca-expired, which also issued its revocation data, expired one day before the validation time. ETSI EN 319 102-1 V1.4.1, clause 5.2.6.4: step 4 does not check the validity of the issuer of the revocation data at the validation time, which NOTE 6 defers to step 8, and step 8 gives REVOCATION_OUT_OF_BOUNDS_NO_POE. Clause 5.6.2.4.4 handles that result with proofs of existence.",
        ),
        ..signer(
            "signer-under-expired-ca",
            "sigillum test signer under expired CA",
            P256,
            "ca-expired",
            Sig::EcdsaSha256,
            0x1501,
            "End-entity signing certificate, valid at the validation time, issued by an intermediate CA that has expired.",
        )
    },
    CertSpec {
        role: Role::SignerWithoutNonRepudiation,
        ..signer(
            "signer-without-non-repudiation",
            "sigillum test signer without nonRepudiation",
            P256,
            "ca-ecdsa",
            Sig::EcdsaSha384,
            0x1208,
            "End-entity signing certificate whose key usage lacks nonRepudiation.",
        )
    },
    CertSpec {
        role: Role::CaWithoutCaFlag,
        notes: Some(
            "Basic constraints are present and leave cA at its default, FALSE, while the key usage asserts keyCertSign. OpenSSL rejects the certificate itself only with -x509_strict.",
        ),
        ..ca(
            "ca-without-ca-flag",
            "sigillum test CA without cA",
            P256,
            0x0106,
            "CA certificate whose basic constraints do not assert cA.",
        )
    },
    CertSpec {
        expected_openssl: OpensslResult::Rejected,
        expected_dss: CHAIN_FAILURE,
        ..signer(
            "signer-under-ca-without-ca-flag",
            "sigillum test signer under CA without cA",
            P256,
            "ca-without-ca-flag",
            Sig::EcdsaSha256,
            0x1601,
            "End-entity signing certificate issued by a CA certificate whose basic constraints do not assert cA.",
        )
    },
    CertSpec {
        role: Role::CaWithoutBasicConstraints,
        notes: Some(
            "The basic constraints extension is absent (RFC 5280, section 4.2.1.9). OpenSSL rejects the certificate itself only with -x509_strict.",
        ),
        ..ca(
            "ca-without-basic-constraints",
            "sigillum test CA without basic constraints",
            P256,
            0x0107,
            "CA certificate without the basic constraints extension, while the key usage asserts keyCertSign.",
        )
    },
    CertSpec {
        expected_openssl: OpensslResult::Rejected,
        expected_dss: CHAIN_FAILURE,
        ..signer(
            "signer-under-ca-without-basic-constraints",
            "sigillum test signer under CA without basic constraints",
            P256,
            "ca-without-basic-constraints",
            Sig::EcdsaSha256,
            0x1701,
            "End-entity signing certificate issued by a CA certificate without the basic constraints extension.",
        )
    },
    CertSpec {
        notes: Some(
            "Its common name, a UTF8String, ends in U+00C4 LATIN CAPITAL LETTER A WITH DIAERESIS. It issues pki/signer-under-ca-non-ascii-case, whose issuer name has U+00E4 LATIN SMALL LETTER A WITH DIAERESIS in its place.",
        ),
        ..ca(
            "ca-non-ascii-case",
            NON_ASCII_CASE_CA,
            P256,
            0x0109,
            "Issuing CA whose common name ends in a non-ASCII capital letter, U+00C4.",
        )
    },
    CertSpec {
        issuer_common_name: Some(NON_ASCII_CASE_ISSUER),
        expected_openssl: OpensslResult::Rejected,
        dss_divergence: Some(DIV_19_NON_ASCII_CASE),
        notes: Some(
            "Its issuer name differs from the subject of pki/ca-non-ascii-case, which signs it, only in one letter of the common name, a UTF8String: U+00E4 LATIN SMALL LETTER A WITH DIAERESIS where the subject has U+00C4 LATIN CAPITAL LETTER A WITH DIAERESIS. RFC 5280, section 7.1, compares names after the preparation of RFC 4518, whose case folding, table B.2 of RFC 3454, maps U+00C4 to U+00E4, so the two names are equal, the path is a prospective certificate chain (ETSI EN 319 102-1 V1.4.1, clause 3.1; RFC 5280, section 6.1) and the certificate is valid: PASSED is predicted. OpenSSL folds the case of ASCII letters only when it compares names, so it finds no issuer and rejects the certificate. DSS 6.5.1 gives INDETERMINATE with NO_CERTIFICATE_CHAIN_FOUND in the validate-certificate mode of tools/dss-oracle, where the CA is an adjunct certificate, as run 48281573691 of the fixture verification with DSS showed. By the sources of DSS 6.5.1, it looks up the issuer of a certificate by the encoding of its issuer name and finds none. With the CA carried in a signed document, DSS would find the CA by its signature and build the chain, so this pair is not to be used in document fixtures. The result is recorded in dss-divergence as the case (a) of DIV-19 in docs/design/divergences.md. Under ADR-0032, decision 4, sigillum finds the comparison of the two values undetermined, since they are not in the ASCII case and their encodings differ, and is to give INDETERMINATE with \"name comparison not supported\" (decision 7), an intentional restriction recorded in the same entry, which the implementation of #210 is to test.",
        ),
        ..signer(
            "signer-under-ca-non-ascii-case",
            "sigillum test signer under CA with non-ASCII case",
            P256,
            "ca-non-ascii-case",
            Sig::EcdsaSha256,
            0x1801,
            "End-entity signing certificate whose issuer name differs from the subject of its CA only in the case of a non-ASCII letter, U+00E4 against U+00C4.",
        )
    },
    CertSpec {
        notes: Some(
            "Its common name, a UTF8String, ends in U+20B9 INDIAN RUPEE SIGN, assigned in Unicode 6.0. It issues pki/signer-under-ca-after-unicode-3-2.",
        ),
        ..ca(
            "ca-after-unicode-3-2",
            AFTER_UNICODE_3_2_CA,
            P256,
            0x010A,
            "Issuing CA whose common name ends in U+20B9, a character assigned after Unicode 3.2.",
        )
    },
    CertSpec {
        expected_dss: NO_CHAIN,
        dss_divergence: Some(DIV_19_AFTER_UNICODE_3_2),
        notes: Some(
            "Its issuer name and the subject of pki/ca-after-unicode-3-2, which signs it, are identical octet for octet, and their common name, a UTF8String, ends in U+20B9 INDIAN RUPEE SIGN, assigned in Unicode 6.0. Table A.1 of RFC 3454 lists the code points unassigned in Unicode 3.2, U+20B9 among them, and RFC 4518, section 2.4, prohibits them, so the preparation of either name fails and the comparison is Undefined (RFC 4518, section 2). Condition (a) of RFC 5280, section 6.1, that the subject of the CA is the issuer of the certificate, therefore does not hold, no prospective certificate chain can be built (ETSI EN 319 102-1 V1.4.1, clause 3.1), and clause 5.2.6.4, step 2 a), gives INDETERMINATE with NO_CERTIFICATE_CHAIN_FOUND. OpenSSL and DSS 6.5.1 find the issuer by its identical name: OpenSSL verifies the certificate, and DSS gives PASSED, as run 48281573691 of the fixture verification with DSS showed, recorded in dss-divergence as the case (b) of DIV-19 in docs/design/divergences.md. Under ADR-0032, decisions 2 and 4, sigillum finds the comparison undetermined although the encodings are identical, and is to give INDETERMINATE with \"name comparison not supported\" (decision 7), an intentional restriction recorded in the same entry, which the implementation of #210 is to test.",
        ),
        ..signer(
            "signer-under-ca-after-unicode-3-2",
            "sigillum test signer under CA after Unicode 3.2",
            P256,
            "ca-after-unicode-3-2",
            Sig::EcdsaSha256,
            0x1901,
            "End-entity signing certificate whose issuer name, identical to the subject of its CA, holds U+20B9, a character assigned after Unicode 3.2.",
        )
    },
    CertSpec {
        common_name_type: CommonNameType::PrintableString,
        notes: Some(
            "Its common name, sigillum test CA string type, is a PrintableString, the only one of the test PKI. It issues pki/signer-under-ca-string-type, whose issuer name holds the same value as a UTF8String.",
        ),
        ..ca(
            "ca-string-type",
            STRING_TYPE_CA,
            P256,
            0x010C,
            "Issuing CA whose common name is a PrintableString.",
        )
    },
    CertSpec {
        issuer_common_name: Some(STRING_TYPE_CA),
        dss_divergence: Some(DIV_20_STRING_TYPE),
        notes: Some(
            "Its issuer name differs from the subject of pki/ca-string-type, which signs it, only in the string type of the common name: a UTF8String here, a PrintableString in the subject, with the same value, sigillum test CA string type, made only of characters in U+0020 to U+007E. RFC 5280, section 7.1, requires PrintableString and UTF8String values to be compared without regard to the string type, through the preparation of RFC 4518, so the two names are equal, the path is a prospective certificate chain (ETSI EN 319 102-1 V1.4.1, clause 3.1; RFC 5280, section 6.1) and the certificate is valid: PASSED is predicted. ADR-0032, decision 3, compares such values in full, so sigillum finds the names equal and builds the path. OpenSSL compares names in a canonical form that ignores the string type, so it verifies the certificate. DSS 6.5.1 gives INDETERMINATE with NO_CERTIFICATE_CHAIN_FOUND in the validate-certificate mode of tools/dss-oracle, where the CA is an adjunct certificate, as run 51417706563 of the fixture verification with DSS showed. By its sources, it looks up the issuer of a certificate by the encoding of its issuer name and finds none. With the CA carried in a signed document, DSS would find the CA by its signature and build the chain, so this pair is not to be used in document fixtures. The result is recorded in dss-divergence as DIV-20 in docs/design/divergences.md.",
        ),
        ..signer(
            "signer-under-ca-string-type",
            "sigillum test signer under CA with PrintableString name",
            P256,
            "ca-string-type",
            Sig::EcdsaSha256,
            0x1B01,
            "End-entity signing certificate whose issuer name holds as a UTF8String the common name that the subject of its CA holds as a PrintableString.",
        )
    },
    CertSpec {
        role: Role::SignerWithUnknownCriticalExtension,
        expected_openssl: OpensslResult::Rejected,
        expected_dss: CHAIN_FAILURE,
        notes: Some("The extension 1.3.6.1.4.1.32473.1.1 is critical and its value is a DER NULL."),
        ..signer(
            "signer-unknown-critical-extension",
            "sigillum test signer with unknown critical extension",
            P256,
            "ca-ecdsa",
            Sig::EcdsaSha384,
            0x1209,
            "End-entity signing certificate with a critical extension that no implementation recognises.",
        )
    },
    CertSpec {
        role: Role::SignerWithLargePolicyArc,
        notes: Some(
            "Its non-critical certificatePolicies extension holds one policy, 1.3.6.1.4.1.32473.1.3.268435456, whose last arc is 2^28, a subidentifier of five octets (ITU-T X.690 (02/2021), clause 8.19). The certificate is otherwise valid, so DSS 6.5.1 gives PASSED, as run 48281573691 of the fixture verification with DSS showed, and thus accepts the identifier. sigillum supports arcs up to 2^32 - 1 since const-oid 0.10.3 (ADR-0024, note of 2026-12-07), and it does not recognise the certificatePolicies extension, whose value it keeps as octets without reading it (ADR-0028, decision 2), so it is to give PASSED too.",
        ),
        ..signer(
            "signer-large-policy-arc",
            "sigillum test signer with large policy arc",
            P256,
            "ca-ecdsa",
            Sig::EcdsaSha384,
            0x120C,
            "End-entity signing certificate with a policy identifier whose last arc is 2^28.",
        )
    },
    CertSpec {
        role: Role::SignerWithLargestPurposeArc,
        notes: Some(
            "Its non-critical extended key usage extension holds one key purpose, 1.3.6.1.4.1.32473.1.4.4294967295, whose last arc is 2^32 - 1, a subidentifier of five octets whose first octet is 0x8f (ITU-T X.690 (02/2021), clause 8.19). It is the largest arc that sigillum supports (ADR-0024, note of 2026-12-07), the boundary of DIV-2 in docs/design/divergences.md. sigillum reads the extended key usage and decodes the identifier. The certificate is otherwise valid, so DSS 6.5.1 gives PASSED, as run 48281573691 of the fixture verification with DSS showed, and sigillum is to give PASSED too.",
        ),
        ..signer(
            "signer-largest-purpose-arc",
            "sigillum test signer with largest purpose arc",
            P256,
            "ca-ecdsa",
            Sig::EcdsaSha384,
            0x120D,
            "End-entity signing certificate with a key purpose whose last arc is 2^32 - 1.",
        )
    },
    CertSpec {
        role: Role::SignerWithTooLargePurposeArc,
        notes: Some(
            "Its non-critical extended key usage extension holds one key purpose, 1.3.6.1.4.1.32473.1.4.4294967296, whose last arc is 2^32, a subidentifier of five octets whose first octet is 0x90 (ITU-T X.690 (02/2021), clause 8.19). The certificate is otherwise valid, so DSS 6.5.1 gives PASSED, as run 48281573691 of the fixture verification with DSS showed, and thus accepts the identifier. sigillum reads the extended key usage and does not support an object identifier with an arc of 2^32 or more: it reports INDETERMINATE with \"not supported\" (ADR-0024, rule 4), a class 3 divergence recorded as DIV-2 in docs/design/divergences.md.",
        ),
        ..signer(
            "signer-too-large-purpose-arc",
            "sigillum test signer with too large purpose arc",
            P256,
            "ca-ecdsa",
            Sig::EcdsaSha384,
            0x120E,
            "End-entity signing certificate with a key purpose whose last arc is 2^32.",
        )
    },
    CertSpec {
        fixed_public_key: Some(SMALL_ORDER_ED25519),
        dss_rejects: true,
        notes: Some(
            "Its subject public key is the point of order 8 whose encoding is c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a, so no private key matches it and the certificate has no key file. RFC 8032 does not address public keys of small order, and a signature under one can verify for many or all messages. The certificate is otherwise valid. DSS 6.5.1 rejects it, as run 48281573691 of the fixture verification with DSS showed: by the sources of DSS 6.5.1, Bouncy Castle 1.86 refuses an Ed25519 public key of small order when DSS loads the certificate, so no validation runs. sigillum decodes the key and refuses any signature value under it as not supported, INDETERMINATE with \"not supported\" (ADR-0019), a class 3 divergence recorded as DIV-8 in docs/design/divergences.md.",
        ),
        ..signer(
            "signer-ed25519-small-order",
            "sigillum test signer Ed25519 small order",
            Ed25519,
            "ca-ed25519",
            Sig::Ed25519,
            0x1303,
            "End-entity signing certificate with an Ed25519 public key of small order.",
        )
    },
    revoked(
        REVOKED_BEFORE_SIGNING,
        signer(
            "signer-rsa-revoked",
            "sigillum test signer RSA revoked",
            Rsa(3072),
            "ca-rsa",
            Sig::RsaPkcs1Sha256,
            0x1004,
            "End-entity signing certificate of the RSA PKCS#1 v1.5 family, revoked for key compromise before the planned signing time.",
        ),
    ),
    revoked(
        REVOKED_BEFORE_SIGNING,
        signer(
            "signer-rsa-pss-revoked",
            "sigillum test signer RSASSA-PSS revoked",
            Rsa(3072),
            "ca-rsa-pss",
            Sig::RsaPssSha256,
            0x1103,
            "End-entity signing certificate of the RSASSA-PSS family, revoked for key compromise before the planned signing time.",
        ),
    ),
    revoked(
        REVOKED_BEFORE_SIGNING,
        signer(
            "signer-p256-revoked",
            "sigillum test signer P-256 revoked",
            P256,
            "ca-ecdsa",
            Sig::EcdsaSha384,
            0x120A,
            "End-entity signing certificate of the ECDSA family, revoked for key compromise before the planned signing time.",
        ),
    ),
    revoked(
        REVOKED_BEFORE_SIGNING,
        signer(
            "signer-ed25519-revoked",
            "sigillum test signer Ed25519 revoked",
            Ed25519,
            "ca-ed25519",
            Sig::Ed25519,
            0x1302,
            "End-entity signing certificate of the Ed25519 family, revoked for key compromise before the planned signing time.",
        ),
    ),
    CertSpec {
        notes: Some(
            "Revoked 10 days before the validation time, 20 days after the planned signing time, for signatures that a timestamp shows to exist before the revocation.",
        ),
        ..revoked(
            REVOKED_AFTER_SIGNING,
            signer(
                "signer-p256-revoked-after-signing",
                "sigillum test signer P-256 revoked after signing",
                P256,
                "ca-ecdsa",
                Sig::EcdsaSha384,
                0x120B,
                "End-entity signing certificate of the ECDSA family, revoked for key compromise after the planned signing time.",
            ),
        )
    },
    CertSpec {
        role: Role::NameConstrainedCa,
        notes: Some(
            "Its name constraints extension is critical, as RFC 5280, section 4.2.1.10, requires of a conforming CA. The permitted subtrees are the directory name \"O=sigillum test PKI\", the RFC 822 name names.example.invalid (every mailbox at that host), the DNS name names.example.invalid and the URI .names.example.invalid (every host in that domain). The excluded subtrees are the directory name \"O=sigillum test PKI, CN=sigillum test signer outside name constraints\" and the DNS name excluded.names.example.invalid. Every subtree has the minimum 0 and no maximum. The constraints apply to the certificates it issues, pki/signer-within-name-constraints and pki/signer-outside-name-constraints, not to itself.",
        ),
        ..ca(
            "ca-name-constraints",
            "sigillum test name-constrained CA",
            P256,
            0x0110,
            "Issuing CA with critical name constraints over directory names, RFC 822 names, DNS names and URIs.",
        )
    },
    CertSpec {
        role: Role::SignerWithinNameConstraints,
        notes: Some(
            "Its subject, \"O=sigillum test PKI, CN=sigillum test signer within name constraints\", is within the permitted directory name of pki/ca-name-constraints and outside the excluded one. Its non-critical subject alternative name holds the RFC 822 name signer@names.example.invalid, the DNS name signer.names.example.invalid and the URI http://signer.names.example.invalid/, each within the permitted subtree of its form and outside the excluded ones (RFC 5280, sections 4.2.1.10 and 6.1.3, steps (b) and (c)). The certificate is otherwise valid, so PASSED is predicted, from OpenSSL and DSS alike.",
        ),
        ..signer(
            "signer-within-name-constraints",
            "sigillum test signer within name constraints",
            P256,
            "ca-name-constraints",
            Sig::EcdsaSha256,
            0x1B02,
            "End-entity signing certificate whose subject and subject alternative names are within the name constraints of its CA.",
        )
    },
    CertSpec {
        role: Role::SignerOutsideNameConstraints,
        expected_openssl: OpensslResult::Rejected,
        expected_dss: CHAIN_FAILURE,
        dss_divergence: Some(DIV_21),
        notes: Some(
            "Every name violates the name constraints of pki/ca-name-constraints, each form in its own way. Its subject, \"O=sigillum test PKI, CN=sigillum test signer outside name constraints\", is within the excluded directory name, although also within the permitted one. In its non-critical subject alternative name, the RFC 822 name signer@other.example.invalid and the URI http://signer.other.example.invalid/ are outside the permitted subtrees of their forms, and the DNS name signer.excluded.names.example.invalid is within the permitted DNS name and within the excluded one. RFC 5280, section 6.1.3, steps (b) and (c), fail the path, and ETSI EN 319 102-1 V1.4.1, clause 5.2.6.4, step 4 e), gives INDETERMINATE with CERTIFICATE_CHAIN_GENERAL_FAILURE. The certificate is otherwise valid, with revocation data that show it not revoked, so the name constraints are the only reason it fails. OpenSSL rejects it, with \"excluded subtree violation\" for the first violation it finds. DSS 6.5.1 checks name constraints at the level WARN in its policies, the constraint NameConstraints, which the aligned policy of ADR-0023 does not change, so it is predicted to give PASSED with a warning, by its sources. The predicted result is recorded in dss-divergence as DIV-21 in docs/design/divergences.md, to be confirmed by the fixture verification with DSS.",
        ),
        ..signer(
            "signer-outside-name-constraints",
            "sigillum test signer outside name constraints",
            P256,
            "ca-name-constraints",
            Sig::EcdsaSha256,
            0x1B03,
            "End-entity signing certificate whose subject and subject alternative names violate the name constraints of its CA.",
        )
    },
];

/// Returns the specification of the certificate with this name.
pub fn find(name: &str) -> Option<&'static CertSpec> {
    find_in(name, &CERTIFICATES)
}

/// Returns the specification of the certificate with this name in
/// `certificates`.
fn find_in(name: &str, certificates: &'static [CertSpec]) -> Option<&'static CertSpec> {
    certificates.iter().find(|spec| spec.name == name)
}

/// The chain above a certificate, from its issuer up to the root.
///
/// # Errors
///
/// Returns [`PkiError::UnknownIssuer`] if an issuer is not in
/// [`CERTIFICATES`], and [`PkiError::IssuerCycle`] if the issuers form a
/// cycle.
pub fn chain(spec: &CertSpec) -> Result<Vec<&'static CertSpec>, PkiError> {
    chain_in(spec, &CERTIFICATES)
}

/// The chain above a certificate, its issuers taken from `certificates`.
///
/// A chain holds at most as many certificates as `certificates`: one more
/// issuer means that the issuers form a cycle, which is refused instead of
/// followed for ever, an explicit bound in the spirit of threat P2. Every issuer of [`CERTIFICATES`]
/// precedes its certificates, as a test checks, so its chains end at the
/// root.
pub(crate) fn chain_in(
    spec: &CertSpec,
    certificates: &'static [CertSpec],
) -> Result<Vec<&'static CertSpec>, PkiError> {
    let mut chain = Vec::new();
    let mut next = spec.issuer;
    for _ in 0..=certificates.len() {
        let Some(name) = next else {
            return Ok(chain);
        };
        let issuer =
            find_in(name, certificates).ok_or_else(|| PkiError::UnknownIssuer(name.to_owned()))?;
        chain.push(issuer);
        next = issuer.issuer;
    }
    Err(PkiError::IssuerCycle(spec.name.to_owned()))
}
