//! The signed attributes of a CAdES `SignerInfo` (RFC 5652, section 5.3;
//! ETSI EN 319 122-1 V1.3.1, clause 5).
//!
//! The values are written with the encoder of this crate, from the inputs
//! and from the octets of the signing certificate as it was decoded.

use sigillum_pki::{
    Certificate, DigestAlgorithm, Error, ErrorKind, InputKind, Limits, ObjectIdentifier, UnixTime,
    der_walk,
};

use crate::encoding::{
    OCTET_STRING, SEQUENCE, SET, UTF8_STRING, constructed, context, known_oid, oid_der, set_of, tlv,
};

/// The attribute types written here, as dotted text.
pub(crate) mod types {
    /// `id-contentType` (RFC 5652, section 11.1).
    pub(crate) const CONTENT_TYPE: &str = "1.2.840.113549.1.9.3";
    /// `id-messageDigest` (RFC 5652, section 11.2).
    pub(crate) const MESSAGE_DIGEST: &str = "1.2.840.113549.1.9.4";
    /// `id-signingTime` (RFC 5652, section 11.3).
    pub(crate) const SIGNING_TIME: &str = "1.2.840.113549.1.9.5";
    /// `id-aa-signingCertificateV2` (RFC 5035, section 3).
    pub(crate) const SIGNING_CERTIFICATE_V2: &str = "1.2.840.113549.1.9.16.2.47";
    /// `id-aa-ets-commitmentType` (ETSI EN 319 122-1 V1.3.1, clause 5.2.3).
    pub(crate) const COMMITMENT_TYPE: &str = "1.2.840.113549.1.9.16.2.16";
    /// `id-aa-contentHint` (RFC 2634, section 2.9).
    pub(crate) const CONTENT_HINTS: &str = "1.2.840.113549.1.9.16.2.4";
    /// `id-aa-ets-signerLocation` (ETSI EN 319 122-1 V1.3.1, clause 5.2.5).
    pub(crate) const SIGNER_LOCATION: &str = "1.2.840.113549.1.9.16.2.17";
    /// `id-data` (RFC 5652, section 4; ETSI EN 319 122-1 V1.3.1,
    /// clause 4.2).
    pub(crate) const ID_DATA: &str = "1.2.840.113549.1.7.1";
}

const CONTENT_TIME_STAMP: &str =
    "a content-time-stamp attribute needs evidence that the context does not yet carry";
const DIGEST_NOT_SUPPORTED: &str = "the digest algorithm is not supported for signatures";
const DIGEST_LENGTH: &str = "the message digest does not have the length of its algorithm";
const EMPTY_STRING: &str = "a string of an optional attribute is empty";
const EMPTY_LOCATION: &str = "the signer location has no field";
const POSTAL_ADDRESS: &str = "the postal address does not have 1 to 6 lines";
mod values;

/// How the ESS `signing-certificate-v2` attribute refers to the signing
/// certificate (RFC 5035, sections 3 and 4; ETSI EN 319 122-1 V1.3.1,
/// clause 5.2.2.3).
///
/// The reference holds the digest of the whole DER certificate, the
/// binding information, and never `issuerSerial`. ETSI EN 319 122-1
/// V1.3.1, clause 6.3, requirement g), states: "The issuerSerial field
/// should not be included in the encoding of the ESSCertID, ESSCertIDv2
/// or OtherCertID type." RFC 5035, section 3, lets it be omitted when
/// other constraints ensure that issuerAndSerialNumber is present in the
/// `SignerInfo`, which is how [`SignerInfo::new`](crate::SignerInfo::new)
/// always identifies the signer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CertificateReference {
    digest_algorithm: DigestAlgorithm,
}

impl CertificateReference {
    /// A reference by the digest of the whole certificate, computed with
    /// `digest_algorithm`.
    #[must_use]
    pub const fn new(digest_algorithm: DigestAlgorithm) -> Self {
        Self { digest_algorithm }
    }

    /// Returns the digest algorithm of `certHash`.
    #[must_use]
    pub const fn digest_algorithm(&self) -> DigestAlgorithm {
        self.digest_algorithm
    }
}

/// The value of the content-hints attribute (ETSI EN 319 122-1 V1.3.1,
/// clause 5.2.4.1): `ContentHints ::= SEQUENCE { contentDescription
/// UTF8String (SIZE (1..MAX)) OPTIONAL, contentType ContentType }`
/// (RFC 2634, section 2.9).
///
/// For a format given by a MIME type, the content type is `id-data` and
/// the description holds the MIME type (clause 5.2.4.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContentHints {
    content_type: ObjectIdentifier,
    description: Option<String>,
}

impl ContentHints {
    /// Content hints that name `content_type`, without a description.
    #[must_use]
    pub const fn new(content_type: ObjectIdentifier) -> Self {
        Self {
            content_type,
            description: None,
        }
    }

    /// The same hints, with `description` as `contentDescription`.
    #[must_use]
    pub fn with_description(mut self, description: impl Into<String>) -> Self {
        self.description = Some(description.into());
        self
    }

    /// Returns the content type.
    #[must_use]
    pub const fn content_type(&self) -> &ObjectIdentifier {
        &self.content_type
    }

    /// Returns the description, if any.
    #[must_use]
    pub fn description(&self) -> Option<&str> {
        self.description.as_deref()
    }
}

/// The value of the signer-location attribute (ETSI EN 319 122-1 V1.3.1,
/// clause 5.2.5).
///
/// At least one field must be set, and the postal address, when set, has
/// 1 to 6 lines. Every field is a `DirectoryString`, written as a
/// UTF8String, one of its choices, and must not be empty.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SignerLocation {
    country: Option<String>,
    locality: Option<String>,
    postal_address: Option<Vec<String>>,
}

impl SignerLocation {
    /// A location with no field set.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            country: None,
            locality: None,
            postal_address: None,
        }
    }

    /// The same location, with `country` as `countryName`.
    #[must_use]
    pub fn with_country(mut self, country: impl Into<String>) -> Self {
        self.country = Some(country.into());
        self
    }

    /// The same location, with `locality` as `localityName`.
    #[must_use]
    pub fn with_locality(mut self, locality: impl Into<String>) -> Self {
        self.locality = Some(locality.into());
        self
    }

    /// The same location, with `lines` as `postalAddress`. An empty list
    /// is kept as a postal address without lines, which
    /// [`SignedAttributes::build`] refuses.
    #[must_use]
    pub fn with_postal_address<I, S>(mut self, lines: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.postal_address = Some(lines.into_iter().map(Into::into).collect());
        self
    }

    /// Returns the country name, if any.
    #[must_use]
    pub fn country(&self) -> Option<&str> {
        self.country.as_deref()
    }

    /// Returns the locality name, if any.
    #[must_use]
    pub fn locality(&self) -> Option<&str> {
        self.locality.as_deref()
    }

    /// Returns the lines of the postal address, empty if none. An
    /// address set explicitly with no lines also gives an empty slice;
    /// [`SignedAttributes::build`] refuses it.
    #[must_use]
    pub fn postal_address(&self) -> &[String] {
        self.postal_address.as_deref().unwrap_or_default()
    }
}

/// The optional signed attributes that the caller asks for, each written
/// only when it is given (ETSI EN 319 122-1 V1.3.1, clause 6.3, Table 1,
/// where each may be present at every level).
///
/// A content-time-stamp attribute (clause 5.2.8) can be asked for, and is
/// refused as not supported by [`SignedAttributes::build`] until the
/// context can carry the timestamp token that it holds (ADR-0026,
/// decisions 1 and 4).
#[non_exhaustive]
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OptionalAttributes {
    commitment_type: Option<ObjectIdentifier>,
    content_hints: Option<ContentHints>,
    signer_location: Option<SignerLocation>,
    content_time_stamp: bool,
}

impl OptionalAttributes {
    /// No optional attribute.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            commitment_type: None,
            content_hints: None,
            signer_location: None,
            content_time_stamp: false,
        }
    }

    /// Asks for a commitment-type-indication attribute with
    /// `commitment_type` as `commitmentTypeId` and no qualifiers
    /// (ETSI EN 319 122-1 V1.3.1, clause 5.2.3), such as one of the
    /// commitment types of ETSI TS 119 172-1 V1.1.1, annex B.
    #[must_use]
    pub fn with_commitment_type(mut self, commitment_type: ObjectIdentifier) -> Self {
        self.commitment_type = Some(commitment_type);
        self
    }

    /// Asks for a content-hints attribute.
    #[must_use]
    pub fn with_content_hints(mut self, hints: ContentHints) -> Self {
        self.content_hints = Some(hints);
        self
    }

    /// Asks for a signer-location attribute.
    #[must_use]
    pub fn with_signer_location(mut self, location: SignerLocation) -> Self {
        self.signer_location = Some(location);
        self
    }

    /// Asks for a content-time-stamp attribute.
    #[must_use]
    pub const fn with_content_time_stamp(mut self) -> Self {
        self.content_time_stamp = true;
        self
    }

    /// Returns the commitment type asked for, if any.
    #[must_use]
    pub const fn commitment_type(&self) -> Option<&ObjectIdentifier> {
        self.commitment_type.as_ref()
    }

    /// Returns the content hints asked for, if any.
    #[must_use]
    pub const fn content_hints(&self) -> Option<&ContentHints> {
        self.content_hints.as_ref()
    }

    /// Returns the signer location asked for, if any.
    #[must_use]
    pub const fn signer_location(&self) -> Option<&SignerLocation> {
        self.signer_location.as_ref()
    }

    /// Returns whether a content-time-stamp attribute is asked for.
    #[must_use]
    pub const fn content_time_stamp(&self) -> bool {
        self.content_time_stamp
    }
}

/// One attribute of a set of signed attributes: its type and the DER of
/// each of its values.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attribute {
    attribute_type: ObjectIdentifier,
    values: Vec<Vec<u8>>,
}

impl Attribute {
    /// Returns the attribute type.
    #[must_use]
    pub const fn attribute_type(&self) -> &ObjectIdentifier {
        &self.attribute_type
    }

    /// Returns the DER of each value, in the order of the encoding, which
    /// is that of DER (ITU-T X.690 (02/2021), clause 11.6).
    #[must_use]
    pub fn values(&self) -> &[Vec<u8>] {
        &self.values
    }
}

/// What [`SignedAttributes::build`] was given, kept so that
/// [`SignerInfo::new`](crate::SignerInfo::new) and
/// [`signed_data`](crate::signed_data) can check that the parts of one
/// signature agree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Origin {
    pub(crate) digest_algorithm: DigestAlgorithm,
    pub(crate) message_digest: Vec<u8>,
    pub(crate) signing_certificate: Vec<u8>,
}

/// The signed attributes of one signer (RFC 5652, section 5.3), and the
/// bytes signed over them.
///
/// [`build`](Self::build) writes the attributes that ETSI EN 319 122-1
/// V1.3.1, clause 6.3, Table 1, requires at every level, and the optional
/// ones that the caller asks for. [`from_der`](Self::from_der) reads a set
/// of attributes back, for the checks that re-encode the attributes and
/// compare the bytes (threat P3).
///
/// [`as_der`](Self::as_der) is the DER of the `SignedAttributes` with the
/// SET OF tag, the input of the message digest calculation of RFC 5652,
/// section 5.4. In a `SignerInfo` the same contents are written under the
/// IMPLICIT `[0]` tag.
///
/// Two values are equal when their DER is, whether built or decoded.
#[derive(Debug, Clone)]
pub struct SignedAttributes {
    der: Vec<u8>,
    attributes: Vec<Attribute>,
    origin: Option<Origin>,
}

impl PartialEq for SignedAttributes {
    fn eq(&self, other: &Self) -> bool {
        self.der == other.der
    }
}

impl Eq for SignedAttributes {}

impl SignedAttributes {
    /// Builds the signed attributes of one signer.
    ///
    /// The attributes are:
    ///
    /// - `content-type`, with the value `id-data` (RFC 5652, section 11.1;
    ///   ETSI EN 319 122-1 V1.3.1, clause 5.1.1 and clause 6.3,
    ///   requirement f);
    /// - `message-digest`, with `message_digest`, the digest of the content
    ///   computed with `digest_algorithm` (RFC 5652, sections 5.4 and 11.2;
    ///   clause 5.1.2). The same algorithm is the `digestAlgorithm` of the
    ///   `SignerInfo` (ADR-0026, decision 1);
    /// - `signing-time`, when `signing_time` is given, as a `UTCTime` up
    ///   to 2049 and a `GeneralizedTime` from 2050 (RFC 5652,
    ///   section 11.3; clause 5.2.1). CAdES requires it: ETSI EN 319 122-1
    ///   V1.3.1, clause 6.3, Table 1, states that signing-time "shall be
    ///   present" at the levels B-B, B-T, B-LT and B-LTA. PAdES forbids
    ///   it: ETSI EN 319 142-1 V1.2.1, clause 6.3, Table 1, states that
    ///   the "signing-time attribute in CMS signature" "shall not be
    ///   present" at any level, and the claimed time of signing goes in
    ///   the entry with the key M of the signature dictionary (ISO
    ///   32000-1:2008, clause 12.8.1). The CAdES layer always gives it,
    ///   and the PAdES layer never does;
    /// - ESS `signing-certificate-v2`, with one `ESSCertIDv2` for
    ///   `signing_certificate` as `reference` states, and no `policies`
    ///   (RFC 5035, sections 3 and 4; clause 5.2.2.3). `hashAlgorithm` is
    ///   left out for SHA-256, its DEFAULT, as DER requires (ITU-T X.690
    ///   (02/2021), clause 11.5);
    /// - the optional attributes of `optional`, each only when it is given
    ///   ([`OptionalAttributes`]).
    ///
    /// Each attribute has one value, and the set is written in the order
    /// of DER (ITU-T X.690 (02/2021), clause 11.6).
    ///
    /// # Errors
    ///
    /// - [`ErrorKind::NotSupported`] when `optional` asks for a
    ///   content-time-stamp attribute (ETSI EN 319 122-1 V1.3.1,
    ///   clause 5.2.8): the evidence that it needs comes with the context
    ///   of a later story (ADR-0026, decisions 1 and 4); and when either
    ///   digest algorithm is SHA-1 or an excluded algorithm.
    /// - [`ErrorKind::InvalidInput`] when `message_digest` does not have
    ///   the output length of `digest_algorithm`, and for an optional
    ///   attribute outside its syntax: an empty string, a signer location
    ///   with no field, or a postal address that does not have 1 to 6
    ///   lines.
    pub fn build(
        message_digest: &[u8],
        digest_algorithm: DigestAlgorithm,
        signing_time: Option<UnixTime>,
        signing_certificate: &Certificate,
        reference: CertificateReference,
        optional: &OptionalAttributes,
    ) -> Result<Self, Error> {
        if optional.content_time_stamp {
            return Err(Error::new(ErrorKind::NotSupported, CONTENT_TIME_STAMP));
        }
        supported(digest_algorithm)?;
        supported(reference.digest_algorithm)?;
        if message_digest.len() != digest_algorithm.output_len()? {
            return Err(Error::new(ErrorKind::InvalidInput, DIGEST_LENGTH));
        }
        let mut attributes = vec![
            (types::CONTENT_TYPE, known_oid(types::ID_DATA)?),
            (types::MESSAGE_DIGEST, tlv(OCTET_STRING, message_digest)?),
            (
                types::SIGNING_CERTIFICATE_V2,
                signing_certificate_v2(signing_certificate, reference)?,
            ),
        ];
        if let Some(signing_time) = signing_time {
            attributes.push((types::SIGNING_TIME, crate::encoding::time(signing_time)?));
        }
        if let Some(commitment_type) = &optional.commitment_type {
            attributes.push((
                types::COMMITMENT_TYPE,
                constructed(SEQUENCE, &[&oid_der(commitment_type)?])?,
            ));
        }
        if let Some(hints) = &optional.content_hints {
            attributes.push((types::CONTENT_HINTS, content_hints(hints)?));
        }
        if let Some(location) = &optional.signer_location {
            attributes.push((types::SIGNER_LOCATION, signer_location(location)?));
        }
        let mut encoded = Vec::with_capacity(attributes.len());
        for (text, value) in attributes {
            let attribute_type = ObjectIdentifier::known(text).ok_or_else(|| {
                Error::new(
                    ErrorKind::NotSupported,
                    "an object identifier of the tables is not a known identifier",
                )
            })?;
            let der = constructed(SEQUENCE, &[&oid_der(&attribute_type)?, &tlv(SET, &value)?])?;
            encoded.push((
                der,
                Attribute {
                    attribute_type,
                    values: vec![value],
                },
            ));
        }
        encoded.sort_by(|a, b| a.0.cmp(&b.0));
        let (ders, attributes): (Vec<Vec<u8>>, Vec<Attribute>) = encoded.into_iter().unzip();
        Ok(Self {
            der: set_of(SET, ders)?,
            attributes,
            origin: Some(Origin {
                digest_algorithm,
                message_digest: message_digest.to_vec(),
                signing_certificate: signing_certificate.as_der().to_vec(),
            }),
        })
    }

    /// Decodes a DER `SignedAttributes`, a SET OF `Attribute` with the SET
    /// OF tag (RFC 5652, section 5.3), and checks that it encodes again to
    /// the same bytes.
    ///
    /// The input is refused unless it is DER: the set and the values of
    /// each attribute in the order of ITU-T X.690 (02/2021), clause 11.6,
    /// lengths and tag numbers in the fewest octets at every depth, and no
    /// octet after the set. Signed attributes are part of a signed object,
    /// so their size is bounded by the limit of [`InputKind::Document`]
    /// (ADR-0024, rule 1). Each SET OF and SEQUENCE OF read from the input
    /// is counted against [`Limits::collection_elements`] as it is read,
    /// and refused as soon as it has more components: the attributes of
    /// the set, the values of each attribute, the `ESSCertIDv2` and the
    /// policies of signing-certificate-v2, the names of an `issuerSerial`,
    /// the commitment type qualifiers and the lines of a postal address.
    ///
    /// Each attribute type may appear once, with a single value (RFC 5652,
    /// sections 11.1 to 11.3; RFC 5035, section 3; RFC 2634, section 1.3.4;
    /// ETSI EN 319 122-1 V1.3.1, clauses 5.2.3 and 5.2.5), and a second
    /// instance or a second value is refused as soon as it is read, so that
    /// what is allocated does not grow with the number of attributes or of
    /// values. The references of signing-certificate-v2 and the lines of a
    /// postal address are checked one at a time, without a copy of each.
    /// Only the types that [`SignedAttributes::build`] writes are read, and
    /// each value is decoded to its structure and must be the DER of that
    /// structure. Content-type and message-digest are required, since
    /// signedAttrs "MUST contain, at a minimum" both (RFC 5652,
    /// section 5.3); the others are not, so a set without signing-time, as
    /// PAdES writes it, is read. A type that is not read may have no value,
    /// since RFC 5652, section 5.3, sets no size on `attrValues`:
    ///
    /// - content-type: the OBJECT IDENTIFIER `id-data`, the only content
    ///   type supported (ETSI EN 319 122-1 V1.3.1, clause 6.3,
    ///   requirement f);
    /// - message-digest: a primitive OCTET STRING, of any length, since its
    ///   algorithm is the `digestAlgorithm` of the `SignerInfo`, which is
    ///   not part of the set, so its length cannot be checked here;
    /// - signing-time: a UTCTime `YYMMDDHHMMSSZ` for the years 1950 to 2049
    ///   and a GeneralizedTime `YYYYMMDDHHMMSSZ` otherwise, with a valid
    ///   date and time and no fraction (RFC 5652, section 11.3), from 1950
    ///   on;
    /// - signing-certificate-v2: at least one `ESSCertIDv2`, each with a
    ///   digest algorithm that [`DigestAlgorithm::from_der`] reads and that
    ///   [`SignedAttributes::build`] accepts, kept as
    ///   written, so that SHA-2 is read with absent or NULL parameters (RFC
    ///   5754, section 2), but `{id-sha256}` with absent parameters, the
    ///   DEFAULT, is omitted; and an OCTET STRING of the output length of
    ///   that algorithm, SHA-256 when it is absent (RFC 5035, sections 3
    ///   and 4). An `issuerSerial` is read as a SEQUENCE of a non-empty
    ///   SEQUENCE, whose names are not read, and an INTEGER in the fewest
    ///   octets, then refused as not supported (ETSI EN 319 122-1 V1.3.1,
    ///   clause 6.3, requirement g);
    /// - commitment-type-indication: an OBJECT IDENTIFIER without
    ///   qualifiers (ETSI EN 319 122-1 V1.3.1, clause 5.2.3);
    /// - content-hints: an optional non-empty UTF8String and an OBJECT
    ///   IDENTIFIER (RFC 2634, section 2.9);
    /// - signer-location: at least one of the fields `[0]`, `[1]` and `[2]`,
    ///   in order and with EXPLICIT tags, each `DirectoryString` a
    ///   non-empty UTF8String or PrintableString, and one to six lines of
    ///   postal address (ETSI EN 319 122-1 V1.3.1, clause 5.2.5, annex D).
    ///
    /// The decoder is meant for the re-encoding checks of the signed
    /// attributes that sigillum writes. It does not yet read the signed
    /// attributes of signatures made by others: types that sigillum does
    /// not write, such as cms-algorithm-protection and
    /// signature-policy-identifier (ETSI EN 319 122-1 V1.3.1, clauses
    /// 5.2.13 and 5.2.9), are refused as not supported.
    ///
    /// Attributes decoded here cannot make a
    /// [`SignerInfo`](crate::SignerInfo): what is signed is always built
    /// again from the inputs (ADR-0026, decision 6).
    ///
    /// # Errors
    ///
    /// - [`ErrorKind::LimitExceeded`] for more octets than the limit of
    ///   [`InputKind::Document`], before any decoding, for values nested
    ///   deeper than the DER depth of `limits`, and for a digest algorithm
    ///   of an `ESSCertIDv2` above the limit of
    ///   [`InputKind::AlgorithmIdentifier`] in `limits`; and, returned at
    ///   once, for a SET OF or SEQUENCE OF listed above with more
    ///   components than [`Limits::collection_elements`] in `limits`.
    /// - [`ErrorKind::NotSupported`], returned at once, for a tag number or
    ///   an object identifier anywhere in the input that the length walk
    ///   refuses as not supported, and for an attribute type whose object
    ///   identifier [`ObjectIdentifier::from_contents`] refuses as not
    ///   supported.
    /// - [`ErrorKind::NotSupported`], returned only once every value of the
    ///   set has been read, so that a malformed value later in the set is
    ///   refused as malformed: for an attribute type that is not listed
    ///   above, and for a valid value in a form that is not read:
    ///   a content type other than `id-data`, a signing time before 1950,
    ///   signing-certificate-v2 with policies, a
    ///   digest algorithm of an `ESSCertIDv2` that
    ///   [`DigestAlgorithm::from_der`] or [`SignedAttributes::build`] does
    ///   not support, SHA-1 and MD5 included, an `issuerSerial`,
    ///   commitment type qualifiers, and another choice of
    ///   `DirectoryString`.
    ///   An attribute type that is not read is refused as not supported
    ///   whether it appears once or more, and with any number of values.
    /// - [`ErrorKind::Malformed`] for anything else that is not a DER SET
    ///   OF `Attribute` with at least one attribute, and in particular for
    ///   a set without content-type or message-digest, for a type listed
    ///   above that appears more than once, or with no value or more than
    ///   one, and for a `certHash` whose length is not the output length
    ///   of its algorithm.
    pub fn from_der(der: &[u8], limits: &Limits) -> Result<Self, Error> {
        limits.check_input_size(InputKind::Document, der.len())?;
        der_walk::check(der, limits)?;
        let attributes = values::attributes(der, limits)?;
        Ok(Self {
            der: der.to_vec(),
            attributes,
            origin: None,
        })
    }

    /// Returns the DER of the `SignedAttributes` with the SET OF tag: the
    /// bytes over which the digest of the signature is computed (RFC 5652,
    /// section 5.4).
    #[must_use]
    pub fn as_der(&self) -> &[u8] {
        &self.der
    }

    /// Returns the attributes, in the order of the encoding.
    #[must_use]
    pub fn attributes(&self) -> &[Attribute] {
        &self.attributes
    }

    /// Returns what [`build`](Self::build) was given, or `None` for
    /// attributes decoded by [`from_der`](Self::from_der).
    pub(crate) const fn origin(&self) -> Option<&Origin> {
        self.origin.as_ref()
    }
}

fn invalid(message: &'static str) -> Error {
    Error::new(ErrorKind::InvalidInput, message)
}

fn supported(digest: DigestAlgorithm) -> Result<(), Error> {
    if digest.is_supported() {
        Ok(())
    } else {
        Err(Error::new(ErrorKind::NotSupported, DIGEST_NOT_SUPPORTED))
    }
}

/// `SigningCertificateV2 ::= SEQUENCE { certs SEQUENCE OF ESSCertIDv2,
/// policies ... OPTIONAL }` with one `ESSCertIDv2`, without
/// `issuerSerial`, and no `policies` (RFC 5035, sections 3 and 4; ETSI EN
/// 319 122-1 V1.3.1, clause 5.2.2.3).
fn signing_certificate_v2(
    certificate: &Certificate,
    reference: CertificateReference,
) -> Result<Vec<u8>, Error> {
    let digest = reference.digest_algorithm;
    let mut fields = Vec::new();
    if digest != DigestAlgorithm::Sha256 {
        fields.push(digest.to_der()?);
    }
    fields.push(tlv(OCTET_STRING, &digest.digest(certificate.as_der())?)?);
    // No issuerSerial (ETSI EN 319 122-1 V1.3.1, clause 6.3, requirement
    // g); RFC 5035, section 3, allows it to be omitted, since the
    // SignerInfo carries issuerAndSerialNumber.
    let parts: Vec<&[u8]> = fields.iter().map(Vec::as_slice).collect();
    let id = constructed(SEQUENCE, &parts)?;
    let certs = constructed(SEQUENCE, &[&id])?;
    constructed(SEQUENCE, &[&certs])
}

fn utf8(text: &str) -> Result<Vec<u8>, Error> {
    if text.is_empty() {
        return Err(invalid(EMPTY_STRING));
    }
    tlv(UTF8_STRING, text.as_bytes())
}

/// `ContentHints ::= SEQUENCE { contentDescription UTF8String (SIZE
/// (1..MAX)) OPTIONAL, contentType ContentType }` (RFC 2634,
/// section 2.9).
fn content_hints(hints: &ContentHints) -> Result<Vec<u8>, Error> {
    let mut fields = Vec::new();
    if let Some(description) = &hints.description {
        fields.push(utf8(description)?);
    }
    fields.push(oid_der(&hints.content_type)?);
    let parts: Vec<&[u8]> = fields.iter().map(Vec::as_slice).collect();
    constructed(SEQUENCE, &parts)
}

/// `SignerLocation` of ETSI EN 319 122-1 V1.3.1, clause 5.2.5, in a module
/// of EXPLICIT TAGS (annex D), each `DirectoryString` as a UTF8String.
fn signer_location(location: &SignerLocation) -> Result<Vec<u8>, Error> {
    let mut fields = Vec::new();
    if let Some(country) = &location.country {
        fields.push(tlv(context(0), &utf8(country)?)?);
    }
    if let Some(locality) = &location.locality {
        fields.push(tlv(context(1), &utf8(locality)?)?);
    }
    if let Some(postal_address) = &location.postal_address {
        if postal_address.is_empty() || postal_address.len() > 6 {
            return Err(invalid(POSTAL_ADDRESS));
        }
        let lines = postal_address
            .iter()
            .map(|line| utf8(line))
            .collect::<Result<Vec<_>, _>>()?;
        let parts: Vec<&[u8]> = lines.iter().map(Vec::as_slice).collect();
        fields.push(tlv(context(2), &constructed(SEQUENCE, &parts)?)?);
    }
    if fields.is_empty() {
        return Err(invalid(EMPTY_LOCATION));
    }
    let parts: Vec<&[u8]> = fields.iter().map(Vec::as_slice).collect();
    constructed(SEQUENCE, &parts)
}
