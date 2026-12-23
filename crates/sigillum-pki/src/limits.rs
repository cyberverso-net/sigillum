//! Limits on untrusted input and on the evidence loop (ADR-0024, rule 1;
//! ADR-0026, decision 4; threat P2 of the threat model).
//!
//! Every limit has a documented default and a documented maximum. A caller
//! may set any value from zero up to the maximum. A lower value can only
//! refuse more input, so it never weakens a defence. A value above the
//! maximum is refused when it is set, with [`ErrorKind::InvalidInput`].
//! An input or a count that goes beyond its limit is refused with
//! [`ErrorKind::LimitExceeded`].
//!
//! The defaults suit a mobile device that holds the document in memory
//! (ADR-0026, decision 7). The maxima keep every limit within what a 32-bit
//! target, such as `wasm32-unknown-unknown`, can address. Sizes are in
//! bytes and use `u64`, and counts use `u32`, so that the bindings see the
//! same width on every target.

use crate::error::{Error, ErrorKind};

const KIB: u64 = 1024;
const MIB: u64 = 1024 * KIB;
const GIB: u64 = 1024 * MIB;

/// Names a kind of input that has its own size limit.
///
/// More kinds may be added before 1.0, each with its own default and
/// maximum.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum InputKind {
    /// The content to be signed, or a signed object given for
    /// verification: a CMS structure, a PDF file or a JWS. Default 64 MiB,
    /// maximum 1 GiB. Documents are held in memory in phase 1 (ADR-0026,
    /// decision 7). The default leaves room for scanned PDF files on a
    /// mobile device; the maximum is a quarter of the address space of a
    /// 32-bit target.
    Document,
    /// One X.509 certificate in DER, from the signer chain, the context or
    /// a response. Default 64 KiB, maximum 1 MiB. Certificates are usually
    /// a few kilobytes; the default leaves room for large extensions.
    Certificate,
    /// One certificate revocation list in DER (RFC 5280, section 5).
    /// Default 16 MiB, maximum 256 MiB. CRLs of large certification
    /// authorities reach several megabytes.
    Crl,
    /// One OCSP response in DER (RFC 6960, section 4.2). Default 64 KiB,
    /// maximum 1 MiB. A response holds a few certificates at most.
    OcspResponse,
    /// One timestamp token in DER (RFC 3161, section 2.4.2). Default
    /// 64 KiB, maximum 1 MiB. A token holds the certificates of its
    /// timestamping unit at most.
    TimestampToken,
    /// One decoded JOSE header of a JWS (RFC 7515, section 4). Default
    /// 64 KiB, maximum 1 MiB. The unsigned header can carry the
    /// validation data of B-LT in `etsiU` (ETSI TS 119 182-1 V1.2.1,
    /// clause 5.3), each value bounded by its own kind once decoded.
    JoseHeader,
    /// A prepared or assembly state returned by the caller (ADR-0026,
    /// decision 6, point 7). Default 32 MiB, maximum 1 GiB. An assembly
    /// state keeps the evidence of earlier rounds, which can include CRLs,
    /// so a state with a few large CRLs can need more than the default.
    /// The state encoder, [`StateLayout::encode`](crate::StateLayout::encode),
    /// therefore refuses to write a state above this limit, so that
    /// `resume` never meets one. A caller who raises the
    /// [`Crl`](Self::Crl) limit should raise this limit too.
    State,
    /// One `AlgorithmIdentifier` in DER (RFC 5280, section 4.1.1.2), given
    /// to [`DigestAlgorithm::from_der`](crate::DigestAlgorithm::from_der)
    /// or [`SignatureAlgorithm::from_der`](crate::SignatureAlgorithm::from_der).
    /// Default 4 KiB, maximum 64 KiB. The identifiers that sigillum
    /// supports take at most 67 octets, but the parameters of excluded
    /// algorithms, such as DSA domain parameters, take several hundred
    /// octets, and an excluded algorithm is decoded so that a result can
    /// name it.
    AlgorithmIdentifier,
    /// One `SubjectPublicKeyInfo` in DER (RFC 5280, section 4.1.2.7),
    /// given to [`PublicKey::from_der`](crate::PublicKey::from_der) or
    /// [`SignatureAlgorithm::verify`](crate::SignatureAlgorithm::verify).
    /// Default 16 KiB, maximum 64 KiB. The largest key that sigillum
    /// supports, RSA with a modulus of
    /// [`PublicKey::MAXIMUM_RSA_MODULUS_BITS`](crate::PublicKey::MAXIMUM_RSA_MODULUS_BITS)
    /// bits, takes about 1.1 KiB. The default leaves room for the larger
    /// keys of algorithms that sigillum does not support, so that they are
    /// refused as not supported rather than as too large.
    SubjectPublicKeyInfo,
    /// One signature value returned by the key holder, given to the
    /// methods of [`SignatureValue`](crate::SignatureValue) that check or
    /// convert it. Default 4 KiB, maximum 64 KiB. An RSA value is as long
    /// as the modulus, 2 KiB for a key of 16384 bits (RFC 8017,
    /// section 8.1.1), an ECDSA value in DER takes at most 141 octets on
    /// P-521, and an Ed25519 value 64 octets (RFC 8032, section 5.1.6).
    SignatureValue,
    /// One URL of an evidence request, given to
    /// [`EvidenceRequest::new`](crate::EvidenceRequest::new), as taken from
    /// a certificate extension (RFC 5280, sections 4.2.1.13 and 4.2.2.1) or
    /// from the options. Default 4 KiB, maximum 64 KiB. The URLs of
    /// distribution points and access descriptions take some tens of
    /// octets; the default leaves room for long query strings.
    Url,
}

impl InputKind {
    /// Returns the default size limit of this kind, in bytes.
    #[must_use]
    pub const fn default_size(self) -> u64 {
        match self {
            Self::Document => 64 * MIB,
            Self::Certificate | Self::OcspResponse | Self::TimestampToken | Self::JoseHeader => {
                64 * KIB
            }
            Self::Crl => 16 * MIB,
            Self::State => 32 * MIB,
            Self::AlgorithmIdentifier | Self::SignatureValue | Self::Url => 4 * KIB,
            Self::SubjectPublicKeyInfo => 16 * KIB,
        }
    }

    /// Returns the largest size limit that can be set for this kind, in
    /// bytes.
    #[must_use]
    pub const fn maximum_size(self) -> u64 {
        match self {
            Self::Document | Self::State => GIB,
            Self::Certificate | Self::OcspResponse | Self::TimestampToken | Self::JoseHeader => MIB,
            Self::Crl => 256 * MIB,
            Self::AlgorithmIdentifier
            | Self::SubjectPublicKeyInfo
            | Self::SignatureValue
            | Self::Url => 64 * KIB,
        }
    }
}

/// Names an encoding that has its own nesting depth limit.
///
/// More encodings may be added before 1.0, each with its own default and
/// maximum. The depth of PDF arrays and dictionaries comes with the PDF
/// stories, with the other PDF limits of threat P2.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EncodingKind {
    /// DER (ITU-T X.690 (02/2021), clause 10): the nesting of constructed
    /// values. Default 32 levels, maximum 64. The default is the fixed
    /// depth of 32 of the walk of `sigillum-testpki`, against which the
    /// library walk is compared (ADR-0025, rule 5). A certificate nests
    /// about ten levels deep.
    Der,
    /// JSON (RFC 8259, section 9): the nesting of arrays and objects, as
    /// in a JOSE header. Default 32 levels, maximum 64. A JAdES header
    /// nests a few levels deep.
    Json,
}

impl EncodingKind {
    /// Returns the default nesting depth limit of this encoding, in levels.
    #[must_use]
    pub const fn default_depth(self) -> u32 {
        match self {
            Self::Der | Self::Json => 32,
        }
    }

    /// Returns the largest nesting depth limit that can be set for this
    /// encoding, in levels: twice the default, so that decoders that
    /// recurse keep a small stack.
    #[must_use]
    pub const fn maximum_depth(self) -> u32 {
        match self {
            Self::Der | Self::Json => 64,
        }
    }
}

/// Holds the limits that bound one operation.
///
/// `Limits` is `Copy`: it holds numbers only.
///
/// [`Limits::new`] and [`Limits::default`] give the documented defaults.
/// Each `with_` method sets one limit and refuses a value above its
/// maximum.
///
/// The sizes and the nesting depths bound each input as it is decoded. The
/// number of evidence rounds and the number of evidence requests are
/// counted over the whole signing operation, across `assemble` and every
/// `resume`, as ADR-0017, rule 3, bounds requests per operation. The
/// assembly state carries the counts from one call to the next (ADR-0026,
/// decision 6, points 4 and 5). The library does not trust that state, so
/// the bound holds as long as the caller's loop passes the state on
/// without altering it. A caller that alters it only runs more requests
/// that it performs itself. The driver `sign_with` keeps its own count
/// outside the state.
///
/// The number of certificates of the signer chain, and the size of each,
/// are bounded too, before the chain is copied or decoded
/// ([`check_signer_chain`](Self::check_signer_chain)).
///
/// The search for certification paths is bounded by the number of
/// certificates of a path, by its work in signature verifications and
/// issuers taken, and by the number of certificates it takes from the
/// context and the signed object
/// ([`path_length`](Self::path_length),
/// [`path_candidates`](Self::path_candidates) and
/// [`path_certificates`](Self::path_certificates)).
///
/// The number of components of one SET OF or SEQUENCE OF that a decoder of
/// `sigillum-cms` accepts is bounded too
/// ([`collection_elements`](Self::collection_elements) and
/// [`check_collection_elements`](Self::check_collection_elements)).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Limits {
    der_depth: u32,
    json_depth: u32,
    rounds: u32,
    requests: u32,
    response_size: u64,
    chain_length: u32,
    path_length: u32,
    path_candidates: u32,
    path_certificates: u32,
    collection_elements: u32,
    document: u64,
    certificate: u64,
    crl: u64,
    ocsp_response: u64,
    timestamp_token: u64,
    jose_header: u64,
    state: u64,
    algorithm_identifier: u64,
    subject_public_key_info: u64,
    signature_value: u64,
    url: u64,
}

impl Limits {
    /// The default number of evidence rounds of one signing operation: 8.
    /// B-LT needs a timestamp, the revocation data of the signer chain and
    /// of the evidence, and possibly missing certificates of each, which
    /// fit in a few rounds.
    pub const DEFAULT_ROUNDS: u32 = 8;
    /// The largest number of evidence rounds that can be set: 32.
    pub const MAXIMUM_ROUNDS: u32 = 32;
    /// The default number of evidence requests of one signing operation,
    /// over all its rounds: 32 (ADR-0017, rule 3).
    pub const DEFAULT_REQUESTS: u32 = 32;
    /// The largest number of evidence requests that can be set: 256.
    pub const MAXIMUM_REQUESTS: u32 = 256;
    /// The default maximum size of one fetched response, in bytes: 16 MiB,
    /// the default size of a CRL (ADR-0017, rule 8). It bounds any response
    /// that a fetcher returns, and the decoded response is also bounded by
    /// the size of its own kind. How an evidence request states its bound
    /// is left to the evidence loop (#145).
    pub const DEFAULT_RESPONSE_SIZE: u64 = 16 * MIB;
    /// The largest response size that can be set, in bytes: 256 MiB, the
    /// maximum size of a CRL.
    pub const MAXIMUM_RESPONSE_SIZE: u64 = 256 * MIB;
    /// The default number of certificates of the signer chain: 8. A chain
    /// from an end-entity certificate to a qualified trust anchor has
    /// three or four certificates.
    pub const DEFAULT_CHAIN_LENGTH: u32 = 8;
    /// The largest number of certificates of the signer chain that can be
    /// set: 32.
    pub const MAXIMUM_CHAIN_LENGTH: u32 = 32;
    /// The default number of certificates of a certification path, the
    /// target and the trust anchor included: 8, as for the signer chain.
    /// A path from an end-entity certificate to a qualified trust anchor
    /// has three or four certificates, and a cross-certificate adds one.
    pub const DEFAULT_PATH_LENGTH: u32 = 8;
    /// The largest number of certificates of a certification path that
    /// can be set: 32, as for the signer chain.
    pub const MAXIMUM_PATH_LENGTH: u32 = 32;
    /// The default amount of work of the search for the certification
    /// paths of one certificate, over all its paths: 1024 units, one for
    /// each certificate searched, each signature verification and each
    /// issuer taken. A path of three certificates with one issuer at each
    /// step takes five, and a hierarchy with renewed keys and
    /// cross-certificates a few tens. The default is four times
    /// [`DEFAULT_PATH_CERTIFICATES`](Self::DEFAULT_PATH_CERTIFICATES). The
    /// paths made only of certificates of the context come before any
    /// through an embedded certificate, and the shortest first, so a true
    /// path of `k` intermediates supplied in the context comes first at
    /// 4 × `k` + 1 units, whatever the certificates of the signed object.
    /// Once such a path is given, a search through embedded certificates
    /// that reaches the bound ends without a refusal, and records it. A
    /// true path embedded after `n` copies of its first intermediate,
    /// under an issuer name held by `n` certificates of distinct keys, the
    /// case of residual risk 12 of `docs/design/threat-model.md`, costs
    /// 2 × `n` + 5 units before it is given with one intermediate. With two
    /// it costs `n` × `n` + 3 × `n` + 9 units, beyond this default from
    /// `n` = 31 (64 certificates) and beyond
    /// [`MAXIMUM_PATH_CANDIDATES`](Self::MAXIMUM_PATH_CANDIDATES) from
    /// `n` = 63 (128 certificates); with three, `n` × `n` + 4 × `n` + 13
    /// units, beyond them from `n` = 30 (63 certificates) and `n` = 62
    /// (127 certificates). Each further intermediate costs more. Giving
    /// every path after the first costs more than `n` × `n` units.
    pub const DEFAULT_PATH_CANDIDATES: u32 = 1024;
    /// The largest amount of work that can be set: 4096 units. Each unit
    /// is at most one signature verification, and the names of all the
    /// candidates are compared at most once for each unit, so that a
    /// search makes at most this many verifications and this many
    /// comparisons of the names of at most
    /// [`MAXIMUM_PATH_CERTIFICATES`](Self::MAXIMUM_PATH_CERTIFICATES)
    /// certificates and the trust anchors (threat P2). The work not
    /// counted goes over the issuers of a certificate at most once for
    /// each number of links and state of the links, and once for each
    /// issuer taken, as the documentation of
    /// [`CertificationPaths`](crate::CertificationPaths) says.
    pub const MAXIMUM_PATH_CANDIDATES: u32 = 4096;
    /// The default number of certificates that the search for
    /// certification paths takes from the context and from the signed
    /// object together: 256. A signed object embeds its chain and the
    /// chains of its evidence, a few tens of certificates.
    pub const DEFAULT_PATH_CERTIFICATES: u32 = 256;
    /// The largest number of such certificates that can be set: 4096,
    /// which with the largest size of a certificate, 1 MiB, bounds what
    /// one search decodes to 4 GiB, and with the default, 64 KiB, to
    /// 256 MiB.
    pub const MAXIMUM_PATH_CERTIFICATES: u32 = 4096;
    /// The default number of components of one SET OF or SEQUENCE OF that
    /// a decoder accepts: 256. The signed attributes of CAdES and PAdES
    /// hold about ten attributes, each with one value, and the
    /// signing-certificate-v2 attribute holds one identifier for each
    /// certificate it references.
    pub const DEFAULT_COLLECTION_ELEMENTS: u32 = 256;
    /// The largest number of components of one SET OF or SEQUENCE OF that
    /// can be set: 65536.
    pub const MAXIMUM_COLLECTION_ELEMENTS: u32 = 65_536;

    /// Creates the limits with every default.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            der_depth: EncodingKind::Der.default_depth(),
            json_depth: EncodingKind::Json.default_depth(),
            rounds: Self::DEFAULT_ROUNDS,
            requests: Self::DEFAULT_REQUESTS,
            response_size: Self::DEFAULT_RESPONSE_SIZE,
            chain_length: Self::DEFAULT_CHAIN_LENGTH,
            path_length: Self::DEFAULT_PATH_LENGTH,
            path_candidates: Self::DEFAULT_PATH_CANDIDATES,
            path_certificates: Self::DEFAULT_PATH_CERTIFICATES,
            collection_elements: Self::DEFAULT_COLLECTION_ELEMENTS,
            document: InputKind::Document.default_size(),
            certificate: InputKind::Certificate.default_size(),
            crl: InputKind::Crl.default_size(),
            ocsp_response: InputKind::OcspResponse.default_size(),
            timestamp_token: InputKind::TimestampToken.default_size(),
            jose_header: InputKind::JoseHeader.default_size(),
            state: InputKind::State.default_size(),
            algorithm_identifier: InputKind::AlgorithmIdentifier.default_size(),
            subject_public_key_info: InputKind::SubjectPublicKeyInfo.default_size(),
            signature_value: InputKind::SignatureValue.default_size(),
            url: InputKind::Url.default_size(),
        }
    }

    /// Returns the nesting depth limit of `encoding`: the deepest nesting
    /// that its decoder accepts. It bounds nesting only.
    #[must_use]
    pub const fn depth(&self, encoding: EncodingKind) -> u32 {
        match encoding {
            EncodingKind::Der => self.der_depth,
            EncodingKind::Json => self.json_depth,
        }
    }

    /// Sets the nesting depth limit of `encoding`.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidInput`] if `depth` is above
    /// [`EncodingKind::maximum_depth`] for `encoding`.
    pub fn with_depth(mut self, encoding: EncodingKind, depth: u32) -> Result<Self, Error> {
        if depth > encoding.maximum_depth() {
            return Err(above_maximum(match encoding {
                EncodingKind::Der => "the DER nesting depth limit is above its maximum",
                EncodingKind::Json => "the JSON nesting depth limit is above its maximum",
            }));
        }
        let field = match encoding {
            EncodingKind::Der => &mut self.der_depth,
            EncodingKind::Json => &mut self.json_depth,
        };
        *field = depth;
        Ok(self)
    }

    /// Returns the largest number of evidence rounds of one signing
    /// operation, counted over all its calls.
    #[must_use]
    pub const fn rounds(&self) -> u32 {
        self.rounds
    }

    /// Sets the largest number of evidence rounds. Zero allows no round, so
    /// every evidence must come from the context.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidInput`] if `rounds` is above
    /// [`MAXIMUM_ROUNDS`](Self::MAXIMUM_ROUNDS).
    pub fn with_rounds(mut self, rounds: u32) -> Result<Self, Error> {
        if rounds > Self::MAXIMUM_ROUNDS {
            return Err(above_maximum(
                "the evidence round limit is above its maximum",
            ));
        }
        self.rounds = rounds;
        Ok(self)
    }

    /// Returns the largest number of evidence requests of one signing
    /// operation, counted over all its rounds and calls (ADR-0017, rule 3).
    #[must_use]
    pub const fn requests(&self) -> u32 {
        self.requests
    }

    /// Sets the largest number of evidence requests. Zero allows no
    /// request.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidInput`] if `requests` is above
    /// [`MAXIMUM_REQUESTS`](Self::MAXIMUM_REQUESTS).
    pub fn with_requests(mut self, requests: u32) -> Result<Self, Error> {
        if requests > Self::MAXIMUM_REQUESTS {
            return Err(above_maximum(
                "the evidence request limit is above its maximum",
            ));
        }
        self.requests = requests;
        Ok(self)
    }

    /// Returns the largest size of any response that a fetcher returns, in
    /// bytes (ADR-0017, rule 8).
    #[must_use]
    pub const fn response_size(&self) -> u64 {
        self.response_size
    }

    /// Sets the largest size of one fetched response, in bytes.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidInput`] if `bytes` is above
    /// [`MAXIMUM_RESPONSE_SIZE`](Self::MAXIMUM_RESPONSE_SIZE).
    pub fn with_response_size(mut self, bytes: u64) -> Result<Self, Error> {
        if bytes > Self::MAXIMUM_RESPONSE_SIZE {
            return Err(above_maximum(
                "the response size limit is above its maximum",
            ));
        }
        self.response_size = bytes;
        Ok(self)
    }

    /// Returns the largest number of certificates of the signer chain.
    #[must_use]
    pub const fn chain_length(&self) -> u32 {
        self.chain_length
    }

    /// Sets the largest number of certificates of the signer chain. Zero
    /// refuses every chain that is not empty.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidInput`] if `certificates` is above
    /// [`MAXIMUM_CHAIN_LENGTH`](Self::MAXIMUM_CHAIN_LENGTH).
    pub fn with_chain_length(mut self, certificates: u32) -> Result<Self, Error> {
        if certificates > Self::MAXIMUM_CHAIN_LENGTH {
            return Err(above_maximum(
                "the signer chain length limit is above its maximum",
            ));
        }
        self.chain_length = certificates;
        Ok(self)
    }

    /// Returns the largest number of certificates of a certification
    /// path, the target and the trust anchor included
    /// ([`CertificationPaths`](crate::CertificationPaths)).
    #[must_use]
    pub const fn path_length(&self) -> u32 {
        self.path_length
    }

    /// Sets the largest number of certificates of a certification path.
    /// One allows only a target that is itself a trust anchor, and zero
    /// allows no path.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidInput`] if `certificates` is above
    /// [`MAXIMUM_PATH_LENGTH`](Self::MAXIMUM_PATH_LENGTH).
    pub fn with_path_length(mut self, certificates: u32) -> Result<Self, Error> {
        if certificates > Self::MAXIMUM_PATH_LENGTH {
            return Err(above_maximum(
                "the certification path length limit is above its maximum",
            ));
        }
        self.path_length = certificates;
        Ok(self)
    }

    /// Returns the largest amount of work of the search for the
    /// certification paths of one certificate, over all its paths: one
    /// unit for each certificate explored, one for each signature
    /// verification and one for each issuer taken
    /// ([`CertificationPaths`](crate::CertificationPaths)).
    #[must_use]
    pub const fn path_candidates(&self) -> u32 {
        self.path_candidates
    }

    /// Sets the largest amount of work of one search for certification
    /// paths. Zero refuses every search that verifies a signature or
    /// takes an issuer.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidInput`] if `candidates` is above
    /// [`MAXIMUM_PATH_CANDIDATES`](Self::MAXIMUM_PATH_CANDIDATES).
    pub fn with_path_candidates(mut self, candidates: u32) -> Result<Self, Error> {
        if candidates > Self::MAXIMUM_PATH_CANDIDATES {
            return Err(above_maximum(
                "the certification path candidate limit is above its maximum",
            ));
        }
        self.path_candidates = candidates;
        Ok(self)
    }

    /// Returns the largest number of certificates of the context and
    /// embedded certificates together that one search for certification
    /// paths takes, counted before they are decoded
    /// ([`CertificationPaths`](crate::CertificationPaths)). The trust
    /// anchors are not counted.
    #[must_use]
    pub const fn path_certificates(&self) -> u32 {
        self.path_certificates
    }

    /// Sets the largest number of certificates of the context and
    /// embedded certificates of one search for certification paths. Zero
    /// allows only the trust anchors.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidInput`] if `certificates` is above
    /// [`MAXIMUM_PATH_CERTIFICATES`](Self::MAXIMUM_PATH_CERTIFICATES).
    pub fn with_path_certificates(mut self, certificates: u32) -> Result<Self, Error> {
        if certificates > Self::MAXIMUM_PATH_CERTIFICATES {
            return Err(above_maximum(
                "the certification path certificate limit is above its maximum",
            ));
        }
        self.path_certificates = certificates;
        Ok(self)
    }

    /// Returns the largest number of components of one SET OF or SEQUENCE
    /// OF that a decoder of `sigillum-cms` accepts (ADR-0024; threat P2):
    /// the signed and unsigned attributes, the values of one attribute,
    /// the certificate identifiers of one attribute, and the sets of
    /// SignedData. Each SET OF or SEQUENCE OF is counted on its own. The
    /// entries of a CRL and the certificates of a certification path keep
    /// their own bounds: [`response_size`](Self::response_size), the size
    /// limits of [`InputKind`] and
    /// [`path_certificates`](Self::path_certificates).
    #[must_use]
    pub const fn collection_elements(&self) -> u32 {
        self.collection_elements
    }

    /// Sets the largest number of components of one SET OF or SEQUENCE
    /// OF. Zero allows only empty ones.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidInput`] if `elements` is above
    /// [`MAXIMUM_COLLECTION_ELEMENTS`](Self::MAXIMUM_COLLECTION_ELEMENTS).
    pub fn with_collection_elements(mut self, elements: u32) -> Result<Self, Error> {
        if elements > Self::MAXIMUM_COLLECTION_ELEMENTS {
            return Err(above_maximum(
                "the element count limit is above its maximum",
            ));
        }
        self.collection_elements = elements;
        Ok(self)
    }

    /// Checks the number of components of one SET OF or SEQUENCE OF
    /// against the element count limit, as they are decoded and before
    /// they are collected, so that memory stays bounded (ADR-0024).
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LimitExceeded`] if `count` is above the limit.
    pub fn check_collection_elements(&self, count: usize) -> Result<(), Error> {
        match u32::try_from(count) {
            Ok(count) if count <= self.collection_elements => Ok(()),
            _ => Err(Error::new(
                ErrorKind::LimitExceeded,
                "the value has more components than its limit",
            )),
        }
    }

    /// Checks the signer chain against the chain length limit, then each
    /// certificate against the size limit of
    /// [`InputKind::Certificate`], before the chain is copied or decoded
    /// (ADR-0024, rule 1). It reads the lengths only, so a chain that
    /// passes may still be refused when its certificates are decoded.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LimitExceeded`] if the chain has more certificates
    /// than the limit, or if a certificate is larger than its size limit.
    pub fn check_signer_chain(&self, chain: &[Vec<u8>]) -> Result<(), Error> {
        if u32::try_from(chain.len()).map_or(true, |len| len > self.chain_length) {
            return Err(Error::new(
                ErrorKind::LimitExceeded,
                "the signer chain has more certificates than its limit",
            ));
        }
        chain.iter().try_for_each(|certificate| {
            self.check_input_size(InputKind::Certificate, certificate.len())
        })
    }

    /// Returns the size limit of one input of `kind`, in bytes.
    #[must_use]
    pub const fn input_size(&self, kind: InputKind) -> u64 {
        match kind {
            InputKind::Document => self.document,
            InputKind::Certificate => self.certificate,
            InputKind::Crl => self.crl,
            InputKind::OcspResponse => self.ocsp_response,
            InputKind::TimestampToken => self.timestamp_token,
            InputKind::JoseHeader => self.jose_header,
            InputKind::State => self.state,
            InputKind::AlgorithmIdentifier => self.algorithm_identifier,
            InputKind::SubjectPublicKeyInfo => self.subject_public_key_info,
            InputKind::SignatureValue => self.signature_value,
            InputKind::Url => self.url,
        }
    }

    /// Sets the size limit of one input of `kind`, in bytes. Zero refuses
    /// every input of that kind that is not empty.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidInput`] if `bytes` is above
    /// [`InputKind::maximum_size`] for `kind`.
    pub fn with_input_size(mut self, kind: InputKind, bytes: u64) -> Result<Self, Error> {
        if bytes > kind.maximum_size() {
            return Err(above_maximum("the input size limit is above its maximum"));
        }
        let field = match kind {
            InputKind::Document => &mut self.document,
            InputKind::Certificate => &mut self.certificate,
            InputKind::Crl => &mut self.crl,
            InputKind::OcspResponse => &mut self.ocsp_response,
            InputKind::TimestampToken => &mut self.timestamp_token,
            InputKind::JoseHeader => &mut self.jose_header,
            InputKind::State => &mut self.state,
            InputKind::AlgorithmIdentifier => &mut self.algorithm_identifier,
            InputKind::SubjectPublicKeyInfo => &mut self.subject_public_key_info,
            InputKind::SignatureValue => &mut self.signature_value,
            InputKind::Url => &mut self.url,
        };
        *field = bytes;
        Ok(self)
    }

    /// Checks the length of one input of `kind` against its size limit,
    /// before any decoding (ADR-0024, rule 1).
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LimitExceeded`] if `len` is above the limit.
    pub fn check_input_size(&self, kind: InputKind, len: usize) -> Result<(), Error> {
        match u64::try_from(len) {
            Ok(len) if len <= self.input_size(kind) => Ok(()),
            _ => Err(Error::new(
                ErrorKind::LimitExceeded,
                "the input is larger than its size limit",
            )),
        }
    }
}

impl Default for Limits {
    fn default() -> Self {
        Self::new()
    }
}

const fn above_maximum(message: &'static str) -> Error {
    Error::new(ErrorKind::InvalidInput, message)
}
