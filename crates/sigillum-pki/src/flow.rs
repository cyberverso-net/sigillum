//! The types of the signing flow shared by every format crate, and the
//! driver [`sign_with`] (ADR-0026, decisions 1, 2 and 5; ADR-0005).
//!
//! Each format crate exposes `prepare`, `assemble` and `resume`, with the
//! same parameters in the same order (ADR-0026, decision 1), and
//! implements [`SigningFlow`] by delegating to them:
//!
//! 1. `prepare` returns a [`Prepared`]: the data to be signed, its digest
//!    where the signature algorithm uses one, the signature algorithm and
//!    the prepared state.
//! 2. The caller has the key holder sign the data or the digest, and
//!    states the encoding of the [`SignatureValue`] it returns.
//! 3. `assemble` takes the prepared state, the inputs again and the
//!    signature value, and returns an [`Assembly`]: the signed object, or
//!    the evidence requests of a round with the assembly state.
//! 4. `resume` takes the assembly state, the inputs again and the
//!    responses, and returns the next [`Assembly`].
//!
//! The [`Signer`] and [`Fetcher`](crate::Fetcher) traits, with
//! [`sign_with`], run these steps in sequence for Rust callers whose key
//! holder and network access block. The bindings call the steps
//! themselves (ADR-0026, decision 10).
//!
//! The result of creation can be extended without a breaking change
//! (ADR-0029, decisions 5 and 6): [`Prepared`], [`Assembly`],
//! [`EvidenceNeeded`] and [`SignedObject`] are `#[non_exhaustive]`, the
//! structures have no public field, and they are read through methods.

use crate::algorithm::{DigestAlgorithm, SignatureAlgorithm};
use crate::context::Context;
use crate::error::{Error, ErrorKind};
use crate::evidence::{EvidenceRequest, EvidenceResponse, Fetcher};
use crate::limits::Limits;
use crate::signature_value::SignatureValue;

const NO_DIGEST: &str = "the signature algorithm signs the data itself, without a digest";
const NO_REQUESTS: &str = "a round of evidence has no request";
const DUPLICATE_ID: &str = "two requests of a round have the same identifier";
const OTHER_ALGORITHM: &str =
    "the key holder states another signature algorithm than the prepared data";
const ROUND_LIMIT: &str = "the evidence round limit is reached";
const REQUEST_LIMIT: &str = "the evidence request limit is reached";
const RESPONSE_LIMIT: &str = "a fetched response is larger than its maximum size";
const REQUEST_BOUND: &str = "a request allows a response above the response size limit";

/// Names a form of the input that a key holder signs (ADR-0026,
/// decision 5).
///
/// More forms can be added without a breaking change, such as the
/// message representative of FIPS 204 for ML-DSA (ADR-0029, decision 4),
/// beside the data and the digest.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SigningInputForm {
    /// The data to be signed, in full. Every signature algorithm offers
    /// it.
    Data,
    /// The digest of the data to be signed, for a key holder that computes
    /// no digest, such as a remote service of the Cloud Signature
    /// Consortium API. Only an algorithm that uses a digest offers it, not
    /// Ed25519.
    Digest,
}

/// Holds the input that a key holder signs, in one of the forms of
/// [`SigningInputForm`] (ADR-0026, decision 5).
///
/// More forms can be added without a breaking change, as for
/// [`SigningInputForm`], and more fields to the [`Digest`](Self::Digest) form, which is
/// `#[non_exhaustive]`. A key holder reads it with `..`:
///
/// ```
/// # use sigillum_pki::{DigestAlgorithm, SigningInput};
/// fn digest<'a>(input: SigningInput<'a>) -> Option<&'a [u8]> {
///     match input {
///         SigningInput::Digest {
///             algorithm: DigestAlgorithm::Sha256,
///             digest,
///             ..
///         } => Some(digest),
///         _ => None,
///     }
/// }
/// ```
///
/// It cannot be built outside sigillum:
///
/// ```compile_fail,E0639
/// # use sigillum_pki::{DigestAlgorithm, SigningInput};
/// let input = SigningInput::Digest {
///     algorithm: DigestAlgorithm::Sha256,
///     digest: &[0; 32],
/// };
/// ```
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SigningInput<'a> {
    /// The data to be signed, in full.
    Data(&'a [u8]),
    /// The digest of the data to be signed.
    #[non_exhaustive]
    Digest {
        /// The digest algorithm of the signature algorithm.
        algorithm: DigestAlgorithm,
        /// The digest.
        digest: &'a [u8],
    },
}

/// Holds what `prepare` gives the caller for the key holder, and the
/// prepared state (ADR-0026, decision 5).
///
/// It carries the data to be signed in full, its digest and the digest
/// algorithm when the signature algorithm uses one, the signature
/// algorithm, and the prepared state. The caller passes to the key holder
/// whichever form it accepts, through
/// [`signing_input`](Self::signing_input), and stores the state as bytes
/// for `assemble`.
///
/// The state is opaque to the caller, but not secret and not
/// authenticated. It is never authoritative: `assemble` recomputes
/// everything that is signed from the inputs given again (ADR-0026,
/// decision 6).
///
/// `Prepared` is `#[non_exhaustive]` and has no public field, so that
/// fields can be added without a breaking change: the message
/// representative of FIPS 204 for ML-DSA (ADR-0029, decision 4), or the
/// algorithm inventory of ADR-0029, decision 6. It is read through
/// methods:
///
/// ```
/// # use sigillum_pki::{Prepared, SigningInputForm};
/// fn for_the_key_holder(prepared: &Prepared) -> Option<(Vec<u8>, Vec<u8>)> {
///     let digest = prepared.digest()?.to_vec();
///     let state = prepared.state().to_vec();
///     let _input = prepared.signing_input(SigningInputForm::Digest).ok()?;
///     Some((digest, state))
/// }
/// ```
///
/// It cannot be built or destructured by name outside sigillum:
///
/// ```compile_fail,E0451
/// # use sigillum_pki::Prepared;
/// fn data(prepared: Prepared) -> Vec<u8> {
///     let Prepared { data_to_sign, .. } = prepared;
///     data_to_sign
/// }
/// ```
///
/// ```compile_fail,E0451
/// # use sigillum_pki::{Prepared, SignatureAlgorithm};
/// let prepared = Prepared {
///     data_to_sign: Vec::new(),
///     digest: None,
///     signature_algorithm: SignatureAlgorithm::Ed25519,
///     state: Vec::new(),
/// };
/// ```
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Prepared {
    data_to_sign: Vec<u8>,
    digest: Option<(DigestAlgorithm, Vec<u8>)>,
    signature_algorithm: SignatureAlgorithm,
    state: Vec<u8>,
}

impl Prepared {
    /// Creates the result of `prepare`, for a format crate, from the data
    /// to be signed, the signature algorithm and the encoded prepared
    /// state. The digest is computed here, with the digest algorithm of
    /// the signature algorithm, so that it is always the digest of the
    /// data.
    ///
    /// It is meant for the format crates, not for callers, which receive
    /// a `Prepared` from `prepare`. A constructor that also takes the
    /// signer's public key, from which the message representative of
    /// FIPS 204 is computed for ML-DSA (ADR-0029, decision 4), can be
    /// added beside it without a breaking change.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::NotSupported`] for an algorithm that sigillum
    /// recognises and excludes.
    pub fn new(
        data_to_sign: Vec<u8>,
        signature_algorithm: SignatureAlgorithm,
        state: Vec<u8>,
    ) -> Result<Self, Error> {
        let digest = match signature_algorithm.digest_algorithm()? {
            Some(algorithm) => Some((algorithm, algorithm.digest(&data_to_sign)?)),
            None => None,
        };
        Ok(Self {
            data_to_sign,
            digest,
            signature_algorithm,
            state,
        })
    }

    /// Returns the data to be signed, in full.
    #[must_use]
    pub fn data_to_sign(&self) -> &[u8] {
        &self.data_to_sign
    }

    /// Returns the digest of the data to be signed, or `None` for an
    /// algorithm that signs the data itself, such as Ed25519.
    #[must_use]
    pub fn digest(&self) -> Option<&[u8]> {
        self.digest.as_ref().map(|(_, digest)| digest.as_slice())
    }

    /// Returns the digest algorithm of the digest, or `None` for an
    /// algorithm that signs the data itself, such as Ed25519.
    #[must_use]
    pub fn digest_algorithm(&self) -> Option<DigestAlgorithm> {
        self.digest.as_ref().map(|(algorithm, _)| *algorithm)
    }

    /// Returns the signature algorithm, from the closed list of sigillum.
    #[must_use]
    pub const fn signature_algorithm(&self) -> SignatureAlgorithm {
        self.signature_algorithm
    }

    /// Returns the prepared state, which the caller gives to `assemble`
    /// unchanged.
    #[must_use]
    pub fn state(&self) -> &[u8] {
        &self.state
    }

    /// Returns the prepared state, consuming the result.
    #[must_use]
    pub fn into_state(self) -> Vec<u8> {
        self.state
    }

    /// Returns the input for the key holder in `form`.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidInput`] for the digest form with an algorithm
    /// that signs the data itself, such as Ed25519, for which only the
    /// full data is offered (ADR-0026, decision 5).
    pub fn signing_input(&self, form: SigningInputForm) -> Result<SigningInput<'_>, Error> {
        match (form, &self.digest) {
            (SigningInputForm::Data, _) => Ok(SigningInput::Data(&self.data_to_sign)),
            (SigningInputForm::Digest, Some((algorithm, digest))) => Ok(SigningInput::Digest {
                algorithm: *algorithm,
                digest,
            }),
            (SigningInputForm::Digest, None) => Err(Error::new(ErrorKind::InvalidInput, NO_DIGEST)),
        }
    }
}

/// Holds a key holder that signs synchronously, for the driver
/// [`sign_with`] (ADR-0005; ADR-0026, decisions 2 and 5).
///
/// It gives the signer chain, the signing certificate followed by its
/// issuers as DER, and the signature algorithm, and signs the input in
/// the form it states. It returns the value with its encoding stated,
/// which the library never guesses from the bytes (ADR-0026,
/// decision 5). The format crate checks the value against the data and
/// the key of the signing certificate before it uses it (ADR-0017,
/// rule 1), so a value made with another key is refused.
///
/// The bindings do not use this trait (ADR-0026, decision 10).
pub trait Signer {
    /// Returns the signer chain: the signing certificate followed by its
    /// issuers, each as DER.
    fn signer_chain(&self) -> &[Vec<u8>];

    /// Returns the signature algorithm of the key holder. The driver
    /// refuses to sign when it differs from the algorithm that `prepare`
    /// chose from the options.
    fn signature_algorithm(&self) -> SignatureAlgorithm;

    /// Returns the form of the input that the key holder signs. The data
    /// in full by default.
    fn input_form(&self) -> SigningInputForm {
        SigningInputForm::Data
    }

    /// Signs the input, given in the form of
    /// [`input_form`](Self::input_form), and returns the signature value
    /// with its encoding stated.
    ///
    /// # Errors
    ///
    /// Any error of the key holder, which the driver returns unchanged.
    fn sign(&mut self, input: SigningInput<'_>) -> Result<SignatureValue, Error>;
}

/// Names the level that a signature reached, as far as its evidence goes
/// (ADR-0026, decision 2).
///
/// The level reached can be lower than the level requested, only where
/// the context accepts it (ADR-0017, rule 7). More levels, such as LTA,
/// can be added without a breaking change.
///
/// One type serves every format. A format that does not implement a
/// level refuses a request for it as not supported
/// ([`ErrorKind::NotSupported`](crate::ErrorKind::NotSupported)).
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SignatureLevel {
    /// No trusted time and no validation data: B-B of the baseline
    /// profiles, or the BES forms of CAdES and PAdES.
    B,
    /// A signature timestamp, as at B-T.
    T,
    /// A signature timestamp and the validation data of the signer chain
    /// and of the timestamp, as at B-LT.
    Lt,
}

/// Holds the result of a signing operation that completed: the signed
/// object and the level it reached (ADR-0026, decision 2).
///
/// The object is complete and encoded: a CMS structure, a PDF file or a
/// JWS in the requested serialisation (ADR-0026, decision 7).
///
/// `SignedObject` is `#[non_exhaustive]` and has no public field, so that
/// the algorithm inventory of ADR-0029, decision 6, and the statement of
/// conformance to the profile of decision 5 can be added later without
/// a breaking change. It is read through methods:
///
/// ```
/// # use sigillum_pki::{SignatureLevel, SignedObject};
/// let signed = SignedObject::new(vec![0x30, 0x00], SignatureLevel::B);
/// assert_eq!(signed.level(), SignatureLevel::B);
/// assert_eq!(signed.object(), [0x30, 0x00]);
/// ```
///
/// It cannot be built or destructured by name outside sigillum:
///
/// ```compile_fail,E0451
/// # use sigillum_pki::SignedObject;
/// fn object(signed: SignedObject) -> Vec<u8> {
///     let SignedObject { object, .. } = signed;
///     object
/// }
/// ```
///
/// ```compile_fail,E0451
/// # use sigillum_pki::{SignatureLevel, SignedObject};
/// let signed = SignedObject { object: Vec::new(), level: SignatureLevel::B };
/// ```
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SignedObject {
    object: Vec<u8>,
    level: SignatureLevel,
}

impl SignedObject {
    /// Creates the result of a completed operation, for a format crate.
    ///
    /// It is meant for the format crates, not for callers, which receive
    /// a `SignedObject` from `assemble`, `resume` or
    /// [`sign_with`]. A constructor that also takes the algorithm
    /// inventory of ADR-0029, decision 6, can be added beside it without
    /// a breaking change.
    #[must_use]
    pub const fn new(object: Vec<u8>, level: SignatureLevel) -> Self {
        Self { object, level }
    }

    /// Returns the signed object.
    #[must_use]
    pub fn object(&self) -> &[u8] {
        &self.object
    }

    /// Returns the signed object, consuming the result.
    #[must_use]
    pub fn into_object(self) -> Vec<u8> {
        self.object
    }

    /// Returns the level reached.
    #[must_use]
    pub const fn level(&self) -> SignatureLevel {
        self.level
    }
}

/// Holds one round of evidence requests and the assembly state, which the
/// caller gives to `resume` with the responses (ADR-0026, decisions 2
/// and 6).
///
/// A round holds at least one request, and its requests have distinct
/// identifiers. The caller answers every request with exactly one
/// [`EvidenceResponse`].
///
/// `EvidenceNeeded` is `#[non_exhaustive]` and has no public field, so
/// that the URLs skipped for their scheme can be reported with it, as
/// ADR-0017, rule 3, requires, without a breaking change. It is read
/// through methods, and cannot be destructured by name outside sigillum:
///
/// ```compile_fail,E0451
/// # use sigillum_pki::EvidenceNeeded;
/// fn state(needed: EvidenceNeeded) -> Vec<u8> {
///     let EvidenceNeeded { state, .. } = needed;
///     state
/// }
/// ```
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct EvidenceNeeded {
    requests: Vec<EvidenceRequest>,
    state: Vec<u8>,
}

impl EvidenceNeeded {
    /// Creates a round, for a format crate, from its requests and the
    /// encoded assembly state.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidInput`] for a round without a request, or with
    /// two requests of the same identifier.
    pub fn new(requests: Vec<EvidenceRequest>, state: Vec<u8>) -> Result<Self, Error> {
        if requests.is_empty() {
            return Err(Error::new(ErrorKind::InvalidInput, NO_REQUESTS));
        }
        let mut ids: Vec<_> = requests.iter().map(EvidenceRequest::id).collect();
        ids.sort_unstable();
        if ids.windows(2).any(|pair| pair[0] == pair[1]) {
            return Err(Error::new(ErrorKind::InvalidInput, DUPLICATE_ID));
        }
        Ok(Self { requests, state })
    }

    /// Returns the requests of the round.
    #[must_use]
    pub fn requests(&self) -> &[EvidenceRequest] {
        &self.requests
    }

    /// Returns the assembly state, which the caller gives to `resume`
    /// unchanged.
    #[must_use]
    pub fn state(&self) -> &[u8] {
        &self.state
    }

    /// Returns the assembly state, consuming the round.
    #[must_use]
    pub fn into_state(self) -> Vec<u8> {
        self.state
    }
}

/// Holds the result of `assemble` and `resume`: the evidence requests of
/// another round, or the signed object (ADR-0026, decision 2).
///
/// `Assembly` is `#[non_exhaustive]`, and so are the types of its
/// variants, so a match on it needs a wildcard arm:
///
/// ```compile_fail,E0004
/// # use sigillum_pki::Assembly;
/// fn is_complete(assembly: &Assembly) -> bool {
///     match assembly {
///         Assembly::NeedsEvidence(_) => false,
///         Assembly::Complete(_) => true,
///     }
/// }
/// ```
///
/// ```
/// # use sigillum_pki::Assembly;
/// fn is_complete(assembly: &Assembly) -> bool {
///     matches!(assembly, Assembly::Complete(_))
/// }
/// ```
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Assembly {
    /// The operation needs evidence from the caller: the requests of the
    /// round, and the assembly state for `resume`.
    NeedsEvidence(EvidenceNeeded),
    /// The operation completed: the signed object and the level reached.
    Complete(SignedObject),
}

/// Runs the steps of signature creation for one format, for the driver
/// [`sign_with`] (ADR-0026, decision 2).
///
/// Each format crate implements it by delegating to its free functions
/// `prepare`, `assemble` and `resume`, which remain its primary API
/// (ADR-0026, decision 1). The parameters are those of the free
/// functions, in the same order.
///
/// `prepare`, `assemble` and `resume` are entry points in their own right:
/// a caller of the steps, such as the bindings, does not go through the
/// driver. Each therefore calls
/// [`check_signer_chain`](crate::Limits::check_signer_chain) with the
/// limits of its context on the signer chain it is given, before it copies
/// or decodes the chain (ADR-0024, rule 1), and refuses a chain beyond the
/// limits with [`ErrorKind::LimitExceeded`]. `check_signer_chain` checks
/// lengths only: each step also refuses an empty chain, which reaches no
/// trust anchor, with [`ErrorKind::InvalidInput`].
///
/// [`EvidenceNeeded::new`] checks only that a round is not empty and that
/// its identifiers are distinct. `assemble` and `resume` therefore keep
/// the number of rounds and the running total of requests of the whole
/// operation, counted through the assembly state, within
/// [`Limits::rounds`](crate::Limits::rounds) and
/// [`Limits::requests`](crate::Limits::requests) of their context
/// (ADR-0026, decision 6, point 5). The driver keeps its own count as
/// well, so that a state altered by the caller's storage cannot raise
/// the bound for it.
pub trait SigningFlow {
    /// The content to be signed, as the format takes it: the bytes in
    /// memory, or for detached CAdES their digest (ADR-0026, decision 1).
    type Document: ?Sized;
    /// The format's own options: level, packaging, signature algorithm,
    /// and the attributes or header parameters that the caller sets.
    type Options: ?Sized;

    /// Prepares the data to be signed.
    ///
    /// # Errors
    ///
    /// The errors of the format's `prepare`.
    fn prepare(
        &self,
        document: &Self::Document,
        signer_chain: &[Vec<u8>],
        options: &Self::Options,
        context: &Context,
    ) -> Result<Prepared, Error>;

    /// Assembles the signed object from the prepared state, the inputs
    /// given again and the signature value.
    ///
    /// # Errors
    ///
    /// The errors of the format's `assemble`.
    fn assemble(
        &self,
        prepared_state: &[u8],
        document: &Self::Document,
        signer_chain: &[Vec<u8>],
        options: &Self::Options,
        signature_value: &SignatureValue,
        context: &Context,
    ) -> Result<Assembly, Error>;

    /// Goes on from the assembly state, with the inputs given again and
    /// the responses to the requests of the last round.
    ///
    /// # Errors
    ///
    /// The errors of the format's `resume`.
    fn resume(
        &self,
        assembly_state: &[u8],
        document: &Self::Document,
        signer_chain: &[Vec<u8>],
        options: &Self::Options,
        responses: &[EvidenceResponse],
        context: &Context,
    ) -> Result<Assembly, Error>;
}

/// Creates a signature with a key holder and network access that block:
/// runs `prepare`, the signer, `assemble` and every `resume` round of
/// `flow` (ADR-0026, decision 2; ADR-0005).
///
/// The driver takes the signer chain and the signature algorithm from
/// `signer`, and gives `flow` the same document, chain, options and
/// context at every call, as decision 1 of ADR-0026 requires. It runs, in
/// order:
///
/// 1. a check of the signer chain against [`Limits::chain_length`] and
///    of each certificate against the size limit of
///    [`InputKind::Certificate`], before the chain is copied
///    ([`Limits::check_signer_chain`]);
/// 2. `prepare`;
/// 3. a check that the signature algorithm of `signer` is the one that
///    `prepare` chose from the options, before anything is signed;
/// 4. [`Signer::sign`], with the input in the form that `signer` states;
/// 5. `assemble`, with the value that `signer` returned;
/// 6. while the result is [`Assembly::NeedsEvidence`]: one round, in
///    which each request is given to `fetcher`, in order, and answered
///    with the bytes it returns or with a failure, then `resume` with all
///    the responses.
///
/// The driver keeps its own count of the rounds and of the requests,
/// outside the state, and checks it against [`Limits::rounds`] and
/// [`Limits::requests`] of `context` before it performs the requests of a
/// round (ADR-0026, decision 6, point 5). The format crate also counts
/// through the state, which the caller of the steps may alter; the count
/// of the driver does not depend on the state.
///
/// Before it performs the requests of a round, the driver checks that the
/// [maximum response size](crate::EvidenceRequest::max_response_size) of
/// each is at most [`Limits::response_size`] of `context`, so that the
/// bound `fetcher` reads is the bound that applies (ADR-0017, rule 8). It
/// then checks the size of each response as soon as `fetcher` returns
/// it, against the maximum response size of its request. A larger
/// response ends the operation at once: it is dropped, and no further
/// request is performed. The driver does not change the
/// responses: `resume` checks their size again and validates the evidence
/// (ADR-0017, rules 6 and 8).
///
/// # Errors
///
/// - [`ErrorKind::InvalidInput`] when the signature algorithm of `signer`
///   differs from the one of the prepared data, or when `signer` states
///   the digest form for an algorithm that signs the data itself, such as
///   Ed25519. Nothing is signed.
/// - [`ErrorKind::LimitExceeded`] when the signer chain has more
///   certificates than its limit, or a certificate is larger than its size
///   limit. Nothing is prepared or signed.
/// - [`ErrorKind::LimitExceeded`] when a round would go beyond the round
///   limit, or its requests beyond the request limit, of the limits of
///   `context`. The requests of that round are not performed.
/// - [`ErrorKind::LimitExceeded`] when a request of a round allows a
///   response above the response size limit of `context`. No request of
///   that round is performed.
/// - [`ErrorKind::LimitExceeded`] when `fetcher` returns a response larger
///   than its maximum size. The remaining requests are not performed.
/// - Any error of `prepare`, `assemble` and `resume` of `flow`, and of
///   [`Signer::sign`], unchanged.
///
/// [`Limits::rounds`]: crate::Limits::rounds
/// [`Limits::requests`]: crate::Limits::requests
/// [`Limits::response_size`]: crate::Limits::response_size
/// [`Limits::chain_length`]: crate::Limits::chain_length
/// [`Limits::check_signer_chain`]: crate::Limits::check_signer_chain
/// [`InputKind::Certificate`]: crate::InputKind::Certificate
pub fn sign_with<F, S, T>(
    flow: &F,
    signer: &mut S,
    fetcher: &mut T,
    document: &F::Document,
    options: &F::Options,
    context: &Context,
) -> Result<SignedObject, Error>
where
    F: SigningFlow + ?Sized,
    S: Signer + ?Sized,
    T: Fetcher + ?Sized,
{
    let limits = context.limits();
    let chain = signer.signer_chain();
    limits.check_signer_chain(chain)?;
    let chain = chain.to_vec();
    let prepared = flow.prepare(document, &chain, options, context)?;
    check_signer_algorithm(&prepared, signer.signature_algorithm())?;
    let value = signer.sign(prepared.signing_input(signer.input_form())?)?;
    let mut assembly =
        flow.assemble(prepared.state(), document, &chain, options, &value, context)?;
    let mut rounds: u32 = 0;
    let mut requests: u32 = 0;
    loop {
        let needed = match assembly {
            Assembly::Complete(signed) => return Ok(signed),
            Assembly::NeedsEvidence(needed) => needed,
        };
        rounds = rounds
            .checked_add(1)
            .filter(|rounds| *rounds <= limits.rounds())
            .ok_or_else(|| Error::new(ErrorKind::LimitExceeded, ROUND_LIMIT))?;
        requests = u32::try_from(needed.requests().len())
            .ok()
            .and_then(|count| requests.checked_add(count))
            .filter(|requests| *requests <= limits.requests())
            .ok_or_else(|| Error::new(ErrorKind::LimitExceeded, REQUEST_LIMIT))?;
        needed
            .requests()
            .iter()
            .try_for_each(|request| check_request_bound(request, limits))?;
        let mut responses = Vec::with_capacity(needed.requests().len());
        for request in needed.requests() {
            responses.push(match fetcher.fetch(request) {
                Ok(bytes) => {
                    check_response_size(request, &bytes)?;
                    EvidenceResponse::new(request.id(), bytes)
                }
                Err(_) => EvidenceResponse::failure(request.id()),
            });
        }
        assembly = flow.resume(
            needed.state(),
            document,
            &chain,
            options,
            &responses,
            context,
        )?;
    }
}

/// Checks that a request allows no response above the response size
/// limit of the context, before it is given to a fetcher.
fn check_request_bound(request: &EvidenceRequest, limits: &Limits) -> Result<(), Error> {
    if request.max_response_size() <= limits.response_size() {
        Ok(())
    } else {
        Err(Error::new(ErrorKind::LimitExceeded, REQUEST_BOUND))
    }
}

/// Checks a fetched response against the maximum response size of its
/// request, which [`check_request_bound`] has kept within the response
/// size limit of the context.
fn check_response_size(request: &EvidenceRequest, bytes: &[u8]) -> Result<(), Error> {
    match u64::try_from(bytes.len()) {
        Ok(len) if len <= request.max_response_size() => Ok(()),
        _ => Err(Error::new(ErrorKind::LimitExceeded, RESPONSE_LIMIT)),
    }
}

/// Checks that the key holder states the algorithm of the prepared data.
fn check_signer_algorithm(prepared: &Prepared, algorithm: SignatureAlgorithm) -> Result<(), Error> {
    if prepared.signature_algorithm() == algorithm {
        Ok(())
    } else {
        Err(Error::new(ErrorKind::InvalidInput, OTHER_ALGORITHM))
    }
}

#[cfg(test)]
mod tests;
