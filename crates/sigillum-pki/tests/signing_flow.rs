//! A test format, used only in these tests, that implements the signing
//! flow of `sigillum-pki` with an evidence loop, and the tests of the
//! driver `sign_with` and of the states that it runs over (ADR-0026,
//! decisions 1, 2, 5 and 6).
//!
//! # The test format
//!
//! The signer chain is two values: a certificate, which is the SEC1
//! encoding of a P-256 public key followed by a tag of its issuer, and the
//! trust anchor that issued it. The tag of a value under an anchor is the
//! SHA-256 digest of the anchor followed by the value. It stands for a
//! signature of the anchor: it is checked against the anchors of the
//! context, at every call, as path validation is (decision 1).
//!
//! What is signed is recomputed from the inputs of each call: the signing
//! time of the context, the digest of the document and the digest of the
//! certificate. The options, the level, the packaging and the URLs of the
//! timestamping units, are not signed. The prepared and assembly states
//! keep the digest of the options and of the signer chain (decision 6,
//! point 3).
//!
//! The levels need evidence from the caller:
//!
//! - B needs none;
//! - T needs a timestamp token over the signature value, from the first
//!   timestamping unit of the options that has not failed;
//! - LT needs the token and a bundle of certificates in a first round,
//!   then a revocation list once both have validated.
//!
//! The assembly state keeps the signature value, the round counter, the
//! running total of requests, the pending requests with their identifiers
//! and nonces, the evidence of earlier rounds, one element for each
//! request, and the timestamping units that failed (decision 6, point 4).
//! `resume` validates again every piece of evidence that it takes from the
//! state, with the anchors and the limits of the current context, and
//! recomputes the pending requests from the inputs and that evidence. The
//! requests kept in the state serve only to match the identifiers of the
//! responses, and the nonces only to match a token to its request.
//!
//! Each step checks the signer chain against the chain length limit and
//! the certificate size limit of its context before it reads the chain,
//! as the documentation of `SigningFlow` asks.
//!
//! The round counter of the state counts the rounds issued so far. A
//! counter of zero is `StateMismatch`. A counter above the round limit of
//! the context, whether the state was altered or the limit lowered between
//! calls, is `LimitExceeded`: a value taken from the state never raises a
//! limit (decision 6, point 5).

use std::cell::Cell;
use std::collections::BTreeSet;

use p256::ecdsa::signature::hazmat::PrehashSigner as _;
use p256::ecdsa::signature::{Signer as _, Verifier as _};
use p256::ecdsa::{Signature, SigningKey, VerifyingKey};
use sigillum_pki::{
    Assembly, Context, DigestAlgorithm, EllipticCurve, Error, ErrorKind, EvidenceKind,
    EvidenceNeeded, EvidenceRequest, EvidenceResponse, FetchFailure, Fetcher, InputKind, Limits,
    Prepared, RequestId, SignatureAlgorithm, SignatureEncoding, SignatureLevel, SignatureValue,
    SignedObject, Signer, SigningFlow, SigningInput, SigningInputForm, SourceExtension, StateField,
    StateLayout, StateStep, StateValue, UnixTime, sign_with,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

const FORMAT: &str = "test-flow";
const ALGORITHM: SignatureAlgorithm = SignatureAlgorithm::Ecdsa(DigestAlgorithm::Sha256);

const PREPARED: StateLayout =
    StateLayout::new(FORMAT, 1, StateStep::Prepared, &[StateField::Bytes]);

/// A pending request: its identifier, its kind and its nonce, empty where
/// none was sent.
const PENDING: StateField =
    StateField::Sequence(&[StateField::Integer, StateField::Integer, StateField::Bytes]);
/// Evidence of an earlier round: its kind and its value, one element for
/// each request, a bundle of several certificates as one value.
const HELD: StateField = StateField::Sequence(&[StateField::Integer, StateField::Bytes]);

const CONSISTENCY: usize = 0;
const SIGNATURE: usize = 1;
const ROUNDS: usize = 2;
const TOTAL: usize = 3;
const PENDING_LIST: usize = 4;
const HELD_LIST: usize = 5;
const FAILED_LIST: usize = 6;

const ASSEMBLY: StateLayout = StateLayout::new(
    FORMAT,
    1,
    StateStep::Assembly,
    &[
        StateField::Bytes,
        StateField::Bytes,
        StateField::Integer,
        StateField::Integer,
        StateField::SequenceOf(&PENDING),
        StateField::SequenceOf(&HELD),
        StateField::SequenceOf(&StateField::Integer),
    ],
);

/// The number of a kind of evidence in the state.
const TOKEN: u64 = 0;
const BUNDLE: u64 = 1;
const CRL: u64 = 2;

/// The refusal of the driver when a round would go beyond the round limit.
const ROUND_LIMIT: &str = "the evidence round limit is reached";

const BUNDLE_URL: &str = "http://ca.example/issuers.p7c";
const CRL_URL: &str = "http://ca.example/ca.crl";

#[derive(Debug, Clone, PartialEq, Eq)]
struct Options {
    level: SignatureLevel,
    packaging: u8,
    tsa_urls: Vec<String>,
}

fn options(level: SignatureLevel) -> Options {
    Options {
        level,
        packaging: 0,
        tsa_urls: vec![
            "http://tsa-one.example/".to_owned(),
            "https://tsa-two.example/".to_owned(),
        ],
    }
}

fn mismatch(message: &'static str) -> Error {
    Error::new(ErrorKind::StateMismatch, message)
}

fn rejected(message: &'static str) -> Error {
    Error::new(ErrorKind::EvidenceRejected, message)
}

fn sha256(data: &[u8]) -> Result<Vec<u8>, Error> {
    DigestAlgorithm::Sha256.digest(data)
}

/// The tag that stands for a signature of `anchor` over `value`.
fn tag(anchor: &[u8], value: &[u8]) -> Result<Vec<u8>, Error> {
    let mut input = anchor.to_vec();
    input.extend(value);
    sha256(&input)
}

/// A certificate of `key` issued by `anchor`.
fn certificate(key: &VerifyingKey, anchor: &[u8]) -> Result<Vec<u8>, Error> {
    let mut certificate = key.to_sec1_point(false).as_bytes().to_vec();
    let issued = tag(anchor, &certificate)?;
    certificate.extend(issued);
    Ok(certificate)
}

/// Checks a certificate under `anchor` and returns its key.
fn check_certificate(certificate: &[u8], anchor: &[u8]) -> Option<VerifyingKey> {
    let (key, issued) = certificate.split_at_checked(65)?;
    if tag(anchor, key).ok()?.as_slice() != issued {
        return None;
    }
    VerifyingKey::from_sec1_bytes(key).ok()
}

struct TestFormat;

/// What the inputs of one call give: the key of the signer, the data to
/// be signed and the digest of the unsigned inputs.
struct Inputs {
    key: VerifyingKey,
    data: Vec<u8>,
    consistency: Vec<u8>,
}

impl TestFormat {
    /// Validates the signer chain to an anchor of the context, recomputes
    /// what is signed and the digest of the unsigned inputs.
    fn inputs(
        document: &[u8],
        chain: &[Vec<u8>],
        options: &Options,
        context: &Context,
    ) -> Result<Inputs, Error> {
        let limits = context.limits();
        limits.check_input_size(InputKind::Document, document.len())?;
        let invalid = |message| Error::new(ErrorKind::InvalidInput, message);
        let [certificate, anchor] = chain else {
            return Err(invalid(
                "the signer chain is not a certificate and its anchor",
            ));
        };
        // The sizes of the chain are checked by each step, through
        // `check_signer_chain`, before this point.
        if !context.trust_anchors().contains(anchor) {
            return Err(invalid("the signer chain does not reach an anchor"));
        }
        let key = check_certificate(certificate, anchor)
            .ok_or_else(|| invalid("the signing certificate is not valid"))?;
        let mut data = FORMAT.as_bytes().to_vec();
        data.extend(context.require_signing_time()?.seconds().to_be_bytes());
        data.extend(sha256(document)?);
        data.extend(sha256(certificate)?);
        Ok(Inputs {
            key,
            data,
            consistency: Self::consistency(chain, options)?,
        })
    }

    /// The digest of the options and of the signer chain, which the early
    /// consistency check compares with the state (decision 6, point 3).
    fn consistency(chain: &[Vec<u8>], options: &Options) -> Result<Vec<u8>, Error> {
        let mut unsigned = vec![level_number(options.level), options.packaging];
        for url in &options.tsa_urls {
            unsigned.extend((url.len() as u64).to_be_bytes());
            unsigned.extend(url.as_bytes());
        }
        for value in chain {
            unsigned.extend((value.len() as u64).to_be_bytes());
            unsigned.extend(value);
        }
        sha256(&unsigned)
    }

    /// Verifies a raw P-256 value over the recomputed data with the key of
    /// the signer chain given again (decision 6, point 2).
    fn verify(inputs: &Inputs, raw: &[u8]) -> Result<(), Error> {
        let mismatch = || {
            Error::new(
                ErrorKind::SignatureMismatch,
                "the signature value does not verify",
            )
        };
        let signature = Signature::from_slice(raw).map_err(|_| mismatch())?;
        inputs
            .key
            .verify(&inputs.data, &signature)
            .map_err(|_| mismatch())
    }
}

fn level_number(level: SignatureLevel) -> u8 {
    match level {
        SignatureLevel::B => 0,
        SignatureLevel::T => 1,
        _ => 2,
    }
}

/// One request that the current call derives from its inputs and from the
/// evidence that it has validated.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Need {
    kind: u64,
    /// The timestamping unit, for a token.
    source: usize,
}

/// Evidence validated by the current call, at most one value of each
/// kind.
#[derive(Debug, Default, Clone)]
struct Held {
    values: Vec<(u64, Vec<u8>)>,
}

impl Held {
    fn has(&self, kind: u64) -> bool {
        self.values.iter().any(|(held, _)| *held == kind)
    }
}

fn nonce_for(raw: &[u8], round: u64, id: u64) -> Result<Vec<u8>, Error> {
    let mut input = raw.to_vec();
    input.extend(round.to_be_bytes());
    input.extend(id.to_be_bytes());
    sha256(&input)
}

/// The identifier of the request at `index` of `round`.
fn request_id(round: u64, index: usize) -> u64 {
    round * 16 + index as u64
}

/// Validates one piece of evidence with the anchors, the times and the
/// limits of the current context, whether it is fresh or taken from the
/// state (ADR-0017, rule 6).
fn validate(
    kind: u64,
    value: &[u8],
    raw: &[u8],
    chain: &[Vec<u8>],
    context: &Context,
    nonce: Option<&[u8]>,
) -> Result<(), Error> {
    let limits = context.limits();
    match kind {
        TOKEN => {
            limits.check_input_size(InputKind::TimestampToken, value.len())?;
            // tsa anchor (65) || imprint (32) || genTime (8) || nonce (32) || tag (32)
            let (unit, rest) = value
                .split_at_checked(65)
                .ok_or(rejected("the token is too short"))?;
            let (signed, issued) = value
                .split_at_checked(137)
                .ok_or(rejected("the token is too short"))?;
            if issued.len() != 32 {
                return Err(rejected("the token is too long"));
            }
            if !context.trust_anchors().iter().any(|anchor| anchor == unit) {
                return Err(rejected("the token is not issued under an anchor"));
            }
            if tag(unit, signed)?.as_slice() != issued {
                return Err(rejected("the token does not verify"));
            }
            let (imprint, rest) = rest.split_at(32);
            let (time, rest) = rest.split_at(8);
            let token_nonce = &rest[..32];
            if imprint != sha256(raw)? {
                return Err(rejected("the token is over another value"));
            }
            let time = u64::from_be_bytes(time.try_into().map_err(|_| rejected("time"))?);
            if time < context.require_signing_time()?.seconds() {
                return Err(rejected("the token precedes the signing time"));
            }
            if nonce.is_some_and(|nonce| nonce != token_nonce) {
                return Err(rejected("the token has another nonce"));
            }
            Ok(())
        }
        BUNDLE => {
            limits.check_input_size(InputKind::Certificate, value.len())?;
            let anchor = &chain[1];
            let mut rest = value;
            let mut count = 0;
            while !rest.is_empty() {
                let (len, tail) = rest
                    .split_at_checked(2)
                    .ok_or(rejected("the bundle is truncated"))?;
                let len = usize::from(u16::from_be_bytes([len[0], len[1]]));
                let (one, tail) = tail
                    .split_at_checked(len)
                    .ok_or(rejected("the bundle is truncated"))?;
                check_certificate(one, anchor).ok_or(rejected("a certificate is not valid"))?;
                count += 1;
                rest = tail;
            }
            if count < 2 {
                return Err(rejected("the bundle holds fewer than two certificates"));
            }
            Ok(())
        }
        CRL => {
            limits.check_input_size(InputKind::Crl, value.len())?;
            let (signed, issued) = value
                .split_at_checked(11)
                .ok_or(rejected("the list is too short"))?;
            if !signed.starts_with(b"crl") || tag(&chain[1], signed)?.as_slice() != issued {
                return Err(rejected("the list does not verify"));
            }
            Ok(())
        }
        _ => Err(mismatch("the state holds evidence of an unknown kind")),
    }
}

/// The requests that the inputs and the validated evidence need, or
/// `None` when the level is reached.
fn needs(
    options: &Options,
    held: &Held,
    failed: &BTreeSet<u64>,
) -> Result<Option<Vec<Need>>, Error> {
    let unit = || {
        (0..options.tsa_urls.len())
            .find(|source| !failed.contains(&(*source as u64)))
            .ok_or(Error::new(
                ErrorKind::EvidenceUnavailable,
                "no timestamping unit remains",
            ))
    };
    let mut needs = Vec::new();
    match options.level {
        SignatureLevel::B => {}
        SignatureLevel::T => {
            if !held.has(TOKEN) {
                needs.push(Need {
                    kind: TOKEN,
                    source: unit()?,
                });
            }
        }
        _ => {
            if !held.has(TOKEN) {
                needs.push(Need {
                    kind: TOKEN,
                    source: unit()?,
                });
            }
            if !held.has(BUNDLE) {
                needs.push(Need {
                    kind: BUNDLE,
                    source: 0,
                });
            }
            if needs.is_empty() && !held.has(CRL) {
                needs.push(Need {
                    kind: CRL,
                    source: 0,
                });
            }
        }
    }
    Ok((!needs.is_empty()).then_some(needs))
}

/// Builds the request of `need` from the inputs, with the identifier and
/// the nonce of the current round.
fn request(
    need: &Need,
    id: u64,
    nonce: &[u8],
    raw: &[u8],
    options: &Options,
    context: &Context,
) -> Result<EvidenceRequest, Error> {
    let limits = context.limits();
    let id = RequestId::new(u32::try_from(id).map_err(|_| mismatch("identifier"))?);
    let max = |kind| limits.input_size(kind).min(limits.response_size());
    match need.kind {
        TOKEN => {
            let mut body = sha256(raw)?;
            body.extend(nonce);
            EvidenceRequest::new(
                id,
                EvidenceKind::Timestamp,
                &options.tsa_urls[need.source],
                Some(body),
                max(InputKind::TimestampToken),
                limits,
            )
        }
        BUNDLE => Ok(EvidenceRequest::new(
            id,
            EvidenceKind::Certificate,
            BUNDLE_URL,
            None,
            max(InputKind::Certificate),
            limits,
        )?
        .with_origin(SourceExtension::AuthorityInformationAccess)),
        _ => Ok(EvidenceRequest::new(
            id,
            EvidenceKind::Crl,
            CRL_URL,
            None,
            max(InputKind::Crl),
            limits,
        )?
        .with_origin(SourceExtension::CrlDistributionPoints)),
    }
}

/// What one round leaves for the next.
struct Progress {
    raw: Vec<u8>,
    rounds: u64,
    total: u64,
    held: Held,
    failed: BTreeSet<u64>,
}

impl TestFormat {
    /// Completes the signature, or opens the next round.
    fn advance(
        inputs: &Inputs,
        options: &Options,
        context: &Context,
        progress: Progress,
    ) -> Result<Assembly, Error> {
        let limits = context.limits();
        let Some(needs) = needs(options, &progress.held, &progress.failed)? else {
            let mut object = inputs.data.clone();
            object.extend(
                SignatureValue::new(progress.raw.clone(), SignatureEncoding::Raw)
                    .to_ecdsa_der(EllipticCurve::P256, limits)?,
            );
            for (_, value) in &progress.held.values {
                object.extend(value);
            }
            return Ok(Assembly::Complete(SignedObject::new(object, options.level)));
        };
        let limit_exceeded = |message| Error::new(ErrorKind::LimitExceeded, message);
        let round = progress.rounds + 1;
        if round > u64::from(limits.rounds()) {
            return Err(limit_exceeded("the round limit is reached"));
        }
        let total = progress.total + needs.len() as u64;
        if total > u64::from(limits.requests()) {
            return Err(limit_exceeded("the request limit is reached"));
        }
        let mut requests = Vec::new();
        let mut pending = Vec::new();
        for (index, need) in needs.iter().enumerate() {
            let id = request_id(round, index);
            let nonce = if need.kind == TOKEN {
                nonce_for(&progress.raw, round, id)?
            } else {
                Vec::new()
            };
            requests.push(request(need, id, &nonce, &progress.raw, options, context)?);
            pending.push(StateValue::Sequence(vec![
                StateValue::Integer(id),
                StateValue::Integer(need.kind),
                StateValue::Bytes(nonce),
            ]));
        }
        let state = ASSEMBLY.encode(
            &[
                StateValue::Bytes(inputs.consistency.clone()),
                StateValue::Bytes(progress.raw),
                StateValue::Integer(round),
                StateValue::Integer(total),
                StateValue::Sequence(pending),
                StateValue::Sequence(
                    progress
                        .held
                        .values
                        .into_iter()
                        .map(|(kind, value)| {
                            StateValue::Sequence(vec![
                                StateValue::Integer(kind),
                                StateValue::Bytes(value),
                            ])
                        })
                        .collect(),
                ),
                StateValue::Sequence(
                    progress
                        .failed
                        .into_iter()
                        .map(StateValue::Integer)
                        .collect(),
                ),
            ],
            limits,
        )?;
        Ok(Assembly::NeedsEvidence(EvidenceNeeded::new(
            requests, state,
        )?))
    }
}

/// The fields of an assembly state, as the test format reads them.
struct Kept {
    consistency: Vec<u8>,
    raw: Vec<u8>,
    rounds: u64,
    total: u64,
    /// Identifier, kind and nonce of each pending request.
    pending: Vec<(u64, u64, Vec<u8>)>,
    held: Vec<(u64, Vec<u8>)>,
    failed: Vec<u64>,
}

fn read_kept(values: Vec<StateValue>) -> Result<Kept, Error> {
    let layout = || mismatch("the state does not match the layout");
    let mut values = values.into_iter();
    let mut next = || values.next().ok_or_else(layout);
    let bytes = |value| match value {
        StateValue::Bytes(bytes) => Ok(bytes),
        _ => Err(layout()),
    };
    let integer = |value| match value {
        StateValue::Integer(number) => Ok(number),
        _ => Err(layout()),
    };
    let list = |value| match value {
        StateValue::Sequence(values) => Ok(values),
        _ => Err(layout()),
    };
    let consistency = bytes(next()?)?;
    let raw = bytes(next()?)?;
    let rounds = integer(next()?)?;
    let total = integer(next()?)?;
    let pending = list(next()?)?
        .into_iter()
        .map(|value| match list(value)?.as_slice() {
            [
                StateValue::Integer(id),
                StateValue::Integer(kind),
                StateValue::Bytes(nonce),
            ] => Ok((*id, *kind, nonce.clone())),
            _ => Err(layout()),
        })
        .collect::<Result<_, Error>>()?;
    let held = list(next()?)?
        .into_iter()
        .map(|value| match list(value)?.as_slice() {
            [StateValue::Integer(kind), StateValue::Bytes(value)] => Ok((*kind, value.clone())),
            _ => Err(layout()),
        })
        .collect::<Result<_, Error>>()?;
    let failed = list(next()?)?
        .into_iter()
        .map(integer)
        .collect::<Result<_, Error>>()?;
    Ok(Kept {
        consistency,
        raw,
        rounds,
        total,
        pending,
        held,
        failed,
    })
}

impl SigningFlow for TestFormat {
    type Document = [u8];
    type Options = Options;

    fn prepare(
        &self,
        document: &[u8],
        signer_chain: &[Vec<u8>],
        options: &Options,
        context: &Context,
    ) -> Result<Prepared, Error> {
        context.limits().check_signer_chain(signer_chain)?;
        let inputs = Self::inputs(document, signer_chain, options, context)?;
        let state = PREPARED.encode(&[StateValue::Bytes(inputs.consistency)], context.limits())?;
        Prepared::new(inputs.data, ALGORITHM, state)
    }

    fn assemble(
        &self,
        prepared_state: &[u8],
        document: &[u8],
        signer_chain: &[Vec<u8>],
        options: &Options,
        signature_value: &SignatureValue,
        context: &Context,
    ) -> Result<Assembly, Error> {
        let limits = context.limits();
        limits.check_signer_chain(signer_chain)?;
        // The checks in the order of decision 6, point 6.
        let fields = PREPARED.decode(prepared_state, limits)?;
        if fields != [StateValue::Bytes(Self::consistency(signer_chain, options)?)] {
            return Err(mismatch("the inputs differ from those of the state"));
        }
        let inputs = Self::inputs(document, signer_chain, options, context)?;
        signature_value.check_algorithm(ALGORITHM, limits)?;
        let raw = signature_value.to_ecdsa_raw(EllipticCurve::P256, limits)?;
        Self::verify(&inputs, &raw)?;
        let progress = Progress {
            raw,
            rounds: 0,
            total: 0,
            held: Held::default(),
            failed: BTreeSet::new(),
        };
        Self::advance(&inputs, options, context, progress)
    }

    fn resume(
        &self,
        assembly_state: &[u8],
        document: &[u8],
        signer_chain: &[Vec<u8>],
        options: &Options,
        responses: &[EvidenceResponse],
        context: &Context,
    ) -> Result<Assembly, Error> {
        let limits = context.limits();
        limits.check_signer_chain(signer_chain)?;
        // The checks in the order of decision 6, point 6.
        let kept = read_kept(ASSEMBLY.decode(assembly_state, limits)?)?;
        if kept.consistency != Self::consistency(signer_chain, options)? {
            return Err(mismatch("the inputs differ from those of the state"));
        }
        let inputs = Self::inputs(document, signer_chain, options, context)?;
        Self::verify(&inputs, &kept.raw)?;
        // The evidence of earlier rounds, validated again.
        let mut held = Held::default();
        for (kind, value) in kept.held {
            if held.has(kind) {
                return Err(mismatch("the state holds the same evidence twice"));
            }
            validate(kind, &value, &kept.raw, signer_chain, context, None)?;
            held.values.push((kind, value));
        }
        let mut failed = BTreeSet::new();
        for source in &kept.failed {
            if *source >= options.tsa_urls.len() as u64 || !failed.insert(*source) {
                return Err(mismatch("the state records an unknown failed source"));
            }
        }
        // The counts: a value taken from the state never raises a limit.
        // A counter above the round limit of the context is a count beyond
        // the limit, whether the state was altered or the limit lowered.
        if kept.rounds == 0 {
            return Err(mismatch("the round counter does not match"));
        }
        if kept.rounds > u64::from(limits.rounds()) {
            return Err(Error::new(
                ErrorKind::LimitExceeded,
                "the round counter of the state is above the round limit",
            ));
        }
        let issued = (held.values.len() + failed.len() + kept.pending.len()) as u64;
        if kept.total != issued || kept.total > u64::from(limits.requests()) {
            return Err(mismatch("the request total does not match"));
        }
        // The pending requests, recomputed from the inputs and the
        // validated evidence; the state only matches identifiers.
        let expected = needs(options, &held, &failed)?
            .ok_or(mismatch("the state has requests that no need explains"))?;
        let derived: Vec<(u64, u64)> = expected
            .iter()
            .enumerate()
            .map(|(index, need)| (request_id(kept.rounds, index), need.kind))
            .collect();
        let pending: Vec<(u64, u64)> = kept
            .pending
            .iter()
            .map(|(id, kind, _)| (*id, *kind))
            .collect();
        if derived != pending {
            return Err(mismatch("the pending requests do not match the inputs"));
        }
        // Each pending request is answered exactly once.
        let mut answered = BTreeSet::new();
        for response in responses {
            let id = u64::from(response.id().value());
            if !pending.iter().any(|(pending, _)| *pending == id) || !answered.insert(id) {
                return Err(mismatch("a response does not match a pending request"));
            }
        }
        if answered.len() != pending.len() {
            return Err(mismatch("a pending request has no response"));
        }
        for ((id, kind, nonce), need) in kept.pending.iter().zip(&expected) {
            let Some(response) = responses.iter().find(|r| u64::from(r.id().value()) == *id) else {
                return Err(mismatch("a pending request has no response"));
            };
            match response.bytes() {
                None if *kind == TOKEN => {
                    failed.insert(need.source as u64);
                }
                None => {
                    return Err(Error::new(
                        ErrorKind::EvidenceUnavailable,
                        "no other source remains",
                    ));
                }
                Some(bytes) => {
                    if bytes.len() as u64 > limits.response_size() {
                        return Err(Error::new(
                            ErrorKind::LimitExceeded,
                            "a response is larger than its limit",
                        ));
                    }
                    let nonce = (*kind == TOKEN).then_some(nonce.as_slice());
                    validate(*kind, bytes, &kept.raw, signer_chain, context, nonce)?;
                    held.values.push((*kind, bytes.to_vec()));
                }
            }
        }
        let progress = Progress {
            raw: kept.raw,
            rounds: kept.rounds,
            total: kept.total,
            held,
            failed,
        };
        Self::advance(&inputs, options, context, progress)
    }
}

// The parties of the tests.

const SIGNING_TIME: u64 = 1_790_000_000;
const DOCUMENT: &[u8] = b"the document to be signed, held in memory";

fn key(seed: u8) -> Result<SigningKey, p256::ecdsa::Error> {
    SigningKey::from_slice(&[seed; 32])
}

fn sec1(key: &SigningKey) -> Vec<u8> {
    key.verifying_key().to_sec1_point(false).as_bytes().to_vec()
}

/// The certification authority, the timestamping unit and two signers
/// under the same authority.
struct Parties {
    ca: Vec<u8>,
    tsa: Vec<u8>,
    alice: SigningKey,
    bob: SigningKey,
}

fn parties() -> Result<Parties, Box<dyn std::error::Error>> {
    Ok(Parties {
        ca: sec1(&key(1)?),
        tsa: sec1(&key(2)?),
        alice: key(7)?,
        bob: key(8)?,
    })
}

impl Parties {
    fn chain(&self, signer: &SigningKey) -> Result<Vec<Vec<u8>>, Error> {
        Ok(vec![
            certificate(signer.verifying_key(), &self.ca)?,
            self.ca.clone(),
        ])
    }

    fn context(&self) -> Result<Context, Error> {
        context_at(SIGNING_TIME, &self.ca, &self.tsa)
    }
}

fn context_at(signing: u64, ca: &[u8], tsa: &[u8]) -> Result<Context, Error> {
    Ok(Context::for_signing(
        UnixTime::from_seconds(signing)?,
        UnixTime::from_seconds(signing + 60)?,
    )
    .with_trust_anchor(ca.to_vec())
    .with_trust_anchor(tsa.to_vec()))
}

/// A key holder over a P-256 key, as a platform keystore would be.
struct TestSigner {
    key: SigningKey,
    chain: Vec<Vec<u8>>,
    algorithm: SignatureAlgorithm,
    form: SigningInputForm,
    encoding: SignatureEncoding,
    fails: bool,
    calls: usize,
}

impl TestSigner {
    fn new(parties: &Parties, key: &SigningKey) -> Result<Self, Error> {
        Ok(Self {
            key: key.clone(),
            chain: parties.chain(key)?,
            algorithm: ALGORITHM,
            form: SigningInputForm::Data,
            encoding: SignatureEncoding::Raw,
            fails: false,
            calls: 0,
        })
    }
}

impl Signer for TestSigner {
    fn signer_chain(&self) -> &[Vec<u8>] {
        &self.chain
    }

    fn signature_algorithm(&self) -> SignatureAlgorithm {
        self.algorithm
    }

    fn input_form(&self) -> SigningInputForm {
        self.form
    }

    fn sign(&mut self, input: SigningInput<'_>) -> Result<SignatureValue, Error> {
        self.calls += 1;
        if self.fails {
            return Err(Error::new(
                ErrorKind::InvalidInput,
                "the key holder refused to sign",
            ));
        }
        let signature: Signature = match input {
            SigningInput::Data(data) => self.key.sign(data),
            SigningInput::Digest {
                algorithm: DigestAlgorithm::Sha256,
                digest,
                ..
            } => self
                .key
                .sign_prehash(digest)
                .map_err(|_| Error::new(ErrorKind::InvalidInput, "the digest is not valid"))?,
            _ => {
                return Err(Error::new(
                    ErrorKind::NotSupported,
                    "the key holder does not accept this input",
                ));
            }
        };
        let bytes = match self.encoding {
            SignatureEncoding::Der => signature.to_der().as_bytes().to_vec(),
            _ => signature.to_bytes().to_vec(),
        };
        Ok(SignatureValue::new(bytes, self.encoding))
    }
}

/// Answers the requests of the test format, as the network of the caller
/// would.
struct TestFetcher {
    ca: Vec<u8>,
    tsa: Vec<u8>,
    tsa_time: u64,
    /// URLs that fail.
    failing: Vec<String>,
    /// A response larger than this is returned for every request.
    oversized: Option<usize>,
    /// The requests received, in order.
    seen: Vec<EvidenceRequest>,
}

impl TestFetcher {
    fn new(parties: &Parties) -> Self {
        Self {
            ca: parties.ca.clone(),
            tsa: parties.tsa.clone(),
            tsa_time: SIGNING_TIME + 1,
            failing: Vec::new(),
            oversized: None,
            seen: Vec::new(),
        }
    }

    fn answer(&self, request: &EvidenceRequest) -> Result<Vec<u8>, Error> {
        match request.kind() {
            EvidenceKind::Timestamp => {
                let body = request.body().unwrap_or_default();
                token(&self.tsa, &body[..32], self.tsa_time, &body[32..])
            }
            EvidenceKind::Certificate => {
                let mut bundle = Vec::new();
                for seed in [3, 4] {
                    let issued = certificate(
                        key(seed).map_err(|_| mismatch("key"))?.verifying_key(),
                        &self.ca,
                    )?;
                    bundle.extend((issued.len() as u16).to_be_bytes());
                    bundle.extend(issued);
                }
                Ok(bundle)
            }
            _ => crl(&self.ca, SIGNING_TIME),
        }
    }
}

fn token(tsa: &[u8], imprint: &[u8], time: u64, nonce: &[u8]) -> Result<Vec<u8>, Error> {
    let mut token = tsa.to_vec();
    token.extend(imprint);
    token.extend(time.to_be_bytes());
    token.extend(nonce);
    let issued = tag(tsa, &token)?;
    token.extend(issued);
    Ok(token)
}

fn crl(ca: &[u8], time: u64) -> Result<Vec<u8>, Error> {
    let mut list = b"crl".to_vec();
    list.extend(time.to_be_bytes());
    let issued = tag(ca, &list)?;
    list.extend(issued);
    Ok(list)
}

impl Fetcher for TestFetcher {
    fn fetch(&mut self, request: &EvidenceRequest) -> Result<Vec<u8>, FetchFailure> {
        self.seen.push(request.clone());
        if self.failing.iter().any(|url| url == request.url()) {
            return Err(FetchFailure::new());
        }
        if let Some(len) = self.oversized {
            return Ok(vec![0; len]);
        }
        self.answer(request).map_err(|_| FetchFailure::new())
    }
}

fn refused_kind<T>(result: Result<T, Error>) -> Option<ErrorKind> {
    result.err().map(|error| error.kind())
}

/// Answers every request of `needed` with `fetcher`, as the caller does.
fn answer_all(fetcher: &mut TestFetcher, needed: &EvidenceNeeded) -> Vec<EvidenceResponse> {
    needed
        .requests()
        .iter()
        .map(|request| match fetcher.fetch(request) {
            Ok(bytes) => EvidenceResponse::new(request.id(), bytes),
            Err(_) => EvidenceResponse::failure(request.id()),
        })
        .collect()
}

fn needs_evidence(assembly: Assembly) -> Result<EvidenceNeeded, Box<dyn std::error::Error>> {
    match assembly {
        Assembly::NeedsEvidence(needed) => Ok(needed),
        _ => Err("the assembly is complete".into()),
    }
}

fn complete(assembly: Assembly) -> Result<SignedObject, Box<dyn std::error::Error>> {
    match assembly {
        Assembly::Complete(signed) => Ok(signed),
        _ => Err("the assembly needs evidence".into()),
    }
}

/// The steps of one LT signature by `signer`, run by hand: the prepared
/// state, the signature value, the state and responses of the first round,
/// and those of the second.
struct Steps {
    chain: Vec<Vec<u8>>,
    prepared: Prepared,
    value: SignatureValue,
    first: EvidenceNeeded,
    first_responses: Vec<EvidenceResponse>,
    second: EvidenceNeeded,
    second_responses: Vec<EvidenceResponse>,
}

fn steps(
    parties: &Parties,
    signer: &SigningKey,
    document: &[u8],
    options: &Options,
) -> Result<Steps, Box<dyn std::error::Error>> {
    let context = parties.context()?;
    let chain = parties.chain(signer)?;
    let prepared = TestFormat.prepare(document, &chain, options, &context)?;
    let signature: Signature = signer.sign(prepared.data_to_sign());
    let value = SignatureValue::new(signature.to_bytes().to_vec(), SignatureEncoding::Raw);
    let first = needs_evidence(TestFormat.assemble(
        prepared.state(),
        document,
        &chain,
        options,
        &value,
        &context,
    )?)?;
    let mut fetcher = TestFetcher::new(parties);
    let first_responses = answer_all(&mut fetcher, &first);
    let second = needs_evidence(TestFormat.resume(
        first.state(),
        document,
        &chain,
        options,
        &first_responses,
        &context,
    )?)?;
    let second_responses = answer_all(&mut fetcher, &second);
    Ok(Steps {
        chain,
        prepared,
        value,
        first,
        first_responses,
        second,
        second_responses,
    })
}

// Criteria 4 and 5: the driver runs the flow end to end.

#[test]
fn the_driver_signs_at_each_level() -> TestResult {
    let parties = parties()?;
    let context = parties.context()?;
    for (level, rounds) in [
        (SignatureLevel::B, 0),
        (SignatureLevel::T, 1),
        (SignatureLevel::Lt, 2),
    ] {
        let mut signer = TestSigner::new(&parties, &parties.alice)?;
        let mut fetcher = TestFetcher::new(&parties);
        let signed = sign_with(
            &TestFormat,
            &mut signer,
            &mut fetcher,
            DOCUMENT,
            &options(level),
            &context,
        )?;
        assert_eq!(signed.level(), level);
        let prepared = TestFormat.prepare(DOCUMENT, &signer.chain, &options(level), &context)?;
        assert!(signed.object().starts_with(prepared.data_to_sign()));
        assert_eq!(signer.calls, 1);
        let kinds: Vec<EvidenceKind> = fetcher.seen.iter().map(EvidenceRequest::kind).collect();
        let expected: &[EvidenceKind] = match rounds {
            0 => &[],
            1 => &[EvidenceKind::Timestamp],
            _ => &[
                EvidenceKind::Timestamp,
                EvidenceKind::Certificate,
                EvidenceKind::Crl,
            ],
        };
        assert_eq!(kinds, expected, "{level:?}");
    }
    Ok(())
}

#[test]
fn the_driver_gives_the_form_that_the_key_holder_accepts() -> TestResult {
    let parties = parties()?;
    let context = parties.context()?;
    let mut outputs = Vec::new();
    for (form, encoding) in [
        (SigningInputForm::Data, SignatureEncoding::Raw),
        (SigningInputForm::Digest, SignatureEncoding::Raw),
        (SigningInputForm::Digest, SignatureEncoding::Der),
    ] {
        let mut signer = TestSigner::new(&parties, &parties.alice)?;
        signer.form = form;
        signer.encoding = encoding;
        let mut fetcher = TestFetcher::new(&parties);
        let signed = sign_with(
            &TestFormat,
            &mut signer,
            &mut fetcher,
            DOCUMENT,
            &options(SignatureLevel::T),
            &context,
        )?;
        outputs.push(signed.into_object());
    }
    // ECDSA with RFC 6979 nonces: the same value whatever the form.
    assert_eq!(outputs[0], outputs[1]);
    assert_eq!(outputs[1], outputs[2]);
    Ok(())
}

#[test]
fn the_driver_is_deterministic() -> TestResult {
    let parties = parties()?;
    let context = parties.context()?;
    let run = || -> Result<Vec<u8>, Box<dyn std::error::Error>> {
        let mut signer = TestSigner::new(&parties, &parties.alice)?;
        let mut fetcher = TestFetcher::new(&parties);
        Ok(sign_with(
            &TestFormat,
            &mut signer,
            &mut fetcher,
            DOCUMENT,
            &options(SignatureLevel::Lt),
            &context,
        )?
        .into_object())
    };
    assert_eq!(run()?, run()?);
    Ok(())
}

#[test]
fn a_failing_signer_stops_the_driver() -> TestResult {
    let parties = parties()?;
    let context = parties.context()?;
    let mut signer = TestSigner::new(&parties, &parties.alice)?;
    signer.fails = true;
    let mut fetcher = TestFetcher::new(&parties);
    let result = sign_with(
        &TestFormat,
        &mut signer,
        &mut fetcher,
        DOCUMENT,
        &options(SignatureLevel::T),
        &context,
    );
    let error = result.err().ok_or("the driver signed")?;
    assert_eq!(error.kind(), ErrorKind::InvalidInput);
    assert_eq!(error.message(), "the key holder refused to sign");
    assert_eq!(signer.calls, 1);
    assert!(fetcher.seen.is_empty());
    Ok(())
}

#[test]
fn a_signer_of_another_algorithm_is_refused_before_signing() -> TestResult {
    let parties = parties()?;
    let context = parties.context()?;
    for algorithm in [
        SignatureAlgorithm::Ecdsa(DigestAlgorithm::Sha384),
        SignatureAlgorithm::Ed25519,
        SignatureAlgorithm::RsaPss(DigestAlgorithm::Sha256),
    ] {
        let mut signer = TestSigner::new(&parties, &parties.alice)?;
        signer.algorithm = algorithm;
        let mut fetcher = TestFetcher::new(&parties);
        assert_eq!(
            refused_kind(sign_with(
                &TestFormat,
                &mut signer,
                &mut fetcher,
                DOCUMENT,
                &options(SignatureLevel::B),
                &context,
            )),
            Some(ErrorKind::InvalidInput),
            "{algorithm:?}"
        );
        assert_eq!(signer.calls, 0);
    }
    Ok(())
}

#[test]
fn a_signer_of_another_key_is_a_signature_mismatch() -> TestResult {
    let parties = parties()?;
    let context = parties.context()?;
    // The chain of Alice with the key of Bob (threat G2).
    let mut signer = TestSigner::new(&parties, &parties.alice)?;
    signer.key = parties.bob.clone();
    let mut fetcher = TestFetcher::new(&parties);
    assert_eq!(
        refused_kind(sign_with(
            &TestFormat,
            &mut signer,
            &mut fetcher,
            DOCUMENT,
            &options(SignatureLevel::T),
            &context,
        )),
        Some(ErrorKind::SignatureMismatch)
    );
    assert!(fetcher.seen.is_empty());
    Ok(())
}

#[test]
fn a_failing_fetcher_leads_to_another_source_or_to_unavailable_evidence() -> TestResult {
    let parties = parties()?;
    let context = parties.context()?;
    let tsa_urls = options(SignatureLevel::T).tsa_urls;
    // The first unit fails: the token comes from the second, in a later
    // round.
    let mut signer = TestSigner::new(&parties, &parties.alice)?;
    let mut fetcher = TestFetcher::new(&parties);
    fetcher.failing = vec![tsa_urls[0].clone()];
    let signed = sign_with(
        &TestFormat,
        &mut signer,
        &mut fetcher,
        DOCUMENT,
        &options(SignatureLevel::T),
        &context,
    )?;
    assert_eq!(signed.level(), SignatureLevel::T);
    let urls: Vec<&str> = fetcher.seen.iter().map(EvidenceRequest::url).collect();
    assert_eq!(urls, [tsa_urls[0].as_str(), tsa_urls[1].as_str()]);
    // Every source fails.
    let mut fetcher = TestFetcher::new(&parties);
    fetcher.failing = tsa_urls.clone();
    assert_eq!(
        refused_kind(sign_with(
            &TestFormat,
            &mut signer,
            &mut fetcher,
            DOCUMENT,
            &options(SignatureLevel::T),
            &context,
        )),
        Some(ErrorKind::EvidenceUnavailable)
    );
    assert_eq!(fetcher.seen.len(), 2);
    // A source with no alternative fails.
    let mut fetcher = TestFetcher::new(&parties);
    fetcher.failing = vec![CRL_URL.to_owned()];
    assert_eq!(
        refused_kind(sign_with(
            &TestFormat,
            &mut signer,
            &mut fetcher,
            DOCUMENT,
            &options(SignatureLevel::Lt),
            &context,
        )),
        Some(ErrorKind::EvidenceUnavailable)
    );
    Ok(())
}

#[test]
fn an_oversized_response_is_refused() -> TestResult {
    let parties = parties()?;
    let limits = Limits::new().with_response_size(1024)?;
    let context = parties.context()?.with_limits(limits);
    let mut signer = TestSigner::new(&parties, &parties.alice)?;
    let mut fetcher = TestFetcher::new(&parties);
    fetcher.oversized = Some(1025);
    assert_eq!(
        refused_kind(sign_with(
            &TestFormat,
            &mut signer,
            &mut fetcher,
            DOCUMENT,
            &options(SignatureLevel::T),
            &context,
        )),
        Some(ErrorKind::LimitExceeded)
    );
    // Each request states the bound, and nothing is fetched after the
    // response that exceeds it.
    assert!(
        fetcher
            .seen
            .iter()
            .all(|request| request.max_response_size() <= 1024)
    );
    assert_eq!(fetcher.seen.len(), 1);
    Ok(())
}

#[test]
fn the_driver_refuses_an_oversized_response_before_it_fetches_more() -> TestResult {
    let parties = parties()?;
    // Three requests a round, each with a bound within the response size
    // limit of the context: the first response above the bound ends the
    // operation, and a response at the bound does not.
    for (response_size, bound, returned, fetched, message) in [
        (Limits::DEFAULT_RESPONSE_SIZE, 1024, 1025, 1, None),
        (100, 100, 101, 1, None),
        (
            Limits::DEFAULT_RESPONSE_SIZE,
            1024,
            1024,
            3,
            Some(ROUND_LIMIT),
        ),
        (100, 100, 100, 3, Some(ROUND_LIMIT)),
    ] {
        let limits = Limits::new()
            .with_rounds(1)?
            .with_response_size(response_size)?;
        let context = parties.context()?.with_limits(limits);
        let mut signer = TestSigner::new(&parties, &parties.alice)?;
        let mut fetcher = TestFetcher::new(&parties);
        fetcher.oversized = Some(returned);
        let mut flow = Endless::new(3);
        flow.bound = bound;
        let error = sign_with(&flow, &mut signer, &mut fetcher, DOCUMENT, &(), &context)
            .err()
            .ok_or("accepted")?;
        assert_eq!(error.kind(), ErrorKind::LimitExceeded, "{returned}");
        assert_eq!(fetcher.seen.len(), fetched, "{returned}");
        if let Some(message) = message {
            assert_eq!(error.message(), message, "{returned}");
        } else {
            assert_ne!(error.message(), ROUND_LIMIT, "{returned}");
        }
        // The bound that the fetcher observes is within the limit of the
        // context.
        assert!(
            fetcher
                .seen
                .iter()
                .all(|request| request.max_response_size() <= response_size)
        );
    }
    Ok(())
}

#[test]
fn the_driver_never_gives_the_fetcher_a_bound_above_the_limit_of_the_context() -> TestResult {
    let parties = parties()?;
    // The requests allow 1024 bytes; the context allows 1023, then 1024.
    for (response_size, fetched) in [(1023, 0), (1024, 3)] {
        let limits = Limits::new()
            .with_rounds(1)?
            .with_response_size(response_size)?;
        let context = parties.context()?.with_limits(limits);
        let mut signer = TestSigner::new(&parties, &parties.alice)?;
        let mut fetcher = TestFetcher::new(&parties);
        let error = sign_with(
            &Endless::new(3),
            &mut signer,
            &mut fetcher,
            DOCUMENT,
            &(),
            &context,
        )
        .err()
        .ok_or("accepted")?;
        assert_eq!(error.kind(), ErrorKind::LimitExceeded, "{response_size}");
        assert_eq!(fetcher.seen.len(), fetched, "{response_size}");
        if fetched > 0 {
            assert_eq!(error.message(), ROUND_LIMIT);
        } else {
            assert_ne!(error.message(), ROUND_LIMIT);
        }
        assert!(
            fetcher
                .seen
                .iter()
                .all(|request| request.max_response_size() <= response_size)
        );
    }
    Ok(())
}

#[test]
fn the_driver_bounds_the_signer_chain_before_it_uses_it() -> TestResult {
    let parties = parties()?;
    let base = TestSigner::new(&parties, &parties.alice)?;
    // The chain is a certificate of 97 bytes and an anchor of 65.
    assert_eq!(
        base.chain.iter().map(Vec::len).collect::<Vec<_>>(),
        [97, 65]
    );
    let long = [base.chain.clone(), vec![vec![0x30; 4]; 7]].concat();
    for (chain, limits, refused) in [
        (
            base.chain.clone(),
            Limits::new().with_chain_length(2)?,
            false,
        ),
        (
            base.chain.clone(),
            Limits::new().with_chain_length(1)?,
            true,
        ),
        (long.clone(), Limits::new().with_chain_length(9)?, false),
        (long, Limits::new(), true),
        (
            base.chain.clone(),
            Limits::new().with_input_size(InputKind::Certificate, 97)?,
            false,
        ),
        (
            base.chain.clone(),
            Limits::new().with_input_size(InputKind::Certificate, 96)?,
            true,
        ),
    ] {
        let length = chain.len();
        let context = parties.context()?.with_limits(limits.with_rounds(0)?);
        let mut signer = TestSigner::new(&parties, &parties.alice)?;
        signer.chain = chain;
        let mut fetcher = TestFetcher::new(&parties);
        let flow = Endless::new(1);
        let result = sign_with(&flow, &mut signer, &mut fetcher, DOCUMENT, &(), &context);
        // Either way the operation stops: on the chain, or on the round
        // limit of zero after signing.
        let error = result.err().ok_or("accepted")?;
        assert_eq!(error.kind(), ErrorKind::LimitExceeded, "{length}");
        let calls = u32::from(!refused);
        assert_eq!(flow.prepares.get(), calls, "{length}");
        assert_eq!(signer.calls, calls as usize, "{length}");
        assert!(fetcher.seen.is_empty());
    }
    Ok(())
}

#[test]
fn each_step_bounds_the_signer_chain_before_it_reads_it() -> TestResult {
    let parties = parties()?;
    // At T, the only evidence is a timestamp token, so that no evidence of
    // the round is bounded by the certificate size limit: the format reads
    // the sizes of the chain only through `check_signer_chain`, and each
    // case below fails at each step without it.
    let options = options(SignatureLevel::T);
    let context = parties.context()?;
    let chain = parties.chain(&parties.alice)?;
    let prepared = TestFormat.prepare(DOCUMENT, &chain, &options, &context)?;
    let signature: Signature = parties.alice.sign(prepared.data_to_sign());
    let value = SignatureValue::new(signature.to_bytes().to_vec(), SignatureEncoding::Raw);
    let needed = needs_evidence(TestFormat.assemble(
        prepared.state(),
        DOCUMENT,
        &chain,
        &options,
        &value,
        &context,
    )?)?;
    let responses = answer_all(&mut TestFetcher::new(&parties), &needed);
    // The chain holds two values, the larger of 97 bytes.
    let run = |limits: Limits| -> Vec<(&'static str, Result<(), Error>)> {
        let context = context.clone().with_limits(limits);
        vec![
            (
                "prepare",
                TestFormat
                    .prepare(DOCUMENT, &chain, &options, &context)
                    .map(|_| ()),
            ),
            (
                "assemble",
                TestFormat
                    .assemble(
                        prepared.state(),
                        DOCUMENT,
                        &chain,
                        &options,
                        &value,
                        &context,
                    )
                    .map(|_| ()),
            ),
            (
                "resume",
                TestFormat
                    .resume(
                        needed.state(),
                        DOCUMENT,
                        &chain,
                        &options,
                        &responses,
                        &context,
                    )
                    .map(|_| ()),
            ),
        ]
    };
    for (case, limits) in [
        (
            "size",
            Limits::new().with_input_size(InputKind::Certificate, 96)?,
        ),
        ("length", Limits::new().with_chain_length(1)?),
    ] {
        for (step, result) in run(limits) {
            let error = result.err().ok_or(format!("{case}: {step}"))?;
            assert_eq!(error.kind(), ErrorKind::LimitExceeded, "{case}: {step}");
        }
    }
    // At the limits, each step goes on.
    let at_limits = Limits::new()
        .with_chain_length(2)?
        .with_input_size(InputKind::Certificate, 97)?;
    for (step, result) in run(at_limits) {
        result.map_err(|error| format!("{step}: {error:?}"))?;
    }
    Ok(())
}

#[test]
fn a_signer_stating_the_digest_form_for_ed25519_is_refused_before_signing() -> TestResult {
    let parties = parties()?;
    let context = parties.context()?;
    let mut flow = Endless::new(1);
    flow.algorithm = SignatureAlgorithm::Ed25519;
    let mut signer = TestSigner::new(&parties, &parties.alice)?;
    signer.algorithm = SignatureAlgorithm::Ed25519;
    signer.form = SigningInputForm::Digest;
    let mut fetcher = TestFetcher::new(&parties);
    assert_eq!(
        refused_kind(sign_with(
            &flow,
            &mut signer,
            &mut fetcher,
            DOCUMENT,
            &(),
            &context
        )),
        Some(ErrorKind::InvalidInput)
    );
    assert_eq!(flow.prepares.get(), 1);
    assert_eq!(signer.calls, 0);
    assert!(fetcher.seen.is_empty());
    Ok(())
}

#[test]
fn the_round_limit_of_the_context_bounds_the_rounds_of_a_signature() -> TestResult {
    let parties = parties()?;
    // LT needs two rounds, of two requests then one: no round is
    // performed with a limit of zero, the first only with a limit of one,
    // and both with a limit of two.
    for (rounds, fetched, completes) in [(0, 0, false), (1, 2, false), (2, 3, true)] {
        let limits = Limits::new().with_rounds(rounds)?;
        let context = parties.context()?.with_limits(limits);
        let mut signer = TestSigner::new(&parties, &parties.alice)?;
        let mut fetcher = TestFetcher::new(&parties);
        let result = sign_with(
            &TestFormat,
            &mut signer,
            &mut fetcher,
            DOCUMENT,
            &options(SignatureLevel::Lt),
            &context,
        );
        if completes {
            assert_eq!(result?.level(), SignatureLevel::Lt);
        } else {
            assert_eq!(refused_kind(result), Some(ErrorKind::LimitExceeded));
        }
        assert_eq!(fetcher.seen.len(), fetched, "{rounds}");
    }
    Ok(())
}

#[test]
fn a_round_counter_above_the_limit_of_the_context_is_a_limit_exceeded() -> TestResult {
    let parties = parties()?;
    let options = options(SignatureLevel::Lt);
    let steps = steps(&parties, &parties.alice, DOCUMENT, &options)?;
    // The second state counts two rounds. A limit lowered to one between
    // the calls refuses it.
    let lowered = parties
        .context()?
        .with_limits(Limits::new().with_rounds(1)?);
    let resume = |state: &[u8], context: &Context| {
        TestFormat.resume(
            state,
            DOCUMENT,
            &steps.chain,
            &options,
            &steps.second_responses,
            context,
        )
    };
    assert_eq!(
        refused_kind(resume(steps.second.state(), &lowered)),
        Some(ErrorKind::LimitExceeded)
    );
    // A counter raised above the limit in the state is refused alike, and
    // a counter of zero does not match.
    let context = parties.context()?;
    for (counter, kind) in [
        (
            u64::from(Limits::DEFAULT_ROUNDS) + 1,
            ErrorKind::LimitExceeded,
        ),
        (u64::MAX, ErrorKind::LimitExceeded),
        (0, ErrorKind::StateMismatch),
    ] {
        let mut values = ASSEMBLY.decode(steps.second.state(), context.limits())?;
        values[ROUNDS] = StateValue::Integer(counter);
        let changed = ASSEMBLY.encode(&values, context.limits())?;
        assert_eq!(
            refused_kind(resume(&changed, &context)),
            Some(kind),
            "{counter}"
        );
    }
    Ok(())
}

/// A format that asks for evidence at every round and never counts, so
/// that only the driver can stop it (ADR-0026, decision 6, point 5). Each
/// request states a maximum response size of `bound` bytes, 1024 unless a
/// test sets it, built under the default limits rather than those of the
/// context, as a format that ignored them would.
struct Endless {
    requests_per_round: u32,
    bound: u64,
    algorithm: SignatureAlgorithm,
    /// The number of calls of `prepare`.
    prepares: Cell<u32>,
}

impl Endless {
    fn new(requests_per_round: u32) -> Self {
        Self {
            requests_per_round,
            bound: 1024,
            algorithm: ALGORITHM,
            prepares: Cell::new(0),
        }
    }

    fn round(&self) -> Result<Assembly, Error> {
        let requests = (0..self.requests_per_round)
            .map(|id| {
                EvidenceRequest::new(
                    RequestId::new(id),
                    EvidenceKind::Crl,
                    CRL_URL,
                    None,
                    self.bound,
                    &Limits::new(),
                )
            })
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Assembly::NeedsEvidence(EvidenceNeeded::new(
            requests,
            b"always the same state".to_vec(),
        )?))
    }
}

impl SigningFlow for Endless {
    type Document = [u8];
    type Options = ();

    fn prepare(
        &self,
        document: &[u8],
        _: &[Vec<u8>],
        (): &(),
        _: &Context,
    ) -> Result<Prepared, Error> {
        self.prepares.set(self.prepares.get() + 1);
        Prepared::new(document.to_vec(), self.algorithm, Vec::new())
    }

    fn assemble(
        &self,
        _: &[u8],
        _: &[u8],
        _: &[Vec<u8>],
        (): &(),
        _: &SignatureValue,
        _: &Context,
    ) -> Result<Assembly, Error> {
        self.round()
    }

    fn resume(
        &self,
        _: &[u8],
        _: &[u8],
        _: &[Vec<u8>],
        (): &(),
        _: &[EvidenceResponse],
        _: &Context,
    ) -> Result<Assembly, Error> {
        self.round()
    }
}

#[test]
fn the_driver_counts_rounds_and_requests_itself() -> TestResult {
    let parties = parties()?;
    // Rounds: the driver fetches the rounds the limit allows, then stops.
    for rounds in [0, 1, 3, Limits::MAXIMUM_ROUNDS] {
        let limits = Limits::new()
            .with_rounds(rounds)?
            .with_requests(Limits::MAXIMUM_REQUESTS)?;
        let context = parties.context()?.with_limits(limits);
        let mut signer = TestSigner::new(&parties, &parties.alice)?;
        let mut fetcher = TestFetcher::new(&parties);
        let flow = Endless::new(1);
        assert_eq!(
            refused_kind(sign_with(
                &flow,
                &mut signer,
                &mut fetcher,
                DOCUMENT,
                &(),
                &context
            )),
            Some(ErrorKind::LimitExceeded)
        );
        assert_eq!(fetcher.seen.len(), rounds as usize, "{rounds}");
    }
    // Requests: three a round, at most six in all, reached exactly by the
    // second round.
    let limits = Limits::new().with_rounds(32)?.with_requests(6)?;
    let context = parties.context()?.with_limits(limits);
    let mut signer = TestSigner::new(&parties, &parties.alice)?;
    let mut fetcher = TestFetcher::new(&parties);
    let flow = Endless::new(3);
    assert_eq!(
        refused_kind(sign_with(
            &flow,
            &mut signer,
            &mut fetcher,
            DOCUMENT,
            &(),
            &context
        )),
        Some(ErrorKind::LimitExceeded)
    );
    assert_eq!(fetcher.seen.len(), 6);
    Ok(())
}

// Criteria 6 and 7: between prepare and assemble.

#[test]
fn a_changed_input_between_prepare_and_assemble_is_refused() -> TestResult {
    let parties = parties()?;
    let context = parties.context()?;
    let options = options(SignatureLevel::Lt);
    let steps = steps(&parties, &parties.alice, DOCUMENT, &options)?;
    let assemble = |document: &[u8], options: &Options, context: &Context| {
        TestFormat.assemble(
            steps.prepared.state(),
            document,
            &steps.chain,
            options,
            &steps.value,
            context,
        )
    };
    assert!(assemble(DOCUMENT, &options, &context).is_ok());
    // A changed option: the level, the packaging, a URL.
    let mut other_url = options.clone();
    other_url.tsa_urls[1] = "https://tsa-three.example/".to_owned();
    for changed in [
        Options {
            level: SignatureLevel::T,
            ..options.clone()
        },
        Options {
            packaging: 1,
            ..options.clone()
        },
        other_url,
    ] {
        assert_eq!(
            refused_kind(assemble(DOCUMENT, &changed, &context)),
            Some(ErrorKind::StateMismatch),
            "{changed:?}"
        );
    }
    // A changed signing time.
    for time in [SIGNING_TIME - 1, SIGNING_TIME + 1] {
        let changed = context_at(time, &parties.ca, &parties.tsa)?;
        assert_eq!(
            refused_kind(assemble(DOCUMENT, &options, &changed)),
            Some(ErrorKind::SignatureMismatch)
        );
    }
    // A changed document.
    let mut altered = DOCUMENT.to_vec();
    altered[3] ^= 0x20;
    for document in [&altered[..], &DOCUMENT[1..], b""] {
        assert_eq!(
            refused_kind(assemble(document, &options, &context)),
            Some(ErrorKind::SignatureMismatch)
        );
    }
    // Another signer chain under the same anchor.
    let bob = parties.chain(&parties.bob)?;
    assert_eq!(
        refused_kind(TestFormat.assemble(
            steps.prepared.state(),
            DOCUMENT,
            &bob,
            &options,
            &steps.value,
            &context,
        )),
        Some(ErrorKind::StateMismatch)
    );
    Ok(())
}

#[test]
fn every_changed_bit_of_the_prepared_state_is_refused() -> TestResult {
    let parties = parties()?;
    let context = parties.context()?;
    let options = options(SignatureLevel::Lt);
    let steps = steps(&parties, &parties.alice, DOCUMENT, &options)?;
    let state = steps.prepared.state();
    for index in 0..state.len() {
        for bit in 0..8 {
            let mut changed = state.to_vec();
            changed[index] ^= 1 << bit;
            let kind = refused_kind(TestFormat.assemble(
                &changed,
                DOCUMENT,
                &steps.chain,
                &options,
                &steps.value,
                &context,
            ));
            assert!(
                matches!(kind, Some(ErrorKind::Malformed | ErrorKind::StateMismatch)),
                "octet {index}, bit {bit}: {kind:?}"
            );
        }
    }
    Ok(())
}

// Criteria 6 and 7: the assembly state and resume.

#[test]
fn a_changed_input_between_rounds_is_refused() -> TestResult {
    let parties = parties()?;
    let context = parties.context()?;
    let options = options(SignatureLevel::Lt);
    let steps = steps(&parties, &parties.alice, DOCUMENT, &options)?;
    for (needed, responses) in [
        (&steps.first, &steps.first_responses),
        (&steps.second, &steps.second_responses),
    ] {
        let resume = |document: &[u8], chain: &[Vec<u8>], options: &Options, context: &Context| {
            TestFormat.resume(needed.state(), document, chain, options, responses, context)
        };
        assert!(resume(DOCUMENT, &steps.chain, &options, &context).is_ok());
        for changed in [
            Options {
                level: SignatureLevel::T,
                ..options.clone()
            },
            Options {
                packaging: 1,
                ..options.clone()
            },
            Options {
                tsa_urls: vec![options.tsa_urls[0].clone()],
                ..options.clone()
            },
        ] {
            assert_eq!(
                refused_kind(resume(DOCUMENT, &steps.chain, &changed, &context)),
                Some(ErrorKind::StateMismatch)
            );
        }
        let later = context_at(SIGNING_TIME + 1, &parties.ca, &parties.tsa)?;
        assert_eq!(
            refused_kind(resume(DOCUMENT, &steps.chain, &options, &later)),
            Some(ErrorKind::SignatureMismatch)
        );
        assert_eq!(
            refused_kind(resume(
                b"another document",
                &steps.chain,
                &options,
                &context
            )),
            Some(ErrorKind::SignatureMismatch)
        );
        // Another certificate under the same anchor: the signing
        // certificate given again does not match.
        let bob = parties.chain(&parties.bob)?;
        assert_eq!(
            refused_kind(resume(DOCUMENT, &bob, &options, &context)),
            Some(ErrorKind::StateMismatch)
        );
    }
    Ok(())
}

#[test]
fn every_changed_bit_of_an_assembly_state_is_refused() -> TestResult {
    let parties = parties()?;
    let context = parties.context()?;
    let options = options(SignatureLevel::Lt);
    let steps = steps(&parties, &parties.alice, DOCUMENT, &options)?;
    for (needed, responses) in [
        (&steps.first, &steps.first_responses),
        (&steps.second, &steps.second_responses),
    ] {
        let state = needed.state();
        for index in 0..state.len() {
            for bit in 0..8 {
                let mut changed = state.to_vec();
                changed[index] ^= 1 << bit;
                let result = TestFormat.resume(
                    &changed,
                    DOCUMENT,
                    &steps.chain,
                    &options,
                    responses,
                    &context,
                );
                let kind = refused_kind(result);
                assert!(
                    matches!(
                        kind,
                        Some(
                            ErrorKind::Malformed
                                | ErrorKind::StateMismatch
                                | ErrorKind::SignatureMismatch
                                | ErrorKind::EvidenceRejected
                                | ErrorKind::LimitExceeded
                        )
                    ),
                    "octet {index}, bit {bit} of a state of {} octets: {kind:?}",
                    state.len()
                );
            }
        }
    }
    Ok(())
}

// The test plan: resume refuses states and responses that do not belong to
// the operation.

#[test]
fn resume_refuses_the_state_of_another_signature() -> TestResult {
    let parties = parties()?;
    let context = parties.context()?;
    let options = options(SignatureLevel::Lt);
    let ours = steps(&parties, &parties.alice, DOCUMENT, &options)?;
    // A signature of the same document by the same signer with other
    // options.
    let mut other_options = options.clone();
    other_options.packaging = 1;
    let theirs = steps(&parties, &parties.alice, DOCUMENT, &other_options)?;
    assert_eq!(
        refused_kind(TestFormat.resume(
            theirs.first.state(),
            DOCUMENT,
            &ours.chain,
            &options,
            &ours.first_responses,
            &context,
        )),
        Some(ErrorKind::StateMismatch)
    );
    // A signature of another document by the same signer with the same
    // options: the early check cannot see it, because the document is
    // not kept in the state, and the signature value does not verify.
    let theirs = steps(&parties, &parties.alice, b"another document", &options)?;
    assert_eq!(
        refused_kind(TestFormat.resume(
            theirs.first.state(),
            DOCUMENT,
            &ours.chain,
            &options,
            &ours.first_responses,
            &context,
        )),
        Some(ErrorKind::SignatureMismatch)
    );
    Ok(())
}

#[test]
fn a_state_rewritten_for_another_signer_and_options_is_a_signature_mismatch() -> TestResult {
    let parties = parties()?;
    let context = parties.context()?;
    let options = options(SignatureLevel::Lt);
    let ours = steps(&parties, &parties.alice, DOCUMENT, &options)?;
    // Bob's chain with other options: the consistency field of each state
    // of Alice's signature is rewritten to match them, so that the early
    // check passes and only the signature value can refuse the state.
    let bob = parties.chain(&parties.bob)?;
    let mut other_options = options.clone();
    other_options.packaging = 1;
    other_options.tsa_urls.reverse();
    let consistency = TestFormat::consistency(&bob, &other_options)?;
    let mut prepared = PREPARED.decode(ours.prepared.state(), context.limits())?;
    prepared[0] = StateValue::Bytes(consistency.clone());
    let prepared = PREPARED.encode(&prepared, context.limits())?;
    assert_eq!(
        refused_kind(TestFormat.assemble(
            &prepared,
            DOCUMENT,
            &bob,
            &other_options,
            &ours.value,
            &context,
        )),
        Some(ErrorKind::SignatureMismatch)
    );
    for (needed, responses) in [
        (&ours.first, &ours.first_responses),
        (&ours.second, &ours.second_responses),
    ] {
        let mut values = ASSEMBLY.decode(needed.state(), context.limits())?;
        values[CONSISTENCY] = StateValue::Bytes(consistency.clone());
        let changed = ASSEMBLY.encode(&values, context.limits())?;
        assert_eq!(
            refused_kind(TestFormat.resume(
                &changed,
                DOCUMENT,
                &bob,
                &other_options,
                responses,
                &context,
            )),
            Some(ErrorKind::SignatureMismatch)
        );
    }
    Ok(())
}

#[test]
fn resume_refuses_the_state_of_another_round() -> TestResult {
    let parties = parties()?;
    let context = parties.context()?;
    let options = options(SignatureLevel::Lt);
    let steps = steps(&parties, &parties.alice, DOCUMENT, &options)?;
    for (state, responses) in [
        (steps.first.state(), &steps.second_responses),
        (steps.second.state(), &steps.first_responses),
    ] {
        assert_eq!(
            refused_kind(TestFormat.resume(
                state,
                DOCUMENT,
                &steps.chain,
                &options,
                responses,
                &context,
            )),
            Some(ErrorKind::StateMismatch)
        );
    }
    // The prepared state given to resume, and an assembly state given to
    // assemble.
    assert_eq!(
        refused_kind(TestFormat.resume(
            steps.prepared.state(),
            DOCUMENT,
            &steps.chain,
            &options,
            &steps.first_responses,
            &context,
        )),
        Some(ErrorKind::StateMismatch)
    );
    assert_eq!(
        refused_kind(TestFormat.assemble(
            steps.first.state(),
            DOCUMENT,
            &steps.chain,
            &options,
            &steps.value,
            &context,
        )),
        Some(ErrorKind::StateMismatch)
    );
    Ok(())
}

#[test]
fn resume_refuses_responses_to_requests_that_were_not_issued() -> TestResult {
    let parties = parties()?;
    let context = parties.context()?;
    let options = options(SignatureLevel::Lt);
    let steps = steps(&parties, &parties.alice, DOCUMENT, &options)?;
    let responses = &steps.first_responses;
    assert_eq!(responses.len(), 2);
    let bytes = |index: usize| responses[index].bytes().unwrap_or_default().to_vec();
    let unknown = RequestId::new(responses[0].id().value() + 100);
    let cases: Vec<Vec<EvidenceResponse>> = vec![
        // An identifier that no request has.
        vec![
            EvidenceResponse::new(unknown, bytes(0)),
            responses[1].clone(),
        ],
        // A request without a response.
        vec![responses[0].clone()],
        Vec::new(),
        // A response given twice.
        vec![
            responses[0].clone(),
            responses[1].clone(),
            responses[1].clone(),
        ],
        // A response, or a failure, for a request not issued, beside
        // all the others.
        vec![
            responses[0].clone(),
            responses[1].clone(),
            EvidenceResponse::failure(unknown),
        ],
    ];
    for case in cases {
        assert_eq!(
            refused_kind(TestFormat.resume(
                steps.first.state(),
                DOCUMENT,
                &steps.chain,
                &options,
                &case,
                &context,
            )),
            Some(ErrorKind::StateMismatch)
        );
    }
    // The order of the responses does not matter.
    let reversed: Vec<EvidenceResponse> = responses.iter().rev().cloned().collect();
    assert!(
        TestFormat
            .resume(
                steps.first.state(),
                DOCUMENT,
                &steps.chain,
                &options,
                &reversed,
                &context,
            )
            .is_ok()
    );
    Ok(())
}

/// Encodes the second assembly state of `steps` with its held evidence
/// changed by `change`.
fn with_held(
    steps: &Steps,
    context: &Context,
    change: impl FnOnce(&mut Vec<StateValue>),
) -> Result<Vec<u8>, Error> {
    let mut values = ASSEMBLY.decode(steps.second.state(), context.limits())?;
    if let StateValue::Sequence(held) = &mut values[HELD_LIST] {
        change(held);
    }
    ASSEMBLY.encode(&values, context.limits())
}

fn held_value(kind: u64, value: Vec<u8>) -> StateValue {
    StateValue::Sequence(vec![StateValue::Integer(kind), StateValue::Bytes(value)])
}

#[test]
fn evidence_injected_in_the_state_is_validated_again() -> TestResult {
    let parties = parties()?;
    let context = parties.context()?;
    let options = options(SignatureLevel::Lt);
    let steps = steps(&parties, &parties.alice, DOCUMENT, &options)?;
    let resume = |state: &[u8], context: &Context| {
        TestFormat.resume(
            state,
            DOCUMENT,
            &steps.chain,
            &options,
            &steps.second_responses,
            context,
        )
    };
    assert!(complete(resume(steps.second.state(), &context)?).is_ok());
    let imprint = sha256(
        &steps
            .value
            .to_ecdsa_raw(EllipticCurve::P256, context.limits())?,
    )?;
    // A token from a unit that is not an anchor, a token over another
    // value, a token before the signing time, a bundle with a foreign
    // certificate.
    let rogue = sec1(&key(9)?);
    let foreign = certificate(key(5)?.verifying_key(), &rogue)?;
    let mut bundle = Vec::new();
    for certificate in [certificate(key(3)?.verifying_key(), &parties.ca)?, foreign] {
        bundle.extend((certificate.len() as u16).to_be_bytes());
        bundle.extend(certificate);
    }
    let injected = [
        (TOKEN, token(&rogue, &imprint, SIGNING_TIME + 1, &[0; 32])?),
        (
            TOKEN,
            token(&parties.tsa, &[0; 32], SIGNING_TIME + 1, &[0; 32])?,
        ),
        (
            TOKEN,
            token(&parties.tsa, &imprint, SIGNING_TIME - 1, &[0; 32])?,
        ),
        (BUNDLE, bundle),
    ];
    for (kind, value) in injected {
        let state = with_held(&steps, &context, |held| {
            for element in held.iter_mut() {
                if matches!(element, StateValue::Sequence(fields)
                    if fields.first() == Some(&StateValue::Integer(kind)))
                {
                    *element = held_value(kind, value.clone());
                }
            }
        })?;
        assert_eq!(
            refused_kind(resume(&state, &context)),
            Some(ErrorKind::EvidenceRejected),
            "{kind}"
        );
    }
    // The evidence kept is checked with the anchors of the current
    // context: without the unit, the token is rejected.
    let without_unit = Context::for_signing(
        UnixTime::from_seconds(SIGNING_TIME)?,
        UnixTime::from_seconds(SIGNING_TIME + 60)?,
    )
    .with_trust_anchor(parties.ca.clone());
    assert_eq!(
        refused_kind(resume(steps.second.state(), &without_unit)),
        Some(ErrorKind::EvidenceRejected)
    );
    // And with the limits of the current context.
    let limits = Limits::new().with_input_size(InputKind::TimestampToken, 168)?;
    assert_eq!(
        refused_kind(resume(
            steps.second.state(),
            &parties.context()?.with_limits(limits)
        )),
        Some(ErrorKind::LimitExceeded)
    );
    // Other valid evidence in place of the kept token, with another
    // nonce, is accepted: it is validated as fresh evidence is.
    let other = token(&parties.tsa, &imprint, SIGNING_TIME + 30, &[7; 32])?;
    let state = with_held(&steps, &context, |held| {
        held[0] = held_value(TOKEN, other.clone());
    })?;
    let signed = complete(resume(&state, &context)?)?;
    assert!(
        signed
            .object()
            .windows(other.len())
            .any(|window| window == other)
    );
    Ok(())
}

#[test]
fn nonces_only_match_responses_to_requests() -> TestResult {
    let parties = parties()?;
    let context = parties.context()?;
    let options = options(SignatureLevel::T);
    let chain = parties.chain(&parties.alice)?;
    let prepared = TestFormat.prepare(DOCUMENT, &chain, &options, &context)?;
    let signature: Signature = parties.alice.sign(prepared.data_to_sign());
    let value = SignatureValue::new(signature.to_bytes().to_vec(), SignatureEncoding::Raw);
    let needed = needs_evidence(TestFormat.assemble(
        prepared.state(),
        DOCUMENT,
        &chain,
        &options,
        &value,
        &context,
    )?)?;
    let request = &needed.requests()[0];
    let body = request.body().ok_or("no body")?;
    let (imprint, nonce) = body.split_at(32);
    let resume = |state: &[u8], token: Vec<u8>| {
        TestFormat.resume(
            state,
            DOCUMENT,
            &chain,
            &options,
            &[EvidenceResponse::new(request.id(), token)],
            &context,
        )
    };
    // The token answers the request: accepted.
    assert!(
        resume(
            needed.state(),
            token(&parties.tsa, imprint, SIGNING_TIME, nonce)?
        )
        .is_ok()
    );
    // A token with another nonce: rejected.
    assert_eq!(
        refused_kind(resume(
            needed.state(),
            token(&parties.tsa, imprint, SIGNING_TIME, &[1; 32])?
        )),
        Some(ErrorKind::EvidenceRejected)
    );
    // A token replayed from another signature, with the nonce of the
    // state replaced by its own: the nonce matches, and the token is
    // still rejected, because it is over another value.
    let replayed_nonce = [9; 32];
    let replayed = token(&parties.tsa, &[0x55; 32], SIGNING_TIME, &replayed_nonce)?;
    let mut values = ASSEMBLY.decode(needed.state(), context.limits())?;
    if let StateValue::Sequence(pending) = &mut values[PENDING_LIST]
        && let Some(StateValue::Sequence(fields)) = pending.first_mut()
    {
        fields[2] = StateValue::Bytes(replayed_nonce.to_vec());
    }
    let state = ASSEMBLY.encode(&values, context.limits())?;
    assert_eq!(
        refused_kind(resume(&state, replayed)),
        Some(ErrorKind::EvidenceRejected)
    );
    Ok(())
}

// Criterion 8: the evidence of earlier rounds in bounded lists.

#[test]
fn the_state_keeps_one_element_for_each_request() -> TestResult {
    let parties = parties()?;
    let context = parties.context()?;
    let options = options(SignatureLevel::Lt);
    let steps = steps(&parties, &parties.alice, DOCUMENT, &options)?;
    let values = ASSEMBLY.decode(steps.second.state(), context.limits())?;
    let StateValue::Sequence(held) = &values[HELD_LIST] else {
        return Err("no held list".into());
    };
    // Two requests in the first round, two elements: the token and the
    // bundle of two certificates, as one value.
    assert_eq!(held.len(), steps.first.requests().len());
    let bundle = steps.first_responses[1].bytes().ok_or("no bundle")?;
    assert_eq!(held[1], held_value(BUNDLE, bundle.to_vec()));
    assert_eq!(values[TOTAL], StateValue::Integer(3));
    assert_eq!(values[ROUNDS], StateValue::Integer(2));
    assert_eq!(values[FAILED_LIST], StateValue::Sequence(Vec::new()));
    let StateValue::Sequence(pending) = &values[PENDING_LIST] else {
        return Err("no pending list".into());
    };
    assert_eq!(pending.len(), steps.second.requests().len());
    // A list longer than the request limit of the current context is
    // refused when the state is read.
    let few = Limits::new().with_requests(1)?;
    assert_eq!(
        refused_kind(TestFormat.resume(
            steps.second.state(),
            DOCUMENT,
            &steps.chain,
            &options,
            &steps.second_responses,
            &parties.context()?.with_limits(few),
        )),
        Some(ErrorKind::LimitExceeded)
    );
    // A layout with a list inside a list is refused.
    const NESTED: StateField = StateField::SequenceOf(&StateField::SequenceOf(&StateField::Bytes));
    let nested = StateLayout::new(FORMAT, 1, StateStep::Assembly, &[NESTED]);
    assert_eq!(
        refused_kind(nested.encode(&[StateValue::Sequence(Vec::new())], context.limits())),
        Some(ErrorKind::InvalidInput)
    );
    // The signature value kept is the value given to assemble.
    assert_eq!(
        values[SIGNATURE],
        StateValue::Bytes(steps.value.bytes().to_vec())
    );
    assert_eq!(
        values[CONSISTENCY],
        StateValue::Bytes(
            TestFormat::inputs(DOCUMENT, &steps.chain, &options, &context)?.consistency
        )
    );
    Ok(())
}

#[test]
fn the_requests_state_what_the_caller_needs() -> TestResult {
    let parties = parties()?;
    let options = options(SignatureLevel::Lt);
    let steps = steps(&parties, &parties.alice, DOCUMENT, &options)?;
    let first = steps.first.requests();
    assert_eq!(first[0].kind(), EvidenceKind::Timestamp);
    assert_eq!(first[0].url(), options.tsa_urls[0]);
    assert_eq!(first[0].origin(), None);
    assert_eq!(first[0].body().map(<[u8]>::len), Some(64));
    assert_eq!(first[1].kind(), EvidenceKind::Certificate);
    assert_eq!(
        first[1].origin(),
        Some(SourceExtension::AuthorityInformationAccess)
    );
    assert_eq!(first[1].body(), None);
    let second = steps.second.requests();
    assert_eq!(second[0].kind(), EvidenceKind::Crl);
    assert_eq!(
        second[0].origin(),
        Some(SourceExtension::CrlDistributionPoints)
    );
    assert_eq!(
        second[0].max_response_size(),
        Limits::new().input_size(InputKind::Crl)
    );
    Ok(())
}
