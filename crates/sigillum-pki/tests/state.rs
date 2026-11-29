//! A test format, used only in these tests, that runs `prepare` and
//! `assemble` over the state encoding and the signature values of
//! `sigillum-pki`, as ADR-0026, decision 6, requires of every format
//! crate.
//!
//! What is signed is recomputed from the inputs supplied at each call: the
//! signing time of the context, the digest of the document and the digest
//! of the signing key, which stands for the signing certificate. The
//! options are not signed. The prepared state keeps only the digest of
//! the options and of the signer chain (point 3), with the format, the
//! version and the step (point 4). `assemble` checks that digest against
//! the inputs given again, then verifies the signature value over the data
//! that it recomputes (point 2).
//!
//! The signer chain of the test format is the SEC1 encoding of a P-256
//! public key followed by any other byte strings. The shared types of the
//! signing flow, and the test format that uses them, are the subject of
//! #132.

use p256::ecdsa::signature::{Signer as _, Verifier as _};
use p256::ecdsa::{Signature, SigningKey, VerifyingKey};
use sigillum_pki::{
    Context, DigestAlgorithm, EllipticCurve, Error, ErrorKind, InputKind, Limits,
    SignatureAlgorithm, SignatureEncoding, SignatureValue, StateField, StateLayout, StateStep,
    StateValue, UnixTime,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

const FORMAT: &str = "test-format";

const PREPARED: StateLayout =
    StateLayout::new(FORMAT, 1, StateStep::Prepared, &[StateField::Bytes]);

/// Options that are not signed, as the level and the packaging of CAdES.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Options {
    level: u8,
    packaging: u8,
}

const OPTIONS: Options = Options {
    level: 1,
    packaging: 0,
};

struct Prepared {
    data_to_sign: Vec<u8>,
    state: Vec<u8>,
}

fn sha256(data: &[u8]) -> Result<Vec<u8>, Error> {
    DigestAlgorithm::Sha256.digest(data)
}

/// What the test format signs, from the inputs of the current call.
fn signed_data(document: &[u8], chain: &[Vec<u8>], context: &Context) -> Result<Vec<u8>, Error> {
    let key = chain.first().ok_or(Error::new(
        ErrorKind::InvalidInput,
        "the signer chain is empty",
    ))?;
    let mut data = b"test-format".to_vec();
    data.extend(context.require_signing_time()?.seconds().to_be_bytes());
    data.extend(sha256(document)?);
    data.extend(sha256(key)?);
    Ok(data)
}

/// The digest of the inputs that are not signed, and of the signer chain
/// (ADR-0026, decision 6, point 3). The test format has no evidence for
/// signed elements.
fn consistency(chain: &[Vec<u8>], options: Options) -> Result<Vec<u8>, Error> {
    let mut input = vec![options.level, options.packaging];
    for certificate in chain {
        input.extend((certificate.len() as u64).to_be_bytes());
        input.extend(certificate);
    }
    sha256(&input)
}

fn prepare(
    document: &[u8],
    chain: &[Vec<u8>],
    options: Options,
    context: &Context,
) -> Result<Prepared, Error> {
    let data_to_sign = signed_data(document, chain, context)?;
    let state = PREPARED.encode(
        &[StateValue::Bytes(consistency(chain, options)?)],
        context.limits(),
    )?;
    Ok(Prepared {
        data_to_sign,
        state,
    })
}

fn assemble(
    state: &[u8],
    document: &[u8],
    chain: &[Vec<u8>],
    options: Options,
    value: &SignatureValue,
    context: &Context,
) -> Result<Vec<u8>, Error> {
    let limits = context.limits();
    // Decoding: Malformed, LimitExceeded, or StateMismatch for another
    // format, version, step or layout.
    let fields = PREPARED.decode(state, limits)?;
    // The early consistency check: it can only refuse.
    let kept = match fields.as_slice() {
        [StateValue::Bytes(kept)] => kept,
        _ => return Err(Error::new(ErrorKind::StateMismatch, "not reached")),
    };
    if *kept != consistency(chain, options)? {
        return Err(Error::new(
            ErrorKind::StateMismatch,
            "the inputs differ from those of the state",
        ));
    }
    // Everything signed is recomputed, never taken from the state.
    let data = signed_data(document, chain, context)?;
    value.check_algorithm(SignatureAlgorithm::Ecdsa(DigestAlgorithm::Sha256), limits)?;
    let raw = value.to_ecdsa_raw(EllipticCurve::P256, limits)?;
    let mismatch = || {
        Error::new(
            ErrorKind::SignatureMismatch,
            "the signature does not verify",
        )
    };
    let key = chain
        .first()
        .and_then(|key| VerifyingKey::from_sec1_bytes(key).ok())
        .ok_or(Error::new(ErrorKind::InvalidInput, "no signing key"))?;
    let signature = Signature::from_slice(&raw).map_err(|_| mismatch())?;
    key.verify(&data, &signature).map_err(|_| mismatch())?;
    let mut object = data;
    object.extend(value.to_ecdsa_der(EllipticCurve::P256, limits)?);
    Ok(object)
}

fn signing_key(seed: u8) -> Result<SigningKey, p256::ecdsa::Error> {
    SigningKey::from_slice(&[seed; 32])
}

fn chain_of(key: &SigningKey) -> Vec<Vec<u8>> {
    vec![
        key.verifying_key().to_sec1_point(false).as_bytes().to_vec(),
        b"an issuer".to_vec(),
    ]
}

fn context_at(signing: u64) -> Result<Context, Error> {
    Ok(Context::for_signing(
        UnixTime::from_seconds(signing)?,
        UnixTime::from_seconds(signing + 60)?,
    ))
}

const DOCUMENT: &[u8] = b"the document to be signed, held in memory";
const SIGNING_TIME: u64 = 1_790_000_000;

/// Prepares a signature, then signs the data with the key, as the key
/// holder would, and returns the value in the raw form.
fn prepared_and_signed(
    key: &SigningKey,
) -> Result<(Prepared, SignatureValue), Box<dyn std::error::Error>> {
    let prepared = prepare(
        DOCUMENT,
        &chain_of(key),
        OPTIONS,
        &context_at(SIGNING_TIME)?,
    )?;
    let signature: Signature = key.sign(&prepared.data_to_sign);
    let value = SignatureValue::new(signature.to_bytes().to_vec(), SignatureEncoding::Raw);
    Ok((prepared, value))
}

fn refused_kind<T>(result: Result<T, Error>) -> Option<ErrorKind> {
    result.err().map(|error| error.kind())
}

#[test]
fn a_signature_is_assembled_from_either_stated_encoding() -> TestResult {
    let key = signing_key(7)?;
    let chain = chain_of(&key);
    let context = context_at(SIGNING_TIME)?;
    let (prepared, raw) = prepared_and_signed(&key)?;
    let from_raw = assemble(&prepared.state, DOCUMENT, &chain, OPTIONS, &raw, &context)?;
    let der = SignatureValue::new(
        raw.to_ecdsa_der(EllipticCurve::P256, context.limits())?,
        SignatureEncoding::Der,
    );
    let from_der = assemble(&prepared.state, DOCUMENT, &chain, OPTIONS, &der, &context)?;
    assert_eq!(from_raw, from_der);
    assert!(from_raw.starts_with(&prepared.data_to_sign));
    Ok(())
}

#[test]
fn a_changed_option_is_a_state_mismatch() -> TestResult {
    let key = signing_key(7)?;
    let chain = chain_of(&key);
    let context = context_at(SIGNING_TIME)?;
    let (prepared, value) = prepared_and_signed(&key)?;
    for options in [
        Options {
            level: 2,
            ..OPTIONS
        },
        Options {
            packaging: 1,
            ..OPTIONS
        },
    ] {
        assert_eq!(
            refused_kind(assemble(
                &prepared.state,
                DOCUMENT,
                &chain,
                options,
                &value,
                &context
            )),
            Some(ErrorKind::StateMismatch),
            "{options:?}"
        );
    }
    Ok(())
}

#[test]
fn a_changed_signing_time_is_a_signature_mismatch() -> TestResult {
    let key = signing_key(7)?;
    let chain = chain_of(&key);
    let (prepared, value) = prepared_and_signed(&key)?;
    for time in [SIGNING_TIME - 1, SIGNING_TIME + 1, 0] {
        let context = context_at(time)?;
        assert_eq!(
            refused_kind(assemble(
                &prepared.state,
                DOCUMENT,
                &chain,
                OPTIONS,
                &value,
                &context
            )),
            Some(ErrorKind::SignatureMismatch),
            "{time}"
        );
    }
    // The validation time is not signed: another one changes nothing.
    let later = Context::for_signing(
        UnixTime::from_seconds(SIGNING_TIME)?,
        UnixTime::from_seconds(SIGNING_TIME + 3600)?,
    );
    assert!(assemble(&prepared.state, DOCUMENT, &chain, OPTIONS, &value, &later).is_ok());
    Ok(())
}

#[test]
fn a_changed_document_is_a_signature_mismatch() -> TestResult {
    let key = signing_key(7)?;
    let chain = chain_of(&key);
    let context = context_at(SIGNING_TIME)?;
    let (prepared, value) = prepared_and_signed(&key)?;
    let mut altered = DOCUMENT.to_vec();
    altered[0] ^= 1;
    for document in [&altered[..], &DOCUMENT[1..], b""] {
        assert_eq!(
            refused_kind(assemble(
                &prepared.state,
                document,
                &chain,
                OPTIONS,
                &value,
                &context
            )),
            Some(ErrorKind::SignatureMismatch)
        );
    }
    // The state of a signature over another document, with the same
    // options and signer, is the same state: the document is not taken
    // from it, and only the signature value binds it.
    let other = prepare(b"another document", &chain, OPTIONS, &context)?;
    assert_eq!(other.state, prepared.state);
    assert_eq!(
        refused_kind(assemble(
            &other.state,
            b"another document",
            &chain,
            OPTIONS,
            &value,
            &context
        )),
        Some(ErrorKind::SignatureMismatch)
    );
    Ok(())
}

#[test]
fn another_signer_is_refused() -> TestResult {
    let key = signing_key(7)?;
    let chain = chain_of(&key);
    let context = context_at(SIGNING_TIME)?;
    let (prepared, value) = prepared_and_signed(&key)?;
    // Another signer chain, or the same key with another issuer: the early
    // consistency check refuses it.
    let other_key = signing_key(8)?;
    let mut other_issuer = chain.clone();
    other_issuer[1] = b"another issuer".to_vec();
    for other_chain in [chain_of(&other_key), other_issuer, chain[..1].to_vec()] {
        assert_eq!(
            refused_kind(assemble(
                &prepared.state,
                DOCUMENT,
                &other_chain,
                OPTIONS,
                &value,
                &context
            )),
            Some(ErrorKind::StateMismatch)
        );
    }
    // A value made by another key over the same data, with the original
    // chain: the signature does not verify (threat G2).
    let foreign: Signature = other_key.sign(&prepared.data_to_sign);
    let foreign = SignatureValue::new(foreign.to_bytes().to_vec(), SignatureEncoding::Raw);
    assert_eq!(
        refused_kind(assemble(
            &prepared.state,
            DOCUMENT,
            &chain,
            OPTIONS,
            &foreign,
            &context
        )),
        Some(ErrorKind::SignatureMismatch)
    );
    // The whole operation of another signer: its state and its value
    // together, with the original chain.
    let (other_prepared, other_value) = prepared_and_signed(&other_key)?;
    assert_eq!(
        refused_kind(assemble(
            &other_prepared.state,
            DOCUMENT,
            &chain,
            OPTIONS,
            &other_value,
            &context
        )),
        Some(ErrorKind::StateMismatch)
    );
    Ok(())
}

#[test]
fn the_prepared_state_holds_only_the_digest_of_the_unsigned_inputs() -> TestResult {
    let key = signing_key(7)?;
    let chain = chain_of(&key);
    let context = context_at(SIGNING_TIME)?;
    let (prepared, _) = prepared_and_signed(&key)?;
    let fields = PREPARED.decode(&prepared.state, context.limits())?;
    assert_eq!(fields, [StateValue::Bytes(consistency(&chain, OPTIONS)?)]);
    // Neither the document, nor the data to be signed, nor any part of
    // them, such as the signing time or a digest, is in the state.
    let contains = |needle: &[u8]| {
        prepared
            .state
            .windows(needle.len())
            .any(|window| window == needle)
    };
    assert!(!contains(DOCUMENT));
    assert!(!contains(&prepared.data_to_sign));
    assert!(!contains(&SIGNING_TIME.to_be_bytes()[4..]));
    assert!(!contains(&sha256(DOCUMENT)?));
    assert!(!contains(&sha256(&chain[0])?));
    assert!(!contains(&chain[0]));
    Ok(())
}

#[test]
fn each_bound_field_of_the_prepared_state_is_checked() -> TestResult {
    let key = signing_key(7)?;
    let chain = chain_of(&key);
    let context = context_at(SIGNING_TIME)?;
    let limits = context.limits();
    let (prepared, value) = prepared_and_signed(&key)?;
    let digest = consistency(&chain, OPTIONS)?;
    let mut flipped = digest.clone();
    flipped[31] ^= 0x80;
    let cases = [
        // Another format, version or step, with the same digest.
        StateLayout::new("other-format", 1, StateStep::Prepared, &[StateField::Bytes])
            .encode(&[StateValue::Bytes(digest.clone())], limits)?,
        StateLayout::new(FORMAT, 2, StateStep::Prepared, &[StateField::Bytes])
            .encode(&[StateValue::Bytes(digest.clone())], limits)?,
        StateLayout::new(FORMAT, 1, StateStep::Assembly, &[StateField::Bytes])
            .encode(&[StateValue::Bytes(digest.clone())], limits)?,
        // The digest changed in one bit, or replaced by another.
        PREPARED.encode(&[StateValue::Bytes(flipped)], limits)?,
        PREPARED.encode(&[StateValue::Bytes(vec![])], limits)?,
        // An extra field, or the digest as an integer.
        StateLayout::new(
            FORMAT,
            1,
            StateStep::Prepared,
            &[StateField::Bytes, StateField::Integer],
        )
        .encode(
            &[StateValue::Bytes(digest.clone()), StateValue::Integer(0)],
            limits,
        )?,
        StateLayout::new(FORMAT, 1, StateStep::Prepared, &[StateField::Integer])
            .encode(&[StateValue::Integer(0)], limits)?,
    ];
    for state in cases {
        assert_ne!(state, prepared.state);
        assert_eq!(
            refused_kind(assemble(
                &state, DOCUMENT, &chain, OPTIONS, &value, &context
            )),
            Some(ErrorKind::StateMismatch)
        );
    }
    Ok(())
}

#[test]
fn every_changed_bit_of_the_prepared_state_is_refused() -> TestResult {
    let key = signing_key(7)?;
    let chain = chain_of(&key);
    let context = context_at(SIGNING_TIME)?;
    let (prepared, value) = prepared_and_signed(&key)?;
    assert!(assemble(&prepared.state, DOCUMENT, &chain, OPTIONS, &value, &context).is_ok());
    for index in 0..prepared.state.len() {
        for bit in 0..8 {
            let mut state = prepared.state.clone();
            state[index] ^= 1 << bit;
            let kind = refused_kind(assemble(
                &state, DOCUMENT, &chain, OPTIONS, &value, &context,
            ));
            assert!(
                matches!(kind, Some(ErrorKind::Malformed | ErrorKind::StateMismatch)),
                "octet {index}, bit {bit}: {kind:?}"
            );
        }
    }
    Ok(())
}

#[test]
fn a_state_is_decoded_under_the_limits_of_the_current_call() -> TestResult {
    let key = signing_key(7)?;
    let chain = chain_of(&key);
    let (prepared, value) = prepared_and_signed(&key)?;
    // A state larger than the limit of the context.
    let small = Limits::new().with_input_size(InputKind::State, prepared.state.len() as u64 - 1)?;
    let context = context_at(SIGNING_TIME)?.with_limits(small);
    assert_eq!(
        refused_kind(assemble(
            &prepared.state,
            DOCUMENT,
            &chain,
            OPTIONS,
            &value,
            &context
        )),
        Some(ErrorKind::LimitExceeded)
    );
    // prepare refuses to write a state that the limits would refuse.
    assert_eq!(
        refused_kind(prepare(DOCUMENT, &chain, OPTIONS, &context)),
        Some(ErrorKind::LimitExceeded)
    );
    // A state in a non-canonical encoding: the length of the digest in the
    // long form.
    let mut long = vec![0x30, prepared.state[1] + 1];
    let digest_at = prepared.state.len() - 34;
    long.extend(&prepared.state[2..digest_at]);
    long.extend([0x04, 0x81, 0x20]);
    long.extend(&prepared.state[digest_at + 2..]);
    let context = context_at(SIGNING_TIME)?;
    assert_eq!(
        refused_kind(assemble(&long, DOCUMENT, &chain, OPTIONS, &value, &context)),
        Some(ErrorKind::Malformed)
    );
    Ok(())
}

#[test]
fn the_stated_encoding_is_not_guessed() -> TestResult {
    let key = signing_key(7)?;
    let chain = chain_of(&key);
    let context = context_at(SIGNING_TIME)?;
    let (prepared, raw) = prepared_and_signed(&key)?;
    // The raw bytes stated as DER, and the DER bytes stated as raw.
    let as_der = SignatureValue::new(raw.bytes().to_vec(), SignatureEncoding::Der);
    let der = raw.to_ecdsa_der(EllipticCurve::P256, context.limits())?;
    let as_raw = SignatureValue::new(der.clone(), SignatureEncoding::Raw);
    for value in [as_der, as_raw] {
        assert_eq!(
            refused_kind(assemble(
                &prepared.state,
                DOCUMENT,
                &chain,
                OPTIONS,
                &value,
                &context
            )),
            Some(ErrorKind::Malformed)
        );
    }
    // A value stated in an encoding of another algorithm.
    let as_rsa = SignatureValue::new(der, SignatureEncoding::Rsa);
    assert_eq!(
        refused_kind(assemble(
            &prepared.state,
            DOCUMENT,
            &chain,
            OPTIONS,
            &as_rsa,
            &context
        )),
        Some(ErrorKind::InvalidInput)
    );
    Ok(())
}
