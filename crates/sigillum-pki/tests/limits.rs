//! Defaults, maxima and refusals of the limits (ADR-0024, rule 1;
//! ADR-0026, decision 4; threat P2).

use sigillum_pki::{EncodingKind, Error, ErrorKind, InputKind, Limits};

type TestResult = Result<(), Box<dyn std::error::Error>>;

const KINDS: [InputKind; 11] = [
    InputKind::Document,
    InputKind::Certificate,
    InputKind::Crl,
    InputKind::OcspResponse,
    InputKind::TimestampToken,
    InputKind::JoseHeader,
    InputKind::State,
    InputKind::AlgorithmIdentifier,
    InputKind::SubjectPublicKeyInfo,
    InputKind::SignatureValue,
    InputKind::Url,
];

const ENCODINGS: [EncodingKind; 2] = [EncodingKind::Der, EncodingKind::Json];

const KIB: u64 = 1024;
const MIB: u64 = 1024 * KIB;
const GIB: u64 = 1024 * MIB;

fn refused_kind<T>(result: Result<T, Error>) -> Option<ErrorKind> {
    result.err().map(|error| error.kind())
}

#[test]
fn defaults_are_the_documented_values() {
    let limits = Limits::default();
    for encoding in ENCODINGS {
        assert_eq!(
            limits.depth(encoding),
            encoding.default_depth(),
            "{encoding:?}"
        );
    }
    assert_eq!(limits.rounds(), Limits::DEFAULT_ROUNDS);
    assert_eq!(limits.requests(), Limits::DEFAULT_REQUESTS);
    assert_eq!(limits.response_size(), Limits::DEFAULT_RESPONSE_SIZE);
    assert_eq!(limits.chain_length(), Limits::DEFAULT_CHAIN_LENGTH);
    assert_eq!(limits.path_length(), Limits::DEFAULT_PATH_LENGTH);
    assert_eq!(limits.path_candidates(), Limits::DEFAULT_PATH_CANDIDATES);
    assert_eq!(
        limits.path_certificates(),
        Limits::DEFAULT_PATH_CERTIFICATES
    );
    assert_eq!(
        limits.collection_elements(),
        Limits::DEFAULT_COLLECTION_ELEMENTS
    );
    for kind in KINDS {
        assert_eq!(limits.input_size(kind), kind.default_size(), "{kind:?}");
    }
    assert_eq!(Limits::new(), limits);
}

#[test]
fn documented_values_are_fixed() {
    for encoding in ENCODINGS {
        assert_eq!(
            (encoding.default_depth(), encoding.maximum_depth()),
            (32, 64),
            "{encoding:?}"
        );
    }
    assert_eq!((Limits::DEFAULT_ROUNDS, Limits::MAXIMUM_ROUNDS), (8, 32));
    assert_eq!(
        (Limits::DEFAULT_REQUESTS, Limits::MAXIMUM_REQUESTS),
        (32, 256)
    );
    assert_eq!(
        (Limits::DEFAULT_RESPONSE_SIZE, Limits::MAXIMUM_RESPONSE_SIZE),
        (16 * MIB, 256 * MIB)
    );
    assert_eq!(
        (Limits::DEFAULT_CHAIN_LENGTH, Limits::MAXIMUM_CHAIN_LENGTH),
        (8, 32)
    );
    assert_eq!(
        (Limits::DEFAULT_PATH_LENGTH, Limits::MAXIMUM_PATH_LENGTH),
        (8, 32)
    );
    assert_eq!(
        (
            Limits::DEFAULT_PATH_CANDIDATES,
            Limits::MAXIMUM_PATH_CANDIDATES
        ),
        (1024, 4096)
    );
    assert_eq!(
        (
            Limits::DEFAULT_PATH_CERTIFICATES,
            Limits::MAXIMUM_PATH_CERTIFICATES
        ),
        (256, 4096)
    );
    assert_eq!(
        (
            Limits::DEFAULT_COLLECTION_ELEMENTS,
            Limits::MAXIMUM_COLLECTION_ELEMENTS
        ),
        (256, 65_536)
    );
    let sizes = [
        (InputKind::Document, 64 * MIB, GIB),
        (InputKind::Certificate, 64 * KIB, MIB),
        (InputKind::Crl, 16 * MIB, 256 * MIB),
        (InputKind::OcspResponse, 64 * KIB, MIB),
        (InputKind::TimestampToken, 64 * KIB, MIB),
        (InputKind::JoseHeader, 64 * KIB, MIB),
        (InputKind::State, 32 * MIB, GIB),
        (InputKind::AlgorithmIdentifier, 4 * KIB, 64 * KIB),
        (InputKind::SubjectPublicKeyInfo, 16 * KIB, 64 * KIB),
        (InputKind::SignatureValue, 4 * KIB, 64 * KIB),
        (InputKind::Url, 4 * KIB, 64 * KIB),
    ];
    for (kind, default, maximum) in sizes {
        assert_eq!(kind.default_size(), default, "{kind:?}");
        assert_eq!(kind.maximum_size(), maximum, "{kind:?}");
    }
}

#[test]
fn every_default_is_within_its_maximum() -> TestResult {
    let mut limits = Limits::default()
        .with_rounds(Limits::DEFAULT_ROUNDS)?
        .with_requests(Limits::DEFAULT_REQUESTS)?
        .with_response_size(Limits::DEFAULT_RESPONSE_SIZE)?
        .with_chain_length(Limits::DEFAULT_CHAIN_LENGTH)?
        .with_path_length(Limits::DEFAULT_PATH_LENGTH)?
        .with_path_candidates(Limits::DEFAULT_PATH_CANDIDATES)?
        .with_path_certificates(Limits::DEFAULT_PATH_CERTIFICATES)?
        .with_collection_elements(Limits::DEFAULT_COLLECTION_ELEMENTS)?;
    for encoding in ENCODINGS {
        assert!(encoding.default_depth() <= encoding.maximum_depth());
        limits = limits.with_depth(encoding, encoding.default_depth())?;
    }
    for kind in KINDS {
        assert!(kind.default_size() <= kind.maximum_size(), "{kind:?}");
        limits = limits.with_input_size(kind, kind.default_size())?;
    }
    assert_eq!(limits, Limits::default());
    Ok(())
}

#[test]
fn maxima_are_accepted() -> TestResult {
    let mut limits = Limits::default()
        .with_rounds(Limits::MAXIMUM_ROUNDS)?
        .with_requests(Limits::MAXIMUM_REQUESTS)?
        .with_response_size(Limits::MAXIMUM_RESPONSE_SIZE)?
        .with_chain_length(Limits::MAXIMUM_CHAIN_LENGTH)?
        .with_path_length(Limits::MAXIMUM_PATH_LENGTH)?
        .with_path_candidates(Limits::MAXIMUM_PATH_CANDIDATES)?
        .with_path_certificates(Limits::MAXIMUM_PATH_CERTIFICATES)?
        .with_collection_elements(Limits::MAXIMUM_COLLECTION_ELEMENTS)?;
    for encoding in ENCODINGS {
        limits = limits.with_depth(encoding, encoding.maximum_depth())?;
    }
    for kind in KINDS {
        limits = limits.with_input_size(kind, kind.maximum_size())?;
    }
    for encoding in ENCODINGS {
        assert_eq!(
            limits.depth(encoding),
            encoding.maximum_depth(),
            "{encoding:?}"
        );
    }
    assert_eq!(limits.rounds(), Limits::MAXIMUM_ROUNDS);
    assert_eq!(limits.requests(), Limits::MAXIMUM_REQUESTS);
    assert_eq!(limits.response_size(), Limits::MAXIMUM_RESPONSE_SIZE);
    assert_eq!(limits.chain_length(), Limits::MAXIMUM_CHAIN_LENGTH);
    assert_eq!(limits.path_length(), Limits::MAXIMUM_PATH_LENGTH);
    assert_eq!(limits.path_candidates(), Limits::MAXIMUM_PATH_CANDIDATES);
    assert_eq!(
        limits.path_certificates(),
        Limits::MAXIMUM_PATH_CERTIFICATES
    );
    assert_eq!(
        limits.collection_elements(),
        Limits::MAXIMUM_COLLECTION_ELEMENTS
    );
    for kind in KINDS {
        assert_eq!(limits.input_size(kind), kind.maximum_size(), "{kind:?}");
    }
    Ok(())
}

#[test]
fn zero_is_accepted() -> TestResult {
    let mut limits = Limits::default()
        .with_rounds(0)?
        .with_requests(0)?
        .with_response_size(0)?
        .with_chain_length(0)?
        .with_path_length(0)?
        .with_path_candidates(0)?
        .with_path_certificates(0)?
        .with_collection_elements(0)?;
    for encoding in ENCODINGS {
        limits = limits.with_depth(encoding, 0)?;
    }
    for kind in KINDS {
        limits = limits.with_input_size(kind, 0)?;
    }
    for encoding in ENCODINGS {
        assert_eq!(limits.depth(encoding), 0, "{encoding:?}");
    }
    assert_eq!((limits.rounds(), limits.requests()), (0, 0));
    assert_eq!(limits.response_size(), 0);
    assert_eq!(limits.chain_length(), 0);
    assert_eq!((limits.path_length(), limits.path_candidates()), (0, 0));
    assert_eq!(limits.path_certificates(), 0);
    assert_eq!(limits.collection_elements(), 0);
    for kind in KINDS {
        assert_eq!(limits.input_size(kind), 0, "{kind:?}");
    }
    Ok(())
}

#[test]
fn values_above_the_maximum_are_refused() {
    let invalid = Some(ErrorKind::InvalidInput);
    let limits = Limits::default();
    for encoding in ENCODINGS {
        assert_eq!(
            refused_kind(limits.with_depth(encoding, encoding.maximum_depth() + 1)),
            invalid,
            "{encoding:?}"
        );
        assert_eq!(
            refused_kind(limits.with_depth(encoding, u32::MAX)),
            invalid,
            "{encoding:?}"
        );
    }
    assert_eq!(
        refused_kind(limits.with_rounds(Limits::MAXIMUM_ROUNDS + 1)),
        invalid
    );
    assert_eq!(
        refused_kind(limits.with_requests(Limits::MAXIMUM_REQUESTS + 1)),
        invalid
    );
    assert_eq!(
        refused_kind(limits.with_response_size(Limits::MAXIMUM_RESPONSE_SIZE + 1)),
        invalid
    );
    assert_eq!(refused_kind(limits.with_response_size(u64::MAX)), invalid);
    assert_eq!(
        refused_kind(limits.with_chain_length(Limits::MAXIMUM_CHAIN_LENGTH + 1)),
        invalid
    );
    assert_eq!(
        refused_kind(limits.with_path_length(Limits::MAXIMUM_PATH_LENGTH + 1)),
        invalid
    );
    assert_eq!(refused_kind(limits.with_path_length(u32::MAX)), invalid);
    assert_eq!(
        refused_kind(limits.with_path_candidates(Limits::MAXIMUM_PATH_CANDIDATES + 1)),
        invalid
    );
    assert_eq!(refused_kind(limits.with_path_candidates(u32::MAX)), invalid);
    assert_eq!(
        refused_kind(limits.with_path_certificates(Limits::MAXIMUM_PATH_CERTIFICATES + 1)),
        invalid
    );
    assert_eq!(
        refused_kind(limits.with_path_certificates(u32::MAX)),
        invalid
    );
    assert_eq!(
        refused_kind(limits.with_collection_elements(Limits::MAXIMUM_COLLECTION_ELEMENTS + 1)),
        invalid
    );
    assert_eq!(
        refused_kind(limits.with_collection_elements(u32::MAX)),
        invalid
    );
    for kind in KINDS {
        assert_eq!(
            refused_kind(limits.with_input_size(kind, kind.maximum_size() + 1)),
            invalid,
            "{kind:?}"
        );
        assert_eq!(
            refused_kind(limits.with_input_size(kind, u64::MAX)),
            invalid,
            "{kind:?}"
        );
    }
}

#[test]
fn refusals_carry_no_location_and_distinct_messages() {
    let limits = Limits::default();
    let errors = [
        limits.with_depth(EncodingKind::Der, u32::MAX).err(),
        limits.with_depth(EncodingKind::Json, u32::MAX).err(),
        limits.with_rounds(u32::MAX).err(),
        limits.with_requests(u32::MAX).err(),
        limits.with_response_size(u64::MAX).err(),
        limits.with_chain_length(u32::MAX).err(),
        limits.with_path_length(u32::MAX).err(),
        limits.with_path_candidates(u32::MAX).err(),
        limits.with_path_certificates(u32::MAX).err(),
        limits.with_collection_elements(u32::MAX).err(),
        limits.with_input_size(InputKind::Document, u64::MAX).err(),
    ];
    let mut messages = Vec::new();
    for error in errors.iter().flatten() {
        assert_eq!(error.location(), None);
        messages.push(error.message());
    }
    assert_eq!(messages.len(), errors.len());
    messages.sort_unstable();
    messages.dedup();
    assert_eq!(messages.len(), errors.len());
}

#[test]
fn setting_one_limit_leaves_the_others() -> TestResult {
    let limits = Limits::default().with_input_size(InputKind::Crl, 1)?;
    assert_eq!(limits.input_size(InputKind::Crl), 1);
    for kind in KINDS.into_iter().filter(|kind| *kind != InputKind::Crl) {
        assert_eq!(limits.input_size(kind), kind.default_size(), "{kind:?}");
    }
    for encoding in ENCODINGS {
        assert_eq!(
            limits.depth(encoding),
            encoding.default_depth(),
            "{encoding:?}"
        );
    }
    assert_eq!(limits.response_size(), Limits::DEFAULT_RESPONSE_SIZE);
    let limits = Limits::default().with_path_length(3)?;
    assert_eq!(limits.path_length(), 3);
    assert_eq!(limits.path_candidates(), Limits::DEFAULT_PATH_CANDIDATES);
    assert_eq!(limits.chain_length(), Limits::DEFAULT_CHAIN_LENGTH);
    let limits = Limits::default().with_path_candidates(3)?;
    assert_eq!(limits.path_candidates(), 3);
    assert_eq!(limits.path_length(), Limits::DEFAULT_PATH_LENGTH);
    assert_eq!(
        limits.collection_elements(),
        Limits::DEFAULT_COLLECTION_ELEMENTS
    );
    let limits = Limits::default().with_collection_elements(3)?;
    assert_eq!(limits.collection_elements(), 3);
    assert_eq!(
        limits.path_certificates(),
        Limits::DEFAULT_PATH_CERTIFICATES
    );
    assert_eq!(limits.path_candidates(), Limits::DEFAULT_PATH_CANDIDATES);
    Ok(())
}

#[test]
fn a_count_of_components_is_checked_against_the_element_limit() -> TestResult {
    let limits = Limits::default();
    assert_eq!(limits.check_collection_elements(0), Ok(()));
    let default = usize::try_from(Limits::DEFAULT_COLLECTION_ELEMENTS)?;
    assert_eq!(limits.check_collection_elements(default), Ok(()));
    let refused = limits.check_collection_elements(default + 1);
    assert_eq!(
        refused.as_ref().err().map(Error::kind),
        Some(ErrorKind::LimitExceeded)
    );
    assert_eq!(
        refused.err().and_then(|error| error.location().cloned()),
        None
    );
    assert_eq!(
        refused_kind(limits.check_collection_elements(usize::MAX)),
        Some(ErrorKind::LimitExceeded)
    );
    let limits = limits.with_collection_elements(10)?;
    assert_eq!(limits.check_collection_elements(10), Ok(()));
    assert_eq!(
        refused_kind(limits.check_collection_elements(11)),
        Some(ErrorKind::LimitExceeded)
    );
    let limits = limits.with_collection_elements(Limits::MAXIMUM_COLLECTION_ELEMENTS)?;
    assert_eq!(limits.check_collection_elements(65_536), Ok(()));
    assert_eq!(
        refused_kind(limits.check_collection_elements(65_537)),
        Some(ErrorKind::LimitExceeded)
    );
    let limits = limits.with_collection_elements(0)?;
    assert_eq!(limits.check_collection_elements(0), Ok(()));
    assert_eq!(
        refused_kind(limits.check_collection_elements(1)),
        Some(ErrorKind::LimitExceeded)
    );
    Ok(())
}

#[test]
fn each_encoding_has_its_own_depth() -> TestResult {
    let limits = Limits::default().with_depth(EncodingKind::Json, 5)?;
    assert_eq!(limits.depth(EncodingKind::Json), 5);
    assert_eq!(
        limits.depth(EncodingKind::Der),
        EncodingKind::Der.default_depth()
    );
    let limits = limits.with_depth(EncodingKind::Der, 7)?;
    assert_eq!(
        (
            limits.depth(EncodingKind::Der),
            limits.depth(EncodingKind::Json)
        ),
        (7, 5)
    );
    Ok(())
}

#[test]
fn input_size_is_checked_against_the_limit() -> TestResult {
    let limits = Limits::default().with_input_size(InputKind::Certificate, 10)?;
    assert_eq!(limits.check_input_size(InputKind::Certificate, 0), Ok(()));
    assert_eq!(limits.check_input_size(InputKind::Certificate, 10), Ok(()));
    let refused = limits.check_input_size(InputKind::Certificate, 11);
    assert_eq!(
        refused.as_ref().err().map(Error::kind),
        Some(ErrorKind::LimitExceeded)
    );
    assert_eq!(
        refused.err().and_then(|error| error.location().cloned()),
        None
    );
    assert_eq!(
        refused_kind(limits.check_input_size(InputKind::Certificate, usize::MAX)),
        Some(ErrorKind::LimitExceeded)
    );
    assert_eq!(limits.check_input_size(InputKind::Document, 11), Ok(()));
    Ok(())
}

#[test]
fn a_zero_limit_refuses_every_non_empty_input() -> TestResult {
    let limits = Limits::default().with_input_size(InputKind::State, 0)?;
    assert_eq!(limits.check_input_size(InputKind::State, 0), Ok(()));
    assert_eq!(
        refused_kind(limits.check_input_size(InputKind::State, 1)),
        Some(ErrorKind::LimitExceeded)
    );
    Ok(())
}

#[test]
fn a_signer_chain_is_checked_against_its_length_and_certificate_size() -> TestResult {
    let limits = Limits::default()
        .with_chain_length(3)?
        .with_input_size(InputKind::Certificate, 4)?;
    let certificate = |len: usize| vec![0x30; len];
    // Within both limits, at each boundary, and empty: the length and the
    // sizes are all that is checked.
    for chain in [
        Vec::new(),
        vec![certificate(4)],
        vec![certificate(4), certificate(0), certificate(4)],
    ] {
        limits.check_signer_chain(&chain)?;
    }
    // One certificate too many, or one certificate too large.
    for chain in [
        vec![certificate(1); 4],
        vec![certificate(5)],
        vec![certificate(1), certificate(1), certificate(5)],
    ] {
        let error = limits.check_signer_chain(&chain).err().ok_or("accepted")?;
        assert_eq!(error.kind(), ErrorKind::LimitExceeded);
        assert_eq!(error.location(), None);
    }
    // The length is checked before any size, so a long chain is refused
    // whatever its certificates.
    let long = limits
        .check_signer_chain(&vec![certificate(9); 4])
        .err()
        .ok_or("accepted")?;
    let large = limits
        .check_signer_chain(&[certificate(9)])
        .err()
        .ok_or("accepted")?;
    assert_ne!(long.message(), large.message());
    assert_eq!(
        long.message(),
        limits
            .check_signer_chain(&vec![certificate(1); 4])
            .err()
            .ok_or("accepted")?
            .message()
    );
    Ok(())
}
