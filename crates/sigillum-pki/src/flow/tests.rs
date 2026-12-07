use proptest::prelude::*;

use super::{
    Assembly, DUPLICATE_ID, EvidenceNeeded, NO_DIGEST, NO_REQUESTS, OTHER_ALGORITHM, Prepared,
    REQUEST_BOUND, RESPONSE_LIMIT, SignatureLevel, SignedObject, SigningInput, SigningInputForm,
    check_request_bound, check_response_size, check_signer_algorithm,
};
use crate::{
    DigestAlgorithm, Error, ErrorKind, EvidenceKind, EvidenceRequest, ExcludedDigest,
    ExcludedSignature, Limits, RequestId, SignatureAlgorithm,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

const DIGESTS: [DigestAlgorithm; 6] = [
    DigestAlgorithm::Sha256,
    DigestAlgorithm::Sha384,
    DigestAlgorithm::Sha512,
    DigestAlgorithm::Sha3_256,
    DigestAlgorithm::Sha3_384,
    DigestAlgorithm::Sha3_512,
];

fn supported() -> Vec<SignatureAlgorithm> {
    let mut algorithms = vec![SignatureAlgorithm::Ed25519];
    for digest in DIGESTS {
        algorithms.push(SignatureAlgorithm::RsaPkcs1v15(digest));
        algorithms.push(SignatureAlgorithm::RsaPss(digest));
        algorithms.push(SignatureAlgorithm::Ecdsa(digest));
    }
    algorithms
}

#[test]
fn prepared_carries_the_digest_where_the_algorithm_uses_one() -> TestResult {
    let data = b"the data to be signed".to_vec();
    for algorithm in supported() {
        let prepared = Prepared::new(data.clone(), algorithm, vec![1, 2, 3])?;
        assert_eq!(prepared.data_to_sign(), data);
        assert_eq!(prepared.signature_algorithm(), algorithm);
        assert_eq!(prepared.state(), [1, 2, 3]);
        let expected = algorithm.digest_algorithm()?;
        assert_eq!(prepared.digest_algorithm(), expected);
        match expected {
            Some(digest) => {
                let value = digest.digest(&data)?;
                assert_eq!(prepared.digest(), Some(value.as_slice()));
                assert_eq!(
                    prepared.signing_input(SigningInputForm::Digest)?,
                    SigningInput::Digest {
                        algorithm: digest,
                        digest: &value,
                    }
                );
            }
            None => {
                assert_eq!(prepared.digest(), None);
                let error = prepared
                    .signing_input(SigningInputForm::Digest)
                    .err()
                    .ok_or("a digest was offered")?;
                assert_eq!(
                    (error.kind(), error.message()),
                    (ErrorKind::InvalidInput, NO_DIGEST)
                );
            }
        }
        assert_eq!(
            prepared.signing_input(SigningInputForm::Data)?,
            SigningInput::Data(&data)
        );
        assert_eq!(prepared.into_state(), [1, 2, 3]);
    }
    Ok(())
}

#[test]
fn prepared_refuses_an_excluded_algorithm() {
    for algorithm in [
        SignatureAlgorithm::Excluded(ExcludedSignature::MlDsa),
        SignatureAlgorithm::Excluded(ExcludedSignature::Dsa),
        SignatureAlgorithm::Ecdsa(DigestAlgorithm::Sha1),
        SignatureAlgorithm::RsaPss(DigestAlgorithm::Excluded(ExcludedDigest::Md5)),
    ] {
        assert_eq!(
            Prepared::new(Vec::new(), algorithm, Vec::new())
                .err()
                .map(|error| error.kind()),
            Some(ErrorKind::NotSupported),
            "{algorithm:?}"
        );
    }
}

#[test]
fn the_signer_must_state_the_prepared_algorithm() -> TestResult {
    let prepared = Prepared::new(
        b"data".to_vec(),
        SignatureAlgorithm::Ecdsa(DigestAlgorithm::Sha256),
        Vec::new(),
    )?;
    check_signer_algorithm(
        &prepared,
        SignatureAlgorithm::Ecdsa(DigestAlgorithm::Sha256),
    )?;
    for other in [
        SignatureAlgorithm::Ecdsa(DigestAlgorithm::Sha384),
        SignatureAlgorithm::RsaPss(DigestAlgorithm::Sha256),
        SignatureAlgorithm::Ed25519,
    ] {
        let error = check_signer_algorithm(&prepared, other)
            .err()
            .ok_or("accepted")?;
        assert_eq!(
            (error.kind(), error.message()),
            (ErrorKind::InvalidInput, OTHER_ALGORITHM)
        );
    }
    Ok(())
}

fn request(id: u32) -> Result<EvidenceRequest, Error> {
    EvidenceRequest::new(
        RequestId::new(id),
        EvidenceKind::Crl,
        "http://ca.example/ca.crl",
        None,
        1024,
        &Limits::new(),
    )
}

#[test]
fn evidence_needed_holds_at_least_one_request_with_distinct_identifiers() -> TestResult {
    let needed = EvidenceNeeded::new(vec![request(1)?, request(2)?], vec![9])?;
    assert_eq!(needed.requests(), [request(1)?, request(2)?]);
    assert_eq!(needed.state(), [9]);
    assert_eq!(needed.clone().into_state(), [9]);
    let error = EvidenceNeeded::new(Vec::new(), vec![9])
        .err()
        .ok_or("accepted")?;
    assert_eq!(
        (error.kind(), error.message()),
        (ErrorKind::InvalidInput, NO_REQUESTS)
    );
    for requests in [
        vec![request(1)?, request(1)?],
        vec![request(1)?, request(2)?, request(1)?],
        vec![request(3)?, request(2)?, request(2)?],
    ] {
        let error = EvidenceNeeded::new(requests, Vec::new())
            .err()
            .ok_or("accepted")?;
        assert_eq!(
            (error.kind(), error.message()),
            (ErrorKind::InvalidInput, DUPLICATE_ID)
        );
    }
    Ok(())
}

#[test]
fn a_response_is_bounded_by_its_request() -> TestResult {
    // The request allows 1024 bytes.
    let request = request(1)?;
    for len in [0, 1, 1024] {
        check_response_size(&request, &vec![0; len])?;
    }
    for len in [1025, 4096] {
        let error = check_response_size(&request, &vec![0; len])
            .err()
            .ok_or("accepted")?;
        assert_eq!(
            (error.kind(), error.message()),
            (ErrorKind::LimitExceeded, RESPONSE_LIMIT)
        );
        assert_eq!(error.location(), None);
    }
    Ok(())
}

#[test]
fn a_request_is_bounded_by_the_response_size_limit_of_the_context() -> TestResult {
    // The request allows 1024 bytes.
    let request = request(1)?;
    for response_size in [1024, 1025, Limits::MAXIMUM_RESPONSE_SIZE] {
        check_request_bound(&request, &Limits::new().with_response_size(response_size)?)?;
    }
    for response_size in [1023, 0] {
        let limits = Limits::new().with_response_size(response_size)?;
        let error = check_request_bound(&request, &limits)
            .err()
            .ok_or("accepted")?;
        assert_eq!(
            (error.kind(), error.message()),
            (ErrorKind::LimitExceeded, REQUEST_BOUND)
        );
        assert_eq!(error.location(), None);
    }
    Ok(())
}

#[test]
fn a_signed_object_carries_the_object_and_the_level() {
    for level in [SignatureLevel::B, SignatureLevel::T, SignatureLevel::Lt] {
        let signed = SignedObject::new(vec![0x30, 0x80], level);
        assert_eq!(signed.object(), [0x30, 0x80]);
        assert_eq!(signed.level(), level);
        assert_eq!(signed.clone().into_object(), [0x30, 0x80]);
        let assembly = Assembly::Complete(signed);
        assert!(matches!(assembly, Assembly::Complete(_)));
    }
}

proptest! {
    #[test]
    fn the_digest_is_that_of_the_data(
        data in proptest::collection::vec(any::<u8>(), 0..512),
        index in 0usize..6,
    ) {
        let digest = DIGESTS[index];
        let prepared = Prepared::new(data.clone(), SignatureAlgorithm::Ecdsa(digest), Vec::new());
        let expected = digest.digest(&data);
        prop_assert!(prepared.is_ok() && expected.is_ok());
        if let (Ok(prepared), Ok(expected)) = (prepared, expected) {
            prop_assert_eq!(prepared.digest(), Some(expected.as_slice()));
            prop_assert_eq!(prepared.digest_algorithm(), Some(digest));
            prop_assert_eq!(prepared.data_to_sign(), data.as_slice());
        }
    }

    #[test]
    fn evidence_needed_refuses_any_repeated_identifier(
        ids in proptest::collection::vec(0u32..8, 1..12),
    ) {
        let requests: Vec<_> = ids.iter().filter_map(|id| request(*id).ok()).collect();
        let mut distinct = ids.clone();
        distinct.sort_unstable();
        distinct.dedup();
        let result = EvidenceNeeded::new(requests, Vec::new());
        prop_assert_eq!(result.is_ok(), distinct.len() == ids.len());
    }
}
