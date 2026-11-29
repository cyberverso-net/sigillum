//! Signature values of real ECDSA signatures on each curve, converted
//! between the DER and raw forms, against the `der` crate and the RustCrypto
//! ECDSA implementations (RFC 3279, section 2.2.3; RFC 7518, section 3.4).

use base64ct::{Base64UrlUnpadded, Encoding as _};
use der::asn1::UintRef;
use der::{Decode as _, Encode as _, Sequence};
use proptest::prelude::*;
use sigillum_pki::{EllipticCurve, Limits, SignatureEncoding, SignatureValue};

type TestResult = Result<(), Box<dyn std::error::Error>>;

/// `Ecdsa-Sig-Value` of RFC 3279, section 2.2.3, through the derive of the
/// `der` crate, as an encoder and decoder independent of sigillum's.
#[derive(Sequence)]
struct EcdsaSigValue<'a> {
    r: UintRef<'a>,
    s: UintRef<'a>,
}

fn der_of(r: &[u8], s: &[u8]) -> Result<Vec<u8>, der::Error> {
    EcdsaSigValue {
        r: UintRef::new(r)?,
        s: UintRef::new(s)?,
    }
    .to_der()
}

fn convert_both_ways(curve: EllipticCurve, raw_form: &[u8]) -> TestResult {
    let limits = Limits::new();
    let half = raw_form.len() / 2;
    let (r, s) = raw_form.split_at(half);
    let raw = SignatureValue::new(raw_form.to_vec(), SignatureEncoding::Raw);
    let der_form = raw.to_ecdsa_der(curve, &limits)?;
    assert_eq!(der_form, der_of(r, s)?, "{curve:?}");
    let decoded = EcdsaSigValue::from_der(&der_form)?;
    let mut again = vec![0; half - decoded.r.as_bytes().len()];
    again.extend_from_slice(decoded.r.as_bytes());
    again.extend(vec![0; half - decoded.s.as_bytes().len()]);
    again.extend_from_slice(decoded.s.as_bytes());
    assert_eq!(again, raw_form, "{curve:?}");
    let der = SignatureValue::new(der_form, SignatureEncoding::Der);
    assert_eq!(der.to_ecdsa_raw(curve, &limits)?, raw_form, "{curve:?}");
    Ok(())
}

#[test]
fn p256_signatures_convert_and_verify() -> TestResult {
    use p256::ecdsa::signature::{Signer as _, Verifier as _};
    use p256::ecdsa::{Signature, SigningKey};
    let limits = Limits::new();
    for seed in 1..=16u8 {
        let key = SigningKey::from_slice(&[seed; 32])?;
        let message = [seed; 7];
        let signature: Signature = key.sign(&message);
        let raw_form = signature.to_bytes().to_vec();
        convert_both_ways(EllipticCurve::P256, &raw_form)?;
        let der_form = SignatureValue::new(raw_form, SignatureEncoding::Raw)
            .to_ecdsa_der(EllipticCurve::P256, &limits)?;
        let back = SignatureValue::new(der_form, SignatureEncoding::Der)
            .to_ecdsa_raw(EllipticCurve::P256, &limits)?;
        key.verifying_key()
            .verify(&message, &Signature::from_slice(&back)?)?;
    }
    Ok(())
}

#[test]
fn p384_signatures_convert_and_verify() -> TestResult {
    use p384::ecdsa::signature::{Signer as _, Verifier as _};
    use p384::ecdsa::{Signature, SigningKey};
    let limits = Limits::new();
    for seed in 1..=16u8 {
        let key = SigningKey::from_slice(&[seed; 48])?;
        let message = [seed; 7];
        let signature: Signature = key.sign(&message);
        let raw_form = signature.to_bytes().to_vec();
        convert_both_ways(EllipticCurve::P384, &raw_form)?;
        let der_form = SignatureValue::new(raw_form, SignatureEncoding::Raw)
            .to_ecdsa_der(EllipticCurve::P384, &limits)?;
        let back = SignatureValue::new(der_form, SignatureEncoding::Der)
            .to_ecdsa_raw(EllipticCurve::P384, &limits)?;
        key.verifying_key()
            .verify(&message, &Signature::from_slice(&back)?)?;
    }
    Ok(())
}

#[test]
fn p521_signatures_convert_and_verify() -> TestResult {
    use p521::ecdsa::signature::{Signer as _, Verifier as _};
    use p521::ecdsa::{Signature, SigningKey};
    let limits = Limits::new();
    for seed in 1..=16u8 {
        let mut secret = [seed; 66];
        secret[0] = 0;
        let key = SigningKey::from_slice(&secret)?;
        let message = [seed; 7];
        let signature: Signature = key.sign(&message);
        let raw_form = signature.to_bytes().to_vec();
        convert_both_ways(EllipticCurve::P521, &raw_form)?;
        let der_form = SignatureValue::new(raw_form, SignatureEncoding::Raw)
            .to_ecdsa_der(EllipticCurve::P521, &limits)?;
        let back = SignatureValue::new(der_form, SignatureEncoding::Der)
            .to_ecdsa_raw(EllipticCurve::P521, &limits)?;
        key.verifying_key()
            .verify(&message, &Signature::from_slice(&back)?)?;
    }
    Ok(())
}

/// The uncompressed point of a JWK, from its `x` and `y` (RFC 7518,
/// section 6.2.1).
fn point(x: &str, y: &str) -> Result<Vec<u8>, base64ct::Error> {
    let mut point = vec![0x04];
    point.extend(Base64UrlUnpadded::decode_vec(x)?);
    point.extend(Base64UrlUnpadded::decode_vec(y)?);
    Ok(point)
}

#[test]
fn the_examples_of_rfc_7515_verify_after_a_round_trip_through_der() -> TestResult {
    let limits = Limits::new();
    // Appendix A.3: ECDSA P-256 with SHA-256.
    {
        use p256::ecdsa::signature::Verifier as _;
        use p256::ecdsa::{Signature, VerifyingKey};
        let key = VerifyingKey::from_sec1_bytes(&point(
            "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU",
            "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0",
        )?)?;
        let input = b"eyJhbGciOiJFUzI1NiJ9.eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ";
        let raw_form = Base64UrlUnpadded::decode_vec(
            "DtEhU3ljbEg8L38VWAfUAqOyKAM6-Xx-F4GawxaepmXFCgfTjDxw5djxLa8ISlSApmWQxfKTUJqPP3-Kg6NU1Q",
        )?;
        let der_form = SignatureValue::new(raw_form.clone(), SignatureEncoding::Raw)
            .to_ecdsa_der(EllipticCurve::P256, &limits)?;
        let back = SignatureValue::new(der_form, SignatureEncoding::Der)
            .to_ecdsa_raw(EllipticCurve::P256, &limits)?;
        assert_eq!(back, raw_form);
        key.verify(input, &Signature::from_slice(&back)?)?;
    }
    // Appendix A.4: ECDSA P-521 with SHA-512.
    {
        use p521::ecdsa::signature::Verifier as _;
        use p521::ecdsa::{Signature, VerifyingKey};
        let key = VerifyingKey::from_sec1_bytes(&point(
            "AekpBQ8ST8a8VcfVOTNl353vSrDCLLJXmPk06wTjxrrjcBpXp5EOnYG_NjFZ6OvLFV1jSfS9tsz4qUxcWceqwQGk",
            "ADSmRA43Z1DSNx_RvcLI87cdL07l6jQyyBXMoxVg_l2Th-x3S1WDhjDly79ajL4Kkd0AZMaZmh9ubmf63e3kyMj2",
        )?)?;
        let input = b"eyJhbGciOiJFUzUxMiJ9.UGF5bG9hZA";
        let raw_form = Base64UrlUnpadded::decode_vec(
            "AdwMgeerwtHoh-l192l60hp9wAHZFVJbLfD_UxMi70cwnZOYaRI1bKPWROc-mZZqwqT2SI-KGDKB34XO0aw_7XdtAG8GaSwFKdCAPZgoXD2YBJZCPEX3xKpRwcdOO8KpEHwJjyqOgzDO7iKvU8vcnwNrmxYbSW9ERBXukOXolLzeO_Jn",
        )?;
        let der_form = SignatureValue::new(raw_form.clone(), SignatureEncoding::Raw)
            .to_ecdsa_der(EllipticCurve::P521, &limits)?;
        let back = SignatureValue::new(der_form, SignatureEncoding::Der)
            .to_ecdsa_raw(EllipticCurve::P521, &limits)?;
        assert_eq!(back, raw_form);
        key.verify(input, &Signature::from_slice(&back)?)?;
    }
    Ok(())
}

fn curve_and_raw() -> impl Strategy<Value = (EllipticCurve, Vec<u8>)> {
    prop::sample::select(vec![
        (EllipticCurve::P256, 32),
        (EllipticCurve::P384, 48),
        (EllipticCurve::P521, 66),
    ])
    .prop_flat_map(|(curve, len)| {
        let half =
            (0..=len, prop::collection::vec(any::<u8>(), len)).prop_map(|(zeros, mut bytes)| {
                bytes
                    .iter_mut()
                    .take(zeros / 2)
                    .for_each(|octet| *octet = 0);
                bytes
            });
        (Just(curve), half.clone(), half).prop_map(|(curve, r, s)| (curve, [r, s].concat()))
    })
}

proptest! {
    #[test]
    fn conversions_agree_with_the_der_crate((curve, raw_form) in curve_and_raw()) {
        let result = convert_both_ways(curve, &raw_form);
        prop_assert!(result.is_ok(), "{:?}", result.err().map(|e| e.to_string()));
    }

    #[test]
    fn what_sigillum_accepts_as_der_the_der_crate_reads_the_same(
        (curve, raw_form) in curve_and_raw(),
        position in any::<prop::sample::Index>(),
        flip in 0..=255u8,
    ) {
        // A valid value, with one octet changed, or none for a flip of 0.
        let limits = Limits::new();
        let raw = SignatureValue::new(raw_form, SignatureEncoding::Raw);
        let mut bytes = raw.to_ecdsa_der(curve, &limits).unwrap_or_default();
        let index = position.index(bytes.len());
        if let Some(octet) = bytes.get_mut(index) {
            *octet ^= flip;
        }
        let value = SignatureValue::new(bytes.clone(), SignatureEncoding::Der);
        if let Ok(raw_form) = value.to_ecdsa_raw(curve, &limits) {
            let decoded = EcdsaSigValue::from_der(&bytes);
            prop_assert!(decoded.is_ok());
            let (r, s) = raw_form.split_at(raw_form.len() / 2);
            prop_assert_eq!(der_of(r, s).ok(), Some(bytes));
        }
    }
}
