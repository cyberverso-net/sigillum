use der::{Decode, Encode};
use proptest::prelude::*;
use sigillum_pki::{ErrorKind, UnixTime};

use super::{civil, set_of, time, tlv};

#[test]
fn lengths_take_the_fewest_octets() -> Result<(), sigillum_pki::Error> {
    assert_eq!(tlv(0x04, &[])?, [0x04, 0x00]);
    assert_eq!(tlv(0x04, &[0; 127])?[..2], [0x04, 0x7F]);
    assert_eq!(tlv(0x04, &[0; 128])?[..3], [0x04, 0x81, 0x80]);
    assert_eq!(tlv(0x04, &[0; 255])?[..3], [0x04, 0x81, 0xFF]);
    assert_eq!(tlv(0x04, &[0; 256])?[..4], [0x04, 0x82, 0x01, 0x00]);
    assert_eq!(
        tlv(0x04, &[0; 65_536])?[..5],
        [0x04, 0x83, 0x01, 0x00, 0x00]
    );
    Ok(())
}

#[test]
fn a_set_of_is_sorted_by_its_encodings() -> Result<(), sigillum_pki::Error> {
    let set = set_of(
        0x31,
        vec![
            vec![0x04, 0x01, 0x02],
            vec![0x02, 0x01, 0x05],
            vec![0x04, 0x00],
        ],
    )?;
    assert_eq!(
        set,
        [0x31, 0x08, 0x02, 0x01, 0x05, 0x04, 0x00, 0x04, 0x01, 0x02]
    );
    Ok(())
}

#[test]
fn the_civil_date_of_known_days() {
    assert_eq!(civil(0), (1970, 1, 1, 0, 0, 0));
    assert_eq!(civil(951_782_400), (2000, 2, 29, 0, 0, 0));
    assert_eq!(civil(4_107_542_400), (2100, 3, 1, 0, 0, 0));
    assert_eq!(civil(UnixTime::MAX_SECONDS), (9999, 12, 31, 23, 59, 59));
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    /// The encoding agrees with `der`, which converts times on its own.
    #[test]
    fn times_agree_with_der(seconds in 0..=UnixTime::MAX_SECONDS) {
        let check = || -> Result<(), Box<dyn std::error::Error>> {
            let encoded = time(UnixTime::from_seconds(seconds)?)?;
            let expected = der::DateTime::from_unix_duration(
                std::time::Duration::from_secs(seconds),
            )?;
            if seconds <= super::LAST_UTC_TIME {
                let utc = der::asn1::UtcTime::from_der(&encoded)?;
                assert_eq!(utc.to_date_time(), expected);
            } else {
                let generalized = der::asn1::GeneralizedTime::from_der(&encoded)?;
                assert_eq!(generalized.to_date_time(), expected);
                assert_eq!(generalized.to_der()?, encoded);
            }
            Ok(())
        };
        prop_assert!(check().is_ok(), "{:?}", check().err().map(|e| e.to_string()));
    }

    /// Any length is written in the fewest octets, as `der` reads it.
    #[test]
    fn lengths_agree_with_der(len in 0usize..70_000) {
        let encoded = tlv(0x04, &vec![0; len]);
        let decoded = encoded
            .as_ref()
            .map_err(|e| e.kind())
            .and_then(|e| der::asn1::OctetString::from_der(e).map_err(|_| ErrorKind::Malformed));
        prop_assert!(decoded.is_ok_and(|o| o.as_bytes().len() == len));
    }
}
