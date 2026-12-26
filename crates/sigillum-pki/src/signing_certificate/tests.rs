//! The bound of legacy RSA keys, checked against the calendar, and the
//! list of accepted purposes of the extended key usage.

use super::*;

/// The seconds from 1970-01-01T00:00:00Z to the start of `year`-01-01, for
/// years from 1970, counted from the Gregorian calendar.
fn start_of_year(year: u64) -> u64 {
    let days: u64 = (1970..year)
        .map(|y| {
            if (y % 4 == 0 && y % 100 != 0) || y % 400 == 0 {
                366
            } else {
                365
            }
        })
        .sum();
    days * 86_400
}

#[test]
fn the_last_legacy_second_is_the_end_of_2028() {
    assert_eq!(LEGACY_RSA_LAST_SECOND + 1, start_of_year(2029));
}

#[test]
fn legacy_rsa_keys_are_refused_from_2029() -> Result<(), Error> {
    let last = UnixTime::from_seconds(LEGACY_RSA_LAST_SECOND)?;
    let first_after = UnixTime::from_seconds(LEGACY_RSA_LAST_SECOND + 1)?;
    let early = UnixTime::from_seconds(0)?;
    let latest = UnixTime::from_seconds(UnixTime::MAX_SECONDS)?;
    for bits in [2048, 2999] {
        assert!(!legacy_rsa_refused(bits, early));
        assert!(!legacy_rsa_refused(bits, last));
        assert!(legacy_rsa_refused(bits, first_after));
        assert!(legacy_rsa_refused(bits, latest));
    }
    for bits in [3000, 3072, PublicKey::MAXIMUM_RSA_MODULUS_BITS] {
        assert!(!legacy_rsa_refused(bits, first_after));
        assert!(!legacy_rsa_refused(bits, latest));
    }
    Ok(())
}

#[test]
fn every_signing_purpose_is_an_object_identifier() {
    for text in SIGNING_PURPOSES {
        let oid = ObjectIdentifier::known(text);
        assert!(oid.is_some(), "{text}");
        if let Some(oid) = oid {
            assert!(is_signing_purpose(&oid), "{text}");
        }
    }
}
