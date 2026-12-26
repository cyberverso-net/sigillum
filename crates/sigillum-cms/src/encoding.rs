//! The DER encoder of the structures that this crate writes (ITU-T X.690
//! (02/2021), clause 10).
//!
//! Every value is written from octets that sigillum holds or has checked:
//! the certificates and names are copied from the octets that
//! `sigillum-pki` kept as given, never encoded again, since a certificate
//! accepted with a deviation would not encode to the same octets
//! (ADR-0028, decision 1, condition (c) of the deviations accepted with a
//! record). Only tag numbers of one octet are written.

use sigillum_pki::{Error, ErrorKind, ObjectIdentifier, UnixTime};

/// The identifier octets of the universal types written here (ITU-T X.690
/// (02/2021), clause 8.1.2).
pub(crate) const INTEGER: u8 = 0x02;
pub(crate) const OCTET_STRING: u8 = 0x04;
pub(crate) const OBJECT_IDENTIFIER: u8 = 0x06;
pub(crate) const UTF8_STRING: u8 = 0x0C;
pub(crate) const UTC_TIME: u8 = 0x17;
pub(crate) const GENERALIZED_TIME: u8 = 0x18;
pub(crate) const SEQUENCE: u8 = 0x30;
pub(crate) const SET: u8 = 0x31;

/// The identifier octet of a constructed value of the context class with
/// the tag number `number`, below 31.
pub(crate) const fn context(number: u8) -> u8 {
    0xA0 | (number & 0x1F)
}

const UNKNOWN_IDENTIFIER: &str = "an object identifier of the tables is not a known identifier";
const TOO_LONG: &str = "a value is too long to be encoded";

/// Writes the length octets of `len` in the fewest octets: the short form
/// below 128, the long form otherwise (ITU-T X.690 (02/2021),
/// clause 10.1).
fn push_length(out: &mut Vec<u8>, len: usize) -> Result<(), Error> {
    if len < 0x80 {
        out.push(u8::try_from(len).map_err(|_| too_long())?);
        return Ok(());
    }
    let bytes = u32::try_from(len).map_err(|_| too_long())?.to_be_bytes();
    let first = bytes
        .iter()
        .position(|&b| b != 0)
        .unwrap_or(bytes.len() - 1);
    let significant = &bytes[first..];
    out.push(0x80 | u8::try_from(significant.len()).map_err(|_| too_long())?);
    out.extend_from_slice(significant);
    Ok(())
}

fn too_long() -> Error {
    Error::new(ErrorKind::LimitExceeded, TOO_LONG)
}

/// Encodes one value with the identifier octet `tag` and the contents
/// octets `contents`.
pub(crate) fn tlv(tag: u8, contents: &[u8]) -> Result<Vec<u8>, Error> {
    let mut out = Vec::with_capacity(contents.len() + 6);
    out.push(tag);
    push_length(&mut out, contents.len())?;
    out.extend_from_slice(contents);
    Ok(out)
}

/// Encodes a constructed value whose contents are the concatenation of
/// `elements`, in the order given.
pub(crate) fn constructed(tag: u8, elements: &[&[u8]]) -> Result<Vec<u8>, Error> {
    tlv(tag, &elements.concat())
}

/// Encodes a SET OF whose components are `elements`, each a complete
/// encoding, in the ascending order of their encodings (ITU-T X.690
/// (02/2021), clause 11.6).
///
/// Clause 11.6 compares the encodings as octet strings, the shorter padded
/// with zero octets at its end. Two distinct encodings of whole values
/// always differ at an octet that both have: one cannot be the beginning
/// of the other, since their identifier and length octets would then be
/// the same and so would their lengths. The plain order of the octets is
/// therefore that of clause 11.6.
pub(crate) fn set_of(tag: u8, mut elements: Vec<Vec<u8>>) -> Result<Vec<u8>, Error> {
    elements.sort();
    let parts: Vec<&[u8]> = elements.iter().map(Vec::as_slice).collect();
    constructed(tag, &parts)
}

/// Encodes the object identifier named by its dotted `text` in the tables
/// of this crate.
pub(crate) fn known_oid(text: &str) -> Result<Vec<u8>, Error> {
    let oid = ObjectIdentifier::known(text)
        .ok_or_else(|| Error::new(ErrorKind::NotSupported, UNKNOWN_IDENTIFIER))?;
    oid_der(&oid)
}

/// Encodes an object identifier from its contents octets.
pub(crate) fn oid_der(oid: &ObjectIdentifier) -> Result<Vec<u8>, Error> {
    tlv(OBJECT_IDENTIFIER, oid.as_contents())
}

/// The last second that a `UTCTime` states as a year below 2050,
/// 2049-12-31T23:59:59Z.
const LAST_UTC_TIME: u64 = 2_524_607_999;

/// Encodes `time` as RFC 5652, section 11.3, requires of the signing time:
/// a `UTCTime` up to 2049, a `GeneralizedTime` from 2050, in Coordinated
/// Universal Time, with seconds and without fractions. Times before 1970
/// cannot be given, so the `UTCTime` years start at 1970.
pub(crate) fn time(time: UnixTime) -> Result<Vec<u8>, Error> {
    let (year, month, day, hour, minute, second) = civil(time.seconds());
    let text = if time.seconds() <= LAST_UTC_TIME {
        format!(
            "{:02}{month:02}{day:02}{hour:02}{minute:02}{second:02}Z",
            year % 100
        )
    } else {
        format!("{year:04}{month:02}{day:02}{hour:02}{minute:02}{second:02}Z")
    };
    let tag = if time.seconds() <= LAST_UTC_TIME {
        UTC_TIME
    } else {
        GENERALIZED_TIME
    };
    tlv(tag, text.as_bytes())
}

/// Converts seconds since 1970-01-01T00:00:00Z into the year, month, day,
/// hour, minute and second of the proleptic Gregorian calendar, in
/// Coordinated Universal Time, without leap seconds.
///
/// The days are converted with the algorithm `civil_from_days` of Howard
/// Hinnant, "chrono-Compatible Low-Level Date Algorithms", for days on or
/// after 1970-01-01.
pub(crate) const fn civil(seconds: u64) -> (u64, u64, u64, u64, u64, u64) {
    let days = seconds / 86_400;
    let rest = seconds % 86_400;
    let (hour, minute, second) = (rest / 3600, rest % 3600 / 60, rest % 60);
    // Days since 0000-03-01, so that the leap day ends the year.
    let z = days + 719_468;
    let era = z / 146_097;
    let day_of_era = z - era * 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let shifted_month = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * shifted_month + 2) / 5 + 1;
    let month = if shifted_month < 10 {
        shifted_month + 3
    } else {
        shifted_month - 9
    };
    let year = year_of_era + era * 400 + if month <= 2 { 1 } else { 0 };
    (year, month, day, hour, minute, second)
}

#[cfg(test)]
mod tests;
