//! Fuzz target for the comparison of distinguished names of ADR-0032 over
//! pairs of names.
//!
//! The first two octets give the length of the first name, big-endian,
//! and the octets that follow are the first name, then the second. The
//! two names take the places of the issuer and of the subject of the
//! certificate `pki/root-ca` of the corpus, whose `tbsCertificate` is
//! encoded again around them, and the certificate is decoded with
//! `Certificate::from_der`, so that only names that the decoder accepts
//! are compared. The comparison must be symmetric at every level, a name
//! never different from itself, a name within the subtree of a name it
//! compares equal to, the comparison within a subtree that of the leading
//! relative distinguished names, and a name with the encoding of another
//! never different from it.

#![no_main]

use libfuzzer_sys::fuzz_target;
use sigillum_pki::{Certificate, InputKind, Limits, Name, NameComparison};

/// The certificate `pki/root-ca` of the corpus, in DER.
const TEMPLATE: &[u8] = include_bytes!("../seeds/certificate/root-ca.der");

/// A size limit of 16 KiB, as in the target `certificate`.
const LIMIT: u64 = 16 * 1024;

fuzz_target!(|data: &[u8]| {
    let Some((length, rest)) = data.split_first_chunk::<2>() else {
        return;
    };
    let Some((first, second)) = rest.split_at_checked(usize::from(u16::from_be_bytes(*length)))
    else {
        return;
    };
    let Some(der) = with_names(first, second) else {
        return;
    };
    let Ok(limits) = Limits::new().with_input_size(InputKind::Certificate, LIMIT) else {
        return;
    };
    let Ok(certificate) = Certificate::from_der(&der, &limits) else {
        return;
    };
    let (a, b) = (certificate.issuer(), certificate.subject());
    assert_eq!(a.as_der(), first);
    assert_eq!(b.as_der(), second);
    check_pair(a, b);
    check_pair(a, a);
    check_pair(b, b);
});

/// The properties of the comparison of `a` with `b`.
fn check_pair(a: &Name, b: &Name) {
    let result = a.compare(b);
    assert_eq!(b.compare(a), result);
    // Identical encodings are equal, or undetermined when a value holds a
    // prohibited code point or cannot be read; never different.
    if a.as_der() == b.as_der() {
        assert_ne!(result, NameComparison::Different);
    }
    // A name is within the subtree of a name of the same length exactly
    // as it compares with it.
    let within = a.compare_within_subtree(b);
    if a.rdns().len() == b.rdns().len() {
        assert_eq!(within, result);
    } else if a.rdns().len() < b.rdns().len() {
        assert_eq!(within, NameComparison::Different);
    }
    // The leading relative distinguished names decide: equal only when
    // each of them is equal.
    let leading: Vec<NameComparison> = a
        .rdns()
        .iter()
        .zip(b.rdns())
        .map(|(x, y)| {
            let rdn = x.compare(y);
            assert_eq!(y.compare(x), rdn);
            for (p, q) in x.attributes().iter().zip(y.attributes()) {
                assert_eq!(p.compare(q), q.compare(p));
            }
            rdn
        })
        .collect();
    if within == NameComparison::Equal || result == NameComparison::Equal {
        assert!(leading.iter().all(|&rdn| rdn == NameComparison::Equal));
    }
    if result == NameComparison::Undetermined {
        assert!(!leading.contains(&NameComparison::Different));
        assert!(leading.contains(&NameComparison::Undetermined));
    }
}

/// The DER of `TEMPLATE` with `issuer` and `subject` in place of its
/// issuer and its subject, or `None` when either is not one whole value.
fn with_names(issuer: &[u8], subject: &[u8]) -> Option<Vec<u8>> {
    if value_len(issuer)? != issuer.len() || value_len(subject)? != subject.len() {
        return None;
    }
    let outer = values(contents(TEMPLATE)?);
    let [tbs, algorithm, signature] = outer.as_slice() else {
        return None;
    };
    let mut fields = values(contents(tbs)?);
    // version, serialNumber, signature, issuer, validity, subject, ...
    let skip = usize::from(fields.first()?.first() == Some(&0xa0));
    *fields.get_mut(skip + 2)? = issuer;
    *fields.get_mut(skip + 4)? = subject;
    let tbs = tlv(0x30, &fields.concat());
    Some(tlv(0x30, &[tbs.as_slice(), algorithm, signature].concat()))
}

/// The value of `tag` with `contents`, its length in the fewest octets.
fn tlv(tag: u8, contents: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let len = contents.len();
    if len < 0x80 {
        out.push(len as u8);
    } else {
        let octets: Vec<u8> = len
            .to_be_bytes()
            .into_iter()
            .skip_while(|&octet| octet == 0)
            .collect();
        out.push(0x80 | octets.len() as u8);
        out.extend(octets);
    }
    out.extend_from_slice(contents);
    out
}

/// The DER values of `input`, one after another, up to the first header
/// that does not have a definite length that fits.
fn values(input: &[u8]) -> Vec<&[u8]> {
    let mut out = Vec::new();
    let mut rest = input;
    while let Some(len) = value_len(rest) {
        let (value, after) = rest.split_at(len);
        out.push(value);
        rest = after;
    }
    out
}

/// The length of the value at the start of `input`, header included, if
/// its header has a low tag number and a definite length that fits.
fn value_len(input: &[u8]) -> Option<usize> {
    let (header, len) = header(input)?;
    let end = header.checked_add(len)?;
    (end <= input.len()).then_some(end)
}

/// The length of the header of the value at the start of `input`, and of
/// its contents.
fn header(input: &[u8]) -> Option<(usize, usize)> {
    if *input.first()? & 0x1f == 0x1f {
        return None;
    }
    let first = *input.get(1)?;
    if first < 0x80 {
        return Some((2, usize::from(first)));
    }
    let count = usize::from(first & 0x7f);
    if count == 0 || count > 4 {
        return None;
    }
    let octets = input.get(2..2 + count)?;
    Some((
        2 + count,
        octets
            .iter()
            .fold(0, |len, &octet| len << 8 | usize::from(octet)),
    ))
}

/// The contents of the value at the start of `value`.
fn contents(value: &[u8]) -> Option<&[u8]> {
    let (header, len) = header(value)?;
    value.get(header..header.checked_add(len)?)
}
