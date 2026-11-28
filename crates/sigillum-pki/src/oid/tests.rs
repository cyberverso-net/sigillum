use std::collections::HashSet;
use std::hash::{BuildHasher, RandomState};

use proptest::prelude::*;

use super::ObjectIdentifier;
use crate::der_walk::check_object_identifier;
use crate::{Error, ErrorKind};

/// id-sha256, 2.16.840.1.101.3.4.2.1 (RFC 5754, section 2.2).
const SHA256: [u8; 9] = [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01];

#[test]
fn an_identifier_keeps_its_contents_octets() {
    let oid = ObjectIdentifier::from_contents(&SHA256);
    assert_eq!(
        oid.as_ref().map(ObjectIdentifier::as_contents),
        Ok(&SHA256[..])
    );
}

#[test]
fn equality_compares_the_contents_octets() -> Result<(), Error> {
    let first = ObjectIdentifier::from_contents(&SHA256)?;
    let copy = SHA256.to_vec();
    let second = ObjectIdentifier::from_contents(copy.as_slice())?;
    assert_eq!(first, second);
    // id-sha384 differs in its last octet only.
    let mut sha384 = SHA256;
    sha384[8] = 0x02;
    let other = ObjectIdentifier::from_contents(&sha384)?;
    assert_ne!(first, other);
    // A prefix is another identifier.
    let prefix = ObjectIdentifier::from_contents(&SHA256[..8])?;
    assert_ne!(first, prefix);
    let set: HashSet<ObjectIdentifier> = [first.clone(), second, other].into_iter().collect();
    assert_eq!(set.len(), 2);
    assert!(set.contains(&first));
    Ok(())
}

#[test]
fn contents_that_the_check_refuses_are_refused() {
    let refused: [(&[u8], ErrorKind); 4] = [
        (&[], ErrorKind::Malformed),
        (&[0x2a, 0x80, 0x01], ErrorKind::Malformed),
        (&[0x2a, 0x81], ErrorKind::Malformed),
        (
            &[0x2a, 0x81, 0x80, 0x80, 0x80, 0x00],
            ErrorKind::NotSupported,
        ),
    ];
    for (contents, kind) in refused {
        let result = ObjectIdentifier::from_contents(contents);
        assert_eq!(result.as_ref().map_err(Error::kind), Err(kind));
        assert_eq!(result.err(), check_object_identifier(contents).err());
    }
}

const TOO_LONG: &str = "an object identifier has more than 39 contents octets";

/// `len` contents octets of a valid encoding: 1.2 and then arcs of 1.
fn valid(len: usize) -> Vec<u8> {
    let mut contents = vec![0x2a];
    contents.resize(len, 0x01);
    contents
}

#[test]
fn the_limit_is_39_contents_octets() {
    assert_eq!(ObjectIdentifier::MAXIMUM_CONTENTS, 39);
    let longest = valid(39);
    let oid = ObjectIdentifier::from_contents(&longest);
    assert_eq!(
        oid.as_ref().map(ObjectIdentifier::as_contents),
        Ok(&longest[..])
    );
    let longer = valid(40);
    assert_eq!(check_object_identifier(&longer), Ok(()));
    assert_eq!(
        ObjectIdentifier::from_contents(&longer),
        Err(Error::new(ErrorKind::NotSupported, TOO_LONG))
    );
}

#[test]
fn a_very_long_valid_encoding_is_refused() {
    let long = valid(10_001);
    assert_eq!(check_object_identifier(&long), Ok(()));
    assert_eq!(
        ObjectIdentifier::from_contents(&long),
        Err(Error::new(ErrorKind::NotSupported, TOO_LONG))
    );
    // The identifier holds its octets inline, so it never allocates.
    assert!(std::mem::size_of::<ObjectIdentifier>() <= 48);
}

#[test]
fn the_length_is_checked_before_the_contents() {
    // Too long and malformed: the length is refused first.
    let mut contents = valid(40);
    contents.push(0x81);
    assert_eq!(
        ObjectIdentifier::from_contents(&contents),
        Err(Error::new(ErrorKind::NotSupported, TOO_LONG))
    );
}

#[test]
fn a_trailing_zero_subidentifier_makes_another_identifier() -> Result<(), Error> {
    let short = ObjectIdentifier::from_contents(&[0x2a, 0x03])?;
    let long = ObjectIdentifier::from_contents(&[0x2a, 0x03, 0x00])?;
    assert_ne!(short, long);
    let set: HashSet<ObjectIdentifier> = [short.clone(), long, short.clone()].into_iter().collect();
    assert_eq!(set.len(), 2);
    assert_eq!(short.as_contents(), &[0x2a, 0x03]);
    Ok(())
}

proptest! {
    #[test]
    fn an_identifier_is_made_exactly_from_checked_contents(
        contents in proptest::collection::vec(any::<u8>(), 0..48),
    ) {
        let oid = ObjectIdentifier::from_contents(&contents);
        if contents.len() > ObjectIdentifier::MAXIMUM_CONTENTS {
            prop_assert_eq!(oid, Err(Error::new(ErrorKind::NotSupported, TOO_LONG)));
        } else {
            match check_object_identifier(&contents) {
                Ok(()) => prop_assert_eq!(
                    oid.as_ref().map(ObjectIdentifier::as_contents),
                    Ok(&contents[..])
                ),
                Err(error) => prop_assert_eq!(oid, Err(error)),
            }
        }
    }

    #[test]
    fn equal_identifiers_have_equal_contents(
        first in proptest::collection::vec(1..0x80u8, 1..39),
        second in proptest::collection::vec(1..0x80u8, 1..39),
    ) {
        let a = ObjectIdentifier::from_contents(&first);
        let b = ObjectIdentifier::from_contents(&second);
        prop_assert_eq!(a.is_ok() && b.is_ok(), true);
        prop_assert_eq!(a == b, first == second);
    }
}

#[test]
fn an_identifier_hashes_as_its_contents_octets() -> Result<(), Error> {
    let oid = ObjectIdentifier::from_contents(&SHA256)?;
    let hasher = RandomState::new();
    assert_eq!(hasher.hash_one(&oid), hasher.hash_one(&SHA256[..]));
    Ok(())
}

#[test]
fn an_identifier_is_debugged_as_its_contents_octets() -> Result<(), Error> {
    let oid = ObjectIdentifier::from_contents(&[0x2a, 0x03])?;
    assert_eq!(format!("{oid:?}"), "ObjectIdentifier { contents: [42, 3] }");
    Ok(())
}
