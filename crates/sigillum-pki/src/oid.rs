//! Object identifiers from untrusted input, kept as their encoding
//! (ADR-0024, rule 4.6).

use std::fmt;
use std::hash::{Hash, Hasher};

use crate::der_walk::check_object_identifier;
use crate::error::{Error, ErrorKind};

const TOO_LONG: &str = "an object identifier has more than 39 contents octets";

/// Holds an object identifier as its DER contents octets, checked by
/// [`check_object_identifier`].
///
/// The identifier keeps the octets it was made from, and equality and
/// hashing compare them (ADR-0024, rule 4.6). A value from untrusted input
/// is therefore compared with a known identifier by its encoding, without
/// formatting it or iterating its arcs. DER gives each identifier one
/// encoding, the subidentifiers in the fewest octets (ITU-T X.690
/// (02/2021), clause 8.19.2), so equal identifiers have equal octets.
///
/// The octets are held inline, at most
/// [`MAXIMUM_CONTENTS`](Self::MAXIMUM_CONTENTS) of them, so the type never
/// allocates and its size does not depend on the input.
///
/// The type applies only the content check of ADR-0024, rule 4.4, and
/// the length limit below. It is not yet parsed by `const-oid` and has no
/// round trip, as rules 4.1 and 4.5 require before an identifier is used
/// for more than a comparison with known ones: `88 37 03` (2.999.3), for
/// example, is accepted here, though `const-oid` refuses it. The type
/// offers no dotted form and no arcs yet. They come with the encoder of
/// dotted text and the round trip of ADR-0024, rules 4.3 and 4.5 (#129).
#[derive(Clone)]
pub struct ObjectIdentifier {
    /// The contents octets, followed by zeros.
    octets: [u8; Self::MAXIMUM_CONTENTS],
    /// The number of contents octets, at most `MAXIMUM_CONTENTS`.
    len: u8,
}

impl ObjectIdentifier {
    /// The most contents octets that an identifier holds: 39.
    ///
    /// This is the length limit that ADR-0024, rule 4, documents from the
    /// structural limits of `const-oid` ("The documented length limit is
    /// therefore 39 contents octets"), which `const-oid` 0.10.2 keeps. It
    /// applies to this owned type only. The length walk, [`check`] and
    /// [`check_object_identifier`] do not apply it, because rule 4.4 sets
    /// no such limit for the walk.
    ///
    /// [`check`]: crate::der_walk::check
    pub const MAXIMUM_CONTENTS: usize = 39;

    /// Makes an identifier from its DER contents octets, without the
    /// identifier and length octets.
    ///
    /// It first refuses contents longer than
    /// [`MAXIMUM_CONTENTS`](Self::MAXIMUM_CONTENTS), before reading them,
    /// then checks them as the length walk checks every value with the
    /// universal tag 6, and copies them inline. It never allocates.
    ///
    /// # Errors
    ///
    /// - [`ErrorKind::NotSupported`] for more than
    ///   [`MAXIMUM_CONTENTS`](Self::MAXIMUM_CONTENTS) contents octets, as
    ///   ADR-0024, rule 4.1, sets for an identifier that `const-oid` does
    ///   not parse.
    /// - Otherwise the error of [`check_object_identifier`], without a
    ///   location: [`ErrorKind::Malformed`] for contents that do not
    ///   follow X.690, clause 8.19.2, and [`ErrorKind::NotSupported`] for
    ///   a subidentifier of more than four octets, which covers every arc
    ///   of 2^28 or more.
    pub fn from_contents(contents: &[u8]) -> Result<Self, Error> {
        let mut octets = [0; Self::MAXIMUM_CONTENTS];
        // Longer contents have no place in the array.
        let (Some(target), Ok(len)) = (
            octets.get_mut(..contents.len()),
            u8::try_from(contents.len()),
        ) else {
            return Err(Error::new(ErrorKind::NotSupported, TOO_LONG));
        };
        check_object_identifier(contents)?;
        target.copy_from_slice(contents);
        Ok(Self { octets, len })
    }

    /// Returns the DER contents octets that the identifier was made from.
    #[must_use]
    pub fn as_contents(&self) -> &[u8] {
        self.octets.get(..usize::from(self.len)).unwrap_or_default()
    }
}

/// Compares the contents octets only.
impl PartialEq for ObjectIdentifier {
    fn eq(&self, other: &Self) -> bool {
        self.as_contents() == other.as_contents()
    }
}

impl Eq for ObjectIdentifier {}

/// Hashes the contents octets only, as equality compares them.
impl Hash for ObjectIdentifier {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.as_contents().hash(state);
    }
}

/// Writes the contents octets, as a list of bytes.
impl fmt::Debug for ObjectIdentifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ObjectIdentifier")
            .field("contents", &self.as_contents())
            .finish()
    }
}

#[cfg(test)]
mod tests;
