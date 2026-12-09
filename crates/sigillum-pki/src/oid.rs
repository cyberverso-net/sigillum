//! Object identifiers from untrusted input, in DER and in dotted text
//! (ADR-0024, rule 4).
//!
//! An [`ObjectIdentifier`] is made only through the checks of ADR-0024,
//! rule 4.1, and keeps its DER contents octets (rule 4.6):
//!
//! | Step | DER contents, [`ObjectIdentifier::from_contents`] | Dotted text, [`ObjectIdentifier::from_dotted`] |
//! | --- | --- | --- |
//! | 1 | At most 39 contents octets | The canonical syntax of rule 4.2, at most 40 arcs and 156 characters |
//! | 2 | The content check of the length walk, rule 4.4 | The own encoder of rule 4.3, at most 39 contents octets, wrapped in tag 6 and a length and passed through the length walk |
//! | 3 | Parsing of the contents by `const-oid` | As for DER, steps 1 to 4, on the encoded contents |
//! | 4 | The dotted form that `const-oid` gives, encoded again by the own encoder, gives the same contents octets (rule 4.5) | The dotted form that `const-oid` gives equals the text exactly (rule 4.5) |
//!
//! `const-oid` therefore receives untrusted identifiers only as DER
//! contents that the walk accepted. Its parser of dotted text is never
//! used. The own encoder is written from ITU-T X.690 (02/2021),
//! clause 8.19, only.

use std::fmt::{self, Write as _};
use std::hash::{Hash, Hasher};

use crate::der_walk::{self, check_object_identifier};
use crate::error::{Error, ErrorKind};
use crate::limits::Limits;

const TOO_LONG: &str = "an object identifier has more than 39 contents octets";
const NOT_PARSED: &str = "const-oid does not parse an object identifier";
const ROUND_TRIP: &str = "an object identifier does not survive the round trip";
const TEXT_TOO_LONG: &str = "dotted text has more than 156 characters";
const SYNTAX: &str = "dotted text is not digits separated by single dots";
const LEADING_ZERO: &str = "an object identifier arc in dotted text has a leading zero";
const ARC_TOO_LARGE: &str = "an object identifier arc in dotted text is 2^32 or more";
const TOO_MANY_ARCS: &str = "dotted text has more than 40 arcs";
const TOO_FEW_ARCS: &str = "dotted text has fewer than two arcs";
const FIRST_ARC: &str = "the first arc of an object identifier is not 0, 1 or 2";
const SECOND_ARC: &str = "the second arc of an object identifier under 0 or 1 is 40 or more";
const ENCODING_TOO_LONG: &str = "dotted text encodes to more than 39 contents octets";

/// The limit on every arc in dotted text, 2^32 (ADR-0024, rule 4.2, and
/// its note of 2026-12-07; DIV-2 of `docs/design/divergences.md`).
const ARC_LIMIT: u64 = 1 << 32;

/// The universal tag of OBJECT IDENTIFIER, in the identifier octet of the
/// primitive form (ITU-T X.690 (02/2021), clauses 8.1.2 and 8.19.1).
const TAG: u8 = 0x06;

/// Holds an object identifier as its DER contents octets, checked as
/// ADR-0024, rule 4.1, requires of an untrusted identifier.
///
/// The identifier keeps the octets it was made from, and equality and
/// hashing compare them (ADR-0024, rule 4.6). A value from untrusted input
/// is therefore compared with a known identifier by its encoding, without
/// formatting it or iterating its arcs. DER gives each identifier one
/// encoding, the subidentifiers in the fewest octets (ITU-T X.690
/// (02/2021), clause 8.19.2), so equal identifiers have equal octets.
/// Known identifiers are written as constants with
/// [`known`](Self::known), checked at compile time.
///
/// The octets are held inline, at most
/// [`MAXIMUM_CONTENTS`](Self::MAXIMUM_CONTENTS) of them, so the type never
/// allocates and its size does not depend on the input.
///
/// Every value made from untrusted input has passed the length limit, the
/// content check of the length walk (rule 4.4), parsing by `const-oid` and
/// the round trip of rule 4.5, so `const-oid` formats it and iterates its
/// arcs without fault. Every arc of such a value is below 2^32. The type
/// offers no dotted form and no arcs of its own: an identifier is used by
/// comparison with known ones.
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
    /// therefore 39 contents octets"), which `const-oid` 0.10.3 keeps. It
    /// applies to this owned type only. The length walk, [`check`] and
    /// [`check_object_identifier`] do not apply it, because rule 4.4 sets
    /// no such limit for the walk.
    ///
    /// [`check`]: crate::der_walk::check
    pub const MAXIMUM_CONTENTS: usize = 39;

    /// The most arcs of an identifier in dotted text: 40, the documented
    /// maximum of ADR-0024, rule 4.2.
    ///
    /// There is one subidentifier fewer than arcs (ITU-T X.690 (02/2021),
    /// clause 8.19.3), and each takes at least one octet, so
    /// [`MAXIMUM_CONTENTS`](Self::MAXIMUM_CONTENTS) octets hold at most 40
    /// arcs. The limit on arcs therefore refuses no identifier that the
    /// limit on contents octets admits.
    pub const MAXIMUM_ARCS: usize = Self::MAXIMUM_CONTENTS + 1;

    /// The longest dotted text of an identifier: 156 characters.
    ///
    /// A subidentifier of `k` octets is below 2^(7k), so it has at most 3,
    /// 5, 7 or 9 decimal digits for `k` from 1 to 4, and at most 10 for
    /// `k` of 5, since it is then below 2^32. With its dot, an arc
    /// therefore takes at most four characters per contents octet, and the
    /// first octet gives at most the four characters of `1.39`. 39
    /// contents octets give at most 4 times 39 characters, reached by
    /// `1.39` followed by 38 arcs of 127. Under root 2, a first
    /// subidentifier of `k` octets gives `2.` and at most the digits of
    /// 2^(7k) - 1, which is still at most 4k characters, and `const-oid`
    /// refuses such identifiers in any case. Longer text is refused before
    /// it is read.
    pub const MAXIMUM_DOTTED_LEN: usize = 4 * Self::MAXIMUM_CONTENTS;

    /// Makes an identifier from its DER contents octets, without the
    /// identifier and length octets, as ADR-0024, rule 4.1, requires of an
    /// untrusted identifier in DER.
    ///
    /// It refuses contents longer than
    /// [`MAXIMUM_CONTENTS`](Self::MAXIMUM_CONTENTS) before reading them.
    /// It then checks them as the length walk checks every value with the
    /// universal tag 6 (rule 4.4), parses them with `const-oid`, and
    /// encodes the dotted form that `const-oid` gives with the own encoder
    /// of rule 4.3. That encoding must give the contents octets again
    /// (rule 4.5). It never allocates.
    ///
    /// # Errors
    ///
    /// - [`ErrorKind::NotSupported`] for more than
    ///   [`MAXIMUM_CONTENTS`](Self::MAXIMUM_CONTENTS) contents octets.
    /// - The error of [`check_object_identifier`], without a location:
    ///   [`ErrorKind::Malformed`] for contents that do not follow X.690,
    ///   clause 8.19.2, and [`ErrorKind::NotSupported`] for a
    ///   subidentifier of 2^32 or more, which covers every arc of 2^32 or
    ///   more.
    /// - [`ErrorKind::NotSupported`] for contents that `const-oid` does
    ///   not parse, such as `78` (`2.40`) or `88 37 03` (`2.999.3`):
    ///   `const-oid` 0.10.3 reads the first subidentifier as one octet,
    ///   with a first arc of at most 2 and a second arc of at most 39.
    /// - [`ErrorKind::NotSupported`] when the round trip fails.
    ///
    /// The error has no location. The caller adds the offset of the value
    /// with [`Error::at`].
    pub fn from_contents(contents: &[u8]) -> Result<Self, Error> {
        Self::parse(contents).map(|(oid, _)| oid)
    }

    /// Makes an identifier from its dotted text, such as
    /// `1.2.840.113549.1.1.11`, as ADR-0024, rule 4.1, requires of an
    /// untrusted identifier in dotted text. A value such as `urn:oid:1.2.3`
    /// in JAdES is given without its prefix.
    ///
    /// The text must have the canonical syntax of rule 4.2, from ITU-T
    /// X.660 (07/2011), clauses 3.5.4 and 7.6:
    ///
    /// - digits and single dots only, at least two arcs, no empty arc, and
    ///   no arc with a leading zero;
    /// - a first arc of 0, 1 or 2, and a second arc below 40 under 0 or 1;
    /// - every arc below 2^32, an intentional restriction recorded as
    ///   DIV-2 in `docs/design/divergences.md`;
    /// - at most [`MAXIMUM_ARCS`](Self::MAXIMUM_ARCS) arcs, and at most
    ///   [`MAXIMUM_DOTTED_LEN`](Self::MAXIMUM_DOTTED_LEN) characters, which
    ///   is refused before the text is read.
    ///
    /// The own encoder of rule 4.3, written from ITU-T X.690 (02/2021),
    /// clause 8.19, then gives the contents octets, at most
    /// [`MAXIMUM_CONTENTS`](Self::MAXIMUM_CONTENTS) of them. They are
    /// wrapped in the tag 6 and a length, passed through the length walk,
    /// [`der_walk::check`], and then made into an identifier as
    /// [`from_contents`](Self::from_contents) makes one, so that
    /// `const-oid` sees them only as DER. Last, the dotted form that
    /// `const-oid` gives must equal the text exactly (rule 4.5). It never
    /// allocates.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::NotSupported`] for text that fails any of these
    /// checks, as rule 4.1 sets for dotted text, with a message that names
    /// the check. Text is never [`ErrorKind::Malformed`]. The error has no
    /// location.
    pub fn from_dotted(text: &str) -> Result<Self, Error> {
        let encoded = encode(text.as_bytes()).map_err(not_supported)?;
        let contents = encoded.as_contents();
        // The tag, the length in the short form, since there are at most
        // 39 contents octets (X.690, clause 8.1.3.4), and the contents.
        let mut wrapped = [0; Self::MAXIMUM_CONTENTS + 2];
        wrapped[0] = TAG;
        wrapped[1] = encoded.len;
        let (_, value) = wrapped.split_at_mut(2);
        value.copy_from_slice(&encoded.octets);
        let wrapped = wrapped.get(..contents.len() + 2).unwrap_or_default();
        let checked = || {
            // ADR-0024, rule 4.3, requires the walk before const-oid sees
            // the contents. It is defence in depth: the encoder writes
            // only well-formed contents, and the only refusal the walk can
            // give here, a first subidentifier of 2^32 or more under
            // root 2, is the content check that parse repeats, with the
            // same error. No test can tell the two calls apart.
            der_walk::check(wrapped, &Limits::new())?;
            let (oid, formatted) = Self::parse(contents)?;
            check_text(text.as_bytes(), formatted.as_bytes())?;
            Ok(oid)
        };
        // Every refusal of dotted text is not supported (ADR-0024,
        // rule 4.1), whatever check gives it, with the message of that
        // check. The encoder writes no malformed contents, so no test can
        // show a Malformed error mapped here; the mapping makes the
        // promise hold by construction. The location of the walk, which
        // points into the wrapped value and not into the text, is dropped.
        checked().map_err(|error: Error| not_supported(error.message()))
    }

    /// Makes a known identifier from its dotted text, for a constant
    /// written in the source of sigillum, checked at compile time.
    ///
    /// Used in a `const` item, as below, text that is not accepted stops
    /// the build. It applies the canonical syntax and the own encoder of
    /// [`from_dotted`](Self::from_dotted), with the same limits. It also
    /// refuses a second arc of 40 or more under root 2, which `const-oid`
    /// does not parse. It therefore accepts the text that `from_dotted`
    /// accepts, as the tests check, so a known identifier can always equal
    /// an identifier from untrusted input. It does not parse with
    /// `const-oid`, which a `const` function cannot call. It is meant for
    /// identifiers written in the source: untrusted text goes through
    /// `from_dotted`, with the walk and the round trip.
    ///
    /// ```
    /// use sigillum_pki::ObjectIdentifier;
    ///
    /// /// id-sha256 (RFC 5754, section 2.2).
    /// const ID_SHA256: ObjectIdentifier = match ObjectIdentifier::known("2.16.840.1.101.3.4.2.1") {
    ///     Some(oid) => oid,
    ///     None => panic!("not a known object identifier"),
    /// };
    ///
    /// let contents = [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01];
    /// assert_eq!(ObjectIdentifier::from_contents(&contents), Ok(ID_SHA256));
    /// ```
    ///
    /// Text with a leading zero does not build:
    ///
    /// ```compile_fail,E0080
    /// use sigillum_pki::ObjectIdentifier;
    ///
    /// const WRONG: ObjectIdentifier = match ObjectIdentifier::known("2.16.0840") {
    ///     Some(oid) => oid,
    ///     None => panic!("not a known object identifier"),
    /// };
    /// # let _ = WRONG;
    /// ```
    ///
    /// Called at run time, it never panics.
    #[must_use]
    pub const fn known(text: &str) -> Option<Self> {
        let Ok(encoded) = encode(text.as_bytes()) else {
            return None;
        };
        // const-oid reads the first subidentifier as one octet, with a
        // first arc of at most 2 and a second arc of at most 39: below
        // 0x78, which is 3 times 40. The later subidentifiers are arcs
        // below 2^32, which the content check of the walk allows.
        let [first, ..] = encoded.octets;
        if first >= 0x78 {
            return None;
        }
        Some(Self {
            octets: encoded.octets,
            len: encoded.len,
        })
    }

    /// Returns the DER contents octets that the identifier was made from.
    #[must_use]
    pub fn as_contents(&self) -> &[u8] {
        self.octets.get(..usize::from(self.len)).unwrap_or_default()
    }

    /// Checks `contents` as [`from_contents`](Self::from_contents) does,
    /// and returns the identifier with the dotted form that `const-oid`
    /// gives.
    fn parse(contents: &[u8]) -> Result<(Self, Dotted), Error> {
        let mut octets = [0; Self::MAXIMUM_CONTENTS];
        // Longer contents have no place in the array.
        let (Some(target), Ok(len)) = (
            octets.get_mut(..contents.len()),
            u8::try_from(contents.len()),
        ) else {
            return Err(not_supported(TOO_LONG));
        };
        check_object_identifier(contents)?;
        let parsed = const_oid::ObjectIdentifier::from_bytes(contents)
            .map_err(|_| not_supported(NOT_PARSED))?;
        let mut formatted = Dotted::new();
        write!(formatted, "{parsed}").map_err(|_| not_supported(ROUND_TRIP))?;
        check_contents(contents, formatted.as_bytes())?;
        target.copy_from_slice(contents);
        Ok((Self { octets, len }, formatted))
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

fn not_supported(message: &'static str) -> Error {
    Error::new(ErrorKind::NotSupported, message)
}

/// The round trip of dotted text (ADR-0024, rule 4.5): the dotted form
/// that `const-oid` gives must equal the text exactly.
fn check_text(text: &[u8], formatted: &[u8]) -> Result<(), Error> {
    if text == formatted {
        Ok(())
    } else {
        Err(not_supported(ROUND_TRIP))
    }
}

/// The round trip of DER (ADR-0024, rule 4.5): the own encoder applied to
/// the dotted form that `const-oid` gives must give the contents octets
/// again.
fn check_contents(contents: &[u8], formatted: &[u8]) -> Result<(), Error> {
    match encode(formatted) {
        Ok(encoded) if encoded.as_contents() == contents => Ok(()),
        _ => Err(not_supported(ROUND_TRIP)),
    }
}

/// The contents octets that the own encoder gives.
struct Encoded {
    /// The contents octets, followed by zeros.
    octets: [u8; ObjectIdentifier::MAXIMUM_CONTENTS],
    /// The number of contents octets, at most `MAXIMUM_CONTENTS`.
    len: u8,
}

impl Encoded {
    fn as_contents(&self) -> &[u8] {
        self.octets.get(..usize::from(self.len)).unwrap_or_default()
    }
}

/// The own encoder of ADR-0024, rule 4.3: checks the canonical syntax of
/// rule 4.2 and encodes the text into DER contents octets, from ITU-T
/// X.690 (02/2021), clause 8.19, only.
///
/// The first two arcs give the first subidentifier, 40 times the first
/// plus the second (clause 8.19.4), and each later arc one subidentifier
/// (clause 8.19.5). Each subidentifier is written in base 128, most
/// significant group first, in the fewest octets, with bit 8 set on every
/// octet but the last (clause 8.19.2).
///
/// It is a `const` function, so that [`ObjectIdentifier::known`] checks
/// constants at compile time with the same code. Every loop consumes a
/// slice through a pattern, so each step advances by construction. The
/// error is the fixed message of the check that failed.
const fn encode(text: &[u8]) -> Result<Encoded, &'static str> {
    if text.len() > ObjectIdentifier::MAXIMUM_DOTTED_LEN {
        return Err(TEXT_TOO_LONG);
    }
    let mut encoded = Encoded {
        octets: [0; ObjectIdentifier::MAXIMUM_CONTENTS],
        len: 0,
    };
    let mut rest = text;
    let mut arcs = 0;
    let mut first = 0;
    loop {
        let (arc, after) = match read_arc(rest) {
            Ok(read) => read,
            Err(message) => return Err(message),
        };
        arcs += 1;
        if arcs > ObjectIdentifier::MAXIMUM_ARCS {
            return Err(TOO_MANY_ARCS);
        }
        // X.660 (07/2011), clause 7.6.
        let subidentifier = match arcs {
            1 if arc > 2 => return Err(FIRST_ARC),
            1 => {
                first = arc;
                None
            }
            2 if first < 2 && arc >= 40 => return Err(SECOND_ARC),
            // Both arcs are below 2^32, so the sum is below 2^33, which
            // five groups of seven bits hold. Under root 2 it can be 2^32
            // or more, which the walk then refuses.
            2 => Some(first * 40 + arc),
            _ => Some(arc),
        };
        if let Some(value) = subidentifier
            && let Err(message) = push(&mut encoded, value)
        {
            return Err(message);
        }
        rest = match after {
            [] => break,
            [b'.', tail @ ..] => tail,
            _ => return Err(SYNTAX),
        };
    }
    if arcs < 2 {
        return Err(TOO_FEW_ARCS);
    }
    Ok(encoded)
}

/// Reads the decimal digits of one arc at the start of `text`, and returns
/// the arc and the text after it.
const fn read_arc(text: &[u8]) -> Result<(u64, &[u8]), &'static str> {
    let mut rest = text;
    let mut value: u64 = 0;
    let mut digits = 0;
    while let [digit @ b'0'..=b'9', tail @ ..] = rest {
        // An integer-valued Unicode label has no leading zeros (X.660,
        // clause 3.5.4): after a first digit 0, no digit may follow.
        if digits == 1 && value == 0 {
            return Err(LEADING_ZERO);
        }
        // The value is below 2^32, so the next is below 2^36.
        value = value * 10 + (*digit - b'0') as u64;
        if value >= ARC_LIMIT {
            return Err(ARC_TOO_LARGE);
        }
        digits += 1;
        rest = tail;
    }
    if digits == 0 {
        return Err(SYNTAX);
    }
    Ok((value, rest))
}

/// The shifts of the groups of seven bits of a subidentifier, most
/// significant first. Five groups hold any value below 2^35.
const SHIFTS: [u64; 5] = [28, 21, 14, 7, 0];

/// Appends one subidentifier in base 128, in the fewest octets (X.690,
/// clause 8.19.2).
const fn push(encoded: &mut Encoded, value: u64) -> Result<(), &'static str> {
    let mut shifts: &[u64] = &SHIFTS;
    let mut started = false;
    while let [shift, tail @ ..] = shifts {
        shifts = tail;
        let group = ((value >> *shift) & 0x7f) as u8;
        // Leading groups of zero bits are not written, except the last
        // group, so that the value 0 takes one octet.
        started |= group != 0 || *shift == 0;
        if !started {
            continue;
        }
        let len = encoded.len as usize;
        if len >= ObjectIdentifier::MAXIMUM_CONTENTS {
            return Err(ENCODING_TOO_LONG);
        }
        encoded.octets[len] = if *shift == 0 { group } else { group | 0x80 };
        encoded.len += 1;
    }
    Ok(())
}

/// The dotted form that `const-oid` writes, held inline.
struct Dotted {
    bytes: [u8; ObjectIdentifier::MAXIMUM_DOTTED_LEN],
    len: usize,
}

impl Dotted {
    const fn new() -> Self {
        Self {
            bytes: [0; ObjectIdentifier::MAXIMUM_DOTTED_LEN],
            len: 0,
        }
    }

    fn as_bytes(&self) -> &[u8] {
        self.bytes.get(..self.len).unwrap_or_default()
    }
}

/// Appends text, and fails when it does not fit, which the bound of
/// [`ObjectIdentifier::MAXIMUM_DOTTED_LEN`] excludes for any identifier
/// that the walk accepts.
impl fmt::Write for Dotted {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        let end = self.len.checked_add(text.len()).ok_or(fmt::Error)?;
        let target = self.bytes.get_mut(self.len..end).ok_or(fmt::Error)?;
        target.copy_from_slice(text.as_bytes());
        self.len = end;
        Ok(())
    }
}

#[cfg(test)]
mod tests;
