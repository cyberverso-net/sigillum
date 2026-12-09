//! The length walk that runs before every decoding of DER from untrusted
//! bytes (ADR-0024, rule 2; threat P2 of the threat model).
//!
//! The walk reads the identifier octets and the length octets of every
//! value, at every level of nesting, without decoding the contents and
//! without allocating. Once it accepts the bytes, no declared length in
//! them runs past its parent or the input, so a decoder that copies each
//! value's contents at most once copies at most the depth limit plus one
//! times the length decoded. It is written from ITU-T X.690 (02/2021):
//!
//! - the identifier octets of clause 8.1.2, in the low and the high tag
//!   number forms;
//! - the length octets of clause 8.1.3, in the definite form only, which
//!   clause 10.1 requires of DER;
//! - the contents of every value with the universal tag of OBJECT
//!   IDENTIFIER, number 6, as clauses 8.19.1 to 8.19.3 and ADR-0024,
//!   rule 4.4, require.
//!
//! It refuses:
//!
//! | Input | Kind |
//! | --- | --- |
//! | Identifier or length octets that run past their parent or the input | [`Malformed`](ErrorKind::Malformed) |
//! | The indefinite length form | [`Malformed`](ErrorKind::Malformed) |
//! | A length with more than four subsequent octets, which DER cannot need for an input that a limit admits | [`Malformed`](ErrorKind::Malformed) |
//! | A length that runs past its parent or the input | [`Malformed`](ErrorKind::Malformed) |
//! | Bytes after the outermost value, in [`check`] | [`Malformed`](ErrorKind::Malformed) |
//! | A tag number with more than four subsequent octets, which covers every tag number of 2^28 or more | [`NotSupported`](ErrorKind::NotSupported), or [`Malformed`](ErrorKind::Malformed) when its first subsequent octet is 0x80 (clause 8.1.2.4.2 c) |
//! | Constructed values nested deeper than the DER depth limit of [`Limits`] | [`LimitExceeded`](ErrorKind::LimitExceeded) |
//! | An object identifier that [`check_object_identifier`] refuses | As listed there |
//!
//! It leaves everything else to the decoder that runs after it: lengths
//! and tag numbers encoded in more octets than the minimum, the order of
//! SET OF, and the contents of every value other than an object
//! identifier. Without the schema it cannot know which values are object
//! identifiers under an implicit tag, such as `registeredID` in a
//! GeneralName (RFC 5280, section 4.2.1.6). The decoder checks those with
//! [`check_object_identifier`].
//!
//! The walk does not enforce the input size limit of ADR-0024, rule 1. The
//! public entry point checks it first, with
//! [`Limits::check_input_size`], for the kind of input it decodes. The
//! walk is not such an entry point and takes no size limit: it allocates
//! nothing, reads each byte of its input at most a fixed number of times,
//! so it runs in time linear in the input, and it produces no decoded
//! value, so the bytes it is given are already bounded by the entry point
//! that calls it.
//!
//! # Locations
//!
//! Each error of the walk is located by a byte offset from the start of
//! the bytes given to it: the offset of the first identifier octet of the
//! value concerned, or, for bytes after the outermost value, of the first
//! of them. A decoder that walks a value encapsulated in an OCTET STRING
//! or a BIT STRING, such as `extnValue`, adds the offset of that value in
//! its own input, so that the location counts from the start of the input
//! of the public call, as [`Location::Offset`] states.

use crate::error::{Error, ErrorKind, Location};
use crate::limits::{EncodingKind, Limits};

/// The most nesting levels that a [`Limits`] can allow, which fixes the
/// size of the stack of the walk.
const MAXIMUM_DEPTH: usize = EncodingKind::Der.maximum_depth() as usize;

/// The most subsequent octets of a tag number or a length that the walk
/// reads (ADR-0024, rule 2).
const MAXIMUM_SUBSEQUENT_OCTETS: usize = 4;

/// The most octets of one subidentifier of an object identifier
/// (ADR-0024, rule 4.4, and its note of 2026-12-07). A longer
/// subidentifier is 2^35 or more; see [`check_object_identifier`] for the
/// edge under root 2.
const MAXIMUM_SUBIDENTIFIER_OCTETS: usize = 5;

/// The largest first octet of a subidentifier of
/// [`MAXIMUM_SUBIDENTIFIER_OCTETS`] octets: bit 8 set and the four bits
/// 2^31 to 2^28 of the value. A larger one makes the value 2^32 or more.
const MAXIMUM_FIRST_OF_FIVE: u8 = 0x8f;

const TAG_TRUNCATED: &str = "the DER identifier octets run past their parent or the input";
const TAG_NOT_MINIMAL: &str = "a DER tag number does not use the fewest octets";
const TAG_TOO_LONG: &str = "a DER tag number has more than four subsequent octets";
const LENGTH_TRUNCATED: &str = "the DER length octets run past their parent or the input";
const INDEFINITE: &str = "a DER length has the indefinite form";
const LENGTH_TOO_LONG: &str = "a DER length has more than four subsequent octets";
const PAST_PARENT: &str = "a DER length runs past its parent";
const PAST_INPUT: &str = "a DER length runs past the input";
const TRAILING: &str = "bytes follow the outermost DER value";
const TOO_DEEP: &str = "DER values are nested deeper than the depth limit";
const OID_CONSTRUCTED: &str = "an object identifier has the constructed form";
const OID_EMPTY: &str = "an object identifier has no contents octets";
const OID_NOT_MINIMAL: &str = "an object identifier subidentifier does not use the fewest octets";
const OID_UNTERMINATED: &str = "the last object identifier subidentifier is not terminated";
const OID_TOO_LARGE: &str = "an object identifier subidentifier is 2^32 or more";

/// Checks that `input` holds exactly one DER value, whose every length,
/// at every level of nesting, fits in its parent and in the input.
///
/// This is the whole-input mode of ADR-0024, rule 2: no byte may follow
/// the value. The module documentation lists what the walk checks. The
/// DER depth limit of `limits` bounds the nesting of constructed values:
/// a limit of `n` accepts `n` constructed values nested inside each
/// other, with primitive values inside the innermost, and refuses
/// `n + 1`.
///
/// # Errors
///
/// The first refusal of the walk, in the order of the input, as listed in
/// the module documentation, with its location. Bytes after the value are
/// [`ErrorKind::Malformed`].
pub fn check(input: &[u8], limits: &Limits) -> Result<(), Error> {
    let end = walk(input, limits, &mut None)?;
    if end == input.len() {
        Ok(())
    } else {
        Err(Error::new(ErrorKind::Malformed, TRAILING).at(offset(end)))
    }
}

/// Walks the DER value at the start of `input` and returns its length in
/// bytes, identifier and length octets included.
///
/// This is the mode of ADR-0024, rule 2, for formats that allow data after
/// the value, such as the zero padding of a CMS signature in the
/// `/Contents` of a PDF signature dictionary (threat D10). The value is
/// walked in full, exactly as [`check`] walks it. The bytes after it are
/// not read. Only `&input[..len]` is then decoded.
///
/// # Errors
///
/// The first refusal of the walk within the value, as for [`check`].
pub fn leading_value_len(input: &[u8], limits: &Limits) -> Result<usize, Error> {
    walk(input, limits, &mut None)
}

/// Checks `input` as [`check`] does, but goes on past an object
/// identifier that is not supported, so that a malformed value later in
/// the input is still found.
///
/// It returns `Ok(None)` when the walk accepts the whole input, and
/// `Ok(Some(error))` when it has walked the whole input and found only
/// object identifiers that are not supported, the first of them in
/// `error`. Every length of the input has then been checked. Any other
/// refusal is `Err`, at once: a tag number of more than four subsequent
/// octets among them, which is not supported, since the walk cannot tell
/// where its length octets start and so cannot check what follows.
pub(crate) fn check_all(input: &[u8], limits: &Limits) -> Result<Option<Error>, Error> {
    let mut deferred = Some(None);
    let end = walk(input, limits, &mut deferred)?;
    if end != input.len() {
        return Err(Error::new(ErrorKind::Malformed, TRAILING).at(offset(end)));
    }
    Ok(deferred.flatten())
}

/// Checks the contents octets of an object identifier, as the walk checks
/// those of every value with the universal tag 6 (ADR-0024, rule 4.4).
///
/// A decoder applies it to an object identifier under an implicit tag,
/// which the walk cannot recognise without the schema, before the value
/// is used. An example is `registeredID`, `[8]` in a GeneralName
/// (RFC 5280, section 4.2.1.6). `contents` are the contents octets only,
/// without the identifier and length octets.
///
/// The contents must be a list of subidentifiers (ITU-T X.690 (02/2021),
/// clause 8.19.2), at least one, since an object identifier has at least
/// two components (clause 8.19.3; ITU-T X.680 (02/2021), clause 32.11,
/// note). Each subidentifier must use the fewest octets, so its first
/// octet is not 0x80, and must end with an octet whose bit 8 is zero. A
/// subidentifier must be below 2^32: it may have at most five octets, and
/// a subidentifier of five octets must start with an octet of at most
/// 0x8f. Such encodings are exactly the shortest encodings of the values
/// below 2^32, so the check reads no value. `const-oid` holds an arc in 32
/// bits, and a subidentifier of 2^32 or more is an intentional
/// restriction, DIV-2 of `docs/design/divergences.md` (ADR-0024, rule 4,
/// and its note of 2026-12-07). The limit is on subidentifiers, not on
/// arcs. Under root 2 the first subidentifier is 80 plus the second arc
/// (X.690, clause 8.19.4), so `2.Y` with `Y` from 2^32 - 80 to 2^32 - 1 is
/// refused too, although each of its arcs is below 2^32.
///
/// # Errors
///
/// - [`ErrorKind::Malformed`] for empty contents, a subidentifier whose
///   first octet is 0x80, or a last octet whose bit 8 is set. These take
///   precedence, wherever they occur in the contents.
/// - [`ErrorKind::NotSupported`] for a subidentifier of 2^32 or more,
///   that is of more than five octets, or of five octets whose first is
///   above 0x8f, in contents that are otherwise well formed.
///
/// The error has no location. The caller adds the offset of the value
/// with [`Error::at`].
pub fn check_object_identifier(contents: &[u8]) -> Result<(), Error> {
    if contents.is_empty() {
        return Err(Error::new(ErrorKind::Malformed, OID_EMPTY));
    }
    let mut too_large = false;
    let mut octets = 0;
    let mut first = 0;
    for &octet in contents {
        if octets == 0 {
            if octet == 0x80 {
                return Err(Error::new(ErrorKind::Malformed, OID_NOT_MINIMAL));
            }
            first = octet;
        }
        octets += 1;
        too_large |= octets > MAXIMUM_SUBIDENTIFIER_OCTETS
            || (octets == MAXIMUM_SUBIDENTIFIER_OCTETS && first > MAXIMUM_FIRST_OF_FIVE);
        if octet & 0x80 == 0 {
            octets = 0;
        }
    }
    if octets != 0 {
        Err(Error::new(ErrorKind::Malformed, OID_UNTERMINATED))
    } else if too_large {
        Err(Error::new(ErrorKind::NotSupported, OID_TOO_LARGE))
    } else {
        Ok(())
    }
}

/// The identifier and length octets of one value.
struct Header {
    /// Bit 6 of the leading identifier octet (X.690, clause 8.1.2.5).
    constructed: bool,
    /// The universal class and the tag number 6 of OBJECT IDENTIFIER.
    object_identifier: bool,
    /// The offset of the first contents octet.
    contents: usize,
    /// The number of contents octets.
    len: usize,
}

/// Walks the value at the start of `input` and returns the offset of the
/// first byte after it.
///
/// The walk is iterative. `ends` holds, for each constructed value still
/// open, the offset at which its contents end, outermost first, so the
/// depth of the stack is the nesting depth. Each step reads one header
/// and either opens a constructed value or skips the contents of a
/// primitive one, so every step advances past at least two octets.
///
/// With `deferred` set to `Some`, an object identifier that is not
/// supported is kept in it, the first only, and the walk goes on.
fn walk(
    input: &[u8],
    limits: &Limits,
    deferred: &mut Option<Option<Error>>,
) -> Result<usize, Error> {
    let depth = usize::try_from(limits.depth(EncodingKind::Der))
        .unwrap_or(MAXIMUM_DEPTH)
        .min(MAXIMUM_DEPTH);
    let mut ends = [0usize; MAXIMUM_DEPTH];
    let mut open: usize = 0;
    let mut position = 0;
    loop {
        let parent = match open.checked_sub(1).and_then(|top| ends.get(top)) {
            Some(&end) => end,
            None => input.len(),
        };
        let start = position;
        let located = |error: Error| error.at(offset(start));
        let header = read_header(input, start, parent).map_err(located)?;
        if header.len > parent - header.contents {
            let message = if open == 0 { PAST_INPUT } else { PAST_PARENT };
            return Err(located(Error::new(ErrorKind::Malformed, message)));
        }
        let end = header.contents + header.len;
        if header.object_identifier {
            if header.constructed {
                return Err(located(Error::new(ErrorKind::Malformed, OID_CONSTRUCTED)));
            }
            let contents = input.get(header.contents..end).unwrap_or_default();
            match (check_object_identifier(contents), deferred.as_mut()) {
                (Err(error), Some(kept)) if error.kind() == ErrorKind::NotSupported => {
                    kept.get_or_insert(located(error));
                }
                (result, _) => result.map_err(located)?,
            }
        }
        if header.constructed {
            let Some(slot) = ends.get_mut(open).filter(|_| open < depth) else {
                return Err(located(Error::new(ErrorKind::LimitExceeded, TOO_DEEP)));
            };
            *slot = end;
            open += 1;
            position = header.contents;
        } else {
            position = end;
        }
        // Close every constructed value whose contents end here, innermost
        // first.
        while let Some(top) = open.checked_sub(1) {
            if ends.get(top) != Some(&position) {
                break;
            }
            open = top;
        }
        if open == 0 {
            return Ok(position);
        }
    }
}

/// Reads the identifier and length octets that start at `start`, within
/// `input[..parent]`.
fn read_header(input: &[u8], start: usize, parent: usize) -> Result<Header, Error> {
    let bytes = input.get(start..parent).unwrap_or_default();
    let mut octets = bytes.iter().copied();
    let truncated = || Error::new(ErrorKind::Malformed, TAG_TRUNCATED);

    // X.690, clause 8.1.2.2: bits 8 and 7 give the class, bit 6 the form,
    // and bits 5 to 1 the tag number, or 31 for the high tag number form.
    let leading = octets.next().ok_or_else(truncated)?;
    let universal = leading & 0xc0 == 0;
    let constructed = leading & 0x20 != 0;
    let mut number = u32::from(leading & 0x1f);
    let mut used = 1;
    if number == 0x1f {
        // Clause 8.1.2.4.2: the number in bits 7 to 1 of the subsequent
        // octets, bit 8 set on all but the last.
        number = 0;
        let mut subsequent = 0;
        loop {
            let octet = octets.next().ok_or_else(truncated)?;
            subsequent += 1;
            used += 1;
            if subsequent > MAXIMUM_SUBSEQUENT_OCTETS {
                let first = bytes.get(1).copied();
                return Err(if first == Some(0x80) {
                    Error::new(ErrorKind::Malformed, TAG_NOT_MINIMAL)
                } else {
                    Error::new(ErrorKind::NotSupported, TAG_TOO_LONG)
                });
            }
            number = (number << 7) | u32::from(octet & 0x7f);
            if octet & 0x80 == 0 {
                break;
            }
        }
    }

    // Clause 8.1.3: the short form, or the long form with the number of
    // subsequent octets in bits 7 to 1 of the initial octet. 0x80 is the
    // indefinite form of clause 8.1.3.6, which clause 10.1 forbids.
    let length_truncated = || Error::new(ErrorKind::Malformed, LENGTH_TRUNCATED);
    let initial = octets.next().ok_or_else(length_truncated)?;
    used += 1;
    let len = match initial {
        0x00..=0x7f => usize::from(initial),
        0x80 => return Err(Error::new(ErrorKind::Malformed, INDEFINITE)),
        _ => {
            let count = usize::from(initial & 0x7f);
            if count > MAXIMUM_SUBSEQUENT_OCTETS {
                return Err(Error::new(ErrorKind::Malformed, LENGTH_TOO_LONG));
            }
            let mut len: u32 = 0;
            for _ in 0..count {
                let octet = octets.next().ok_or_else(length_truncated)?;
                len = (len << 8) | u32::from(octet);
            }
            used += count;
            // At most four octets, so at most 2^32 - 1, which a 32-bit
            // target can still hold; a length beyond usize runs past any
            // input.
            usize::try_from(len).unwrap_or(usize::MAX)
        }
    };
    Ok(Header {
        constructed,
        object_identifier: universal && number == 6,
        contents: start + used,
        len,
    })
}

/// The location of a byte offset.
fn offset(position: usize) -> Location {
    Location::Offset(u64::try_from(position).unwrap_or(u64::MAX))
}

#[cfg(test)]
mod tests;
