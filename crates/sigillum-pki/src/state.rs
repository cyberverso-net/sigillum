//! The encoding of the prepared and assembly states (ADR-0026,
//! decision 6; threat G1).
//!
//! A state is a byte string that the caller stores between the calls of
//! one signing operation and returns unchanged. It is opaque to the
//! caller, but not secret and not authenticated. It is never
//! authoritative: the format crates recompute everything that is signed
//! from the inputs supplied again at each call, bind them by verifying the
//! signature value, and keep in the state only what ADR-0026, decision 6,
//! point 4, allows. This module encodes and decodes the state. Its fields,
//! and the checks that use them, are the format crate's.
//!
//! # Encoding
//!
//! sigillum encodes a state in DER (ITU-T X.690 (02/2021), clause 10) as
//! this structure:
//!
//! ```text
//! State ::= SEQUENCE {
//!     format   UTF8String,     -- the format identifier of the layout
//!     version  INTEGER,        -- the version number of the layout
//!     step     INTEGER,        -- 0 for the prepared state, 1 for the assembly state
//!     fields   Field ...       -- the fields of the layout, in its order
//! }
//!
//! Field ::= CHOICE {
//!     integer   INTEGER (0..18446744073709551615),
//!     bytes     OCTET STRING,
//!     sequence  SEQUENCE OF Field
//! }
//! ```
//!
//! A [`StateLayout`] names the format, the version, the step and the kind
//! of each field, a [`StateField`]. The format crate defines one layout
//! for each step and version, and gives the values of the fields as
//! [`StateValue`]s. A layout nests sequences at most
//! [`StateLayout::MAXIMUM_NESTING`] levels deep, so its states nest at
//! most nine levels deep, within the default DER depth limit of 32.
//!
//! # Decoding
//!
//! A state comes back from the caller, who may have altered it, so it is
//! decoded as untrusted input (ADR-0024; ADR-0026, decision 6, point 7).
//! [`StateLayout::decode`] runs these steps in order, and stops at the
//! first refusal:
//!
//! | Step | Refusal |
//! | --- | --- |
//! | The size limit of [`InputKind::State`], before anything else | [`LimitExceeded`](ErrorKind::LimitExceeded) |
//! | The length walk of [`der_walk`](crate::der_walk), at the DER depth of the limits | [`Malformed`](ErrorKind::Malformed), or [`LimitExceeded`](ErrorKind::LimitExceeded) for the depth |
//! | Decoding of the structure above, with any value of the choice as a field | [`Malformed`](ErrorKind::Malformed) |
//! | Encoding again of what was decoded, which must give the same bytes | [`Malformed`](ErrorKind::Malformed) |
//! | The format, the version, then the step, against the layout | [`StateMismatch`](ErrorKind::StateMismatch) |
//! | The number and the kind of each field, against the layout | [`StateMismatch`](ErrorKind::StateMismatch) |
//!
//! The encoding again refuses whatever DER does not allow and the decoder
//! of the `der` crate may accept: a length or an integer in more octets
//! than needed, a negative integer, an integer without contents octets,
//! and the constructed form of an OCTET STRING. Each state therefore has
//! one encoding. What the walk does not support, an object identifier
//! with an arc of 2^28 or more or a tag number of more than four octets,
//! is malformed here, because a state holds neither. A state that decodes
//! but belongs to another format, version, step or layout is a state
//! mismatch, so the line between the two kinds is the vocabulary of the
//! structure above.
//!
//! The format identifier is compared with that of the layout octet by
//! octet, and never decoded as text. A version or a step that the layout
//! cannot hold, such as a version of 2^32 or more, is another version or
//! another step.
//!
//! Decoding copies the contents of each byte string once, and writes the
//! state once again into one buffer to compare it, with the length of each
//! SEQUENCE computed before its contents. It therefore allocates about
//! twice the size of the state, with a fixed overhead for each value,
//! whatever the nesting. It recurses once for each level of nesting, which
//! the walk has bounded by the depth limit.
//!
//! States are not guaranteed to be readable by a different version of
//! sigillum (ADR-0026, decision 6). A format crate that changes a layout
//! changes its version.

use der::{Decode as _, Encode as _, Header, Length, Reader as _, SliceReader, Tag};

use crate::der_walk;
use crate::error::{Error, ErrorKind};
use crate::limits::{InputKind, Limits};

const NOT_DER: &str = "the state does not decode as DER";
const NOT_STATE: &str =
    "the state is not a SEQUENCE of a format identifier, a version, a step and fields";
const NOT_VALUE: &str = "a field of the state is not an INTEGER, an OCTET STRING or a SEQUENCE";
const INTEGER_TOO_LARGE: &str = "an integer of the state is larger than 2^64 - 1";
const NOT_CANONICAL: &str = "the state is not in canonical DER";
const TOO_LARGE: &str = "the state is larger than its size limit";
const OTHER_FORMAT: &str = "the state belongs to another format";
const OTHER_VERSION: &str = "the state has another version";
const OTHER_STEP: &str = "the state belongs to another step";
const EXTRA_FIELDS: &str = "the state has more fields than its layout";
const MISSING_FIELDS: &str = "the state has fewer fields than its layout";
const FIELD_MISMATCH: &str = "a field of the state does not match its layout";
const VALUES_MISMATCH: &str = "the values do not match the state layout";
const BAD_FORMAT: &str =
    "the format identifier of a state layout is not 1 to 32 lowercase letters, digits or hyphens";
const TOO_NESTED: &str = "a state layout nests sequences more than eight levels deep";

/// Names the step of the signing operation that a state comes from
/// (ADR-0026, decision 6, point 4).
///
/// More steps may be added before 1.0.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum StateStep {
    /// The prepared state, returned by `prepare` and given to `assemble`.
    /// It is encoded as the step 0.
    Prepared,
    /// The assembly state, returned by `assemble` and `resume` and given
    /// to `resume`. It is encoded as the step 1.
    Assembly,
}

impl StateStep {
    /// The number of the step in the encoding.
    const fn number(self) -> u64 {
        match self {
            Self::Prepared => 0,
            Self::Assembly => 1,
        }
    }
}

/// Names the kind of one field of a [`StateLayout`].
///
/// More kinds may be added before 1.0.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum StateField {
    /// A non-negative integer of at most 64 bits, such as the round
    /// counter, encoded as an INTEGER. Its value is a
    /// [`StateValue::Integer`].
    Integer,
    /// A byte string, such as a digest, a signature value, a nonce or a
    /// piece of evidence, encoded as an OCTET STRING. Its value is a
    /// [`StateValue::Bytes`].
    Bytes,
    /// A fixed sequence of fields, in this order, such as a pending
    /// request with its identifier and nonce, encoded as a SEQUENCE. Its
    /// value is a [`StateValue::Sequence`] with one value for each field.
    Sequence(&'static [StateField]),
    /// Any number of fields of one kind, such as the pending requests,
    /// encoded as a SEQUENCE. Its value is a [`StateValue::Sequence`]
    /// whose values are all of that kind.
    SequenceOf(&'static StateField),
}

/// Holds the value of one field of a state, of the kind that its
/// [`StateField`] names.
///
/// More kinds may be added before 1.0.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum StateValue {
    /// The value of a [`StateField::Integer`].
    Integer(u64),
    /// The value of a [`StateField::Bytes`].
    Bytes(Vec<u8>),
    /// The value of a [`StateField::Sequence`] or a
    /// [`StateField::SequenceOf`].
    Sequence(Vec<StateValue>),
}

/// Describes one kind of state: its format identifier, its version number,
/// its step and the kinds of its fields (ADR-0026, decision 6, point 7).
///
/// A format crate defines one layout for each step, as a constant, and
/// changes its version whenever the fields change. The module
/// documentation gives the encoding and the checks of decoding.
///
/// [`new`](Self::new) checks nothing, so that a layout can be a constant.
/// [`encode`](Self::encode) and [`decode`](Self::decode) refuse a layout
/// whose format identifier is not 1 to
/// [`MAXIMUM_FORMAT_LEN`](Self::MAXIMUM_FORMAT_LEN) octets of lowercase
/// ASCII letters, digits and hyphens, or whose fields nest sequences more
/// than [`MAXIMUM_NESTING`](Self::MAXIMUM_NESTING) levels deep, with
/// [`ErrorKind::InvalidInput`]. A layout that refers to itself nests
/// without end, and is refused in the same way.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct StateLayout {
    format: &'static str,
    version: u32,
    step: StateStep,
    fields: &'static [StateField],
}

impl StateLayout {
    /// The longest format identifier, in octets: 32.
    pub const MAXIMUM_FORMAT_LEN: usize = 32;
    /// The deepest nesting of sequences in the fields of a layout: 8.
    pub const MAXIMUM_NESTING: u32 = 8;

    /// Creates a layout from the format identifier, such as `cades`, the
    /// version number, the step and the kinds of the fields, in their
    /// order.
    #[must_use]
    pub const fn new(
        format: &'static str,
        version: u32,
        step: StateStep,
        fields: &'static [StateField],
    ) -> Self {
        Self {
            format,
            version,
            step,
            fields,
        }
    }

    /// Returns the format identifier.
    #[must_use]
    pub const fn format(&self) -> &'static str {
        self.format
    }

    /// Returns the version number.
    #[must_use]
    pub const fn version(&self) -> u32 {
        self.version
    }

    /// Returns the step.
    #[must_use]
    pub const fn step(&self) -> StateStep {
        self.step
    }

    /// Returns the kinds of the fields, in their order.
    #[must_use]
    pub const fn fields(&self) -> &'static [StateField] {
        self.fields
    }

    /// Encodes a state of this layout with `values`, one for each field.
    ///
    /// The state is refused if it is larger than the size limit of
    /// [`InputKind::State`], or nested deeper than the DER depth limit of
    /// `limits`, so that a state written under the limits of one call is
    /// read under the same limits at the next call. It is deterministic:
    /// the same layout and values give the same bytes.
    ///
    /// # Errors
    ///
    /// - [`ErrorKind::InvalidInput`] for a layout that is not valid, as
    ///   the type documentation states, or for values that do not match
    ///   the fields of the layout in number and kind.
    /// - [`ErrorKind::LimitExceeded`] for a state larger than the size
    ///   limit or nested deeper than the depth limit.
    ///
    /// The errors have no location.
    pub fn encode(&self, values: &[StateValue], limits: &Limits) -> Result<Vec<u8>, Error> {
        self.check()?;
        if !fields_match(self.fields, values) {
            return Err(Error::new(ErrorKind::InvalidInput, VALUES_MISMATCH));
        }
        let state = encode_state(
            self.format.as_bytes(),
            u64::from(self.version),
            self.step.number(),
            values,
        )?;
        check_size(state.len(), limits)?;
        // The location would point into bytes that the caller has not
        // received.
        der_walk::check(&state, limits)
            .map_err(|error| Error::new(error.kind(), error.message()))?;
        Ok(state)
    }

    /// Decodes a state of this layout and returns the values of its
    /// fields, one for each field of the layout, each of its kind.
    ///
    /// `state` is untrusted. The module documentation lists the checks in
    /// their order.
    ///
    /// # Errors
    ///
    /// - [`ErrorKind::InvalidInput`] for a layout that is not valid, as
    ///   the type documentation states, checked first.
    /// - [`ErrorKind::LimitExceeded`] for a state larger than the size
    ///   limit of [`InputKind::State`], or nested deeper than the DER
    ///   depth limit.
    /// - [`ErrorKind::Malformed`] for a state that the walk refuses, that
    ///   is not the structure of the module documentation, or that is not
    ///   in canonical DER.
    /// - [`ErrorKind::StateMismatch`] for a state of another format,
    ///   version or step, or with fields that do not match the layout in
    ///   number or kind.
    ///
    /// The errors of the length walk are located by their offset in the
    /// state. The others have no location.
    pub fn decode(&self, state: &[u8], limits: &Limits) -> Result<Vec<StateValue>, Error> {
        self.check()?;
        check_size(state.len(), limits)?;
        der_walk::check(state, limits).map_err(walk_refusal)?;
        let decoded = parse(state)?;
        let again = encode_state(
            decoded.format,
            decoded.version,
            decoded.step,
            &decoded.values,
        )?;
        if again != state {
            return Err(Error::new(ErrorKind::Malformed, NOT_CANONICAL));
        }
        let mismatch = |message| Err(Error::new(ErrorKind::StateMismatch, message));
        if decoded.format != self.format.as_bytes() {
            return mismatch(OTHER_FORMAT);
        }
        if decoded.version != u64::from(self.version) {
            return mismatch(OTHER_VERSION);
        }
        if decoded.step != self.step.number() {
            return mismatch(OTHER_STEP);
        }
        if decoded.values.len() > self.fields.len() {
            return mismatch(EXTRA_FIELDS);
        }
        if decoded.values.len() < self.fields.len() {
            return mismatch(MISSING_FIELDS);
        }
        if !fields_match(self.fields, &decoded.values) {
            return mismatch(FIELD_MISMATCH);
        }
        Ok(decoded.values)
    }

    /// Checks the format identifier and the nesting of the fields.
    fn check(&self) -> Result<(), Error> {
        if !is_format(self.format.as_bytes()) {
            return Err(Error::new(ErrorKind::InvalidInput, BAD_FORMAT));
        }
        if !nests_within(self.fields, Self::MAXIMUM_NESTING) {
            return Err(Error::new(ErrorKind::InvalidInput, TOO_NESTED));
        }
        Ok(())
    }
}

/// Whether `format` has 1 to 32 octets, each a lowercase ASCII letter, a
/// digit or a hyphen.
fn is_format(format: &[u8]) -> bool {
    (1..=StateLayout::MAXIMUM_FORMAT_LEN).contains(&format.len())
        && format
            .iter()
            .all(|&octet| octet.is_ascii_lowercase() || octet.is_ascii_digit() || octet == b'-')
}

/// Whether the fields nest sequences at most `levels` deep. The recursion
/// stops at the limit, so a layout that refers to itself is refused.
fn nests_within(fields: &[StateField], levels: u32) -> bool {
    fields.iter().all(|field| field_nests_within(field, levels))
}

fn field_nests_within(field: &StateField, levels: u32) -> bool {
    match field {
        StateField::Integer | StateField::Bytes => true,
        StateField::Sequence(fields) => levels
            .checked_sub(1)
            .is_some_and(|inner| nests_within(fields, inner)),
        StateField::SequenceOf(field) => levels
            .checked_sub(1)
            .is_some_and(|inner| field_nests_within(field, inner)),
    }
}

/// Whether the values match the fields, one for one, in kind. The
/// recursion follows the layout, whose nesting is bounded.
fn fields_match(fields: &[StateField], values: &[StateValue]) -> bool {
    fields.len() == values.len()
        && fields
            .iter()
            .zip(values)
            .all(|(field, value)| field_matches(field, value))
}

fn field_matches(field: &StateField, value: &StateValue) -> bool {
    match (field, value) {
        (StateField::Integer, StateValue::Integer(_))
        | (StateField::Bytes, StateValue::Bytes(_)) => true,
        (StateField::Sequence(fields), StateValue::Sequence(values)) => {
            fields_match(fields, values)
        }
        (StateField::SequenceOf(field), StateValue::Sequence(values)) => {
            values.iter().all(|value| field_matches(field, value))
        }
        _ => false,
    }
}

fn check_size(len: usize, limits: &Limits) -> Result<(), Error> {
    limits
        .check_input_size(InputKind::State, len)
        .map_err(|_| Error::new(ErrorKind::LimitExceeded, TOO_LARGE))
}

/// A refusal of the walk: what the walk does not support is not a state.
fn walk_refusal(error: Error) -> Error {
    if error.kind() != ErrorKind::NotSupported {
        return error;
    }
    let malformed = Error::new(ErrorKind::Malformed, error.message());
    match error.location() {
        Some(location) => malformed.at(location.clone()),
        None => malformed,
    }
}

/// A state as decoded, before it is compared with a layout.
struct Decoded<'a> {
    format: &'a [u8],
    version: u64,
    step: u64,
    values: Vec<StateValue>,
}

/// Decodes the structure of the module documentation.
fn parse(state: &[u8]) -> Result<Decoded<'_>, Error> {
    let mut outer = SliceReader::new(state).map_err(|_| malformed(NOT_DER))?;
    let (tag, contents) = read(&mut outer)?;
    outer.finish().map_err(|_| malformed(NOT_DER))?;
    if tag != Tag::Sequence {
        return Err(malformed(NOT_STATE));
    }
    let mut reader = SliceReader::new(contents).map_err(|_| malformed(NOT_DER))?;
    let format = read_identification(&mut reader, Tag::Utf8String)?;
    let version = integer(read_identification(&mut reader, Tag::Integer)?)?;
    let step = integer(read_identification(&mut reader, Tag::Integer)?)?;
    let values = parse_values(&mut reader)?;
    Ok(Decoded {
        format,
        version,
        step,
        values,
    })
}

/// Reads the format, the version or the step, which must be of `expected`.
fn read_identification<'a>(reader: &mut SliceReader<'a>, expected: Tag) -> Result<&'a [u8], Error> {
    if reader.is_finished() {
        return Err(malformed(NOT_STATE));
    }
    match read(reader)? {
        (tag, contents) if tag == expected => Ok(contents),
        _ => Err(malformed(NOT_STATE)),
    }
}

/// Decodes the values that remain in `reader`.
fn parse_values(reader: &mut SliceReader<'_>) -> Result<Vec<StateValue>, Error> {
    let mut values = Vec::new();
    while !reader.is_finished() {
        let (tag, contents) = read(reader)?;
        let value = match tag {
            Tag::Integer => StateValue::Integer(integer(contents)?),
            Tag::OctetString => StateValue::Bytes(contents.to_vec()),
            Tag::Sequence => {
                let mut inner = SliceReader::new(contents).map_err(|_| malformed(NOT_DER))?;
                StateValue::Sequence(parse_values(&mut inner)?)
            }
            _ => return Err(malformed(NOT_VALUE)),
        };
        values.push(value);
    }
    Ok(values)
}

/// Reads one value and returns its tag and contents.
fn read<'a>(reader: &mut SliceReader<'a>) -> Result<(Tag, &'a [u8]), Error> {
    let header = Header::decode(reader).map_err(|_| malformed(NOT_DER))?;
    let contents = reader
        .read_slice(header.length())
        .map_err(|_| malformed(NOT_DER))?;
    Ok((header.tag(), contents))
}

/// Reads the contents of an INTEGER as a number of 64 bits.
///
/// Leading zero octets are skipped and the sign is not read: the encoding
/// again refuses every form that is not the fewest octets of a
/// non-negative integer.
fn integer(contents: &[u8]) -> Result<u64, Error> {
    let zeros = contents.iter().take_while(|&&octet| octet == 0).count();
    let significant = contents.get(zeros..).unwrap_or_default();
    if significant.len() > 8 {
        return Err(malformed(INTEGER_TOO_LARGE));
    }
    Ok(significant
        .iter()
        .fold(0, |number, &octet| (number << 8) | u64::from(octet)))
}

/// Encodes the structure of the module documentation into one buffer.
/// The length of each SEQUENCE is computed before its contents are
/// written, so each value is written once and nothing is copied again.
fn encode_state(
    format: &[u8],
    version: u64,
    step: u64,
    values: &[StateValue],
) -> Result<Vec<u8>, Error> {
    let version = integer_contents(version);
    let step = integer_contents(step);
    let len = [
        value_len(Tag::Utf8String, format.len())?,
        value_len(Tag::Integer, version.len())?,
        value_len(Tag::Integer, step.len())?,
        values_len(values)?,
    ]
    .into_iter()
    .try_fold(0, usize::checked_add)
    .ok_or_else(too_large)?;
    let mut state = Vec::new();
    write_header(&mut state, Tag::Sequence, len)?;
    write(&mut state, Tag::Utf8String, format)?;
    write(&mut state, Tag::Integer, &version)?;
    write(&mut state, Tag::Integer, &step)?;
    encode_values(&mut state, values)?;
    Ok(state)
}

fn encode_values(out: &mut Vec<u8>, values: &[StateValue]) -> Result<(), Error> {
    for value in values {
        match value {
            StateValue::Integer(number) => write(out, Tag::Integer, &integer_contents(*number))?,
            StateValue::Bytes(bytes) => write(out, Tag::OctetString, bytes)?,
            StateValue::Sequence(values) => {
                write_header(out, Tag::Sequence, values_len(values)?)?;
                encode_values(out, values)?;
            }
        }
    }
    Ok(())
}

/// The length of the encodings of `values`, in octets.
fn values_len(values: &[StateValue]) -> Result<usize, Error> {
    values.iter().try_fold(0, |total: usize, value| {
        let len = match value {
            StateValue::Integer(number) => {
                value_len(Tag::Integer, integer_contents(*number).len())?
            }
            StateValue::Bytes(bytes) => value_len(Tag::OctetString, bytes.len())?,
            StateValue::Sequence(values) => value_len(Tag::Sequence, values_len(values)?)?,
        };
        total.checked_add(len).ok_or_else(too_large)
    })
}

/// The length of the encoding of a value of `tag` with `len` contents
/// octets, in octets.
fn value_len(tag: Tag, len: usize) -> Result<usize, Error> {
    let length = Length::try_from(len).map_err(|_| too_large())?;
    let header = Header::new(tag, length)
        .encoded_len()
        .map_err(|_| too_large())?;
    usize::try_from(header)
        .ok()
        .and_then(|header| header.checked_add(len))
        .ok_or_else(too_large)
}

/// The contents octets of a non-negative INTEGER, in the fewest octets
/// (ITU-T X.690 (02/2021), clauses 8.3.2 and 8.3.3).
fn integer_contents(number: u64) -> Vec<u8> {
    let bytes = number.to_be_bytes();
    let zeros = bytes.iter().take_while(|&&octet| octet == 0).count();
    let mut contents = Vec::new();
    match bytes.get(zeros..) {
        Some(rest @ [first, ..]) => {
            if first & 0x80 != 0 {
                contents.push(0);
            }
            contents.extend_from_slice(rest);
        }
        _ => contents.push(0),
    }
    contents
}

/// Writes one value, with its length in the fewest octets (X.690
/// (02/2021), clause 10.1).
fn write(out: &mut Vec<u8>, tag: Tag, contents: &[u8]) -> Result<(), Error> {
    write_header(out, tag, contents.len())?;
    out.extend_from_slice(contents);
    Ok(())
}

/// Writes the identifier and length octets of a value of `tag` with `len`
/// contents octets, with the length in the fewest octets.
fn write_header(out: &mut Vec<u8>, tag: Tag, len: usize) -> Result<(), Error> {
    let length = Length::try_from(len).map_err(|_| too_large())?;
    Header::new(tag, length)
        .encode_to_vec(out)
        .map_err(|_| too_large())?;
    Ok(())
}

/// A state whose length does not fit in the four length octets of DER
/// that `der` writes, 2^32 - 1, which is beyond the largest size limit of
/// a state, 1 GiB.
const fn too_large() -> Error {
    Error::new(ErrorKind::LimitExceeded, TOO_LARGE)
}

fn malformed(message: &'static str) -> Error {
    Error::new(ErrorKind::Malformed, message)
}

#[cfg(test)]
mod tests;
