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
//! sigillum writes the state itself, with its lengths and integers in the
//! fewest octets. The `der` crate writes only the identifier and length
//! octets. The decoder reads the state with its own reader, because it
//! checks each length octet and each identifier octet against DER and the
//! structure above.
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
//! | The layout itself, which comes from the format crate, not from the state | [`InvalidInput`](ErrorKind::InvalidInput) |
//! | The size limit of [`InputKind::State`], before any byte of the state is read | [`LimitExceeded`](ErrorKind::LimitExceeded) |
//! | The length walk of [`der_walk`](crate::der_walk), at the DER depth of the limits | [`Malformed`](ErrorKind::Malformed), or [`LimitExceeded`](ErrorKind::LimitExceeded) for the depth |
//! | A first pass over every value, at every level, without allocating: the structure above, canonical DER, a format identifier in UTF-8, and the number of fields | [`Malformed`](ErrorKind::Malformed) |
//! | The format, the version, then the step, against the layout | [`StateMismatch`](ErrorKind::StateMismatch) |
//! | The number of fields, against the layout | [`StateMismatch`](ErrorKind::StateMismatch) |
//! | A second pass that follows the layout: the kind of each value, and the length of each list against [`Limits::requests`] | [`StateMismatch`](ErrorKind::StateMismatch), or [`LimitExceeded`](ErrorKind::LimitExceeded) for a list |
//!
//! The first pass refuses whatever DER does not allow (ITU-T X.690
//! (02/2021), clauses 8.3 and 10): an identifier octet outside the
//! structure, including the constructed form of an OCTET STRING, a length
//! in more octets than needed, and an integer that is negative, without
//! contents octets or with a leading zero octet that is not needed. Each
//! state therefore has one encoding. What the walk does not support, an
//! object identifier with an arc of 2^28 or more or a tag number of more
//! than four octets, is malformed here, because a state holds neither. A
//! state that is well formed but belongs to another format, version, step
//! or layout is a state mismatch, so the line between the two kinds is the
//! vocabulary of the structure above.
//!
//! The format identifier must be valid UTF-8, and is then compared with
//! that of the layout octet by octet. A version or a step that the layout
//! cannot hold, such as a version of 2^32 or more, is another version or
//! another step.
//!
//! # Allocation
//!
//! The first pass borrows the state and allocates nothing. The second pass
//! copies only the values that match the layout, and stops at the first
//! that does not. A list of the state, a [`StateField::SequenceOf`], holds
//! at most [`Limits::requests`] elements, because every list that
//! ADR-0026, decision 6, point 4, allows holds at most one element for
//! each evidence request of the operation: the pending requests, the
//! evidence obtained and the sources that failed. A layout has at most
//! [`StateLayout::MAXIMUM_FIELDS`] fields and no list inside a list. A
//! decoded state therefore holds at most `F * (1 + R)` values, with `F`
//! the number of fields of the layout and `R` the request limit, at most
//! 1024 * 257, whatever the size of the state. Each value takes a fixed
//! size, and the byte strings copied take at most the size of the state.
//! The passes recurse once for each level of nesting, which the walk and
//! the layout bound.
//!
//! # Versions
//!
//! States are not guaranteed to be readable by a different version of
//! sigillum (ADR-0026, decision 6). A format crate that changes a layout
//! changes its version. The kinds of field are a closed list, and a state
//! is checked to be well formed before it is compared with the layout, so
//! a state written by a later version with a new kind of field is
//! malformed here, not a state mismatch. This is acceptable because a
//! state is not meant to cross versions.

use der::{Encode as _, Header, Length, Tag};

use crate::der_walk;
use crate::error::{Error, ErrorKind};
use crate::limits::{EncodingKind, InputKind, Limits};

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
const BAD_UTF8: &str = "the format identifier of the state is not valid UTF-8";
const WALK_UNSUPPORTED: &str =
    "the state holds a tag number or an object identifier that no state holds";
const LIST_TOO_LONG: &str = "a list of the state holds more elements than the request limit";
const TOO_DEEP: &str = "the state is nested deeper than the DER depth limit";
const TOO_MANY_FIELDS: &str = "a state layout has more than 1024 fields";
const LIST_IN_LIST: &str = "a state layout has a list inside a list";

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
    /// A list of fields of one kind, such as the pending requests,
    /// encoded as a SEQUENCE. Its value is a [`StateValue::Sequence`]
    /// whose values are all of that kind.
    ///
    /// A list holds at most [`Limits::requests`] elements, at encoding and
    /// at decoding, and a list may not hold another list, even inside a
    /// fixed sequence. The module documentation gives the reason. Within
    /// that bound the length of a list comes from the state, which is not
    /// trusted. The format crate checks the counts that it takes from a
    /// state, such as the round counter, the running total of requests or
    /// the number of pending requests, against its own limits, such as
    /// [`Limits::rounds`] and [`Limits::requests`], because a value taken
    /// from the state never raises a limit of the current call (ADR-0026,
    /// decision 6, point 5).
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
/// ASCII letters, digits and hyphens, whose fields nest sequences more
/// than [`MAXIMUM_NESTING`](Self::MAXIMUM_NESTING) levels deep, that has
/// more than [`MAXIMUM_FIELDS`](Self::MAXIMUM_FIELDS) fields counted at
/// every level, or that has a list inside a list, with
/// [`ErrorKind::InvalidInput`]. The check visits at most
/// `MAXIMUM_FIELDS` fields, so a layout that refers to itself, or whose
/// fields share their slices, is refused at once.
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
    /// The most fields of a layout, counted at every level: 1024.
    pub const MAXIMUM_FIELDS: u32 = 1024;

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
    /// The state is refused if it would be larger than the size limit of
    /// [`InputKind::State`], nested deeper than the DER depth limit of
    /// `limits`, or hold a list longer than [`Limits::requests`], so that a
    /// state written under the limits of one call is read under the same
    /// limits at the next call. The length of the state is computed, and
    /// checked, before any of it is written. Encoding is deterministic: the
    /// same layout and values give the same bytes.
    ///
    /// # Errors
    ///
    /// - [`ErrorKind::InvalidInput`] for a layout that is not valid, as
    ///   the type documentation states, or for values that do not match
    ///   the fields of the layout in number and kind.
    /// - [`ErrorKind::LimitExceeded`] for a list longer than the request
    ///   limit, or a state larger than the size limit or nested deeper
    ///   than the depth limit.
    ///
    /// The errors have no location.
    pub fn encode(&self, values: &[StateValue], limits: &Limits) -> Result<Vec<u8>, Error> {
        self.check()?;
        if !fields_match(self.fields, values) {
            return Err(Error::new(ErrorKind::InvalidInput, VALUES_MISMATCH));
        }
        if !lists_fit(self.fields, values, list_limit(limits)) {
            return Err(Error::new(ErrorKind::LimitExceeded, LIST_TOO_LONG));
        }
        let format = self.format.as_bytes();
        let version = integer_contents(u64::from(self.version));
        let step = integer_contents(self.step.number());
        let contents = [
            value_len(Tag::Utf8String, format.len())?,
            value_len(Tag::Integer, version.len())?,
            value_len(Tag::Integer, step.len())?,
            values_len(values)?,
        ]
        .into_iter()
        .try_fold(0, usize::checked_add)
        .ok_or_else(too_large)?;
        let total = value_len(Tag::Sequence, contents)?;
        check_size(total, limits)?;
        // The outer SEQUENCE, and one level for each nested sequence.
        if depth(values).saturating_add(1) > limits.depth(EncodingKind::Der) {
            return Err(Error::new(ErrorKind::LimitExceeded, TOO_DEEP));
        }
        let mut state = Vec::with_capacity(total);
        write_header(&mut state, Tag::Sequence, contents)?;
        write(&mut state, Tag::Utf8String, format)?;
        write(&mut state, Tag::Integer, &version)?;
        write(&mut state, Tag::Integer, &step)?;
        encode_values(&mut state, values)?;
        Ok(state)
    }

    /// Decodes a state of this layout and returns the values of its
    /// fields, one for each field of the layout, each of its kind.
    ///
    /// `state` is untrusted. The module documentation lists the checks in
    /// their order, and the bound on what decoding allocates.
    ///
    /// # Errors
    ///
    /// - [`ErrorKind::InvalidInput`] for a layout that is not valid, as
    ///   the type documentation states, checked first.
    /// - [`ErrorKind::LimitExceeded`] for a state larger than the size
    ///   limit of [`InputKind::State`], nested deeper than the DER depth
    ///   limit, or with a list longer than [`Limits::requests`].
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
        // The first pass checks every value, without allocating.
        let identification = identify(state)?;
        let mismatch = |message| Err(Error::new(ErrorKind::StateMismatch, message));
        if identification.format != self.format.as_bytes() {
            return mismatch(OTHER_FORMAT);
        }
        if identification.version != u64::from(self.version) {
            return mismatch(OTHER_VERSION);
        }
        if identification.step != self.step.number() {
            return mismatch(OTHER_STEP);
        }
        if identification.count > self.fields.len() {
            return mismatch(EXTRA_FIELDS);
        }
        if identification.count < self.fields.len() {
            return mismatch(MISSING_FIELDS);
        }
        // The second pass follows the layout and copies only what matches.
        let max = list_limit(limits);
        let mut reader = Reader::new(identification.fields);
        self.fields
            .iter()
            .map(|field| take(&mut reader, field, max))
            .collect()
    }

    /// Checks the format identifier and the fields: at most
    /// [`MAXIMUM_FIELDS`](Self::MAXIMUM_FIELDS) of them, nested at most
    /// [`MAXIMUM_NESTING`](Self::MAXIMUM_NESTING) levels deep, with no
    /// list inside a list.
    fn check(&self) -> Result<(), Error> {
        if !is_format(self.format.as_bytes()) {
            return Err(invalid(BAD_FORMAT));
        }
        let mut budget = Self::MAXIMUM_FIELDS;
        check_fields(self.fields, Self::MAXIMUM_NESTING, false, &mut budget)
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

/// Checks fields that may nest `levels` more levels, inside a list or
/// not. Each field visited takes one from `budget`, so the check visits at
/// most [`StateLayout::MAXIMUM_FIELDS`] fields, even for a layout whose
/// fields share their slices or refer to themselves.
fn check_fields(
    fields: &[StateField],
    levels: u32,
    in_list: bool,
    budget: &mut u32,
) -> Result<(), Error> {
    fields
        .iter()
        .try_for_each(|field| check_field(field, levels, in_list, budget))
}

fn check_field(
    field: &StateField,
    levels: u32,
    in_list: bool,
    budget: &mut u32,
) -> Result<(), Error> {
    *budget = budget
        .checked_sub(1)
        .ok_or_else(|| invalid(TOO_MANY_FIELDS))?;
    let inner = || levels.checked_sub(1).ok_or_else(|| invalid(TOO_NESTED));
    match field {
        StateField::Integer | StateField::Bytes => Ok(()),
        StateField::Sequence(fields) => check_fields(fields, inner()?, in_list, budget),
        StateField::SequenceOf(field) => {
            if in_list {
                return Err(invalid(LIST_IN_LIST));
            }
            check_field(field, inner()?, true, budget)
        }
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

/// Whether every list of values that match the fields holds at most `max`
/// elements.
fn lists_fit(fields: &[StateField], values: &[StateValue], max: usize) -> bool {
    fields
        .iter()
        .zip(values)
        .all(|(field, value)| list_fits(field, value, max))
}

fn list_fits(field: &StateField, value: &StateValue, max: usize) -> bool {
    match (field, value) {
        (StateField::Sequence(fields), StateValue::Sequence(values)) => {
            lists_fit(fields, values, max)
        }
        (StateField::SequenceOf(field), StateValue::Sequence(values)) => {
            values.len() <= max && values.iter().all(|value| list_fits(field, value, max))
        }
        _ => true,
    }
}

/// The most elements of one list of a state: the request limit of the
/// operation. Every list that ADR-0026, decision 6, point 4, allows holds
/// at most one element for each evidence request: the pending requests,
/// the evidence obtained and the sources that failed.
fn list_limit(limits: &Limits) -> usize {
    usize::try_from(limits.requests()).unwrap_or(usize::MAX)
}

/// The levels of sequences nested in `values`.
fn depth(values: &[StateValue]) -> u32 {
    values
        .iter()
        .map(|value| match value {
            StateValue::Sequence(values) => depth(values).saturating_add(1),
            StateValue::Integer(_) | StateValue::Bytes(_) => 0,
        })
        .max()
        .unwrap_or(0)
}

fn check_size(len: usize, limits: &Limits) -> Result<(), Error> {
    limits
        .check_input_size(InputKind::State, len)
        .map_err(|_| too_large())
}

/// A refusal of the walk: what the walk does not support is not a state.
fn walk_refusal(error: Error) -> Error {
    if error.kind() != ErrorKind::NotSupported {
        return error;
    }
    let malformed = malformed(WALK_UNSUPPORTED);
    match error.location() {
        Some(location) => malformed.at(location.clone()),
        None => malformed,
    }
}

/// The identifier octets of the vocabulary of a state, each in one octet
/// (ITU-T X.690 (02/2021), clause 8.1.2): the universal tags 2, 4 and 12
/// in the primitive form, and 16 in the constructed form.
const INTEGER: u8 = 0x02;
const OCTET_STRING: u8 = 0x04;
const UTF8_STRING: u8 = 0x0c;
const SEQUENCE: u8 = 0x30;

/// Reads the values of a state, borrowing their bytes.
///
/// It reads only the identifier octets of the vocabulary, and lengths in
/// the fewest octets (X.690 (02/2021), clause 10.1). The walk has already
/// checked that every length is definite, has at most four subsequent
/// octets, and fits in its parent.
struct Reader<'a> {
    rest: &'a [u8],
}

impl<'a> Reader<'a> {
    const fn new(bytes: &'a [u8]) -> Self {
        Self { rest: bytes }
    }

    const fn is_finished(&self) -> bool {
        self.rest.is_empty()
    }

    /// Reads one value and returns its identifier octet and its contents.
    /// An identifier octet outside the vocabulary is refused with
    /// `unknown`.
    fn next(&mut self, unknown: &'static str) -> Result<(u8, &'a [u8]), Error> {
        let (&tag, rest) = self.rest.split_first().ok_or_else(not_der)?;
        if !matches!(tag, INTEGER | OCTET_STRING | UTF8_STRING | SEQUENCE) {
            return Err(malformed(unknown));
        }
        let (&initial, rest) = rest.split_first().ok_or_else(not_der)?;
        let (len, rest) = match initial {
            0x00..=0x7f => (usize::from(initial), rest),
            0x81..=0x84 => {
                let (octets, rest) = rest
                    .split_at_checked(usize::from(initial & 0x7f))
                    .ok_or_else(not_der)?;
                // The fewest octets: no leading zero octet, and the long
                // form only for a length of 128 or more.
                if matches!(octets, [0, ..] | [0x00..=0x7f]) {
                    return Err(malformed(NOT_CANONICAL));
                }
                // At most four octets, so below 2^32, which a 32-bit target
                // holds; the low octet of the shifted length is zero.
                let len = octets
                    .iter()
                    .fold(0, |len: usize, &octet| (len << 8) + usize::from(octet));
                (len, rest)
            }
            _ => return Err(not_der()),
        };
        let (contents, rest) = rest.split_at_checked(len).ok_or_else(not_der)?;
        self.rest = rest;
        Ok((tag, contents))
    }
}

/// The identification of a state, and its fields, after the first pass.
struct Identification<'a> {
    format: &'a [u8],
    version: u64,
    step: u64,
    /// The encodings of the fields, which the first pass checked.
    fields: &'a [u8],
    /// The number of fields.
    count: usize,
}

/// The first pass: checks that the state is the structure of the module
/// documentation in canonical DER, value by value and without allocating,
/// and counts its fields.
fn identify(state: &[u8]) -> Result<Identification<'_>, Error> {
    // The walk refused any bytes after the outer value.
    let (tag, contents) = Reader::new(state).next(NOT_STATE)?;
    if tag != SEQUENCE {
        return Err(malformed(NOT_STATE));
    }
    let mut reader = Reader::new(contents);
    let format = expect(&mut reader, UTF8_STRING)?;
    if std::str::from_utf8(format).is_err() {
        return Err(malformed(BAD_UTF8));
    }
    let version = integer(expect(&mut reader, INTEGER)?)?;
    let step = integer(expect(&mut reader, INTEGER)?)?;
    let fields = reader.rest;
    let count = check_values(fields)?;
    Ok(Identification {
        format,
        version,
        step,
        fields,
        count,
    })
}

/// Reads the format, the version or the step, which must be of `tag`.
fn expect<'a>(reader: &mut Reader<'a>, tag: u8) -> Result<&'a [u8], Error> {
    if reader.is_finished() {
        return Err(malformed(NOT_STATE));
    }
    match reader.next(NOT_STATE)? {
        (found, contents) if found == tag => Ok(contents),
        _ => Err(malformed(NOT_STATE)),
    }
}

/// Checks every value of `bytes`, at every level, and returns the number
/// of values at the first level. It recurses once for each level of
/// nesting, which the walk has bounded by the depth limit.
fn check_values(bytes: &[u8]) -> Result<usize, Error> {
    let mut reader = Reader::new(bytes);
    let mut count: usize = 0;
    while !reader.is_finished() {
        match reader.next(NOT_VALUE)? {
            (INTEGER, contents) => {
                integer(contents)?;
            }
            (OCTET_STRING, _) => {}
            (SEQUENCE, contents) => {
                check_values(contents)?;
            }
            _ => return Err(malformed(NOT_VALUE)),
        }
        count += 1;
    }
    Ok(count)
}

/// The second pass: reads the value of one field, which must be of its
/// kind, and copies it. A list longer than `max` is refused at its first
/// element beyond `max`, and a sequence with more values than its fields at
/// its first extra value.
fn take(reader: &mut Reader<'_>, field: &StateField, max: usize) -> Result<StateValue, Error> {
    let mismatch = || Error::new(ErrorKind::StateMismatch, FIELD_MISMATCH);
    if reader.is_finished() {
        return Err(mismatch());
    }
    match (field, reader.next(NOT_VALUE)?) {
        (StateField::Integer, (INTEGER, contents)) => Ok(StateValue::Integer(integer(contents)?)),
        (StateField::Bytes, (OCTET_STRING, contents)) => Ok(StateValue::Bytes(contents.to_vec())),
        (StateField::Sequence(fields), (SEQUENCE, contents)) => {
            let mut inner = Reader::new(contents);
            let values = fields
                .iter()
                .map(|field| take(&mut inner, field, max))
                .collect::<Result<Vec<_>, _>>()?;
            if inner.is_finished() {
                Ok(StateValue::Sequence(values))
            } else {
                Err(mismatch())
            }
        }
        (StateField::SequenceOf(field), (SEQUENCE, contents)) => {
            let mut inner = Reader::new(contents);
            let mut values = Vec::new();
            while !inner.is_finished() {
                if values.len() >= max {
                    return Err(Error::new(ErrorKind::LimitExceeded, LIST_TOO_LONG));
                }
                values.push(take(&mut inner, field, max)?);
            }
            Ok(StateValue::Sequence(values))
        }
        _ => Err(mismatch()),
    }
}

/// Reads the contents of an INTEGER as a non-negative number of 64 bits,
/// in the fewest octets (ITU-T X.690 (02/2021), clauses 8.3.1 to 8.3.3).
fn integer(contents: &[u8]) -> Result<u64, Error> {
    match contents {
        // No contents octets (clause 8.3.1), a leading zero octet that is
        // not needed (clause 8.3.2), or a negative number.
        [] | [0, 0x00..=0x7f, ..] | [0x80..=0xff, ..] => return Err(malformed(NOT_CANONICAL)),
        _ => {}
    }
    let significant = contents.strip_prefix(&[0]).unwrap_or(contents);
    if significant.len() > 8 {
        return Err(malformed(INTEGER_TOO_LARGE));
    }
    // At most eight octets; the low octet of the shifted number is zero.
    Ok(significant
        .iter()
        .fold(0, |number, &octet| (number << 8) + u64::from(octet)))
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
/// a state, 1 GiB, or that is larger than the size limit.
const fn too_large() -> Error {
    Error::new(ErrorKind::LimitExceeded, TOO_LARGE)
}

const fn not_der() -> Error {
    malformed(NOT_DER)
}

const fn malformed(message: &'static str) -> Error {
    Error::new(ErrorKind::Malformed, message)
}

const fn invalid(message: &'static str) -> Error {
    Error::new(ErrorKind::InvalidInput, message)
}

#[cfg(test)]
mod tests;
