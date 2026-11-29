//! The signature value returned by the key holder, in the encoding the
//! caller states (ADR-0026, decision 5; threats G2 and P3).
//!
//! The key holder returns the value, and the caller states its encoding:
//! [`Der`](SignatureEncoding::Der) or [`Raw`](SignatureEncoding::Raw) for
//! ECDSA, and the single defined form for RSA and Ed25519. sigillum never
//! infers the encoding from the bytes, because a guess is a parser
//! ambiguity (threat P3). Raw bytes stated as `Der` are malformed, and an
//! `Ecdsa-Sig-Value` stated as `Raw` is read as `r || s`, whatever its
//! bytes look like.
//!
//! # ECDSA
//!
//! An ECDSA signature is the pair of integers r and s. It has two forms:
//!
//! | Form | Encoding | Used by | Source |
//! | --- | --- | --- | --- |
//! | DER | `Ecdsa-Sig-Value ::= SEQUENCE { r INTEGER, s INTEGER }`, in DER | CMS, so CAdES and PAdES | RFC 3279, section 2.2.3; ITU-T X.690 (02/2021), clauses 8.3 and 10 |
//! | Raw | `r \|\| s`, each big-endian and as long as the curve order, with its leading zero octets | JWS, so JAdES | RFC 7518, section 3.4 |
//!
//! The length of r and of s in the raw form is 32 octets on P-256, 48 on
//! P-384 and 66 on P-521, as RFC 7518, section 3.4, gives it. Neither form
//! names the curve: it comes from the public key (RFC 3279,
//! section 2.2.3), so the conversions take it as an input.
//!
//! The conversion between the forms is exact: each raw value of the right
//! length has one DER form, and each DER value that is accepted has one
//! raw form, which converts back to the same bytes. A DER value is
//! accepted only in canonical DER: its INTEGERs non-negative and in the
//! fewest octets (X.690 (02/2021), clauses 8.3.2 and 8.3.3), its lengths
//! in the fewest octets (clause 10.1), and nothing after the SEQUENCE.
//! The decoder checks this by encoding the value again and comparing the
//! bytes. An integer whose magnitude is longer than the raw form of the
//! curve allows is malformed, as is a raw value of another length.
//!
//! The conversions check the encoding only. The range of r and s, from 1
//! to the curve order minus 1, is checked when the value is verified
//! against the data and the public key (ADR-0017, rule 1), which refuses
//! any other value.
//!
//! # Limits
//!
//! Each method that reads the bytes is an entry point for untrusted input.
//! It takes the [`Limits`] and refuses a value longer than the size limit
//! of [`InputKind::SignatureValue`] with [`ErrorKind::LimitExceeded`]
//! before it reads it (ADR-0024, rule 1). A DER value then passes the
//! length walk of [`der_walk`](crate::der_walk), at the DER depth of the
//! limits, before it is decoded (ADR-0024, rule 2).

use der::{Decode as _, Encode as _, Header, Length, Reader as _, SliceReader, Tag};

use crate::algorithm::{EllipticCurve, SignatureAlgorithm};
use crate::der_walk;
use crate::error::{Error, ErrorKind};
use crate::limits::{InputKind, Limits};

const RAW_LENGTH: &str =
    "an ECDSA value in the raw form is not twice the length of the curve order";
const NOT_SIG_VALUE: &str = "an ECDSA value in DER is not a SEQUENCE of two INTEGERs";
const INTEGER_TOO_LONG: &str = "an integer of the ECDSA value is longer than the curve order";
const NOT_CANONICAL: &str = "the ECDSA value is not in canonical DER";
const NOT_ECDSA: &str = "the signature value is not stated in an ECDSA encoding";
const ENCODING_MISMATCH: &str =
    "the encoding of the signature value does not match the signature algorithm";
const EXCLUDED_SIGNATURE: &str = "the signature algorithm is recognised and excluded";
const WALK_UNSUPPORTED: &str =
    "the ECDSA value holds a tag number or an object identifier that no Ecdsa-Sig-Value holds";
const ED25519_LENGTH: &str = "an Ed25519 signature value is not 64 octets";

/// The length of an Ed25519 signature: R and S, 32 octets each (RFC 8032,
/// section 5.1.6).
const ED25519_LEN: usize = 64;

/// Names the encoding of a [`SignatureValue`], as the caller states it
/// (ADR-0026, decision 5).
///
/// More encodings may be added before 1.0, with the algorithms that need
/// them.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SignatureEncoding {
    /// ECDSA, as the DER encoding of `Ecdsa-Sig-Value` (RFC 3279,
    /// section 2.2.3), the form that CMS carries.
    Der,
    /// ECDSA, as `r || s`, each as long as the curve order (RFC 7518,
    /// section 3.4), the form that JWS carries.
    Raw,
    /// RSASSA-PKCS1-v1_5 or RSASSA-PSS, the octet string as long as the
    /// modulus (RFC 8017, sections 8.1.1 and 8.2.1), the single form.
    Rsa,
    /// Ed25519, the 64 octets of R and S (RFC 8032, section 5.1.6), the
    /// single form.
    Ed25519,
}

/// Holds a signature value returned by the key holder, with the encoding
/// that the caller states for it (ADR-0026, decision 5).
///
/// A value is not secret. It is untrusted until it verifies over the data
/// to be signed with the key of the signing certificate (ADR-0017,
/// rule 1), which the format crates check before they use it.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SignatureValue {
    bytes: Vec<u8>,
    encoding: SignatureEncoding,
}

impl SignatureValue {
    /// Creates a signature value from its bytes and the encoding that the
    /// caller states for them. Nothing is checked until the value is used.
    #[must_use]
    pub const fn new(bytes: Vec<u8>, encoding: SignatureEncoding) -> Self {
        Self { bytes, encoding }
    }

    /// Returns the bytes, as the caller gave them.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Returns the encoding that the caller stated.
    #[must_use]
    pub const fn encoding(&self) -> SignatureEncoding {
        self.encoding
    }

    /// Returns the bytes, as the caller gave them.
    #[must_use]
    pub fn into_bytes(self) -> Vec<u8> {
        self.bytes
    }

    /// Checks that the stated encoding is one of the signature algorithm:
    /// `Der` or `Raw` for ECDSA, `Rsa` for RSASSA-PKCS1-v1_5 and
    /// RSASSA-PSS, and `Ed25519` for Ed25519.
    ///
    /// An Ed25519 value must have 64 octets (RFC 8032, section 5.1.6). The
    /// length of an RSA value depends on the key, and the encoding of an
    /// ECDSA value on the curve, so they are checked when the value is
    /// verified or converted.
    ///
    /// # Errors
    ///
    /// - [`ErrorKind::LimitExceeded`] for a value longer than the size
    ///   limit of [`InputKind::SignatureValue`], checked first.
    /// - [`ErrorKind::NotSupported`] for an algorithm that sigillum
    ///   recognises and excludes.
    /// - [`ErrorKind::InvalidInput`] for an encoding of another algorithm.
    /// - [`ErrorKind::Malformed`] for an Ed25519 value of another length.
    pub fn check_algorithm(
        &self,
        algorithm: SignatureAlgorithm,
        limits: &Limits,
    ) -> Result<(), Error> {
        limits.check_input_size(InputKind::SignatureValue, self.bytes.len())?;
        if !algorithm.is_supported() {
            return Err(Error::new(ErrorKind::NotSupported, EXCLUDED_SIGNATURE));
        }
        match (algorithm, self.encoding) {
            (SignatureAlgorithm::Ecdsa(_), SignatureEncoding::Der | SignatureEncoding::Raw)
            | (
                SignatureAlgorithm::RsaPkcs1v15(_) | SignatureAlgorithm::RsaPss(_),
                SignatureEncoding::Rsa,
            ) => Ok(()),
            (SignatureAlgorithm::Ed25519, SignatureEncoding::Ed25519) => {
                if self.bytes.len() == ED25519_LEN {
                    Ok(())
                } else {
                    Err(Error::new(ErrorKind::Malformed, ED25519_LENGTH))
                }
            }
            _ => Err(Error::new(ErrorKind::InvalidInput, ENCODING_MISMATCH)),
        }
    }

    /// Returns the ECDSA value on `curve` as the DER encoding of
    /// `Ecdsa-Sig-Value` (RFC 3279, section 2.2.3), the form of CMS.
    ///
    /// A value stated as `Der` is checked and returned unchanged. A value
    /// stated as `Raw` is converted. The module documentation gives the
    /// rules of both forms.
    ///
    /// # Errors
    ///
    /// - [`ErrorKind::LimitExceeded`] for a value longer than the size
    ///   limit of [`InputKind::SignatureValue`], checked first, or nested
    ///   deeper than the DER depth limit.
    /// - [`ErrorKind::InvalidInput`] for a value not stated as `Der` or
    ///   `Raw`.
    /// - [`ErrorKind::Malformed`] for a raw value of another length than
    ///   the curve gives, and for a DER value that the length walk refuses,
    ///   that is not an `Ecdsa-Sig-Value` in canonical DER, or whose
    ///   integers are longer than the curve order.
    ///
    /// The errors of the length walk are located by their offset in the
    /// value. The others have no location.
    pub fn to_ecdsa_der(&self, curve: EllipticCurve, limits: &Limits) -> Result<Vec<u8>, Error> {
        let (r, s) = self.ecdsa_integers(curve, limits)?;
        encode(r, s)
    }

    /// Returns the ECDSA value on `curve` as `r || s` (RFC 7518,
    /// section 3.4), the form of JWS.
    ///
    /// A value stated as `Raw` is checked and returned unchanged. A value
    /// stated as `Der` is converted. The module documentation gives the
    /// rules of both forms.
    ///
    /// # Errors
    ///
    /// As for [`to_ecdsa_der`](Self::to_ecdsa_der).
    pub fn to_ecdsa_raw(&self, curve: EllipticCurve, limits: &Limits) -> Result<Vec<u8>, Error> {
        let (r, s) = self.ecdsa_integers(curve, limits)?;
        let len = scalar_len(curve);
        let mut raw = Vec::new();
        for magnitude in [r, s] {
            raw.resize(raw.len() + len - magnitude.len(), 0);
            raw.extend_from_slice(magnitude);
        }
        Ok(raw)
    }

    /// Reads r and s from the value, in either stated form, as their
    /// magnitudes: big-endian, without leading zero octets, each at most
    /// as long as the curve order.
    fn ecdsa_integers(
        &self,
        curve: EllipticCurve,
        limits: &Limits,
    ) -> Result<(&[u8], &[u8]), Error> {
        limits.check_input_size(InputKind::SignatureValue, self.bytes.len())?;
        let len = scalar_len(curve);
        match self.encoding {
            SignatureEncoding::Raw => {
                if self.bytes.len() != 2 * len {
                    return Err(Error::new(ErrorKind::Malformed, RAW_LENGTH));
                }
                let (r, s) = self.bytes.split_at(len);
                Ok((magnitude(r), magnitude(s)))
            }
            SignatureEncoding::Der => decode(&self.bytes, len, limits),
            _ => Err(Error::new(ErrorKind::InvalidInput, NOT_ECDSA)),
        }
    }
}

/// The length of r and of s in the raw form (RFC 7518, section 3.4).
const fn scalar_len(curve: EllipticCurve) -> usize {
    match curve {
        EllipticCurve::P256 => 32,
        EllipticCurve::P384 => 48,
        EllipticCurve::P521 => 66,
    }
}

/// The bytes without their leading zero octets.
fn magnitude(bytes: &[u8]) -> &[u8] {
    let zeros = bytes.iter().take_while(|&&octet| octet == 0).count();
    bytes.get(zeros..).unwrap_or_default()
}

/// Decodes an `Ecdsa-Sig-Value` in canonical DER, with integers at most
/// `len` octets long, into the magnitudes of r and s.
fn decode<'a>(der: &'a [u8], len: usize, limits: &Limits) -> Result<(&'a [u8], &'a [u8]), Error> {
    // ADR-0026, decision 5: a value stated as Der that does not parse is
    // malformed, including what the walk does not support, which no
    // Ecdsa-Sig-Value holds.
    der_walk::check(der, limits).map_err(|error| match error.kind() {
        ErrorKind::NotSupported => {
            let malformed = Error::new(ErrorKind::Malformed, WALK_UNSUPPORTED);
            match error.location() {
                Some(location) => malformed.at(location.clone()),
                None => malformed,
            }
        }
        _ => error,
    })?;
    let (r, s) = read_integers(der).ok_or(Error::new(ErrorKind::Malformed, NOT_SIG_VALUE))?;
    let (r, s) = (magnitude(r), magnitude(s));
    if r.len() > len || s.len() > len {
        return Err(Error::new(ErrorKind::Malformed, INTEGER_TOO_LONG));
    }
    // Only canonical DER: the encoding of the integers read must give the
    // same bytes, which refuses negative integers, integers and lengths
    // that do not use the fewest octets, and empty integers.
    if encode(r, s)? != der {
        return Err(Error::new(ErrorKind::Malformed, NOT_CANONICAL));
    }
    Ok((r, s))
}

/// Reads the contents of the two INTEGERs of a SEQUENCE, with nothing
/// else in it or after it.
fn read_integers(der: &[u8]) -> Option<(&[u8], &[u8])> {
    let mut outer = SliceReader::new(der).ok()?;
    let contents = read(&mut outer, Tag::Sequence)?;
    outer.finish().ok()?;
    let mut inner = SliceReader::new(contents).ok()?;
    let r = read(&mut inner, Tag::Integer)?;
    let s = read(&mut inner, Tag::Integer)?;
    inner.finish().ok()?;
    Some((r, s))
}

/// Reads one value of `tag` and returns its contents.
fn read<'a>(reader: &mut SliceReader<'a>, tag: Tag) -> Option<&'a [u8]> {
    let header = Header::decode(reader).ok()?;
    if header.tag() != tag {
        return None;
    }
    reader.read_slice(header.length()).ok()
}

/// Encodes an `Ecdsa-Sig-Value` from the magnitudes of r and s, in DER.
fn encode(r: &[u8], s: &[u8]) -> Result<Vec<u8>, Error> {
    let mut contents = Vec::new();
    for magnitude in [r, s] {
        // ITU-T X.690 (02/2021), clause 8.3: one octet at least, and a
        // leading zero octet when bit 8 of the first is set, so that the
        // integer is not negative.
        let pad = magnitude.first().is_none_or(|&octet| octet & 0x80 != 0);
        write_header(
            &mut contents,
            Tag::Integer,
            magnitude.len() + usize::from(pad),
        )?;
        if pad {
            contents.push(0);
        }
        contents.extend_from_slice(magnitude);
    }
    let mut der = Vec::new();
    write_header(&mut der, Tag::Sequence, contents.len())?;
    der.extend(contents);
    Ok(der)
}

/// Writes the identifier and length octets of a value, with the length in
/// the fewest octets (X.690 (02/2021), clause 10.1).
fn write_header(out: &mut Vec<u8>, tag: Tag, len: usize) -> Result<(), Error> {
    // The integers of a value of the size limit fit in any length: this
    // refusal is not reached.
    let unreachable = |_| Error::new(ErrorKind::Malformed, NOT_SIG_VALUE);
    let length = Length::try_from(len).map_err(unreachable)?;
    Header::new(tag, length)
        .encode_to_vec(out)
        .map_err(unreachable)?;
    Ok(())
}

#[cfg(test)]
mod tests;
