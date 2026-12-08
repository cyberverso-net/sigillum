"""Tests certificates-in-use-names.py offline, on names and certificates
built here: the classification of each pair, the comparison of
ADR-0032, the counts and the section of the report, and random
mutations of certificates, each of which is read or refused as not
read.

Usage: test-certificates-in-use-names.py <counter>

The mutations are drawn from a fixed seed, so a failure is reproduced by
running the test again; CERTIFICATES_IN_USE_MUTATIONS sets their number,
30000 by default. Prints every check that fails, and exits with 1.
"""

import contextlib
import hashlib
import importlib.util
import io
import os
import random
import subprocess
import sys
import tempfile
import tracemalloc

UTF8 = 0x0C
PRINTABLE = 0x13
TELETEX = 0x14
IA5 = 0x16
BMP = 0x1E
UNIVERSAL = 0x1C
CN = "2.5.4.3"
O = "2.5.4.10"
OU = "2.5.4.11"
C = "2.5.4.6"
SKI = "2.5.29.14"
AKI = "2.5.29.35"

failures = []


def expect(description, expected, actual):
    if expected != actual:
        failures.append(f"{description}: expected {expected!r}, got {actual!r}")


def tlv(tag, content):
    length = len(content)
    if length < 0x80:
        header = bytes([length])
    else:
        octets = length.to_bytes((length.bit_length() + 7) // 8, "big")
        header = bytes([0x80 | len(octets)]) + octets
    return bytes([tag]) + header + content


def seq(*parts):
    return tlv(0x30, b"".join(parts))


def oid(dotted):
    arcs = [int(arc) for arc in dotted.split(".")]
    out = bytearray([40 * arcs[0] + arcs[1]])
    for arc in arcs[2:]:
        chunk = [arc & 0x7F]
        arc >>= 7
        while arc:
            chunk.append(0x80 | (arc & 0x7F))
            arc >>= 7
        out.extend(reversed(chunk))
    return tlv(0x06, bytes(out))


def atv(kind, tag, text):
    value = text if isinstance(text, bytes) else text.encode("utf-8")
    return seq(oid(kind), tlv(tag, value))


def rdn(*attributes):
    # DER sorts the elements of a SET OF by their encodings.
    return tlv(0x31, b"".join(sorted(attributes)))


def name(*rdns):
    return seq(*rdns)


def simple(*pairs):
    """A name of one attribute per relative distinguished name."""
    return name(*(rdn(atv(kind, tag, text)) for kind, tag, text in pairs))


def extension(kind, value):
    return seq(oid(kind), tlv(0x04, value))


def certificate(issuer, subject, ski=None, aki=None, extensions=None, before=(), after=(), wrapped=None,
                version=3):
    """A certificate: <before> goes between the public key and the
    extensions, <after> after the extensions, and <wrapped>, when given,
    is the whole contents of the element [3]. A certificate of version 1
    has no element [0], as DER leaves out the default value."""
    extensions = list(extensions or [])
    if ski is not None:
        extensions.append(extension(SKI, tlv(0x04, ski)))
    if aki is not None:
        extensions.append(extension(AKI, seq(tlv(0x80, aki))))
    algorithm = seq(oid("1.2.840.10045.4.3.2"))
    tbs = seq(
        *([tlv(0xA0, tlv(0x02, bytes([version - 1])))] if version != 1 else []),
        tlv(0x02, b"\x01"),
        algorithm,
        issuer,
        seq(tlv(0x17, b"260101000000Z"), tlv(0x17, b"270101000000Z")),
        subject,
        seq(seq(oid("1.2.840.10045.2.1")), tlv(0x03, b"\x00\x04")),
        *before,
        *([tlv(0xA3, seq(*extensions))] if extensions else []),
        *([tlv(0xA3, wrapped)] if wrapped is not None else []),
        *after,
    )
    return seq(tbs, algorithm, tlv(0x03, b"\x00\x30"))


ROOT = simple((C, PRINTABLE, "EX"), (O, PRINTABLE, "Example"), (CN, PRINTABLE, "Example Root CA"))


def test_difference_and_comparison(m):
    cases = [
        # description, issuer, subject, difference, result
        ("identical", ROOT, ROOT, "equal", "equal"),
        ("empty names", name(), name(), "equal", "equal"),
        ("string type only",
         simple((C, PRINTABLE, "EX"), (O, PRINTABLE, "Example"), (CN, PRINTABLE, "Example Root CA")),
         simple((C, PRINTABLE, "EX"), (O, PRINTABLE, "Example"), (CN, UTF8, "Example Root CA")),
         "string type", "equal"),
        ("letter case only",
         ROOT, simple((C, PRINTABLE, "EX"), (O, PRINTABLE, "example"), (CN, PRINTABLE, "Example ROOT CA")),
         "case or white space", "equal"),
        ("white space only",
         ROOT, simple((C, PRINTABLE, "EX"), (O, PRINTABLE, " Example"), (CN, PRINTABLE, "Example  Root CA ")),
         "case or white space", "equal"),
        ("space removed",
         ROOT, simple((C, PRINTABLE, "EX"), (O, PRINTABLE, "Example"), (CN, PRINTABLE, "ExampleRoot CA")),
         "other", "different"),
        ("string type and letter case",
         ROOT, simple((C, PRINTABLE, "EX"), (O, PRINTABLE, "Example"), (CN, UTF8, "example root ca")),
         "other", "equal"),
        ("another value",
         ROOT, simple((C, PRINTABLE, "EX"), (O, PRINTABLE, "Example"), (CN, PRINTABLE, "Example Issuing CA")),
         "other", "different"),
        ("another number of relative distinguished names",
         ROOT, simple((C, PRINTABLE, "EX"), (CN, PRINTABLE, "Example Root CA")), "other", "different"),
        ("another attribute type",
         ROOT, simple((C, PRINTABLE, "EX"), (OU, PRINTABLE, "Example"), (CN, PRINTABLE, "Example Root CA")),
         "other", "different"),
        ("relative distinguished names in another order",
         ROOT, simple((C, PRINTABLE, "EX"), (CN, PRINTABLE, "Example Root CA"), (O, PRINTABLE, "Example")),
         "other", "different"),
        # Decision 4: a value outside U+0020 to U+007E is equal only when
        # its encoding is identical.
        ("letter case outside ASCII",
         simple((O, UTF8, "Café"), (CN, PRINTABLE, "CA")), simple((O, UTF8, "CAFÉ"), (CN, PRINTABLE, "CA")),
         "case or white space", "undetermined"),
        ("identical outside ASCII", simple((O, UTF8, "Café")), simple((O, UTF8, "Café")), "equal", "equal"),
        ("BMPString against UTF8String",
         simple((CN, BMP, "Example CA".encode("utf-16-be"))), simple((CN, UTF8, "Example CA")),
         "string type", "undetermined"),
        ("IA5String against PrintableString",
         simple((CN, IA5, "Example CA")), simple((CN, PRINTABLE, "Example CA")), "string type", "undetermined"),
        ("TeletexString identical, PrintableString in another case",
         simple((O, TELETEX, b"Caf\xe9"), (CN, PRINTABLE, "Example CA")),
         simple((O, TELETEX, b"Caf\xe9"), (CN, PRINTABLE, "EXAMPLE CA")), "case or white space", "equal"),
        ("tab in a value",
         simple((CN, PRINTABLE, "Example\tCA")), simple((CN, PRINTABLE, "Example CA")),
         "case or white space", "undetermined"),
        ("a different value outweighs an undetermined one",
         simple((O, UTF8, "Café"), (CN, PRINTABLE, "One")), simple((O, UTF8, "CAFÉ"), (CN, PRINTABLE, "Two")),
         "other", "different"),
        # RFC 4518, section 2.6.1: a value with no non-space character
        # is prepared as exactly two spaces, the empty value included.
        ("empty value against spaces", simple((CN, PRINTABLE, "")), simple((CN, PRINTABLE, "   ")),
         "case or white space", "equal"),
        # Decision 2: attributes within a relative distinguished name are
        # compared as a set, by type.
        ("multi-valued relative distinguished name, letter case",
         name(rdn(atv(O, PRINTABLE, "Example"), atv(CN, PRINTABLE, "CA"))),
         name(rdn(atv(O, PRINTABLE, "EXAMPLE"), atv(CN, PRINTABLE, "CA"))), "case or white space", "equal"),
        ("multi-valued relative distinguished name, another number of attributes",
         name(rdn(atv(O, PRINTABLE, "Example"), atv(CN, PRINTABLE, "CA"))),
         name(rdn(atv(O, PRINTABLE, "Example"))), "other", "different"),
        ("two attributes of one type, identical",
         name(rdn(atv(OU, PRINTABLE, "A"), atv(OU, PRINTABLE, "B")), rdn(atv(CN, PRINTABLE, "CA"))),
         name(rdn(atv(OU, PRINTABLE, "A"), atv(OU, PRINTABLE, "B")), rdn(atv(CN, PRINTABLE, "ca"))),
         "case or white space", "equal"),
        ("two attributes of one type, in another case",
         name(rdn(atv(OU, PRINTABLE, "A"), atv(OU, PRINTABLE, "B"))),
         name(rdn(atv(OU, PRINTABLE, "a"), atv(OU, PRINTABLE, "B"))), "case or white space", "undetermined"),
        ("two attributes of one type against two types",
         name(rdn(atv(OU, PRINTABLE, "A"), atv(OU, PRINTABLE, "B"))),
         name(rdn(atv(OU, PRINTABLE, "A"), atv(O, PRINTABLE, "B"))), "other", "different"),
        ("value that is not a string",
         name(rdn(seq(oid(CN), seq(tlv(0x02, b"\x01"))))), name(rdn(seq(oid(CN), seq(tlv(0x02, b"\x02"))))),
         "other", "undetermined"),
        # Decisions 2 and 4: identical encodings are equal, unless a
        # UTF8String, BMPString or UniversalString value holds a code point
        # that RFC 4518, section 2.4, prohibits.
        ("identical, accented letters", simple((O, UTF8, "Société Générale")), simple((O, UTF8, "Société Générale")),
         "equal", "equal"),
        ("identical, U+FFFD", simple((O, UTF8, "Caf\ufffd")), simple((O, UTF8, "Caf\ufffd")),
         "equal", "undetermined"),
        ("identical, private use U+E000", simple((O, UTF8, "A\ue000")), simple((O, UTF8, "A\ue000")),
         "equal", "undetermined"),
        ("identical, private use of plane 16", simple((O, UTF8, "A\U00100000")), simple((O, UTF8, "A\U00100000")),
         "equal", "undetermined"),
        ("identical, unassigned in Unicode 3.2, U+0221", simple((O, UTF8, "A\u0221")),
         simple((O, UTF8, "A\u0221")), "equal", "undetermined"),
        ("identical, non-character U+FDD0", simple((O, UTF8, "A\ufdd0")), simple((O, UTF8, "A\ufdd0")),
         "equal", "undetermined"),
        # Table C.8 is not checked: the Map step and normalisation form KC
        # remove its code points before the Prohibit step.
        ("identical, left-to-right mark U+200E", simple((O, UTF8, "A\u200eB")), simple((O, UTF8, "A\u200eB")),
         "equal", "equal"),
        ("identical, combining grave tone mark U+0340", simple((O, UTF8, "A\u0340")),
         simple((O, UTF8, "A\u0340")), "equal", "equal"),
        ("identical BMPString, U+E000", simple((O, BMP, "A\ue000".encode("utf-16-be"))),
         simple((O, BMP, "A\ue000".encode("utf-16-be"))), "equal", "undetermined"),
        # A BMPString is read in code units of two octets: half of a
        # surrogate pair is a code point of table C.5.
        ("identical BMPString, surrogate pair", simple((O, BMP, "A\U00010400".encode("utf-16-be"))),
         simple((O, BMP, "A\U00010400".encode("utf-16-be"))), "equal", "undetermined"),
        ("identical BMPString, accented letters", simple((O, BMP, "Café".encode("utf-16-be"))),
         simple((O, BMP, "Café".encode("utf-16-be"))), "equal", "equal"),
        ("identical UniversalString, U+200F", simple((O, UNIVERSAL, "A\u200f".encode("utf-32-be"))),
         simple((O, UNIVERSAL, "A\u200f".encode("utf-32-be"))), "equal", "equal"),
        ("identical UniversalString, U+FFFD", simple((O, UNIVERSAL, "A\ufffd".encode("utf-32-be"))),
         simple((O, UNIVERSAL, "A\ufffd".encode("utf-32-be"))), "equal", "undetermined"),
        ("identical UniversalString, accented letters", simple((O, UNIVERSAL, "Café".encode("utf-32-be"))),
         simple((O, UNIVERSAL, "Café".encode("utf-32-be"))), "equal", "equal"),
        # A value that is not read in its string type is not prepared.
        ("identical UTF8String, not UTF-8", simple((O, UTF8, b"Caf\xe9")), simple((O, UTF8, b"Caf\xe9")),
         "equal", "undetermined"),
        # TeletexString is not transcoded, and PrintableString and
        # IA5String have no prohibited code point.
        ("identical TeletexString, octet 0xFD", simple((O, TELETEX, b"A\xfd")), simple((O, TELETEX, b"A\xfd")),
         "equal", "equal"),
        ("identical IA5String, control character", simple((O, IA5, "A\x01")), simple((O, IA5, "A\x01")),
         "equal", "equal"),
        # A prohibited code point in another relative distinguished name
        # of a name that differs: the value is undetermined, and a
        # different value still outweighs it.
        ("prohibited code point and another case",
         simple((O, UTF8, "A\ue000"), (CN, PRINTABLE, "CA")), simple((O, UTF8, "A\ue000"), (CN, PRINTABLE, "ca")),
         "case or white space", "undetermined"),
        ("prohibited code point and another value",
         simple((O, UTF8, "A\ue000"), (CN, PRINTABLE, "One")), simple((O, UTF8, "A\ue000"), (CN, PRINTABLE, "Two")),
         "other", "different"),
        # Two attributes of one type: the identical relative distinguished
        # name is equal only without a prohibited code point.
        ("two attributes of one type, identical, U+200E",
         name(rdn(atv(OU, UTF8, "A\u200e"), atv(OU, UTF8, "B")), rdn(atv(CN, PRINTABLE, "CA"))),
         name(rdn(atv(OU, UTF8, "A\u200e"), atv(OU, UTF8, "B")), rdn(atv(CN, PRINTABLE, "ca"))),
         "case or white space", "equal"),
        ("two attributes of one type, identical, U+E000",
         name(rdn(atv(OU, UTF8, "A\ue000"), atv(OU, UTF8, "B")), rdn(atv(CN, PRINTABLE, "CA"))),
         name(rdn(atv(OU, UTF8, "A\ue000"), atv(OU, UTF8, "B")), rdn(atv(CN, PRINTABLE, "ca"))),
         "case or white space", "undetermined"),
        # Decision 3 and RFC 4518, section 2.6.1: spaces at both ends and an
        # inner run of spaces.
        ("spaces at both ends and an inner run", simple((CN, PRINTABLE, "  A   B  ")), simple((CN, UTF8, "a b")),
         "other", "equal"),
        ("spaces at both ends and an inner run, one string type", simple((CN, PRINTABLE, "  A   B  ")),
         simple((CN, PRINTABLE, "a b")), "case or white space", "equal"),
        # Two attributes of one type, one read as UTF-8 and one not: the
        # attributes are compared as a multiset, whatever their keys.
        ("two attributes of one type, one not UTF-8",
         name(rdn(atv(OU, UTF8, "A"), atv(OU, UTF8, b"\xff"))), name(rdn(atv(OU, UTF8, "a"), atv(OU, UTF8, b"\xff"))),
         "case or white space", "undetermined"),
        ("two attributes of one type, one not UTF-8, another type",
         name(rdn(atv(OU, UTF8, "A"), atv(OU, UTF8, b"\xff"))), name(rdn(atv(OU, PRINTABLE, "A"), atv(OU, UTF8, b"\xff"))),
         "string type", "undetermined"),
        # One value within U+0020 to U+007E and the other outside it, with
        # different encodings: decision 4.
        # The same text with a length in long form: not equal octet for
        # octet, and outside ASCII, so undetermined.
        ("length in long form", name(rdn(seq(oid(O), b"\x0c\x81\x05" + "Café".encode("utf-8"))))
         , simple((O, UTF8, "Café")), "other", "undetermined"),
        # Values that are not read in their string type: preparation fails.
        ("identical UniversalString above U+10FFFF", simple((O, UNIVERSAL, b"\x00\x11\x00\x00")),
         simple((O, UNIVERSAL, b"\x00\x11\x00\x00")), "equal", "undetermined"),
        ("identical BMPString of an odd length", simple((O, BMP, b"\x00A\x00")), simple((O, BMP, b"\x00A\x00")),
         "equal", "undetermined"),
        ("identical UTF8String holding an encoded surrogate", simple((O, UTF8, b"A\xed\xa0\x80")),
         simple((O, UTF8, b"A\xed\xa0\x80")), "equal", "undetermined"),
        ("one value outside ASCII", simple((CN, PRINTABLE, "Cafe")), simple((CN, UTF8, "Café")),
         "other", "undetermined"),
    ]
    for description, issuer, subject, difference, result in cases:
        expect(f"difference, {description}", difference, m.difference(issuer, subject))
        expect(f"difference, {description}, reversed", difference, m.difference(subject, issuer))
        expect(f"comparison, {description}", result, m.compare(issuer, subject))
        expect(f"comparison, {description}, reversed", result, m.compare(subject, issuer))


def test_tables(m):
    # The prohibition tables of RFC 3454 that RFC 4518, section 2.4,
    # names, with the number of entries of each in the published text.
    expect("tables", ["A.1", "C.3", "C.4", "C.5"], sorted(m.TABLES))
    entries = {"A.1": 396, "C.3": 3, "C.4": 18, "C.5": 1}
    # The SHA-256 of the entries of each table in the published text of
    # RFC 3454, in its notation and order, joined by line feeds.
    digests = {
        "A.1": "6c7efc66a7c337652bcb4e251ad267aae68ab31937146b778319feddcf743810",
        "C.3": "0796e10ec4f15c0d3cc9342656e57a321ed408c6fc2d2cc5a52def96b1a339c6",
        "C.4": "5466f5f18b0c8cc01722756ec72568520b9b4d9283c451d9d65d48c2f8252323",
        "C.5": "6f17b66f89d1205b170ad235e526f40a617fd8de1cce20795d25e266b7ae0436",
    }
    for table, digest in digests.items():
        text = "\n".join(
            f"{low:04X}" if low == high else f"{low:04X}-{high:04X}" for low, high in m.TABLES.get(table, [])
        )
        expect(f"content of table {table}", digest, hashlib.sha256(text.encode("ascii")).hexdigest())
    for table, number in entries.items():
        expect(f"entries of table {table}", number, len(m.TABLES[table]))
        ranges = m.TABLES[table]
        expect(f"table {table} in order", sorted(ranges), ranges)
        expect(f"table {table} ranges", True, all(low <= high for low, high in ranges))
    known = {
        "A.1": [(0x0221, 0x0221), (0x0234, 0x024F), (0x03F7, 0x03FF), (0xE0080, 0xEFFFD)],
        "C.3": [(0xE000, 0xF8FF), (0xF0000, 0xFFFFD), (0x100000, 0x10FFFD)],
        "C.4": [(0xFDD0, 0xFDEF), (0xFFFE, 0xFFFF), (0x10FFFE, 0x10FFFF)],
        "C.5": [(0xD800, 0xDFFF)],
    }
    for table, ranges in known.items():
        for entry in ranges:
            expect(f"entry {entry[0]:04X}-{entry[1]:04X} of table {table}", True, entry in m.TABLES[table])
    for code, prohibited in [(0x0221, True), (0x0220, False), (0x0041, False), (0x00E9, False), (0xFFFD, True),
                             (0xE000, True), (0xF8FF, True), (0xF900, False), (0xDC00, True), (0x200F, False), (0x0340, False),
                             (0x2010, False), (0x10FFFF, True), (0x1D400, False)]:
        expect(f"prohibited U+{code:04X}", prohibited, m.prohibited(code))
    # The lookup agrees with the tables at both ends of every range.
    for table in m.TABLES.values():
        for low, high in table:
            for code in (low - 1, low, high, high + 1):
                inside = code == 0xFFFD or any(a <= code <= b for t in m.TABLES.values() for a, b in t)
                expect(f"prohibited U+{code:04X} at a boundary", inside, m.prohibited(code))


def test_ascii_range(m):
    # Decision 3 folds only A to Z, over the whole range U+0020 to U+007E.
    for code in range(0x20, 0x7F):
        a = simple((CN, PRINTABLE, "x" + chr(code) + "y"))
        b = simple((CN, UTF8, "x" + chr(code).lower() + "y"))
        expected = "equal"
        expect(f"comparison of U+{code:04X} with its lower case", expected, m.compare(a, b))
        if chr(code).isalpha():
            continue
        other = simple((CN, PRINTABLE, "x" + chr(code + 1 if code < 0x7E else 0x21) + "y"))
        expect(f"comparison of U+{code:04X} with another character", "different", m.compare(a, other))


def test_read(m):
    der = certificate(ROOT, simple((CN, PRINTABLE, "Leaf")), ski=b"\x01" * 20, aki=b"\x02" * 20)
    read = m.read_certificate(der)
    expect("read issuer", ROOT, read.issuer)
    expect("read subject", simple((CN, PRINTABLE, "Leaf")), read.subject)
    expect("read subject key identifier", b"\x01" * 20, read.ski)
    expect("read authority key identifier", b"\x02" * 20, read.aki)
    read = m.read_certificate(certificate(ROOT, ROOT))
    expect("read without extensions", (None, None), (read.ski, read.aki))
    # An authority key identifier with the issuer and serial number only,
    # and an extension marked critical.
    read = m.read_certificate(certificate(ROOT, ROOT, extensions=[
        extension(AKI, seq(tlv(0xA1, b""), tlv(0x82, b"\x01"))),
        seq(oid("2.5.29.19"), tlv(0x01, b"\xff"), tlv(0x04, seq())),
    ]))
    expect("read without key identifier", None, read.aki)
    # The value of an extension other than the key identifiers is not
    # read: one that is not DER does not stop the certificate.
    read = m.read_certificate(certificate(ROOT, ROOT, aki=b"\x03", extensions=[
        extension("1.3.6.1.4.1.99999.1", b"\x16\x1aA truncated"),
    ]))
    expect("read with an extension that is not DER", b"\x03", read.aki)
    # [1] and [2] before [3]; 200 extensions; key identifiers of 1,024
    # octets. A certificate in use has a subject key identifier of 294
    # octets, the whole of its public key.
    read = m.read_certificate(certificate(ROOT, ROOT, ski=b"\x05", before=[tlv(0x81, b"\x00"), tlv(0x82, b"\x00")]))
    expect("read with unique identifiers", b"\x05", read.ski)
    # A certificate of version 1: no [0] and no extensions.
    read = m.read_certificate(certificate(ROOT, simple((CN, PRINTABLE, "Version 1")), version=1))
    expect("read of version 1", (ROOT, None, None), (read.issuer, read.ski, read.aki))
    # [1] and [2] without [3], in a certificate of version 2.
    read = m.read_certificate(certificate(ROOT, ROOT, before=[tlv(0x81, b"\x00"), tlv(0x82, b"\x00")], version=2))
    expect("read with unique identifiers and no extensions", (ROOT, None, None), (read.subject, read.ski, read.aki))
    read = m.read_certificate(certificate(ROOT, ROOT, ski=b"\x06", extensions=[
        extension(f"1.3.6.1.4.1.99999.{index}", b"") for index in range(199)]))
    expect("read with 200 extensions", b"\x06", read.ski)
    read = m.read_certificate(certificate(ROOT, ROOT, ski=b"\x07" * 1024, aki=b"\x08" * 1024))
    expect("read with key identifiers of 1,024 octets", (b"\x07" * 1024, b"\x08" * 1024), (read.ski, read.aki))
    unread = {
        "empty": b"",
        "truncated": der[:-1],
        "trailing octet": der + b"\x00",
        "indefinite length": b"\x30\x80" + der[2:],
        "not a sequence": b"\x04" + der[1:],
        "two subject key identifiers": certificate(ROOT, ROOT, extensions=[
            extension(SKI, tlv(0x04, b"\x01")), extension(SKI, tlv(0x04, b"\x01"))]),
        "subject key identifier not an octet string": certificate(ROOT, ROOT, extensions=[
            extension(SKI, tlv(0x02, b"\x01"))]),
        "empty relative distinguished name": certificate(name(tlv(0x31, b"")), ROOT),
        # The structure of RFC 5280, section 4.1: after the public key, only
        # [1], [2] and [3], in this order, each at most once.
        "NULL after the public key": certificate(ROOT, ROOT, after=[tlv(0x05, b"")]),
        "NULL after the extensions": certificate(ROOT, ROOT, ski=b"\x01", after=[tlv(0x05, b"")]),
        "many NULLs after the public key": certificate(ROOT, ROOT, after=[tlv(0x05, b"")] * 32000),
        "two elements [3]": certificate(ROOT, ROOT, ski=b"\x01", wrapped=seq(extension(AKI, seq()))),
        "[1] after [2]": certificate(ROOT, ROOT, before=[tlv(0x82, b"\x00"), tlv(0x81, b"\x00")]),
        # Malformed extensions.
        "[3] holding two sequences": certificate(ROOT, ROOT, wrapped=seq() + seq()),
        "[3] holding an octet string": certificate(ROOT, ROOT, wrapped=tlv(0x04, b"")),
        "extension without its value": certificate(ROOT, ROOT, extensions=[seq(oid(SKI))]),
        "extension of four elements": certificate(ROOT, ROOT, extensions=[
            seq(oid(SKI), tlv(0x01, b"\xff"), tlv(0x04, b""), tlv(0x04, b""))]),
        "extension whose criticality is not a boolean": certificate(ROOT, ROOT, extensions=[
            seq(oid(SKI), tlv(0x02, b"\x01"), tlv(0x04, tlv(0x04, b"\x01")))]),
        "extension that is not a sequence": certificate(ROOT, ROOT, extensions=[tlv(0x31, oid(SKI))]),
        "authority key identifier not a sequence": certificate(ROOT, ROOT, extensions=[
            extension(AKI, tlv(0x04, b"\x01"))]),
        "more than 200 extensions": certificate(ROOT, ROOT, extensions=[
            extension(f"1.3.6.1.4.1.99999.{index}", b"") for index in range(201)]),
        # A key identifier of more than 1,024 octets.
        "subject key identifier of 1,025 octets": certificate(ROOT, ROOT, ski=b"\x01" * 1025),
        "authority key identifier of 1,025 octets": certificate(ROOT, ROOT, aki=b"\x01" * 1025),
    }
    for description, data in unread.items():
        try:
            m.read_certificate(data)
        except m.Unreadable:
            pass
        else:
            failures.append(f"read, {description}: read")


def corpus():
    """Certificates that give every row of the report at least once."""
    key, other_key, lost_key = b"\x0a" * 20, b"\x0b" * 20, b"\x0c" * 20
    renamed = simple((C, PRINTABLE, "EX"), (O, PRINTABLE, "Example"), (CN, PRINTABLE, "Example Archive"))
    unicode_ca = simple((O, UTF8, "Café"), (CN, PRINTABLE, "Unicode CA"))
    mark_key = b"\x0d" * 20
    mark = simple((O, UTF8, "Example\u200e"), (CN, PRINTABLE, "Mark CA"))
    private_key = b"\x0e" * 20
    private = simple((O, UTF8, "Example\ue000"), (CN, PRINTABLE, "Private CA"))
    return {
        # A self-signed root, and the same key certified under another
        # name: every certificate under the key has two candidates.
        "root": certificate(ROOT, ROOT, ski=key, aki=key),
        "renamed": certificate(ROOT, renamed, ski=key, aki=key),
        "equal": certificate(ROOT, simple((CN, PRINTABLE, "Leaf 1")), aki=key),
        "string type": certificate(
            simple((C, PRINTABLE, "EX"), (O, UTF8, "Example"), (CN, UTF8, "Example Root CA")),
            simple((CN, PRINTABLE, "Leaf 2")), aki=key),
        "letter case": certificate(
            simple((C, PRINTABLE, "EX"), (O, PRINTABLE, "EXAMPLE"), (CN, PRINTABLE, "Example Root CA")),
            simple((CN, PRINTABLE, "Leaf 3")), aki=key),
        # A CA whose name holds a value outside ASCII, and a certificate
        # whose issuer name differs from it only in the case of that value.
        "unicode ca": certificate(unicode_ca, unicode_ca, ski=other_key),
        "undetermined": certificate(
            simple((O, UTF8, "CAFÉ"), (CN, PRINTABLE, "Unicode CA")), simple((CN, PRINTABLE, "Leaf 4")),
            aki=other_key),
        # A CA whose name holds a left-to-right mark, of table C.8, and a
        # certificate whose issuer name is identical to it: equal.
        "mark ca": certificate(mark, mark, ski=mark_key),
        "mark leaf": certificate(mark, simple((CN, PRINTABLE, "Leaf 7")), aki=mark_key),
        # The same with a private use code point, of table C.3: equal octet
        # for octet, undetermined under the rule.
        "private ca": certificate(private, private, ski=private_key),
        "private leaf": certificate(private, simple((CN, PRINTABLE, "Leaf 8")), aki=private_key),
        # No candidate, no authority key identifier, and a file that is not
        # a certificate.
        "lost": certificate(ROOT, simple((CN, PRINTABLE, "Leaf 5")), aki=lost_key),
        "no identifier": certificate(ROOT, simple((CN, PRINTABLE, "Leaf 6"))),
        "not a certificate": b"not a certificate",
    }


def test_counts(m):
    certificates = corpus()
    counts = m.count(sorted(certificates.items()))
    expected = {
        "certificates": 14,
        "unreadable": 1,
        "with authority key identifier": 9,
        "with candidate": 8,
        "pairs": 13,
        "equal": 5,
        "string type": 1,
        "string type ascii": 1,
        "case or white space": 2,
        "other": 5,
        "rule equal": 2,
        "rule different": 5,
        "rule undetermined": 2,
        "identical undetermined": 1,
        "identical prohibited": 1,
        "identical unreadable": 0,
        "without equal candidate": 2,
    }
    for key, value in expected.items():
        expect(f"count of {key}", value, counts[key])
    expect("pairs not equal octet for octet or not equal under the rule", [
        ("equal", "renamed", "other", "different"),
        ("letter case", "renamed", "other", "different"),
        ("letter case", "root", "case or white space", "equal"),
        ("private leaf", "private ca", "equal", "undetermined"),
        ("renamed", "renamed", "other", "different"),
        ("root", "renamed", "other", "different"),
        ("string type", "renamed", "other", "different"),
        ("string type", "root", "string type", "equal"),
        ("undetermined", "unicode ca", "case or white space", "undetermined"),
    ], counts["differing"])
    lines = m.section(counts)
    for line in [
        "| Pairs of certificate and issuer candidate | 13 |",
        "| Names equal octet for octet | 5 |",
        "| Names that differ only in string type, the same text | 1 |",
        "| ... of which PrintableString against UTF8String, ASCII text only | 1 |",
        "| Certificates with an authority key identifier that holds a key identifier | 9 |",
        "| Names that differ only in letter case or white space | 2 |",
        "| Names that differ otherwise | 5 |",
        "| Comparisons that the rule of ADR-0032 gives as undetermined | 2 |",
        "| Pairs equal octet for octet that the rule gives as undetermined | 1 |",
        "| ... because a value holds a prohibited code point | 1 |",
        "| ... because a value cannot be read in its string type | 0 |",
        "| Pairs not equal octet for octet that the rule gives as equal | 2 |",
        "| Pairs not equal octet for octet that the rule gives as different | 5 |",
        "| Certificates with candidates, none of them equal under the rule | 2 |",
        "| private leaf | private ca | equal | undetermined |",
        "| Files not read by the name comparison | 1 |",
        "| letter case | root | case or white space | equal |",
    ]:
        if line not in lines:
            failures.append(f"section: {line!r} missing")


def test_budgets(m):
    expect("budget of pairs", 100000, m.MOST_PAIRS)
    expect("budget of listed pairs", 200, m.MOST_LISTED)
    expect("budget of octets of names", 20000000, m.MOST_WORK)
    expect("budget of certificates", 50000, m.MOST_CERTIFICATES)
    expect("budget of octets of names read", 50000000, m.MOST_READ)
    expect("budget of attributes", 500000, m.MOST_ATTRIBUTES)
    lines = m.section(m.count(sorted(corpus().items())))
    stated = ("At most 50,000 files, holding at most 50,000,000 octets of names and key identifiers, are read, and "
              "only their names and key identifiers are kept. At most 100,000 pairs, holding at most 20,000,000 octets of "
              "names and 500,000 attributes in their distinct names, are compared; only the names of the pairs are "
              "parsed, and kept for reuse up to 20,000 attributes. At most 200 pairs are listed.")
    if stated not in " ".join(lines):
        failures.append("section: the budgets are not stated")
    # Six certificates of one key under six names, and five more issued
    # under it: 11 certificates with six candidates each.
    key = b"\x0f" * 20
    crowd = {}
    for index in range(6):
        issuer = simple((CN, PRINTABLE, f"Crowd CA {index}"))
        crowd[f"ca {index}"] = certificate(issuer, issuer, ski=key, aki=key)
    for index in range(5):
        crowd[f"leaf {index}"] = certificate(simple((CN, PRINTABLE, "Crowd CA 0")),
                                             simple((CN, PRINTABLE, f"Crowd leaf {index}")), aki=key)
    counts = m.count(sorted(crowd.items()), most_pairs=65)
    expect("pairs over the budget", ("pairs", 66), (counts["unavailable"], counts["pairs found"]))
    lines = m.section(counts)
    expect("section over the budget", [
        "## Name comparison",
        "",
        "The name comparison counts are not available: 66 pairs of certificate and issuer candidate were found, "
        "more than the budget of 65.",
        "",
        "Files not read by the name comparison: 0.",
    ], lines)
    counts = m.count(sorted(crowd.items()), most_pairs=66)
    expect("pairs at the budget", 66, counts["pairs"])
    expect("no budget exceeded", None, counts["unavailable"])
    # Listed pairs: the first ones, then the number of the others.
    counts = m.count(sorted(crowd.items()), most_listed=3)
    expect("listed pairs", 3, len(counts["differing"]))
    expect("pairs to list", 6 * 5 + 5 * 5, counts["differing total"])
    if "And 52 more pairs." not in m.section(counts):
        failures.append("section: the pairs not listed are not counted")
    # Large names: 60 certificates under one key, with names of about
    # 3,000 octets, give 3,600 pairs and 21.6 million octets of names,
    # past the budget of 20 million, without any comparison.
    crowd = {}
    for index in range(60):
        issuer = simple((CN, PRINTABLE, "Large CA"), (O, UTF8, f"{index:04d}" + "x" * 2990))
        crowd[f"large {index}"] = certificate(issuer, issuer, ski=key, aki=key)
    counts = m.count(sorted(crowd.items()))
    expect("octets over the budget", 3600, counts["pairs found"])
    lines = m.section(counts)
    expected = (f"The name comparison counts are not available: the 3,600 pairs of certificate and issuer "
                f"candidate hold {counts['work']:,} octets of names, more than the budget of 20,000,000.")
    expect("section over the budget of octets", expected, lines[2] if len(lines) > 2 else None)
    expect("octets of the large names", True, counts["work"] > 20000000)
    # Certificates: past the budget, no further file is read.
    taken = []

    def files():
        for item in sorted(corpus().items()):
            taken.append(item[0])
            yield item

    counts = m.count(files(), most_certificates=5)
    expect("files read past the budget of certificates", 6, len(taken))
    expect("section over the budget of certificates",
           "The name comparison counts are not available: more than 5 files were found.",
           m.section(counts)[2])
    # Names of many attributes: past the budget of attributes in the
    # distinct names of the pairs, nothing is parsed for comparison.
    many = simple(*((OU, PRINTABLE, "a") for _ in range(400)))
    crowd = {"many ca": certificate(many, many, ski=key, aki=key)}
    for index in range(3):
        crowd[f"many leaf {index}"] = certificate(many, simple((CN, PRINTABLE, f"Leaf {index}")), aki=key)
    counts = m.count(sorted(crowd.items()), most_attributes=399)
    expect("attributes over the budget", ("attributes", 400), (counts["unavailable"], counts["attributes"]))
    expect("section over the budget of attributes",
           "The name comparison counts are not available: the distinct names of the 4 pairs of certificate and "
           "issuer candidate hold 400 attributes, more than the budget of 399.", m.section(counts)[2])
    expect("attributes at the budget", None, m.count(sorted(crowd.items()), most_attributes=400)["unavailable"])
    # Large distinct names with no pair: reading stops once the names
    # kept pass the budget of octets read.
    taken = []

    def large():
        for index in range(1000):
            taken.append(index)
            big = simple((O, PRINTABLE, f"{index:04d}" + "y" * 30000), (CN, PRINTABLE, "z" * 1000))
            yield f"big {index}", certificate(big, big)

    counts = m.count(large())
    expect("octets read over the budget", "read", counts["unavailable"])
    expect("files read past the budget of octets read", True, len(taken) < 900)
    expect("section over the budget of octets read",
           "The name comparison counts are not available: the names and key identifiers of the certificates read "
           "hold more than 50,000,000 octets.", m.section(counts)[2])
    # The key identifiers kept are counted with the names read.
    one = certificate(ROOT, ROOT, ski=b"\x09" * 20, aki=b"\x0a" * 30)
    expect("octets read", 2 * len(ROOT) + 50, m.count([("one", one)])["read"])
    # A pair that differs in string type outside ASCII is not counted
    # with PrintableString against UTF8String.
    bmp = simple((CN, BMP, "Example CA".encode("utf-16-be")))
    utf8 = simple((CN, UTF8, "Example CA"))
    counts = m.count([("ca", certificate(utf8, utf8, ski=key)), ("leaf", certificate(bmp, utf8, aki=key))])
    expect("string type outside ASCII", (1, 0), (counts["string type"], counts["string type ascii"]))


def test_identical_causes(m):
    # Pairs equal octet for octet that the rule gives as undetermined, by
    # cause: a prohibited code point, or a value that cannot be read in
    # its string type. A name with both counts with the second.
    names = {
        "prohibited": simple((O, UTF8, "A\ue000"), (CN, PRINTABLE, "One")),
        "replacement": simple((O, BMP, "A\ufffd".encode("utf-16-be"))),
        "not utf-8": simple((O, UTF8, b"A\xff")),
        "odd": simple((O, BMP, b"\x00A\x00")),
        "above": simple((O, UNIVERSAL, b"\x00\x11\x00\x00")),
        "both": simple((O, UTF8, "A\ue000"), (CN, UTF8, b"\xed\xa0\x80")),
        "plain": simple((O, UTF8, "Café")),
    }
    certificates = []
    for index, (label, value) in enumerate(sorted(names.items())):
        key = bytes([0x20 + index]) * 20
        certificates.append((f"{label} ca", certificate(value, value, ski=key)))
        certificates.append((f"{label} leaf", certificate(value, simple((CN, PRINTABLE, label)), aki=key)))
    counts = m.count(certificates)
    expect("identical pairs by cause", (7, 7, 6, 2, 4), (
        counts["pairs"], counts["equal"], counts["identical undetermined"], counts["identical prohibited"],
        counts["identical unreadable"]))
    lines = m.section(counts)
    for line in [
        "| Pairs equal octet for octet that the rule gives as undetermined | 6 |",
        "| ... because a value holds a prohibited code point | 2 |",
        "| ... because a value cannot be read in its string type | 4 |",
    ]:
        if line not in lines:
            failures.append(f"section: {line!r} missing")


def test_memory(m):
    # Within the budgets, only the names and key identifiers are kept:
    # 50 certificates whose names hold 1,000 attributes each, all issued
    # under the key of the first three, so that each has three
    # candidates, keep the peak of memory under 15 MB: about 1 MB of
    # names, and parsed names kept for reuse up to 20,000 attributes.
    key = b"\x10" * 20
    certificates = []
    for index in range(50):
        big = simple((CN, PRINTABLE, f"Many {index}"), *((OU, PRINTABLE, "a") for _ in range(999)))
        certificates.append((f"many {index}", certificate(big, big, ski=key if index < 3 else None, aki=key)))
    size = sum(len(der) for _, der in certificates)
    tracemalloc.start()
    try:
        counts = m.count(iter(certificates))
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    expect("pairs within the budgets", (None, 150), (counts["unavailable"], counts["pairs"]))
    expect(f"peak of memory {peak} for {size} octets of certificates", True, peak < 15000000)
    # A run that meets the limit of memory gives a section, not a trace.
    lines = m.section_out_of_memory()
    expect("section out of memory", [
        "## Name comparison",
        "",
        "The name comparison counts are not available: the script reached its limit of memory, 2 GiB.",
    ], lines)


def test_main(m, path):
    with tempfile.TemporaryDirectory() as scratch:
        for label, der in corpus().items():
            with open(os.path.join(scratch, label.replace(" ", "-") + ".der"), "wb") as target:
                target.write(der)
        # A file larger than 64 KiB is not read as a certificate.
        with open(os.path.join(scratch, "large.der"), "wb") as target:
            target.write(certificate(ROOT, ROOT, after=[tlv(0x04, b"\x00" * 65000)])[:65537].ljust(65537, b"\x00"))
        # A file of another extension is not read.
        with open(os.path.join(scratch, "notes.txt"), "wb") as target:
            target.write(b"x")
        done = subprocess.run([sys.executable, "-I", path, scratch], capture_output=True, check=False)
        expect("main exit", 0, done.returncode)
        out = done.stdout.decode("utf-8")
        for line in ["## Name comparison", "| Pairs of certificate and issuer candidate | 13 |",
                     "| Files not read by the name comparison | 2 |", "| letter-case | root | case or white space | equal |"]:
            if line not in out.splitlines():
                failures.append(f"main: {line!r} missing")
        done = subprocess.run([sys.executable, "-I", path], capture_output=True, check=False)
        expect("main without a directory", 2, done.returncode)
        # A run that meets its limit of memory prints the section that
        # says so.
        count, limit = m.count, m.limit_memory

        def exhausted(*_, **__):
            raise MemoryError

        m.count, m.limit_memory = exhausted, (lambda: None)
        out = io.StringIO()
        try:
            with contextlib.redirect_stdout(out):
                code = m.main([scratch])
        finally:
            m.count, m.limit_memory = count, limit
        expect("main out of memory", (0, "\n".join(m.section_out_of_memory()) + "\n"), (code, out.getvalue()))


def test_mutations(m):
    seeds = [der for der in corpus().values() if der.startswith(b"\x30")]
    mutated = list(corpus().items())
    rng = random.Random(271)
    for count in range(int(os.environ.get("CERTIFICATES_IN_USE_MUTATIONS", "30000"))):
        data = bytearray(rng.choice(seeds))
        for _ in range(rng.randint(1, 4)):
            at = rng.randrange(len(data)) if data else 0
            choice = rng.randrange(4)
            if choice == 0 and data:
                data[at] = rng.randrange(256)
            elif choice == 1:
                del data[at:at + rng.randint(1, 8)]
            elif choice == 2:
                data[at:at] = bytes(rng.randrange(256) for _ in range(rng.randint(1, 4)))
            else:
                data[at:at] = b"\x84\xff\xff\xff"
        if count % 50 == 0:
            mutated.append((f"mutation {count}", bytes(data)))
        try:
            read = m.read_certificate(bytes(data))
        except m.Unreadable:
            continue
        except Exception as error:
            failures.append(f"mutation {count}: {error!r}\n{bytes(data)!r}")
            return
        try:
            m.difference(read.issuer, read.subject)
            m.compare(read.issuer, read.subject)
        except Exception as error:
            failures.append(f"mutation {count}, comparison: {error!r}\n{bytes(data)!r}")
            return
    # The counts over the certificates and a share of the mutations.
    try:
        m.section(m.count(mutated))
    except Exception as error:
        failures.append(f"counts over the mutations: {error!r}")


def main(arguments):
    if len(arguments) != 1:
        sys.stderr.write(__doc__)
        return 2
    spec = importlib.util.spec_from_file_location("names", arguments[0])
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    test_difference_and_comparison(m)
    test_tables(m)
    test_ascii_range(m)
    test_read(m)
    test_counts(m)
    test_budgets(m)
    test_identical_causes(m)
    test_memory(m)
    test_main(m, arguments[0])
    test_mutations(m)
    for failure in failures:
        sys.stderr.write(f"FAIL: {failure}\n")
    if failures:
        sys.stderr.write(f"{len(failures)} failures\n")
        return 1
    print("certificates-in-use-names.py: all tests passed")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
