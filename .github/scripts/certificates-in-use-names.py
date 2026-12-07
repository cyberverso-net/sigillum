"""Counts how the issuer names of the certificates in use compare with
the subject names of their issuer candidates, for certificates-in-use.sh,
with the Python standard library only.

Usage:
  certificates-in-use-names.py <directory>
    Reads every file <name>.der of <directory>, pairs each certificate
    with every certificate whose subject key identifier equals the key
    identifier of its authority key identifier, itself included, and
    prints, in Markdown, the counts of ADR-0032, decision 9, and the
    pairs whose names are not equal octet for octet or that the comparison
    of ADR-0032 does not give as equal. A file that is not read as a
    certificate by the reader of this script is counted, and left out of
    the pairs. The files are read one at a time; of each certificate
    only the encodings of its names, their numbers of attributes and its
    key identifiers are kept, the names checked without being parsed into
    values; a certificate past MOST_EXTENSIONS or LONGEST_KEY_IDENTIFIER
    is not read. The budgets bound the work and the memory:
    MOST_CERTIFICATES files and MOST_READ octets of names and key
    identifiers kept while reading, after which no further file is read;
    MOST_PAIRS, MOST_WORK and MOST_ATTRIBUTES before any comparison; then
    each distinct name of the pairs is parsed, and parsed names are kept
    for reuse up to CACHED_ATTRIBUTES attributes. When a budget is
    exceeded, or the address space reaches MOST_MEMORY where the platform
    limits it, the section says that the counts are not available.

Each pair is put in one row, by the issuer name of the certificate
against the subject name of the candidate:
  - equal octet for octet;
  - different only in string type: the values have the same text, read
    from the string type of each, the relative distinguished names in the
    same order, and the attributes of each compared as a set;
  - different only in letter case or white space: the values have the
    same string types, and the same text after Unicode case folding,
    removing leading and trailing white space and replacing each inner
    run of it with one space;
  - different otherwise, which includes a pair that differs both in
    string type and in letter case or white space, and one whose values
    are the same but encoded otherwise, in another order or with lengths
    of another form.
The rows describe the pairs; they do not decide a match. The comparison
of ADR-0032, decisions 1 to 4, then gives each pair as equal, different
or undetermined. Identical encodings are equal only when no UTF8String,
BMPString or UniversalString value in them holds a code point that
RFC 4518, section 2.4, prohibits, so a pair equal octet for octet can be
undetermined.

Until #210 implements the comparison of ADR-0032 in sigillum-pki, this
script applies it here; #210 replaces compare() with the comparison of
the library.

Exits with 2 on a usage error.
"""

import bisect
import os
import sys
from collections import Counter, OrderedDict, namedtuple

try:
    import resource
except ImportError:  # Not on every platform.
    resource = None

# The certificate decoder of sigillum-pki reads at most 64 KiB.
LARGEST = 1 << 16
# Budgets, so that certificates that share one key identifier, or large
# names, cannot exhaust the runner, far above the 5,173 certificates,
# 1.3 million octets of names, 3,170 pairs, 0.7 million octets of names
# over the pairs and 14 attributes in a name of the measurement of
# 2026-12-06. While the files are read: the most files, and the most
# octets of the names and key identifiers kept, the only parts of a
# certificate kept. Before any comparison: the most pairs, the
# most octets of names over the pairs, and the most attributes in the
# distinct names of the pairs. Then the most attributes of the parsed
# names kept for reuse, and the most pairs listed in the report.
MOST_CERTIFICATES = 50000
MOST_READ = 50000000
MOST_PAIRS = 100000
MOST_WORK = 20000000
MOST_ATTRIBUTES = 500000
CACHED_ATTRIBUTES = 20000
MOST_LISTED = 200
# The most extensions of a certificate, and the longest key identifier,
# read: a certificate past either is not read by the name comparison. A
# certificate in use has a subject key identifier of 294 octets, the
# whole of its public key.
MOST_EXTENSIONS = 200
LONGEST_KEY_IDENTIFIER = 1024
# The elements that may follow the public key in a TBSCertificate (RFC
# 5280, section 4.1), in this order, each at most once: issuerUniqueID,
# subjectUniqueID and extensions.
TRAILING = (0x81, 0x82, 0xA3)
# The limit of the address space of the script, where the platform sets
# one, far above what the budgets allow: past it, the section says that
# the counts are not available.
MOST_MEMORY = 2 << 30
SUBJECT_KEY_IDENTIFIER = bytes.fromhex("551d0e")
AUTHORITY_KEY_IDENTIFIER = bytes.fromhex("551d23")
UTF8 = 0x0C
PRINTABLE = 0x13
# The text of a value, read from its string type. TeletexString is read
# as Latin-1, an approximation.
DECODERS = {
    UTF8: "utf-8",
    0x12: "ascii",  # NumericString
    PRINTABLE: "ascii",
    0x14: "latin-1",  # TeletexString
    0x16: "ascii",  # IA5String
    0x1A: "ascii",  # VisibleString
    0x1C: "utf-32-be",  # UniversalString
    0x1E: "utf-16-be",  # BMPString
}

# The encodings of the issuer and of the subject, the key identifiers,
# and the number of attributes of each name.
Certificate = namedtuple("Certificate", "issuer subject ski aki issuer_attributes subject_attributes")
# One attribute of a name: its type, as the contents of the object
# identifier, the tag of its value, the contents of the value, the
# encoding of the value, and facts about the value worked out once: its
# text, read from its string type, or None; whether it is a
# PrintableString or UTF8String of characters U+0020 to U+007E only; and
# why its preparation under RFC 4518 fails, HOLDS_PROHIBITED or
# UNREADABLE, or None when it does not.
Attribute = namedtuple("Attribute", "kind tag contents encoding text ascii unprepared")
# One relative distinguished name: its encoding and its attributes, in
# the order of the encoding.
Relative = namedtuple("Relative", "encoding attributes")


class Unreadable(Exception):
    pass


def element(data, at, end):
    """The tag, the start and the end of the contents of the element at
    <at>, which ends at or before <end>. Definite lengths only."""
    if at + 2 > end:
        raise Unreadable("truncated")
    tag = data[at]
    if tag & 0x1F == 0x1F:
        raise Unreadable("tag of more than one octet")
    first = data[at + 1]
    at += 2
    if first < 0x80:
        length = first
    elif first == 0x80:
        raise Unreadable("indefinite length")
    else:
        count = first & 0x7F
        if count > 4 or at + count > end:
            raise Unreadable("length")
        length = int.from_bytes(data[at:at + count], "big")
        at += count
    if at + length > end:
        raise Unreadable("truncated")
    return tag, at, at + length


def elements(data, start, end, most=None):
    """The elements from <start> to <end>, as (tag, start of the element,
    start of the contents, end); more than <most> are refused, without
    reading past the one too many."""
    found = []
    at = start
    while at < end:
        if most is not None and len(found) == most:
            raise Unreadable(f"more than {most} elements")
        tag, contents, after = element(data, at, end)
        found.append((tag, at, contents, after))
        at = after
    return found


def expect(found, index, tag):
    if index >= len(found) or found[index][0] != tag:
        raise Unreadable(f"element {index} is not of tag {tag:#x}")
    return found[index]


def validate_name(data):
    """The number of attributes of the encoding of a name, checked as
    parse_name() checks it, without keeping any parsed value."""
    tag, start, end = element(data, 0, len(data))
    if tag != 0x30 or end != len(data):
        raise Unreadable("name")
    number = 0
    at = start
    while at < end:
        tag, contents, after = element(data, at, end)
        if tag != 0x31 or contents == after:
            raise Unreadable("relative distinguished name")
        inner = contents
        while inner < after:
            tag, first, last = element(data, inner, after)
            if tag != 0x30:
                raise Unreadable("attribute")
            kind, _, kind_end = element(data, first, last)
            if kind != 0x06 or kind_end >= last or element(data, kind_end, last)[2] != last:
                raise Unreadable("attribute")
            number += 1
            inner = last
        at = after
    return number


def parse_name(data):
    """The relative distinguished names of the encoding of a name."""
    data = bytes(data)
    tag, start, end = element(data, 0, len(data))
    if tag != 0x30 or end != len(data):
        raise Unreadable("name")
    relatives = []
    for tag, at, contents, after in elements(data, start, end):
        if tag != 0x31:
            raise Unreadable("relative distinguished name")
        attributes = []
        for tag, _, inner, last in elements(data, contents, after):
            parts = elements(data, inner, last) if tag == 0x30 else []
            if len(parts) != 2 or parts[0][0] != 0x06:
                raise Unreadable("attribute")
            kind = data[parts[0][2]:parts[0][3]]
            value_tag, value_at, value_contents, value_end = parts[1]
            attributes.append(attribute(kind, value_tag, data[value_contents:value_end], data[value_at:value_end]))
        if not attributes:
            raise Unreadable("empty relative distinguished name")
        relatives.append(Relative(data[at:after], tuple(attributes)))
    return tuple(relatives)


def attribute(kind, tag, contents, encoding):
    codec = DECODERS.get(tag)
    value = None
    if codec is not None:
        try:
            value = contents.decode(codec)
        except UnicodeDecodeError:
            value = None
    ascii_text = tag in (PRINTABLE, UTF8) and all(0x20 <= octet <= 0x7E for octet in contents)
    return Attribute(kind, tag, contents, encoding, value, ascii_text, fails_preparation(tag, contents))


def read_certificate(data):
    """The issuer, the subject, the subject key identifier and the key
    identifier of the authority key identifier of a certificate."""
    tag, start, end = element(data, 0, len(data))
    if tag != 0x30 or end != len(data):
        raise Unreadable("certificate")
    outer = elements(data, start, end)
    if len(outer) != 3:
        raise Unreadable("certificate")
    _, _, start, end = expect(outer, 0, 0x30)
    # At most 10 elements: version, serial number, signature, issuer,
    # validity, subject, public key, and the three of TRAILING.
    tbs = elements(data, start, end, most=10)
    index = 1 if tbs and tbs[0][0] == 0xA0 else 0
    expect(tbs, index, 0x02)
    expect(tbs, index + 1, 0x30)
    _, issuer_at, _, issuer_end = expect(tbs, index + 2, 0x30)
    expect(tbs, index + 3, 0x30)
    _, subject_at, _, subject_end = expect(tbs, index + 4, 0x30)
    expect(tbs, index + 5, 0x30)
    issuer = bytes(data[issuer_at:issuer_end])
    subject = bytes(data[subject_at:subject_end])
    issuer_attributes = validate_name(issuer)
    subject_attributes = validate_name(subject)
    ski = aki = None
    seen = set()
    trailing = [tag for tag, _, _, _ in tbs[index + 6:]]
    if any(tag not in TRAILING for tag in trailing) or trailing != sorted(set(trailing), key=TRAILING.index):
        raise Unreadable("elements after the public key")
    for tag, _, contents, after in tbs[index + 6:]:
        if tag != 0xA3:
            continue
        inner = elements(data, contents, after, most=1)
        if len(inner) != 1 or inner[0][0] != 0x30:
            raise Unreadable("extensions")
        for tag, _, at, last in elements(data, inner[0][2], inner[0][3], most=MOST_EXTENSIONS):
            parts = elements(data, at, last, most=3) if tag == 0x30 else []
            if len(parts) not in (2, 3) or parts[0][0] != 0x06 or parts[-1][0] != 0x04:
                raise Unreadable("extension")
            if len(parts) == 3 and parts[1][0] != 0x01:
                raise Unreadable("criticality of an extension")
            kind = bytes(data[parts[0][2]:parts[0][3]])
            if kind in seen:
                raise Unreadable("extension present twice")
            seen.add(kind)
            # Only the values of the key identifiers are read.
            if kind not in (SUBJECT_KEY_IDENTIFIER, AUTHORITY_KEY_IDENTIFIER):
                continue
            value = elements(data, parts[-1][2], parts[-1][3], most=1)
            if kind == SUBJECT_KEY_IDENTIFIER:
                if len(value) != 1 or value[0][0] != 0x04:
                    raise Unreadable("subject key identifier")
                ski = bytes(data[value[0][2]:value[0][3]])
            elif kind == AUTHORITY_KEY_IDENTIFIER:
                if len(value) != 1 or value[0][0] != 0x30:
                    raise Unreadable("authority key identifier")
                for tag, _, at, last in elements(data, value[0][2], value[0][3], most=3):
                    if tag == 0x80:
                        aki = bytes(data[at:last])
    if len(ski or b"") > LONGEST_KEY_IDENTIFIER or len(aki or b"") > LONGEST_KEY_IDENTIFIER:
        raise Unreadable("key identifier too long")
    return Certificate(issuer, subject, ski, aki, issuer_attributes, subject_attributes)


# The rows of the pairs.

def folded(attribute):
    if attribute.text is None:
        return ("octets", attribute.tag, attribute.contents)
    return ("text", attribute.tag, " ".join(attribute.text.casefold().split()))


def typeless(attribute):
    if attribute.text is None:
        return ("octets", attribute.tag, attribute.contents)
    return ("text", attribute.text)


def ascii_typeless(attribute):
    """The text of a PrintableString or UTF8String of ASCII characters,
    and the tag and contents of any other value."""
    if attribute.ascii:
        return ("text", attribute.text)
    return ("octets", attribute.tag, attribute.contents)


def raw(attribute):
    return (attribute.tag, attribute.contents)


def alike(a, b, key):
    """Whether two parsed names are alike under <key>: the same relative
    distinguished names, in order, each compared as a set of attributes."""
    if len(a) != len(b):
        return False
    for x, y in zip(a, b):
        # A multiset, so that keys of different forms are never ordered.
        if Counter((p.kind, key(p)) for p in x.attributes) != Counter((q.kind, key(q)) for q in y.attributes):
            return False
    return True


def difference(issuer, subject, parse=parse_name):
    """The row of a pair: "equal", "string type", "case or white space" or
    "other"."""
    if issuer == subject:
        return "equal"
    a, b = parse(issuer), parse(subject)
    # The same values, in another order or encoding.
    if alike(a, b, raw):
        return "other"
    if alike(a, b, typeless):
        return "string type"
    if alike(a, b, folded):
        return "case or white space"
    return "other"


# The comparison of ADR-0032, decisions 1 to 4, applied here until #210
# implements it in sigillum-pki.

EQUAL, DIFFERENT, UNDETERMINED = "equal", "different", "undetermined"
BMP = 0x1E
UNIVERSAL = 0x1C

# The code points that RFC 4518, section 2.4, prohibits, besides U+FFFD,
# as ADR-0032, decision 4, checks them: tables A.1 (unassigned in
# Unicode 3.2), C.3 (private use), C.4 (non-character code points) and
# C.5 (surrogate codes) of RFC 3454, as its published text gives them,
# one entry or range of entries in hexadecimal per item. Table C.8 is
# not checked: the Map step of RFC 4518, section 2.2, and normalisation
# form KC remove its code points before the Prohibit step.
TABLE_ENTRIES = {
    "A.1": """
        0221 0234-024F 02AE-02AF 02EF-02FF 0350-035F 0370-0373 0376-0379
        037B-037D 037F-0383 038B 038D 03A2 03CF 03F7-03FF 0487 04CF 04F6-04F7
        04FA-04FF 0510-0530 0557-0558 0560 0588 058B-0590 05A2 05BA 05C5-05CF
        05EB-05EF 05F5-060B 060D-061A 061C-061E 0620 063B-063F 0656-065F
        06EE-06EF 06FF 070E 072D-072F 074B-077F 07B2-0900 0904 093A-093B
        094E-094F 0955-0957 0971-0980 0984 098D-098E 0991-0992 09A9 09B1
        09B3-09B5 09BA-09BB 09BD 09C5-09C6 09C9-09CA 09CE-09D6 09D8-09DB 09DE
        09E4-09E5 09FB-0A01 0A03-0A04 0A0B-0A0E 0A11-0A12 0A29 0A31 0A34 0A37
        0A3A-0A3B 0A3D 0A43-0A46 0A49-0A4A 0A4E-0A58 0A5D 0A5F-0A65 0A75-0A80
        0A84 0A8C 0A8E 0A92 0AA9 0AB1 0AB4 0ABA-0ABB 0AC6 0ACA 0ACE-0ACF
        0AD1-0ADF 0AE1-0AE5 0AF0-0B00 0B04 0B0D-0B0E 0B11-0B12 0B29 0B31
        0B34-0B35 0B3A-0B3B 0B44-0B46 0B49-0B4A 0B4E-0B55 0B58-0B5B 0B5E
        0B62-0B65 0B71-0B81 0B84 0B8B-0B8D 0B91 0B96-0B98 0B9B 0B9D 0BA0-0BA2
        0BA5-0BA7 0BAB-0BAD 0BB6 0BBA-0BBD 0BC3-0BC5 0BC9 0BCE-0BD6 0BD8-0BE6
        0BF3-0C00 0C04 0C0D 0C11 0C29 0C34 0C3A-0C3D 0C45 0C49 0C4E-0C54
        0C57-0C5F 0C62-0C65 0C70-0C81 0C84 0C8D 0C91 0CA9 0CB4 0CBA-0CBD 0CC5
        0CC9 0CCE-0CD4 0CD7-0CDD 0CDF 0CE2-0CE5 0CF0-0D01 0D04 0D0D 0D11 0D29
        0D3A-0D3D 0D44-0D45 0D49 0D4E-0D56 0D58-0D5F 0D62-0D65 0D70-0D81 0D84
        0D97-0D99 0DB2 0DBC 0DBE-0DBF 0DC7-0DC9 0DCB-0DCE 0DD5 0DD7 0DE0-0DF1
        0DF5-0E00 0E3B-0E3E 0E5C-0E80 0E83 0E85-0E86 0E89 0E8B-0E8C 0E8E-0E93
        0E98 0EA0 0EA4 0EA6 0EA8-0EA9 0EAC 0EBA 0EBE-0EBF 0EC5 0EC7 0ECE-0ECF
        0EDA-0EDB 0EDE-0EFF 0F48 0F6B-0F70 0F8C-0F8F 0F98 0FBD 0FCD-0FCE
        0FD0-0FFF 1022 1028 102B 1033-1035 103A-103F 105A-109F 10C6-10CF
        10F9-10FA 10FC-10FF 115A-115E 11A3-11A7 11FA-11FF 1207 1247 1249
        124E-124F 1257 1259 125E-125F 1287 1289 128E-128F 12AF 12B1 12B6-12B7
        12BF 12C1 12C6-12C7 12CF 12D7 12EF 130F 1311 1316-1317 131F 1347
        135B-1360 137D-139F 13F5-1400 1677-167F 169D-169F 16F1-16FF 170D
        1715-171F 1737-173F 1754-175F 176D 1771 1774-177F 17DD-17DF 17EA-17FF
        180F 181A-181F 1878-187F 18AA-1DFF 1E9C-1E9F 1EFA-1EFF 1F16-1F17
        1F1E-1F1F 1F46-1F47 1F4E-1F4F 1F58 1F5A 1F5C 1F5E 1F7E-1F7F 1FB5 1FC5
        1FD4-1FD5 1FDC 1FF0-1FF1 1FF5 1FFF 2053-2056 2058-205E 2064-2069
        2072-2073 208F-209F 20B2-20CF 20EB-20FF 213B-213C 214C-2152 2184-218F
        23CF-23FF 2427-243F 244B-245F 24FF 2614-2615 2618 267E-267F 268A-2700
        2705 270A-270B 2728 274C 274E 2753-2755 2757 275F-2760 2795-2797 27B0
        27BF-27CF 27EC-27EF 2B00-2E7F 2E9A 2EF4-2EFF 2FD6-2FEF 2FFC-2FFF 3040
        3097-3098 3100-3104 312D-3130 318F 31B8-31EF 321D-321F 3244-3250
        327C-327E 32CC-32CF 32FF 3377-337A 33DE-33DF 33FF 4DB6-4DFF 9FA6-9FFF
        A48D-A48F A4C7-ABFF D7A4-D7FF FA2E-FA2F FA6B-FAFF FB07-FB12 FB18-FB1C
        FB37 FB3D FB3F FB42 FB45 FBB2-FBD2 FD40-FD4F FD90-FD91 FDC8-FDCF
        FDFD-FDFF FE10-FE1F FE24-FE2F FE47-FE48 FE53 FE67 FE6C-FE6F FE75
        FEFD-FEFE FF00 FFBF-FFC1 FFC8-FFC9 FFD0-FFD1 FFD8-FFD9 FFDD-FFDF FFE7
        FFEF-FFF8 10000-102FF 1031F 10324-1032F 1034B-103FF 10426-10427
        1044E-1CFFF 1D0F6-1D0FF 1D127-1D129 1D1DE-1D3FF 1D455 1D49D 1D4A0-1D4A1
        1D4A3-1D4A4 1D4A7-1D4A8 1D4AD 1D4BA 1D4BC 1D4C1 1D4C4 1D506 1D50B-1D50C
        1D515 1D51D 1D53A 1D53F 1D545 1D547-1D549 1D551 1D6A4-1D6A7 1D7CA-1D7CD
        1D800-1FFFD 2A6D7-2F7FF 2FA1E-2FFFD 30000-3FFFD 40000-4FFFD 50000-5FFFD
        60000-6FFFD 70000-7FFFD 80000-8FFFD 90000-9FFFD A0000-AFFFD B0000-BFFFD
        C0000-CFFFD D0000-DFFFD E0000 E0002-E001F E0080-EFFFD
    """,
    "C.3": """
        E000-F8FF F0000-FFFFD 100000-10FFFD
    """,
    "C.4": """
        FDD0-FDEF FFFE-FFFF 1FFFE-1FFFF 2FFFE-2FFFF 3FFFE-3FFFF 4FFFE-4FFFF
        5FFFE-5FFFF 6FFFE-6FFFF 7FFFE-7FFFF 8FFFE-8FFFF 9FFFE-9FFFF AFFFE-AFFFF
        BFFFE-BFFFF CFFFE-CFFFF DFFFE-DFFFF EFFFE-EFFFF FFFFE-FFFFF
        10FFFE-10FFFF
    """,
    "C.5": """
        D800-DFFF
    """,
}


def ranges(entries):
    found = []
    for entry in entries.split():
        low, _, high = entry.partition("-")
        found.append((int(low, 16), int(high or low, 16)))
    return found


TABLES = {table: ranges(entries) for table, entries in TABLE_ENTRIES.items()}
REPLACEMENT_CHARACTER = 0xFFFD


def merged(tables):
    """The ranges of all tables and U+FFFD, sorted, overlapping or adjacent
    ranges joined."""
    found = []
    every = sorted([pair for table in tables.values() for pair in table] + [(REPLACEMENT_CHARACTER,) * 2])
    for low, high in every:
        if found and low <= found[-1][1] + 1:
            found[-1] = (found[-1][0], max(found[-1][1], high))
        else:
            found.append((low, high))
    return found


PROHIBITED = merged(TABLES)
PROHIBITED_STARTS = [low for low, _ in PROHIBITED]


def prohibited(code):
    """Whether RFC 4518, section 2.4, prohibits a code point, as ADR-0032,
    decision 4, checks it."""
    at = bisect.bisect_right(PROHIBITED_STARTS, code) - 1
    return at >= 0 and code <= PROHIBITED[at][1]


def code_points(tag, contents):
    """The code points of a UTF8String, BMPString or UniversalString
    value, or None when the value is not read in its string type. A
    BMPString is read in code units of two octets."""
    if tag == UTF8:
        try:
            return [ord(character) for character in contents.decode("utf-8")]
        except UnicodeDecodeError:
            return None
    width = {BMP: 2, UNIVERSAL: 4}[tag]
    if len(contents) % width:
        return None
    return [int.from_bytes(contents[at:at + width], "big") for at in range(0, len(contents), width)]


HOLDS_PROHIBITED, UNREADABLE = "prohibited", "unreadable"


def unprepared(attribute):
    return attribute.unprepared is not None


def fails_preparation(tag, contents):
    """Why the preparation of RFC 4518 fails for a value, or None: a
    UTF8String, BMPString or UniversalString value that is not read in its
    string type, which fails closed, is UNREADABLE; one that holds a
    prohibited code point is HOLDS_PROHIBITED. PrintableString and IA5String
    hold no prohibited code point, and TeletexString is not transcoded
    (RFC 4518, section 2.1)."""
    if tag not in (UTF8, BMP, UNIVERSAL):
        return None
    codes = code_points(tag, contents)
    if codes is None or any(code > 0x10FFFF for code in codes):
        return UNREADABLE
    if any(prohibited(code) for code in codes):
        return HOLDS_PROHIBITED
    return None


def failure(name):
    """Why a name equal octet for octet to another is not equal under the
    rule: UNREADABLE when a value cannot be read in its string type,
    otherwise HOLDS_PROHIBITED."""
    causes = {attribute.unprepared for relative in name for attribute in relative.attributes}
    return UNREADABLE if UNREADABLE in causes else HOLDS_PROHIBITED


def prepared(contents):
    """An ASCII value prepared as RFC 4518 prepares it: the letters A to Z
    folded to lower case (RFC 3454, appendix B.2), and the insignificant
    space handling of section 2.6.1."""
    words = [word for word in bytes(contents).lower().split(b" ") if word]
    if not words:
        return b"  "
    return b" " + b"  ".join(words) + b" "


def compare_values(a, b):
    """Decisions 3 and 4."""
    if a.ascii and b.ascii:
        return EQUAL if prepared(a.contents) == prepared(b.contents) else DIFFERENT
    return EQUAL if a.encoding == b.encoding and not unprepared(a) else UNDETERMINED


def compare(issuer, subject, parse=parse_name):
    """Decisions 1 and 2: "equal", "different" or "undetermined"."""
    a, b = parse(issuer), parse(subject)
    if issuer == subject and not any(unprepared(p) for x in a for p in x.attributes):
        return EQUAL
    if len(a) != len(b):
        return DIFFERENT
    results = []
    for x, y in zip(a, b):
        kinds_x = [attribute.kind for attribute in x.attributes]
        kinds_y = [attribute.kind for attribute in y.attributes]
        if len(kinds_x) != len(kinds_y) or set(kinds_x) != set(kinds_y):
            return DIFFERENT
        if len(set(kinds_x)) != len(kinds_x):
            # Two attributes of one type, in both: the same number of
            # attributes over the same set of types. Identical encodings
            # are equal only when no value holds a prohibited code point.
            identical = x.encoding == y.encoding and not any(unprepared(p) for p in x.attributes)
            results.append(EQUAL if identical else UNDETERMINED)
            continue
        values_y = {attribute.kind: attribute for attribute in y.attributes}
        for attribute in x.attributes:
            results.append(compare_values(attribute, values_y[attribute.kind]))
    if DIFFERENT in results:
        return DIFFERENT
    if all(result == EQUAL for result in results):
        return EQUAL
    return UNDETERMINED


# The counts.

def string_type_ascii(issuer, subject, parse=parse_name):
    """Whether two names that differ only in string type differ only as
    PrintableString against UTF8String, in ASCII text: the measure of the
    table of ADR-0032."""
    return alike(parse(issuer), parse(subject), ascii_typeless)


class Names:
    """The parsed names of one run, the most recently used kept for reuse
    up to <most> attributes in all."""

    def __init__(self, most):
        self.most = most
        self.kept = OrderedDict()
        self.attributes = 0

    def __call__(self, data):
        if data in self.kept:
            self.kept.move_to_end(data)
            return self.kept[data][0]
        parsed = parse_name(data)
        number = sum(len(relative.attributes) for relative in parsed)
        if number <= self.most:
            self.kept[data] = (parsed, number)
            self.attributes += number
            while self.attributes > self.most:
                _, (_, dropped) = self.kept.popitem(last=False)
                self.attributes -= dropped
        return parsed


def count(certificates, most_pairs=MOST_PAIRS, most_listed=MOST_LISTED, most_work=MOST_WORK,
          most_certificates=MOST_CERTIFICATES, most_read=MOST_READ, most_attributes=MOST_ATTRIBUTES,
          cached_attributes=CACHED_ATTRIBUTES):
    """The counts over (label, encoding) pairs, read one at a time. Of each
    certificate only the encodings of its names, their numbers of
    attributes and its key identifiers are kept; its names are checked
    without being parsed into values. When a budget is exceeded,
    "unavailable" names it and no pair is compared: while reading, more
    than <most_certificates> files, or names and key identifiers kept that
    hold more than <most_read> octets, after which no further file is
    read; then,
    more than <most_pairs> pairs, pairs whose names hold more than
    <most_work> octets in all, or distinct names of the pairs that hold
    more than <most_attributes> attributes. The names of the pairs are
    then parsed, and kept for reuse up to <cached_attributes> attributes.
    At most <most_listed> pairs are kept to be listed."""
    counts = {key: 0 for key in (
        "certificates", "unreadable", "with authority key identifier", "with candidate", "pairs",
        "equal", "string type", "string type ascii", "case or white space", "other",
        "rule equal", "rule different", "rule undetermined", "identical undetermined",
        "identical prohibited", "identical unreadable",
        "without equal candidate", "differing total", "pairs found", "work", "read", "attributes",
    )}
    counts.update({
        "unavailable": None, "most pairs": most_pairs, "most listed": most_listed, "most work": most_work,
        "most certificates": most_certificates, "most read": most_read, "most attributes": most_attributes,
        "cached attributes": cached_attributes,
        "differing": [],
    })
    read = {}
    for label, data in certificates:
        counts["certificates"] += 1
        if counts["certificates"] > most_certificates:
            counts["unavailable"] = "certificates"
            return counts
        try:
            certificate = read_certificate(data)
        except Unreadable:
            counts["unreadable"] += 1
            continue
        counts["read"] += sum(len(part or b"") for part in certificate[:4])
        if counts["read"] > most_read:
            counts["unavailable"] = "read"
            return counts
        read[label] = certificate
    by_key = {}
    for label, certificate in read.items():
        if certificate.ski is not None:
            by_key.setdefault(certificate.ski, []).append(label)
    # The pairs and the octets of their names are counted before any pair
    # is built.
    subjects = {key: sum(len(read[label].subject) for label in labels) for key, labels in by_key.items()}
    for certificate in read.values():
        if certificate.aki in by_key:
            number = len(by_key[certificate.aki])
            counts["pairs found"] += number
            counts["work"] += number * len(certificate.issuer) + subjects[certificate.aki]
    if counts["pairs found"] > most_pairs:
        counts["unavailable"] = "pairs"
        return counts
    if counts["work"] > most_work:
        counts["unavailable"] = "work"
        return counts
    distinct = {}
    for certificate in read.values():
        if certificate.aki in by_key:
            distinct[certificate.issuer] = certificate.issuer_attributes
            for label in by_key[certificate.aki]:
                distinct[read[label].subject] = read[label].subject_attributes
    counts["attributes"] = sum(distinct.values())
    del distinct
    if counts["attributes"] > most_attributes:
        counts["unavailable"] = "attributes"
        return counts
    parse = Names(cached_attributes)
    differing = counts["differing"]
    # Each distinct pair of names is compared once.
    compared = {}
    for label in sorted(read):
        certificate = read[label]
        if certificate.aki is None:
            continue
        counts["with authority key identifier"] += 1
        candidates = sorted(by_key.get(certificate.aki, []))
        if not candidates:
            continue
        counts["with candidate"] += 1
        equal = False
        for candidate in candidates:
            subject = read[candidate].subject
            counts["pairs"] += 1
            names = (certificate.issuer, subject)
            if names not in compared:
                row = difference(*names, parse=parse)
                ascii_only = row == "string type" and string_type_ascii(*names, parse=parse)
                result = compare(*names, parse=parse)
                cause = failure(parse(names[0])) if row == "equal" and result == UNDETERMINED else None
                compared[names] = (row, result, ascii_only, cause)
            row, result, ascii_only, cause = compared[names]
            counts[row] += 1
            if ascii_only:
                counts["string type ascii"] += 1
            equal = equal or result == EQUAL
            if result == UNDETERMINED:
                counts["rule undetermined"] += 1
                if row == "equal":
                    counts["identical undetermined"] += 1
                    counts["identical " + cause] += 1
            elif row != "equal":
                counts["rule " + result] += 1
            if row != "equal" or result != EQUAL:
                counts["differing total"] += 1
                if len(differing) < most_listed:
                    differing.append((label, candidate, row, result))
        if not equal:
            counts["without equal candidate"] += 1
    return counts


def section(counts):
    """The section of the report, as lines of Markdown."""
    unavailable = {
        "certificates": f"more than {counts['most certificates']:,} files were found.",
        "read": f"the names and key identifiers of the certificates read hold more than {counts['most read']:,} "
                f"octets.",
        "pairs": f"{counts['pairs found']:,} pairs of certificate and issuer candidate were found, more than the "
                 f"budget of {counts['most pairs']:,}.",
        "work": f"the {counts['pairs found']:,} pairs of certificate and issuer candidate hold {counts['work']:,} "
                f"octets of names, more than the budget of {counts['most work']:,}.",
        "attributes": f"the distinct names of the {counts['pairs found']:,} pairs of certificate and issuer "
                      f"candidate hold {counts['attributes']:,} attributes, more than the budget of "
                      f"{counts['most attributes']:,}.",
    }
    if counts["unavailable"] is not None:
        return [
            "## Name comparison",
            "",
            "The name comparison counts are not available: " + unavailable[counts["unavailable"]],
            "",
            f"Files not read by the name comparison: {counts['unreadable']}.",
        ]
    lines = [
        "## Name comparison",
        "",
        "Each certificate paired with every certificate whose subject key identifier equals the key identifier "
        "of its authority key identifier, and its issuer name compared with the subject name of that candidate: "
        "the counts of ADR-0032, decision 9. A name that differs only in string type has the same text in every "
        "value, read from each string type, whatever the types, BMPString against UTF8String included; the row "
        "below it counts those that differ only as PrintableString against UTF8String in ASCII text, the measure "
        "of the table of ADR-0032. The comparison of ADR-0032 is applied by the script "
        "`certificates-in-use-names.py` until #210 implements it in sigillum-pki, with a reader of certificates "
        f"of its own. At most {counts['most certificates']:,} files, holding at most "
        f"{counts['most read']:,} octets of names and key identifiers, are read, and only their names and key "
        f"identifiers are kept. "
        f"At most {counts['most pairs']:,} pairs, holding at most {counts['most work']:,} octets of names and "
        f"{counts['most attributes']:,} attributes in their distinct names, are compared; only the names of the "
        f"pairs are parsed, and kept for reuse up to {counts['cached attributes']:,} attributes. At most {counts['most listed']:,} pairs are listed.",
        "",
        "| Measure | Count |",
        "| --- | ---: |",
    ]
    rows = [
        ("Files not read by the name comparison", "unreadable"),
        ("Certificates with an authority key identifier that holds a key identifier", "with authority key identifier"),
        ("Certificates with at least one candidate", "with candidate"),
        ("Pairs of certificate and issuer candidate", "pairs"),
        ("Names equal octet for octet", "equal"),
        ("Names that differ only in string type, the same text", "string type"),
        ("... of which PrintableString against UTF8String, ASCII text only", "string type ascii"),
        ("Names that differ only in letter case or white space", "case or white space"),
        ("Names that differ otherwise", "other"),
        ("Comparisons that the rule of ADR-0032 gives as undetermined", "rule undetermined"),
        ("Pairs equal octet for octet that the rule gives as undetermined", "identical undetermined"),
        ("... because a value holds a prohibited code point", "identical prohibited"),
        ("... because a value cannot be read in its string type", "identical unreadable"),
        ("Pairs not equal octet for octet that the rule gives as equal", "rule equal"),
        ("Pairs not equal octet for octet that the rule gives as different", "rule different"),
        ("Certificates with candidates, none of them equal under the rule", "without equal candidate"),
    ]
    lines += [f"| {title} | {counts[key]} |" for title, key in rows]
    lines += ["", "Pairs whose names are not equal octet for octet, or that the rule does not give as equal:", ""]
    if counts["differing"]:
        lines += [
            "| Certificate | Candidate | Difference | Rule of ADR-0032 |",
            "| --- | --- | --- | --- |",
        ]
        lines += [f"| {a} | {b} | {row} | {result} |" for a, b, row, result in counts["differing"]]
        more = counts["differing total"] - len(counts["differing"])
        if more:
            lines += ["", f"And {more} more pairs."]
    else:
        lines.append("None.")
    return lines


def files(directory):
    """The label and the encoding of each file <name>.der of <directory>,
    read one at a time. A file that cannot be read, or that is larger than
    the limit, is given as empty, so that it is counted as not read."""
    for entry in sorted(os.listdir(directory)):
        if not entry.endswith(".der"):
            continue
        try:
            with open(os.path.join(directory, entry), "rb") as source:
                data = source.read(LARGEST + 1)
        except OSError:
            data = b""
        if len(data) > LARGEST:
            data = b""
        yield entry[:-len(".der")], data


def section_out_of_memory():
    return [
        "## Name comparison",
        "",
        f"The name comparison counts are not available: the script reached its limit of memory, "
        f"{MOST_MEMORY >> 30} GiB.",
    ]


def limit_memory():
    """Limits the address space of the script, where the platform allows
    it, as a backstop to the budgets."""
    if resource is None or not hasattr(resource, "RLIMIT_AS"):
        return
    try:
        _, hard = resource.getrlimit(resource.RLIMIT_AS)
        if hard == resource.RLIM_INFINITY or hard > MOST_MEMORY:
            resource.setrlimit(resource.RLIMIT_AS, (MOST_MEMORY, hard))
    except (ValueError, OSError):
        pass


def main(arguments):
    if len(arguments) != 1 or not os.path.isdir(arguments[0]):
        sys.stderr.write(__doc__)
        return 2
    limit_memory()
    try:
        lines = section(count(files(arguments[0])))
    except MemoryError:
        lines = section_out_of_memory()
    sys.stdout.write("".join(line + "\n" for line in lines))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
