"""Counts how the issuer names of the certificates in use compare with
the subject names of their issuer candidates, for certificates-in-use.sh,
with the Python standard library only.

Usage:
  certificates-in-use-names.py <directory>
    Reads every file <name>.der of <directory>, pairs each certificate
    with every certificate whose subject key identifier equals the key
    identifier of its authority key identifier, itself included, and
    prints, in Markdown, the counts of ADR-0032, decision 9, and the
    pairs whose names are not equal octet for octet. A file that is not
    read as a certificate is counted, and left out of the pairs.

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
    are the same but encoded in another order.
The rows describe the pairs; they do not decide a match. The comparison
of ADR-0032, decisions 1 to 4, then gives each pair as equal, different
or undetermined.

Until #210 implements the comparison of ADR-0032 in sigillum-pki, this
script applies it here; #210 replaces compare() with the comparison of
the library.

Exits with 2 on a usage error.
"""

import os
import sys
from collections import namedtuple

# The certificate decoder of sigillum-pki reads at most 64 KiB.
LARGEST = 1 << 16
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

Certificate = namedtuple("Certificate", "issuer subject ski aki")
# One attribute of a name: its type, as the contents of the object
# identifier, the tag of its value, the contents of the value, and the
# encoding of the value.
Attribute = namedtuple("Attribute", "kind tag contents encoding")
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


def elements(data, start, end):
    """The elements from <start> to <end>, as (tag, start of the element,
    start of the contents, end)."""
    found = []
    at = start
    while at < end:
        tag, contents, after = element(data, at, end)
        found.append((tag, at, contents, after))
        at = after
    return found


def expect(found, index, tag):
    if index >= len(found) or found[index][0] != tag:
        raise Unreadable(f"element {index} is not of tag {tag:#x}")
    return found[index]


def parse_name(data):
    """The relative distinguished names of the encoding of a name."""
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
            attributes.append(
                Attribute(kind, value_tag, data[value_contents:value_end], data[value_at:value_end])
            )
        if not attributes:
            raise Unreadable("empty relative distinguished name")
        relatives.append(Relative(data[at:after], attributes))
    return relatives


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
    tbs = elements(data, start, end)
    index = 1 if tbs and tbs[0][0] == 0xA0 else 0
    expect(tbs, index, 0x02)
    expect(tbs, index + 1, 0x30)
    _, issuer_at, _, issuer_end = expect(tbs, index + 2, 0x30)
    expect(tbs, index + 3, 0x30)
    _, subject_at, _, subject_end = expect(tbs, index + 4, 0x30)
    expect(tbs, index + 5, 0x30)
    issuer = bytes(data[issuer_at:issuer_end])
    subject = bytes(data[subject_at:subject_end])
    parse_name(issuer)
    parse_name(subject)
    ski = aki = None
    seen = set()
    for tag, _, contents, after in tbs[index + 6:]:
        if tag != 0xA3:
            continue
        inner = elements(data, contents, after)
        if len(inner) != 1 or inner[0][0] != 0x30:
            raise Unreadable("extensions")
        for tag, _, at, last in elements(data, inner[0][2], inner[0][3]):
            parts = elements(data, at, last) if tag == 0x30 else []
            if len(parts) not in (2, 3) or parts[0][0] != 0x06 or parts[-1][0] != 0x04:
                raise Unreadable("extension")
            kind = bytes(data[parts[0][2]:parts[0][3]])
            if kind in seen:
                raise Unreadable("extension present twice")
            seen.add(kind)
            # Only the values of the key identifiers are read.
            if kind not in (SUBJECT_KEY_IDENTIFIER, AUTHORITY_KEY_IDENTIFIER):
                continue
            value = elements(data, parts[-1][2], parts[-1][3])
            if kind == SUBJECT_KEY_IDENTIFIER:
                if len(value) != 1 or value[0][0] != 0x04:
                    raise Unreadable("subject key identifier")
                ski = bytes(data[value[0][2]:value[0][3]])
            elif kind == AUTHORITY_KEY_IDENTIFIER:
                if len(value) != 1 or value[0][0] != 0x30:
                    raise Unreadable("authority key identifier")
                for tag, _, at, last in elements(data, value[0][2], value[0][3]):
                    if tag == 0x80:
                        aki = bytes(data[at:last])
    return Certificate(issuer, subject, ski, aki)


# The rows of the pairs.

def text(attribute):
    """The text of a value, or None when its type is not a string type or
    it is not read."""
    codec = DECODERS.get(attribute.tag)
    if codec is None:
        return None
    try:
        return bytes(attribute.contents).decode(codec)
    except UnicodeDecodeError:
        return None


def folded(attribute):
    value = text(attribute)
    if value is None:
        return (attribute.tag, bytes(attribute.contents))
    return (attribute.tag, " ".join(value.casefold().split()))


def typeless(attribute):
    value = text(attribute)
    return ("text", value) if value is not None else (attribute.tag, bytes(attribute.contents))


def raw(attribute):
    return (attribute.tag, bytes(attribute.contents))


def alike(a, b, key):
    """Whether two parsed names are alike under <key>: the same relative
    distinguished names, in order, each compared as a set of attributes."""
    if len(a) != len(b):
        return False
    for x, y in zip(a, b):
        if sorted((p.kind, key(p)) for p in x.attributes) != sorted((q.kind, key(q)) for q in y.attributes):
            return False
    return True


def difference(issuer, subject):
    """The row of a pair: "equal", "string type", "case or white space" or
    "other"."""
    if issuer == subject:
        return "equal"
    a, b = parse_name(issuer), parse_name(subject)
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
    ascii_case = (
        a.tag in (PRINTABLE, UTF8)
        and b.tag in (PRINTABLE, UTF8)
        and all(0x20 <= octet <= 0x7E for octet in a.contents)
        and all(0x20 <= octet <= 0x7E for octet in b.contents)
    )
    if ascii_case:
        return EQUAL if prepared(a.contents) == prepared(b.contents) else DIFFERENT
    return EQUAL if a.encoding == b.encoding else UNDETERMINED


def compare(issuer, subject):
    """Decisions 1 and 2: "equal", "different" or "undetermined"."""
    if issuer == subject:
        return EQUAL
    a, b = parse_name(issuer), parse_name(subject)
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
            # attributes over the same set of types.
            results.append(EQUAL if x.encoding == y.encoding else UNDETERMINED)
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

def count(certificates):
    """The counts over (label, encoding) pairs."""
    counts = {key: 0 for key in (
        "certificates", "unreadable", "with authority key identifier", "with candidate", "pairs",
        "equal", "string type", "case or white space", "other",
        "rule equal", "rule different", "rule undetermined", "without equal candidate",
    )}
    read = {}
    for label, data in certificates:
        counts["certificates"] += 1
        try:
            read[label] = read_certificate(data)
        except Unreadable:
            counts["unreadable"] += 1
    by_key = {}
    for label, certificate in read.items():
        if certificate.ski is not None:
            by_key.setdefault(certificate.ski, []).append(label)
    differing = []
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
            row = difference(certificate.issuer, subject)
            result = compare(certificate.issuer, subject)
            counts[row] += 1
            equal = equal or result == EQUAL
            if row != "equal":
                counts["rule " + result] += 1
                differing.append((label, candidate, row, result))
        if not equal:
            counts["without equal candidate"] += 1
    counts["differing"] = differing
    return counts


def section(counts):
    """The section of the report, as lines of Markdown."""
    lines = [
        "## Name comparison",
        "",
        "Each certificate paired with every certificate whose subject key identifier equals its authority key "
        "identifier, and its issuer name compared with the subject name of that candidate: the counts of "
        "ADR-0032, decision 9. The comparison of ADR-0032 is applied by the script "
        "`certificates-in-use-names.py` until #210 implements it in sigillum-pki.",
        "",
        "| Measure | Count |",
        "| --- | ---: |",
    ]
    rows = [
        ("Files not read as a certificate", "unreadable"),
        ("Certificates with an authority key identifier", "with authority key identifier"),
        ("Certificates with at least one candidate", "with candidate"),
        ("Pairs of certificate and issuer candidate", "pairs"),
        ("Names equal octet for octet", "equal"),
        ("Names that differ only in string type", "string type"),
        ("Names that differ only in letter case or white space", "case or white space"),
        ("Names that differ otherwise", "other"),
        ("Comparisons that the rule of ADR-0032 gives as undetermined", "rule undetermined"),
        ("Pairs not equal octet for octet that the rule gives as equal", "rule equal"),
        ("Pairs not equal octet for octet that the rule gives as different", "rule different"),
        ("Certificates with candidates, none of them equal under the rule", "without equal candidate"),
    ]
    lines += [f"| {title} | {counts[key]} |" for title, key in rows]
    lines += ["", "Pairs whose names are not equal octet for octet:", ""]
    if counts["differing"]:
        lines += [
            "| Certificate | Candidate | Difference | Rule of ADR-0032 |",
            "| --- | --- | --- | --- |",
        ]
        lines += [f"| {a} | {b} | {row} | {result} |" for a, b, row, result in counts["differing"]]
    else:
        lines.append("None.")
    return lines


def main(arguments):
    if len(arguments) != 1 or not os.path.isdir(arguments[0]):
        sys.stderr.write(__doc__)
        return 2
    directory = arguments[0]
    certificates = []
    for entry in sorted(os.listdir(directory)):
        if not entry.endswith(".der"):
            continue
        try:
            with open(os.path.join(directory, entry), "rb") as source:
                data = source.read(LARGEST + 1)
        except OSError:
            data = b""
        # A file larger than the limit is not read as a certificate.
        if len(data) > LARGEST:
            data = b""
        certificates.append((entry[:-len(".der")], data))
    sys.stdout.write("".join(line + "\n" for line in section(count(certificates))))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
