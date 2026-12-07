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

import importlib.util
import os
import random
import subprocess
import sys
import tempfile

UTF8 = 0x0C
PRINTABLE = 0x13
TELETEX = 0x14
IA5 = 0x16
BMP = 0x1E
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


def certificate(issuer, subject, ski=None, aki=None, extensions=None):
    extensions = list(extensions or [])
    if ski is not None:
        extensions.append(extension(SKI, tlv(0x04, ski)))
    if aki is not None:
        extensions.append(extension(AKI, seq(tlv(0x80, aki))))
    algorithm = seq(oid("1.2.840.10045.4.3.2"))
    tbs = seq(
        tlv(0xA0, tlv(0x02, b"\x02")),
        tlv(0x02, b"\x01"),
        algorithm,
        issuer,
        seq(tlv(0x17, b"260101000000Z"), tlv(0x17, b"270101000000Z")),
        subject,
        seq(seq(oid("1.2.840.10045.2.1")), tlv(0x03, b"\x00\x04")),
        *([tlv(0xA3, seq(*extensions))] if extensions else []),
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
        # RFC 4518, section 2.6.1: a value of spaces only is prepared as
        # the empty value.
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
    ]
    for description, issuer, subject, difference, result in cases:
        expect(f"difference, {description}", difference, m.difference(issuer, subject))
        expect(f"difference, {description}, reversed", difference, m.difference(subject, issuer))
        expect(f"comparison, {description}", result, m.compare(issuer, subject))
        expect(f"comparison, {description}, reversed", result, m.compare(subject, issuer))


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
        "certificates": 10,
        "unreadable": 1,
        "with authority key identifier": 7,
        "with candidate": 6,
        "pairs": 11,
        "equal": 3,
        "string type": 1,
        "case or white space": 2,
        "other": 5,
        "rule equal": 2,
        "rule different": 5,
        "rule undetermined": 1,
        "without equal candidate": 1,
    }
    for key, value in expected.items():
        expect(f"count of {key}", value, counts[key])
    expect("pairs not equal octet for octet", [
        ("equal", "renamed", "other", "different"),
        ("letter case", "renamed", "other", "different"),
        ("letter case", "root", "case or white space", "equal"),
        ("renamed", "renamed", "other", "different"),
        ("root", "renamed", "other", "different"),
        ("string type", "renamed", "other", "different"),
        ("string type", "root", "string type", "equal"),
        ("undetermined", "unicode ca", "case or white space", "undetermined"),
    ], counts["differing"])
    lines = m.section(counts)
    for line in [
        "| Pairs of certificate and issuer candidate | 11 |",
        "| Names equal octet for octet | 3 |",
        "| Names that differ only in string type | 1 |",
        "| Names that differ only in letter case or white space | 2 |",
        "| Names that differ otherwise | 5 |",
        "| Comparisons that the rule of ADR-0032 gives as undetermined | 1 |",
        "| Pairs not equal octet for octet that the rule gives as equal | 2 |",
        "| Pairs not equal octet for octet that the rule gives as different | 5 |",
        "| Certificates with candidates, none of them equal under the rule | 1 |",
        "| Files not read as a certificate | 1 |",
        "| letter case | root | case or white space | equal |",
    ]:
        if line not in lines:
            failures.append(f"section: {line!r} missing")


def test_main(m, path):
    with tempfile.TemporaryDirectory() as scratch:
        for label, der in corpus().items():
            with open(os.path.join(scratch, label.replace(" ", "-") + ".der"), "wb") as target:
                target.write(der)
        # A file of another extension is not read.
        with open(os.path.join(scratch, "notes.txt"), "wb") as target:
            target.write(b"x")
        done = subprocess.run([sys.executable, "-I", path, scratch], capture_output=True, check=False)
        expect("main exit", 0, done.returncode)
        out = done.stdout.decode("utf-8")
        for line in ["## Name comparison", "| Pairs of certificate and issuer candidate | 11 |",
                     "| Files not read as a certificate | 1 |", "| letter-case | root | case or white space | equal |"]:
            if line not in out.splitlines():
                failures.append(f"main: {line!r} missing")
        done = subprocess.run([sys.executable, "-I", path], capture_output=True, check=False)
        expect("main without a directory", 2, done.returncode)


def test_mutations(m):
    seeds = [der for der in corpus().values() if der.startswith(b"\x30")]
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


def main(arguments):
    if len(arguments) != 1:
        sys.stderr.write(__doc__)
        return 2
    spec = importlib.util.spec_from_file_location("names", arguments[0])
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    test_difference_and_comparison(m)
    test_ascii_range(m)
    test_read(m)
    test_counts(m)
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
