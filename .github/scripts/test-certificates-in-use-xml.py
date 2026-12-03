"""Tests certificates-in-use-xml.py over random mutations of lists: each
mutation is read or refused with a defined error, and what is read keeps
the shape that certificates-in-use.sh expects.

Usage: test-certificates-in-use-xml.py <reader> <list>...

The mutations are drawn from a fixed seed, so a failure is reproduced by
running the test again; CERTIFICATES_IN_USE_MUTATIONS sets their number,
30000 by default. Prints the first mutation that fails, and exits with 1.
"""

import importlib.util
import os
import random
import sys
import tempfile
import xml.parsers.expat

# Markup that moves the reader between its states, and references that it
# decodes.
TOKENS = [
    b"<OtherTSLPointer>", b"</OtherTSLPointer>", b"<TSLLocation>", b"</TSLLocation>",
    b"<SchemeTerritory>", b"</SchemeTerritory>", b"<ns3:MimeType>", b"</ns3:MimeType>",
    b"<MimeType/>", b"<X509Certificate>", b"</X509Certificate>", b"<X509Certificate/>",
    b"<![CDATA[", b"]]>", b"<!--", b"-->", b"&#9;", b"&#10;", b"&#x0D;", b"&amp;", b"&lt;",
    b"&e;", b"<!DOCTYPE x>", b"<?xml version='1.0' encoding='ISO-8859-1'?>", b"\t", b"\n", b" ",
    b"\x00", b"\xff", " ".encode("utf-8"),
]
# Well-formed fragments, so that a mutation keeps the list readable and
# reaches the states of the reader.
FRAGMENTS = [
    b"<OtherTSLPointer></OtherTSLPointer>", b"<OtherTSLPointer><SchemeTerritory>Z</SchemeTerritory></OtherTSLPointer>",
    b"<TSLLocation>x</TSLLocation>", b"<SchemeTerritory>Y</SchemeTerritory>", b"<ns3:MimeType>m</ns3:MimeType>",
    b"<X509Certificate>QQ==</X509Certificate>", b"<X509Certificate/>", b"<![CDATA[c]]>", b"<!-- c -->",
    b"<a/>", b"&#9;", b"&#10;",
]
ALLOWED = (xml.parsers.expat.ExpatError, ValueError, LookupError, OSError)


def mutate(rng, data):
    data = bytearray(data)
    for _ in range(rng.randint(1, 8)):
        at = rng.randint(0, len(data))
        choice = rng.randrange(20)
        if choice < 8:
            data[at:at] = rng.choice(FRAGMENTS)
        elif choice < 13:
            data[at:at] = rng.choice(TOKENS)
        elif choice < 15 and data:
            data[min(at, len(data) - 1)] = rng.randrange(256)
        elif choice < 17:
            del data[at:at + rng.randint(1, 64)]
        elif choice < 19 and data:
            start = rng.randint(0, len(data) - 1)
            data[at:at] = data[start:start + rng.randint(1, 256)]
        else:
            del data[at:]
    return bytes(data)


def check(reader, path):
    """None when the list is read or refused as expected, else the fault."""
    allowed = ALLOWED + (reader.Refused,)
    try:
        lines = reader.pointers(path, 3)
    except allowed:
        pass
    except Exception as error:
        return f"pointers raised {error!r}"
    else:
        if len(lines) > 4:
            return f"pointers gave {len(lines)} pointers past the limit"
        for line in lines:
            fields = line.split("\t")
            if len(fields) != 3 or any(not f or f != f.strip() or any(c in f for c in "\r\n") for f in fields):
                return f"pointers gave the line {line!r}"
    try:
        values = reader.certificates(path, 5)
    except allowed + (reader.TooMany,):
        pass
    except Exception as error:
        return f"certificates raised {error!r}"
    else:
        if len(values) > 5:
            return f"certificates gave {len(values)} values past the limit"
        for value in values:
            if any(c in value for c in " \t\r\n"):
                return f"certificates gave the value {value!r}"
    return None


def main(arguments):
    if len(arguments) < 2:
        sys.stderr.write(__doc__)
        return 2
    spec = importlib.util.spec_from_file_location("reader", arguments[0])
    reader = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(reader)
    seeds = []
    for name in arguments[1:]:
        with open(name, "rb") as source:
            seeds.append(source.read())
    rng = random.Random(223)
    with tempfile.TemporaryDirectory() as scratch:
        path = os.path.join(scratch, "list.xml")
        for count in range(int(os.environ.get("CERTIFICATES_IN_USE_MUTATIONS", "30000"))):
            data = mutate(rng, rng.choice(seeds))
            with open(path, "wb") as target:
                target.write(data)
            fault = check(reader, path)
            if fault:
                sys.stderr.write(f"mutation {count}: {fault}\n{data!r}\n")
                return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
