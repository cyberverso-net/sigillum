"""Reads the XML of a trusted list for certificates-in-use.sh, with the
expat parser of the Python standard library.

Usage:
  certificates-in-use-xml.py pointers <file> <most>
    Prints the pointers of a list of trusted lists (ETSI TS 119 612), one
    per line: territory, location and MIME type, separated by tabs, each
    "none" when the pointer does not give it. Stops reading after
    <most> + 1 pointers, so that a longer list is not read whole.
  certificates-in-use-xml.py certificates <file> <most>
    Prints the value of every X509Certificate element, one per line,
    without whitespace. Prints nothing, and exits with 3, when the file
    holds more than <most> values, and stops reading there.

Elements are matched by their local name, whatever their namespace
prefix. Prints nothing, and exits with 1, when the file cannot be read,
is not well-formed XML, nests elements deeper than 64, or declares a
document type, so that no entity other than those predefined by XML is
ever expanded. Exits with 2 on a usage error.
"""

import re
import sys
import xml.parsers.expat

CHUNK = 1 << 16
# The lists in use nest 17 elements at most.
DEEPEST = 64
WHITESPACE = re.compile(r"[ \t\r\n]+")
FIELDS = ("SchemeTerritory", "TSLLocation", "MimeType")


class Refused(Exception):
    pass


class Enough(Exception):
    pass


class TooMany(Exception):
    pass


def local(name):
    return name.rsplit(":", 1)[-1]


def refuse(*_):
    raise Refused("a document type is declared")


def parse(path, start, end, text):
    parser = xml.parsers.expat.ParserCreate()
    # Entities are declared only within a document type: refusing it
    # refuses them.
    parser.StartDoctypeDeclHandler = refuse
    depth = 0

    def opened(name, _):
        nonlocal depth
        depth += 1
        if depth > DEEPEST:
            raise Refused(f"elements nest deeper than {DEEPEST}")
        start(local(name))

    def closed(name):
        nonlocal depth
        depth -= 1
        end(local(name))

    parser.StartElementHandler = opened
    parser.EndElementHandler = closed
    parser.CharacterDataHandler = text
    with open(path, "rb") as source:
        while True:
            chunk = source.read(CHUNK)
            parser.Parse(chunk, not chunk)
            if not chunk:
                return


def pointers(path, most):
    found = []
    pointer = None
    field = None
    # The schema does not nest pointers: a pointer within a pointer, even
    # within one of its fields, is read as part of the outer pointer.
    depth = 0

    def start(name):
        nonlocal pointer, field, depth
        if name == "OtherTSLPointer":
            depth += 1
            if pointer is None:
                pointer = {}
        elif pointer is not None and name in FIELDS and field is None and name not in pointer:
            field = name
            pointer[name] = []

    def end(name):
        nonlocal pointer, field, depth
        if name == field:
            field = None
        elif name == "OtherTSLPointer":
            depth -= 1
            if depth > 0:
                return
            found.append(
                tuple(WHITESPACE.sub(" ", "".join(pointer.get(f, []))).strip() or "none" for f in FIELDS)
            )
            pointer = None
            if len(found) > most:
                raise Enough

    def text(data):
        if field is not None:
            pointer[field].append(data)

    try:
        parse(path, start, end, text)
    except Enough:
        pass
    return ["\t".join(fields) for fields in found]


def certificates(path, most):
    found = []
    value = None

    def start(name):
        nonlocal value
        if name == "X509Certificate" and value is None:
            value = []

    def end(name):
        nonlocal value
        if name == "X509Certificate" and value is not None:
            found.append(WHITESPACE.sub("", "".join(value)))
            value = None
            if len(found) > most:
                raise TooMany

    def text(data):
        if value is not None:
            value.append(data)

    parse(path, start, end, text)
    return found


def main(arguments):
    if len(arguments) == 3 and arguments[2].isascii() and arguments[2].isdigit() and arguments[0] == "pointers":
        lines = pointers(arguments[1], int(arguments[2]))
    elif len(arguments) == 3 and arguments[2].isascii() and arguments[2].isdigit() and arguments[0] == "certificates":
        lines = certificates(arguments[1], int(arguments[2]))
    else:
        sys.stderr.write(__doc__)
        return 2
    sys.stdout.buffer.write("".join(line + "\n" for line in lines).encode("utf-8"))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except TooMany:
        sys.stderr.write(f"certificates-in-use-xml.py: {sys.argv[2]}: more than {sys.argv[3]} values\n")
        sys.exit(3)
    # A ValueError or a LookupError is an encoding that expat does not read,
    # or that is not known.
    except (Refused, xml.parsers.expat.ExpatError, ValueError, LookupError, OSError) as error:
        sys.stderr.write(f"certificates-in-use-xml.py: {sys.argv[2]}: {error}\n")
        sys.exit(1)
