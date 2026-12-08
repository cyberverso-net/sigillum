#!/usr/bin/env bash
# Tests certificates-in-use.sh without the network: the pointers of a list
# of trusted lists, the extraction of the certificates of trusted lists
# and of a root store, and the report. The lists and the root store are
# written here from certificates of testdata/pki, so no third-party
# certificate is used.
#
# Usage: test-certificates-in-use.sh [<decoder>]
#
# With <decoder>, the path of the example decode_certificates of
# sigillum-pki, built, the decoder is also run over two certificates of
# testdata/pki, a truncated one and a file larger than the size limit.
# Requires openssl.
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
root=$(cd "$here/../.." && pwd)
script=$here/certificates-in-use.sh
decoder=${1:-}
# The tests fetch from files only.
export CERTIFICATES_IN_USE_PROTOCOLS='=file'
scratch=$(mktemp -d)
trap 'rm -rf "$scratch"' EXIT
failures=0

fail() {
  echo "FAIL: $*" >&2
  failures=$((failures + 1))
}

# expect <description> <expected> <actual>
expect() {
  if [ "$2" != "$3" ]; then
    fail "$1: expected [$2], got [$3]"
  fi
}

# contains <description> <file> <fixed text>
contains() {
  if ! grep -qF -- "$3" "$2"; then
    fail "$1: [$3] not in $2"
  fi
}

# The DER of a PEM certificate of testdata/pki, and its body in base64 on
# one line.
der() { openssl x509 -in "$root/testdata/pki/$1.pem" -outform DER; }
body() { der "$1" | base64 | tr -d '\n'; }
sha() { der "$1" | sha256 | cut -c1-64; }
sha256() {
  if command -v sha256sum > /dev/null; then sha256sum; else shasum -a 256; fi
}

root_ca=$(body root-ca)
tab=$'\t'
ca_rsa=$(body ca-rsa)
signer=$(body signer-p256)

# Pointers: the territory of the list of lists itself before them,
# namespace prefixes, attributes, whitespace, lists of another type, and
# elements of the same names after them.
cat > "$scratch/lotl.xml" << EOF
<?xml version="1.0" encoding="UTF-8"?>
<TrustServiceStatusList xmlns="http://uri.etsi.org/02231/v2#">
  <SchemeInformation>
    <SchemeTerritory>EU</SchemeTerritory>
    <TSLLocation>https://lotl.example/eu-lotl.xml</TSLLocation>
  </SchemeInformation>
  <PointersToOtherTSL>
    <!-- <OtherTSLPointer><TSLLocation>https://commented.example/tsl.xml</TSLLocation></OtherTSLPointer> -->
    <OtherTSLPointer>
      <TSLLocation	Id="aa">
        https://aa.example/tsl.xml
      </TSLLocation>
      <AdditionalInformation>
        <OtherInformation><SchemeTerritory>AA</SchemeTerritory></OtherInformation>
        <OtherInformation><ns3:MimeType>application/vnd.etsi.tsl+xml</ns3:MimeType></OtherInformation>
      </AdditionalInformation>
    </OtherTSLPointer>
    <OtherTSLPointer>
      <TSLLocation>https://lotl.example/eu-lotl.xml</TSLLocation>
      <AdditionalInformation>
        <OtherInformation><SchemeTerritory>EU</SchemeTerritory></OtherInformation>
        <OtherInformation><ns3:MimeType>application/vnd.etsi.tsl+xml</ns3:MimeType></OtherInformation>
      </AdditionalInformation>
    </OtherTSLPointer>
    <tsl:OtherTSLPointer>
      <tsl:TSLLocation>https://bb.example/tsl.pdf</tsl:TSLLocation>
      <tsl:AdditionalInformation>
        <tsl:OtherInformation><tsl:SchemeTerritory>BB</tsl:SchemeTerritory></tsl:OtherInformation>
        <tsl:OtherInformation><ns3:MimeType>application/pdf</ns3:MimeType></tsl:OtherInformation>
      </tsl:AdditionalInformation>
    </tsl:OtherTSLPointer>
    <tsl:OtherTSLPointer>
      <tsl:TSLLocation>https://bb.example/tsl.xml</tsl:TSLLocation>
      <tsl:AdditionalInformation>
        <tsl:OtherInformation><tsl:SchemeTerritory>BB</tsl:SchemeTerritory></tsl:OtherInformation>
        <tsl:OtherInformation><ns3:MimeType>application/vnd.etsi.tsl+xml</ns3:MimeType></tsl:OtherInformation>
      </tsl:AdditionalInformation>
    </tsl:OtherTSLPointer>
    <OtherTSLPointer
    >
      <TSLLocation><![CDATA[https://cd.example/tsl.xml]]></TSLLocation>
      <AdditionalInformation>
        <OtherInformation><SchemeTerritory>C&#x44;</SchemeTerritory></OtherInformation>
        <OtherInformation><ns3:MimeType
        /></OtherInformation>
      </AdditionalInformation>
    </OtherTSLPointer
    >
    <ns3:MimeType>application/after-the-pointer</ns3:MimeType>
    <OtherTSLPointer>
      <TSLLocation>https://fw.example/tsl.xml</TSLLocation>
      <TSLLocation>https://second.example/tsl.xml</TSLLocation>
      <SchemeTerritory>FW</SchemeTerritory>
      <SchemeTerritory>SECOND</SchemeTerritory>
    </OtherTSLPointer>
    <OtherTSLPointer>
      <TSLLocation>https://ne.example/<OtherTSLPointer><SchemeTerritory>XX</SchemeTerritory></OtherTSLPointer>tsl.xml</TSLLocation>
      <SchemeTerritory>NE</SchemeTerritory>
    </OtherTSLPointer>
    <OtherTSLPointer>
      <TSLLocation>https://nt.example/tsl.xml?a=1&amp;b=2</TSLLocation>
      <AdditionalInformation>
        <OtherInformation><ns3:MimeType>application/vnd.etsi.tsl+xml</ns3:MimeType></OtherInformation>
      </AdditionalInformation>
    </OtherTSLPointer>
    <OtherTSLPointer>
      <AdditionalInformation>
        <OtherInformation><SchemeTerritory>GG</SchemeTerritory></OtherInformation>
        <OtherInformation><ns3:MimeType>application/vnd.etsi.tsl+xml</ns3:MimeType></OtherInformation>
      </AdditionalInformation>
    </OtherTSLPointer>
    <OtherTSLPointer>
      <TSLLocation>https://ee.example/tsl.xml</TSLLocation>
      <AdditionalInformation>
        <OtherInformation><SchemeTerritory>EE</SchemeTerritory></OtherInformation>
      </AdditionalInformation>
    </OtherTSLPointer>
  </PointersToOtherTSL>
  <Trailer><SchemeTerritory>ZZ</SchemeTerritory><TSLLocation>https://zz.example</TSLLocation><ns3:MimeType>application/decoy</ns3:MimeType></Trailer>
  <ds:Signature><ds:KeyInfo><ds:X509Data><ds:X509Certificate>$root_ca</ds:X509Certificate></ds:X509Data></ds:KeyInfo></ds:Signature>
</TrustServiceStatusList>
EOF
expect "pointers" "$(printf 'AA\thttps://aa.example/tsl.xml\tapplication/vnd.etsi.tsl+xml\nEU\thttps://lotl.example/eu-lotl.xml\tapplication/vnd.etsi.tsl+xml\nBB\thttps://bb.example/tsl.pdf\tapplication/pdf\nBB\thttps://bb.example/tsl.xml\tapplication/vnd.etsi.tsl+xml\nCD\thttps://cd.example/tsl.xml\tnone\nFW\thttps://fw.example/tsl.xml\tnone\nNE\thttps://ne.example/XXtsl.xml\tnone\nnone\thttps://nt.example/tsl.xml?a=1&b=2\tapplication/vnd.etsi.tsl+xml\nGG\tnone\tapplication/vnd.etsi.tsl+xml\nEE\thttps://ee.example/tsl.xml\tnone')" \
  "$("$script" pointers "$scratch/lotl.xml")"

# Fetching, from files: the list of trusted lists points to itself, to a
# list in PDF, to two lists in XML of one territory, to a list that does
# not exist, to lists whose territories are not file names or name the
# root store, to a list with a MIME type with parameters, to a location
# that curl would read as an option, and to a location of a protocol
# that is not allowed.
lists=$scratch/lists
mkdir -p "$lists"
pointer() {
  printf '<OtherTSLPointer><TSLLocation>%s</TSLLocation><AdditionalInformation>' "$1"
  printf '<OtherInformation><SchemeTerritory>%s</SchemeTerritory></OtherInformation>' "$2"
  printf '<OtherInformation><ns3:MimeType>%s</ns3:MimeType></OtherInformation>' "$3"
  printf '</AdditionalInformation></OtherTSLPointer>\n'
}
xml=application/vnd.etsi.tsl+xml
{
  echo '<TrustServiceStatusList><PointersToOtherTSL>'
  pointer "file://$lists/lotl.xml" EU "$xml"
  pointer "file://$lists/aa.pdf" AA application/pdf
  pointer "file://$lists/aa.xml" AA "$xml"
  pointer "file://$lists/aa-bis.xml" AA "$xml"
  pointer "file://$lists/missing.xml" CC "$xml"
  pointer "file://$lists/aa.xml" "../x" "$xml"
  pointer "file://$lists/aa.xml" "A|B" "application/pdf|x"
  pointer "file://$lists/aa.xml" Mozilla "$xml"
  pointer "file://$lists/aa.xml" DD "$xml;charset=UTF-8"
  pointer "-K$lists/aa.xml" EE "$xml"
  pointer "https://ff.example/tsl.xml" FF "$xml"
  pointer "file://$lists/aa.xml" "" "$xml"
  pointer "" GG "$xml"
  pointer "file://$lists/a[a-a].xml" JJ "$xml"
  pointer "file://$lists/aa.xml" HH ""
  printf '<OtherTSLPointer><TSLLocation>file://%s/aa.xml</TSLLocation><AdditionalInformation>' "$lists"
  printf '<OtherInformation><SchemeTerritory>II</SchemeTerritory></OtherInformation></AdditionalInformation></OtherTSLPointer>\n'
  echo '</PointersToOtherTSL></TrustServiceStatusList>'
} > "$lists/lotl.xml"
echo '<TrustServiceStatusList/>' > "$lists/aa.xml"
echo '<TrustServiceStatusList><X509Certificate/></TrustServiceStatusList>' > "$lists/aa-bis.xml"
cat "$root/testdata/pki/root-ca.pem" > "$lists/roots.pem"
fetched=$scratch/fetched
"$script" fetch "$fetched" "file://$lists/lotl.xml" "file://$lists/roots.pem"
expect "fetch sources" "$(printf '%s\t%s\t%s\n' \
  EU "file://$lists/lotl.xml" fetched \
  "AA (application/pdf)" "file://$lists/aa.pdf" "not fetched: not an XML list" \
  AA "file://$lists/aa.xml" fetched \
  AA-2 "file://$lists/aa-bis.xml" fetched \
  CC "file://$lists/missing.xml" "not fetched: curl exit 37" \
  ___x "file://$lists/aa.xml" fetched \
  "A_B (application/pdf|x)" "file://$lists/aa.xml" "not fetched: not an XML list" \
  Mozilla-2 "file://$lists/aa.xml" fetched \
  DD "file://$lists/aa.xml" fetched \
  EE "-K$lists/aa.xml" "not fetched: curl exit 1" \
  FF "https://ff.example/tsl.xml" "not fetched: curl exit 1" \
  none "file://$lists/aa.xml" fetched \
  GG none "not fetched: no location" \
  JJ "file://$lists/a[a-a].xml" "not fetched: curl exit 37" \
  "HH (none)" "file://$lists/aa.xml" "not fetched: no MIME type" \
  "II (none)" "file://$lists/aa.xml" "not fetched: no MIME type" \
  Mozilla "file://$lists/roots.pem" fetched)" "$(cat "$fetched/sources.tsv")"
expect "fetched files" "$(printf '%s\n' AA-2.xml AA.xml DD.xml EU.xml Mozilla-2.xml Mozilla.pem ___x.xml none.xml)" \
  "$(cd "$fetched/sources" && /bin/ls -1 | LC_ALL=C sort)"
for name in EU.xml AA.xml AA-2.xml Mozilla.pem; do
  [ -f "$fetched/sources/$name" ] || fail "fetch: $name not written"
done
[ ! -e "$fetched/sources/CC.xml" ] || fail "fetch: a list not fetched was written"
# A list of trusted lists that is fetched but points to no list fails the
# run, after the root store is fetched.
echo '<TrustServiceStatusList/>' > "$lists/empty-lotl.xml"
if "$script" fetch "$scratch/no-pointer" "file://$lists/empty-lotl.xml" "file://$lists/roots.pem" 2> /dev/null; then
  fail "fetch of a list of lists without pointers succeeded"
fi
expect "fetch without pointers" "$(printf '%s\t%s\t%s\n' \
  EU "file://$lists/empty-lotl.xml" "fetched, no pointer found" \
  Mozilla "file://$lists/roots.pem" fetched)" "$(cat "$scratch/no-pointer/sources.tsv")"
# A list of trusted lists that points to more lists than the limit fails
# the run, fetches none of them, and fetches the root store still.
if CERTIFICATES_IN_USE_MAX_LISTS=3 "$script" fetch "$scratch/too-many" "file://$lists/lotl.xml" "file://$lists/roots.pem" 2> /dev/null; then
  fail "fetch of more lists than the limit succeeded"
fi
expect "fetch beyond the limit" "$(printf '%s\t%s\t%s\n' \
  EU "file://$lists/lotl.xml" "fetched, more than 3 pointers" \
  Mozilla "file://$lists/roots.pem" fetched)" "$(cat "$scratch/too-many/sources.tsv")"
# Parsing stops past the limit: what follows is not read.
{
  sed '$d' "$lists/lotl.xml"
  echo '<OtherTSLPointer><Unclosed></OtherTSLPointer>'
} > "$lists/long-lotl.xml"
if CERTIFICATES_IN_USE_MAX_LISTS=3 "$script" fetch "$scratch/long" "file://$lists/long-lotl.xml" "file://$lists/roots.pem" 2> /dev/null; then
  fail "fetch of a long list of lists succeeded"
fi
expect "parsing stops past the limit" "fetched, more than 3 pointers" "$(sed -n 1p "$scratch/long/sources.tsv" | cut -f3)"
# A list of trusted lists that is not well-formed, or that declares a
# document type, is not read, and fails the run after the root store is
# fetched.
echo '<TrustServiceStatusList><OtherTSLPointer>' > "$lists/broken-lotl.xml"
printf '<!DOCTYPE x [<!ENTITY a "%s">]>\n<TrustServiceStatusList>%s</TrustServiceStatusList>\n' \
  "file://$lists/aa.xml" "$(pointer '&a;' AA "$xml")" > "$lists/doctype-lotl.xml"
for kind in broken doctype; do
  if "$script" fetch "$scratch/$kind" "file://$lists/$kind-lotl.xml" "file://$lists/roots.pem" 2> /dev/null; then
    fail "fetch of a $kind list of lists succeeded"
  fi
  expect "fetch of a $kind list of lists" "$(printf '%s\t%s\t%s\n' \
    EU "file://$lists/$kind-lotl.xml" "fetched, not read as XML" \
    Mozilla "file://$lists/roots.pem" fetched)" "$(cat "$scratch/$kind/sources.tsv")"
done
# A limit that is not a number is a usage error.
if CERTIFICATES_IN_USE_MAX_LISTS=abc "$script" fetch "$scratch/bad-limit" "file://$lists/lotl.xml" "file://$lists/roots.pem" 2> /dev/null; then
  fail "fetch with a limit that is not a number succeeded"
fi
[ ! -e "$scratch/bad-limit" ] || fail "fetch with a limit that is not a number fetched"
# A MIME type or a territory of 1 MB is cut where the name of the source
# is built: the MIME type at 256 octets, with the cut noted, and not
# within a character of UTF-8, the territory at 64 octets. Three lists
# of one territory are named with a counter. A location longer than
# 4,096 octets is not fetched.
big=$(head -c 1000000 /dev/zero | tr '\0' 'm')
m255=$(head -c 255 /dev/zero | tr '\0' 'm')
long_location=file://$lists/$(head -c 5000 /dev/zero | tr '\0' 'x')
{
  echo '<TrustServiceStatusList><PointersToOtherTSL>'
  pointer "file://$lists/aa.xml" KK "$big"
  pointer "file://$lists/none.xml" "$(head -c 1000000 /dev/zero | tr '\0' 'T')" "$xml"
  pointer "file://$lists/aa.xml" LL "${m255}$(printf '\303\251')mm"
  pointer "file://$lists/aa.xml" AA "$xml"
  pointer "file://$lists/aa.xml" AA "$xml"
  pointer "file://$lists/aa.xml" AA "$xml"
  pointer "$long_location" MM "$xml"
  echo '</PointersToOtherTSL></TrustServiceStatusList>'
} > "$lists/big-lotl.xml"
"$script" fetch "$scratch/big" "file://$lists/big-lotl.xml" "file://$lists/roots.pem"
long_territory=$(head -c 64 /dev/zero | tr '\0' 'T')
expect "fetch with a MIME type and a territory of 1 MB" "$(printf '%s\t%s\t%s\n' \
  EU "file://$lists/big-lotl.xml" fetched \
  "KK ($(head -c 256 /dev/zero | tr '\0' 'm') (truncated, 1000000 octets))" "file://$lists/aa.xml" "not fetched: not an XML list" \
  "$long_territory" "file://$lists/none.xml" "not fetched: curl exit 37" \
  "LL ($m255 (truncated, 259 octets))" "file://$lists/aa.xml" "not fetched: not an XML list" \
  AA "file://$lists/aa.xml" fetched \
  AA-2 "file://$lists/aa.xml" fetched \
  AA-3 "file://$lists/aa.xml" fetched \
  MM "$long_location" "not fetched: location longer than 4,096 octets" \
  Mozilla "file://$lists/roots.pem" fetched)" "$(cat "$scratch/big/sources.tsv")"
# A list of trusted lists that cannot be fetched is named, and the root
# store is fetched still.
"$script" fetch "$scratch/no-lotl" "file://$lists/none.xml" "file://$lists/roots.pem"
expect "fetch without the list of lists" "$(printf '%s\t%s\t%s\n' \
  EU "file://$lists/none.xml" "not fetched: curl exit 37" \
  Mozilla "file://$lists/roots.pem" fetched)" "$(cat "$scratch/no-lotl/sources.tsv")"

# Extraction: a certificate split over lines, a duplicate within a list
# and across sources, a value that is not base64, and sources that were
# not fetched.
run=$scratch/run
mkdir -p "$run/sources"
cp "$scratch/lotl.xml" "$run/sources/EU.xml"
{
  echo '<TrustServiceStatusList><TrustServiceProviderList>'
  echo "<DigitalId><X509Certificate>"
  echo "$ca_rsa" | fold -w 64
  echo "</X509Certificate></DigitalId>"
  echo "<DigitalId><X509Certificate><![CDATA[$ca_rsa]]></X509Certificate></DigitalId>"
  echo "<!-- <DigitalId><X509Certificate>$(body ca-expired)</X509Certificate></DigitalId> -->"
  echo "<DigitalId><X509Certificate>$root_ca</X509Certificate></DigitalId>"
  echo "<DigitalId><X509Certificate>not*base64</X509Certificate></DigitalId>"
  echo "<DigitalId><X509Certificate></X509Certificate></DigitalId>"
  echo "<DigitalId><X509Certificate${tab}Id=\"s\">${signer:0:40}&#13;&#10;${signer:40:40}&#xD;&#xA; ${signer:80}</X509Certificate></DigitalId>"
  echo "<DigitalId><X509Certificate>${root_ca:0:40}&#9;&#x0D;&#32;${root_ca:40}</X509Certificate
  ></DigitalId>"
  echo "<DigitalId><X509Certificate
  />${root_ca}</DigitalId>"
  echo '</TrustServiceProviderList></TrustServiceStatusList>'
} > "$run/sources/AA.xml"
{
  cat "$root/testdata/pki/root-ca.pem"
  printf -- '-----BEGIN CERTIFICATE-----\n%s\n' "${ca_rsa:0:64}"
  cat "$root/testdata/pki/signer-p256.pem"
  printf -- '-----BEGIN CERTIFICATE-----\n%s\n' "${root_ca:0:64}"
} > "$run/sources/Mozilla.pem"
printf '<TrustServiceStatusList><X509Certificate>%s</X509Certificate>' "$ca_rsa" > "$run/sources/XX.xml"
printf '<!DOCTYPE TrustServiceStatusList>\n<TrustServiceStatusList><X509Certificate>%s</X509Certificate></TrustServiceStatusList>\n' \
  "$ca_rsa" > "$run/sources/YY.xml"
# A certificate left by an earlier run in the same directory.
mkdir -p "$run/certificates"
printf stale > "$run/certificates/stale.der"
printf '%s\t%s\t%s\n' \
  EU https://lotl.example/eu-lotl.xml fetched \
  AA https://aa.example/tsl.xml fetched \
  XX https://xx.example/tsl.xml fetched \
  YY https://yy.example/tsl.xml fetched \
  BB https://bb.example/tsl.pdf "not fetched: not an XML list" \
  CC https://cc.example/tsl.xml "not fetched: curl exit 6" \
  Mozilla https://roots.example/cacert.pem fetched > "$run/sources.tsv"
"$script" extract "$run"
[ ! -e "$run/certificates/stale.der" ] || fail "extract kept a certificate of an earlier run"
expect "distinct certificates" 3 "$(find "$run/certificates" -name '*.der' | wc -l | tr -d ' ')"
for name in root-ca ca-rsa signer-p256; do
  if ! der "$name" | cmp -s - "$run/certificates/$(sha "$name").der"; then
    fail "extract: $name is not kept as its DER"
  fi
done
expect "membership" "$(printf '%s\tAA\n%s\tAA\n%s\tAA\n%s\tEU\n%s\tMozilla\n%s\tMozilla' \
  "$(sha ca-rsa)" "$(sha root-ca)" "$(sha signer-p256)" "$(sha root-ca)" "$(sha root-ca)" "$(sha signer-p256)" | sort)" \
  "$(sort "$run/membership.tsv")"
expect "values not in base64" "$(printf 'AA\t3\nMozilla\t2')" "$(cat "$run/unreadable.tsv")"
expect "sources not read" "$(printf 'XX\tnot read as XML\nYY\tnot read as XML')" "$(cat "$run/malformed.tsv")"
# A source that holds more values than the limit is not read: none of
# its values is kept.
CERTIFICATES_IN_USE_MAX_VALUES=5 "$script" extract "$run"
expect "sources over the limit" "$(printf 'AA\tmore than 5 values\nXX\tnot read as XML\nYY\tnot read as XML')" \
  "$(cat "$run/malformed.tsv")"
expect "membership over the limit" "$(printf '%s\tEU\n%s\tMozilla\n%s\tMozilla' \
  "$(sha root-ca)" "$(sha root-ca)" "$(sha signer-p256)" | sort)" "$(sort "$run/membership.tsv")"
# At the limit, a source is read: AA holds 8 values, Mozilla 4.
CERTIFICATES_IN_USE_MAX_VALUES=8 "$script" extract "$run"
expect "sources at the limit" "$(printf 'XX\tnot read as XML\nYY\tnot read as XML')" "$(cat "$run/malformed.tsv")"
CERTIFICATES_IN_USE_MAX_VALUES=7 "$script" extract "$run"
expect "sources one past the limit" "$(printf 'AA\tmore than 7 values\nXX\tnot read as XML\nYY\tnot read as XML')" \
  "$(cat "$run/malformed.tsv")"
CERTIFICATES_IN_USE_MAX_VALUES=4 "$script" extract "$run"
expect "root store at the limit" "$(printf 'AA\tmore than 4 values\nXX\tnot read as XML\nYY\tnot read as XML')" \
  "$(cat "$run/malformed.tsv")"
CERTIFICATES_IN_USE_MAX_VALUES=3 "$script" extract "$run"
expect "root store over the limit" "$(printf 'AA\tmore than 3 values\nXX\tnot read as XML\nYY\tnot read as XML\nMozilla\tmore than 3 values')" \
  "$(cat "$run/malformed.tsv")"
for most in x 1234567890; do
  if CERTIFICATES_IN_USE_MAX_VALUES=$most "$script" extract "$run" 2> /dev/null; then
    fail "extract with the limit $most succeeded"
  fi
done
"$script" extract "$run"

# Extraction fails when no certificate is found at all.
empty=$scratch/empty
mkdir -p "$empty/sources"
# Values left by an interrupted run are not read for a source without a
# file.
printf 'EU\thttps://lotl.example/eu-lotl.xml\tnot fetched: curl exit 6\nZZ\thttps://zz.example/tsl.xml\tfetched\n' > "$empty/sources.tsv"
printf '%s\n' "$root_ca" > "$empty/values"
if "$script" extract "$empty" 2> /dev/null; then
  fail "extract with no certificate succeeded"
fi

# Report, from a decoded list written here: the root CA accepted, the CA
# accepted with two records, the signer refused, a file that is not a
# certificate refused with the same message, and a certificate whose
# subject holds a vertical bar refused with a message that holds one and
# a backslash.
printf 'not a certificate' > "$run/certificates/$(printf x | sha256 | cut -c1-64).der"
printf '%s\tMozilla\n' "$(printf x | sha256 | cut -c1-64)" >> "$run/membership.tsv"
# The extensions of the certificates written here are pinned, not left to
# the defaults of OpenSSL: a subject key identifier and an authority key
# identifier that holds it.
printf '[req]\ndistinguished_name = dn\nx509_extensions = ext\n[dn]\n[ext]\nsubjectKeyIdentifier = hash\nauthorityKeyIdentifier = keyid:always\n' \
  > "$scratch/req.cnf"
openssl req -x509 -config "$scratch/req.cnf" -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$scratch/bar.key" \
  -subj '/CN=a|b' -days 1 -outform DER -out "$scratch/bar.der" 2> /dev/null
bar=$(sha256 < "$scratch/bar.der" | cut -c1-64)
cp "$scratch/bar.der" "$run/certificates/$bar.der"
printf '%s\tEU\n' "$bar" >> "$run/membership.tsv"
openssl req -x509 -config "$scratch/req.cnf" -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$scratch/empty.key" \
  -subj '/' -days 1 -outform DER -out "$scratch/empty.der" 2> /dev/null
empty_name=$(sha256 < "$scratch/empty.der" | cut -c1-64)
cp "$scratch/empty.der" "$run/certificates/$empty_name.der"
printf '%s\tEU\n' "$empty_name" >> "$run/membership.tsv"
{
  printf '%s\taccepted\t\n' "$run/certificates/$(sha root-ca).der"
  printf '%s\taccepted\tExplicitDefault@10,CharacterSet@20\n' "$run/certificates/$(sha ca-rsa).der"
  printf '%s\trefused\tMalformed\tthe walk found a truncated value\n' "$run/certificates/$(sha signer-p256).der"
  printf '%s\trefused\tMalformed\tthe walk found a truncated value\n' "$run/certificates/$(printf x | sha256 | cut -c1-64).der"
  printf '%s\trefused\tNotSupported\t%s\n' "$run/certificates/$bar.der" 'the value a|b\c'
  printf '%s\trefused\tMalformed\tthe issuer is empty\n' "$run/certificates/$empty_name.der"
} > "$run/decoded.tsv"
"$script" report "$run" "$run/decoded.tsv" > "$run/report.md"
report=$run/report.md
# The top of the report names every source not fetched or not read, in
# the order of sources.tsv.
expect "top of the report" "$(printf '%s\n' \
  "# Certificates in use" \
  "" \
  "Sources not fetched or not read, whose certificates no count of this report includes:" \
  "" \
  "- \`XX\`, \`https://xx.example/tsl.xml\`: fetched, not read as XML." \
  "- \`YY\`, \`https://yy.example/tsl.xml\`: fetched, not read as XML." \
  "- \`CC\`, \`https://cc.example/tsl.xml\`: not fetched, curl exit 6 (the host was not resolved)." \
  "" \
  "Pointers to lists in a format other than XML, such as PDF, are not fetched and are not listed here.")" \
  "$(sed -n 1,9p "$report")"
# Every source fetched and read.
cp -R "$run" "$scratch/whole"
awk -F '\t' '$3 == "fetched"' "$run/sources.tsv" > "$scratch/whole/sources.tsv"
: > "$scratch/whole/malformed.tsv"
"$script" report "$scratch/whole" "$run/decoded.tsv" > "$scratch/whole.md"
expect "top of the report, every source" "$(printf '%s\n' "# Certificates in use" "" "Every source was fetched and read.")" \
  "$(sed -n 1,3p "$scratch/whole.md")"
# Every kind of source not fetched or not read: the list of lists fetched
# but without a pointer, a pointer without a location, a pointer without
# a MIME type, a source over the values limit, the root store not
# fetched, and locations written by a third party, which the report
# prints as text, never as Markdown or HTML, and on one line.
top=$scratch/top
cp -R "$run" "$top"
# shellcheck disable=SC2016 # backticks to print, not to run
injected='https://a/![t](https://evil/p.png) <b>x</b> `c` |d'
printf '%s\t%s\t%s\n' \
  EU https://lotl.example/eu-lotl.xml "fetched, no pointer found" \
  GG none "not fetched: no location" \
  "HH (none)" https://hh.example/tsl.xml "not fetched: no MIME type" \
  AA "$injected" fetched \
  XX $'`x\ry`' "not fetched: curl exit 60" \
  Mozilla https://roots.example/cacert.pem "not fetched: curl exit 37" > "$top/sources.tsv"
printf 'AA\tmore than 5 values\n' > "$top/malformed.tsv"
: > "$top/unreadable.tsv"
"$script" report "$top" "$run/decoded.tsv" > "$top/report.md"
expect "top of the report, every kind" "$(printf '%s\n' \
  "# Certificates in use" \
  "" \
  "Sources not fetched or not read, whose certificates no count of this report includes:" \
  "" \
  "- \`EU\`, \`https://lotl.example/eu-lotl.xml\`: fetched, no pointer found." \
  "- \`GG\`, no location: not fetched, no location." \
  "- \`HH (none)\`, \`https://hh.example/tsl.xml\`: not fetched, no MIME type." \
  "- \`AA\`, \`\`$injected\`\`: fetched, more than 5 values." \
  "- \`XX\`, \`\` \`x y\` \`\`: not fetched, curl exit 60 (the server certificate was not verified)." \
  "- \`Mozilla\`, \`https://roots.example/cacert.pem\`: not fetched, curl exit 37." \
  "")" "$(sed -n 1,11p "$top/report.md")"
contains "injected location in the table" "$top/report.md" \
  "| \`AA\` | \`\`https://a/![t](https://evil/p.png) <b>x</b> \`c\` \\|d\`\` | fetched, more than 5 values | 3 | 1 |"
contains "location with a backtick and a control character in the table" "$top/report.md" \
  "| \`XX\` | \`\` \`x y\` \`\` | not fetched: curl exit 60 | 0 | 0 |"
contains "no location in the table" "$top/report.md" "| \`GG\` | no location | not fetched: no location | 0 | 0 |"
expect "one line per source" 6 "$(grep -c '^- ' "$top/report.md")"
# The list of lists not fetched, and the root store over the values
# limit.
printf '%s\t%s\t%s\n' \
  EU https://lotl.example/eu-lotl.xml "not fetched: curl exit 6" \
  Mozilla https://roots.example/cacert.pem fetched > "$top/sources.tsv"
printf 'Mozilla\tmore than 3 values\n' > "$top/malformed.tsv"
"$script" report "$top" "$run/decoded.tsv" > "$top/report.md"
expect "top of the report, no list of lists" "$(printf '%s\n' \
  "# Certificates in use" \
  "" \
  "Sources not fetched or not read, whose certificates no count of this report includes:" \
  "" \
  "- \`EU\`, \`https://lotl.example/eu-lotl.xml\`: not fetched, curl exit 6 (the host was not resolved), so no trusted list was fetched." \
  "- \`Mozilla\`, \`https://roots.example/cacert.pem\`: fetched, more than 3 values." \
  "")" "$(sed -n 1,7p "$top/report.md")"
# A value of 200,000 backticks is written at once, cut to 4,096 octets,
# its backticks replaced by apostrophes, and a location of spaces only is
# not padded.
long=$(head -c 200000 /dev/zero | tr '\0' '`')
printf '%s\t%s\t%s\n' \
  EU https://lotl.example/eu-lotl.xml fetched \
  AA "$long" "not fetched: curl exit 6" \
  BB "   " "not fetched: curl exit 6" \
  Mozilla https://roots.example/cacert.pem fetched > "$top/sources.tsv"
: > "$top/malformed.tsv"
started=$(date +%s)
"$script" report "$top" "$run/decoded.tsv" > "$top/report.md"
elapsed=$(($(date +%s) - started))
[ "$elapsed" -le 10 ] || fail "report with a long run of backticks took $elapsed seconds"
cut=\`$(head -c 4096 /dev/zero | tr '\0' "'")\`
expect "long run of backticks" \
  "- \`AA\`, $cut (backticks replaced) (truncated, 200000 octets): not fetched, curl exit 6 (the host was not resolved)." \
  "$(sed -n 5p "$top/report.md")"
contains "long run of backticks in the table" "$top/report.md" \
  "| \`AA\` | $cut (backticks replaced) (truncated, 200000 octets) | not fetched: curl exit 6 | 3 | 1 |"
expect "spaces only" "- \`BB\`, \`   \`: not fetched, curl exit 6 (the host was not resolved)." "$(sed -n 6p "$top/report.md")"
# The functions that write third-party text, run alone over octets.
unit() {
  (
    export LC_ALL=C
    eval "$(sed -n '/^shorten() {$/,/^}$/p; /^inert() {$/,/^}$/p' "$script")"
    "$@"
  )
}
cut_to() {
  shorten "$1" "$2"
  # shellcheck disable=SC2154 # set by shorten, loaded by unit
  printf '%s' "$shortened"
}
octets() { LC_ALL=C head -c "$1" /dev/zero | LC_ALL=C tr '\0' "$2"; }
a4094=$(octets 4094 a)
a4093=$(octets 4093 a)
a4092=$(octets 4092 a)
euro=$(printf '\342\202\254')
emoji=$(printf '\360\237\230\200')
expect "cut after the second octet of three" "$a4094" "$(unit cut_to 4096 "$a4094$euro")"
expect "cut after the second octet of four" "$a4094" "$(unit cut_to 4096 "$a4094$emoji")"
expect "cut after the third octet of four" "$a4093" "$(unit cut_to 4096 "$a4093$emoji")"
expect "cut after the fourth octet of four" "$a4092$emoji" "$(unit cut_to 4096 "$a4092${emoji}b")"
expect "continuation octets only, at 4,096" 4093 "$(unit cut_to 4096 "$(octets 5000 '\200')" | wc -c | tr -d ' ')"
expect "continuation octets only, at 256" 253 "$(unit cut_to 256 "$(octets 300 '\200')" | wc -c | tr -d ' ')"
expect "no cut" "$a4094$euro" "$(unit cut_to 4097 "$a4094$euro")"
# A run of 30 backticks gives a fence of 31; from 31 on, the backticks are
# replaced, so the fence never exceeds 32 backticks.
payload='![t](https://example.invalid/p.png) <b>x</b> [l](https://example.invalid/)'
expect "run of 30 backticks" "$(octets 31 '`')x$(octets 30 '`')$payload$(octets 31 '`')" \
  "$(unit inert "x$(octets 30 '`')$payload")"
expect "run of 31 backticks" "\`x$(octets 31 "'")$payload\` (backticks replaced)" \
  "$(unit inert "x$(octets 31 '`')$payload")"
expect "run of 200,000 backticks" "\`$(octets 4096 "'")\` (backticks replaced) (truncated, $((200000 + ${#payload})) octets)" \
  "$(unit inert "$(octets 200000 '`')$payload")"
for run_length in 30 31 79 80 1000 200000; do
  for mode in list table; do
    out=$(unit inert "x$(octets "$run_length" '`')$payload" "$mode")
    leading=${out%%[!\`]*}
    [ "${#leading}" -le 32 ] || fail "fence of ${#leading} backticks for a run of $run_length ($mode)"
  done
done
# A subject and an issuer written by a third party, with a backtick and
# the Markdown of an image, through name().
openssl req -x509 -config "$scratch/req.cnf" -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$scratch/mark.key" \
  -subj '/CN=a`b ![x](y)' -days 1 -outform DER -out "$scratch/mark.der" 2> /dev/null
marked=$(sha256 < "$scratch/mark.der" | cut -c1-64)
cp "$scratch/mark.der" "$top/certificates/$marked.der"
printf '%s\tEU\n' "$marked" >> "$top/membership.tsv"
cp "$run/decoded.tsv" "$top/decoded.tsv"
printf '%s\trefused\tMalformed\tthe issuer is empty\n' "$top/certificates/$marked.der" >> "$top/decoded.tsv"
"$script" report "$top" "$top/decoded.tsv" > "$top/report.md"
# shellcheck disable=SC2016 # backticks to print, not to run
contains "subject and issuer with Markdown" "$top/report.md" "| \`EU\` | $marked | "'``CN=a`b ![x](y)`` | ``CN=a`b ![x](y)`` |'
# Many values of 4,096 octets, of plain text, of vertical bars and of
# control characters, each written twice, in the paragraph and in the
# table, take little time.
{
  printf 'EU\thttps://lotl.example/eu-lotl.xml\tfetched\n'
  for i in $(seq 1 50); do
    printf 'P%s\t%s\tnot fetched: curl exit 6\n' "$i" "$(head -c 4096 /dev/zero | tr '\0' 'a')"
    printf 'Q%s\t%s\tnot fetched: curl exit 6\n' "$i" "$(head -c 4096 /dev/zero | tr '\0' '|')"
    printf 'R%s\t%s\tnot fetched: curl exit 6\n' "$i" "$(head -c 4096 /dev/zero | tr '\0' '\r')"
  done
  printf 'Mozilla\thttps://roots.example/cacert.pem\tfetched\n'
} > "$top/sources.tsv"
: > "$top/malformed.tsv"
started=$(date +%s)
"$script" report "$top" "$top/decoded.tsv" > "$top/report.md"
elapsed=$(($(date +%s) - started))
[ "$elapsed" -le 30 ] || fail "report with 150 values of 4,096 octets took $elapsed seconds"
# shellcheck disable=SC2016 # backticks to match, not to run
expect "values of 4,096 octets" 150 "$(grep -c '^- `[PQR][0-9]*`' "$top/report.md")"
contains "vertical bars" "$top/report.md" "| \`Q1\` | \`$(head -c 4096 /dev/zero | tr '\0' '|' | sed 's/|/\\|/g')\` |"
contains "control characters" "$top/report.md" "- \`R1\`, \`$(head -c 4096 /dev/zero | tr '\0' ' ')\`: not fetched"
# The cut at 4,096 octets does not split a sequence of UTF-8.
printf 'EU\t%s%s\tnot fetched: curl exit 6\n' "$(head -c 4095 /dev/zero | tr '\0' 'a')" $'\xc3\xa9' > "$top/sources.tsv"
"$script" report "$top" "$top/decoded.tsv" > "$top/report.md"
expect "cut before a sequence of UTF-8" \
  "- \`EU\`, \`$(head -c 4095 /dev/zero | tr '\0' 'a')\` (truncated, 4097 octets): not fetched, curl exit 6 (the host was not resolved), so no trusted list was fetched." \
  "$(sed -n 5p "$top/report.md")"
# A source whose name holds a MIME type of 1 MB, cut by fetch, does not
# stop the report.
sed -n 2p "$scratch/big/sources.tsv" > "$top/sources.tsv"
"$script" report "$top" "$top/decoded.tsv" > "$top/report.md" || fail "report with a long MIME type failed"
contains "long MIME type" "$top/report.md" "(truncated, 1000000 octets))\` | \`file://"
contains "sources header" "$report" "| Source | Location | Status | Certificates | Refused |"
contains "EU row" "$report" "| \`EU\` | \`https://lotl.example/eu-lotl.xml\` | fetched | 3 | 2 |"
contains "AA row" "$report" "| \`AA\` | \`https://aa.example/tsl.xml\` | fetched, 3 values not in base64 | 3 | 1 |"
contains "XX row" "$report" "| \`XX\` | \`https://xx.example/tsl.xml\` | fetched, not read as XML | 0 | 0 |"
contains "YY row" "$report" "| \`YY\` | \`https://yy.example/tsl.xml\` | fetched, not read as XML | 0 | 0 |"
contains "BB row" "$report" "| \`BB\` | \`https://bb.example/tsl.pdf\` | not fetched: not an XML list | 0 | 0 |"
contains "CC row" "$report" "| \`CC\` | \`https://cc.example/tsl.xml\` | not fetched: curl exit 6 | 0 | 0 |"
contains "Mozilla row" "$report" "| \`Mozilla\` | \`https://roots.example/cacert.pem\` | fetched, 2 values not in base64 | 3 | 2 |"
contains "total row" "$report" "| All sources, distinct | | | 6 | 4 |"
contains "refusals header" "$report" "| Kind | Message | Certificates | Per source |"
contains "refusal count" "$report" "| Malformed | the walk found a truncated value | 2 | \`AA\` 1, \`Mozilla\` 2 |"
# shellcheck disable=SC2016 # backticks to print, not to run
contains "escaped message" "$report" '| NotSupported | the value a\|b\\c | 1 | `EU` 1 |'
contains "escaped subject" "$report" "| \`EU\` | $bar | \`CN=a\\|b\` | \`CN=a\\|b\` |"
contains "empty names" "$report" "| \`EU\` | $empty_name | empty | empty |"
contains "records" "$report" "| CharacterSet | 1 |"
contains "records" "$report" "| ExplicitDefault | 1 |"
contains "accepted with a record" "$report" "Accepted with a record: 1."
contains "refused heading" "$report" "### Malformed: the walk found a truncated value"
subject=$(openssl x509 -in "$root/testdata/pki/signer-p256.pem" -noout -subject -nameopt RFC2253 | sed 's/^subject= *//')
issuer=$(openssl x509 -in "$root/testdata/pki/signer-p256.pem" -noout -issuer -nameopt RFC2253 | sed 's/^issuer= *//')
contains "refused signer" "$report" "| \`Mozilla\` | $(sha signer-p256) | \`$subject\` | \`$issuer\` |"
contains "refused file" "$report" "| \`Mozilla\` | $(printf x | sha256 | cut -c1-64) | not read by OpenSSL | not read by OpenSSL |"
# The name comparison of ADR-0032: the RSA CA pairs with the root CA, and
# each certificate written here with itself; every name is equal octet
# for octet. The file that is not a certificate is not read.
pairs=3
contains "name comparison heading" "$report" "## Name comparison"
contains "name comparison files" "$report" "| Files not read by the name comparison | 1 |"
contains "name comparison pairs" "$report" "| Pairs of certificate and issuer candidate | $pairs |"
contains "name comparison equal" "$report" "| Names equal octet for octet | $pairs |"
contains "name comparison other" "$report" "| Names that differ otherwise | 0 |"
contains "name comparison undetermined" "$report" "| Comparisons that the rule of ADR-0032 gives as undetermined | 0 |"
# The counts are informational: when they cannot be computed, the report
# says so and the run goes on.
mkdir -p "$scratch/broken"
printf '#!/bin/sh\nexit 1\n' > "$scratch/broken/python3"
chmod +x "$scratch/broken/python3"
if PATH="$scratch/broken:$PATH" "$script" report "$run" "$run/decoded.tsv" > "$scratch/broken.md" 2> /dev/null; then
  contains "name comparison not computed" "$scratch/broken.md" "The name comparison counts could not be computed"
  contains "report without the name comparison" "$scratch/broken.md" "| All sources, distinct | | | 6 | 4 |"
else
  fail "report with a broken name comparison failed"
fi
# A name comparison that runs past its time limit is stopped, and the
# report says so.
printf '#!/bin/sh\nexec sleep 30\n' > "$scratch/broken/python3"
if PATH="$scratch/broken:$PATH" CERTIFICATES_IN_USE_NAMES_TIMEOUT=1 "$script" report "$run" "$run/decoded.tsv" \
  > "$scratch/slow.md" 2> /dev/null; then
  contains "name comparison past its time limit" "$scratch/slow.md" "The name comparison counts could not be computed"
else
  fail "report with a slow name comparison failed"
fi
# A time limit that is not a whole number of seconds from 1 is ignored,
# and the default applies.
for seconds in 0 abc 1234567 -5; do
  if CERTIFICATES_IN_USE_NAMES_TIMEOUT=$seconds "$script" report "$run" "$run/decoded.tsv" > "$scratch/limit.md" 2> /dev/null; then
    contains "time limit $seconds" "$scratch/limit.md" "| Pairs of certificate and issuer candidate | $pairs |"
  else
    fail "report with the time limit $seconds failed"
  fi
done
# A certificate missing from the decoded list is a broken run.
grep -v "$(sha root-ca)" "$run/decoded.tsv" > "$run/partial.tsv"
if "$script" report "$run" "$run/partial.tsv" > /dev/null 2>&1; then
  fail "report with a certificate not decoded succeeded"
fi

# The reader of XML, over mutations of the lists written here.
python3 -I "$here/test-certificates-in-use-xml.py" "$here/certificates-in-use-xml.py" \
  "$scratch/lotl.xml" "$lists/lotl.xml" "$run/sources/AA.xml" || fail "mutations of the lists"

# The name comparison counts, over names and certificates built by the
# test.
python3 -I "$here/test-certificates-in-use-names.py" "$here/certificates-in-use-names.py" || fail "name comparison counts"

# Nesting up to 64 elements is read, deeper is refused.
for depth in 64 65; do
  python3 -I -c 'import sys; n = int(sys.argv[1]) - 1; print("<a>" * n + "<X509Certificate>QQ==</X509Certificate>" + "</a>" * n)' \
    "$depth" > "$scratch/deep.xml"
  code=0
  python3 -I "$here/certificates-in-use-xml.py" certificates "$scratch/deep.xml" 5 > "$scratch/deep.out" 2> /dev/null || code=$?
  if [ "$depth" -eq 64 ]; then
    expect "nesting of 64" "0 QQ==" "$code $(cat "$scratch/deep.out")"
  else
    expect "nesting of 65" "1 " "$code $(cat "$scratch/deep.out")"
  fi
done
# A list in an encoding that expat does not read, or that is not known,
# is refused with one line, not a trace.
for encoding in Shift_JIS UTH-8; do
  printf '<?xml version="1.0" encoding="%s"?>\n<a/>\n' "$encoding" > "$scratch/encoding.xml"
  code=0
  python3 -I "$here/certificates-in-use-xml.py" certificates "$scratch/encoding.xml" 5 2> "$scratch/encoding.err" || code=$?
  expect "encoding $encoding" 1 "$code"
  expect "encoding $encoding, message" 1 "$(wc -l < "$scratch/encoding.err" | tr -d ' ')"
done

# Usage errors.
for args in "" "pointers" "extract" "report $run" "unknown $run"; do
  # shellcheck disable=SC2086
  if "$script" $args > /dev/null 2>&1; then
    fail "usage [$args] succeeded"
  fi
done

# The decoder, over certificates of testdata/pki, a truncated one and a
# file larger than the size limit.
if [ -n "$decoder" ]; then
  der root-ca > "$scratch/root-ca.der"
  der signer-p256 > "$scratch/signer.der"
  head -c 100 "$scratch/root-ca.der" > "$scratch/truncated.der"
  # Larger than the default limit of 64 KiB for a certificate.
  head -c 70000 /dev/zero > "$scratch/large.der"
  printf '%s\n' "$scratch/root-ca.der" "$scratch/signer.der" "$scratch/truncated.der" "$scratch/large.der" | "$decoder" > "$scratch/decoded.tsv"
  expect "decoder lines" 4 "$(wc -l < "$scratch/decoded.tsv" | tr -d ' ')"
  expect "decoder root" "$(printf '%s\taccepted\t' "$scratch/root-ca.der")" "$(sed -n 1p "$scratch/decoded.tsv")"
  expect "decoder signer" "$(printf '%s\taccepted\t' "$scratch/signer.der")" "$(sed -n 2p "$scratch/decoded.tsv")"
  expect "decoder truncated" "$scratch/truncated.der	refused	Malformed" "$(sed -n 3p "$scratch/decoded.tsv" | cut -f1-3)"
  expect "decoder large" "$scratch/large.der	refused	LimitExceeded" "$(sed -n 4p "$scratch/decoded.tsv" | cut -f1-3)"
  if printf '%s\n' "$scratch/missing.der" | "$decoder" > /dev/null 2>&1; then
    fail "decoder on a missing file succeeded"
  fi
fi

if [ "$failures" -gt 0 ]; then
  echo "$failures failures" >&2
  exit 1
fi
echo "certificates-in-use.sh: all tests passed"
