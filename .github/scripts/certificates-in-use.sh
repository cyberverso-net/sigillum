#!/usr/bin/env bash
# Gathers the certificates of the EU trusted lists and of a root store,
# and reports how the certificate decoder of sigillum-pki treats them.
# certificates-in-use.yml runs it on a schedule; only the step fetch uses
# the network.
#
# Usage:
#   certificates-in-use.sh pointers <list of trusted lists>
#     Prints the pointers of a list of trusted lists (ETSI TS 119 612),
#     one per line: territory, location and MIME type, separated by tabs,
#     each "none" when the pointer does not give it, and stops after one
#     more than CERTIFICATES_IN_USE_MAX_LISTS, 100 by default. Fails when
#     the list is not read as XML.
#   certificates-in-use.sh fetch <directory> <LOTL location> <root store location>
#     Downloads the list of trusted lists, every trusted list in XML that
#     it points to, and the root store in PEM, into <directory>/sources,
#     and writes <directory>/sources.tsv: the name of each source, its
#     location and whether it was fetched. A source that cannot be
#     fetched is named there, and does not stop the others. Fails, after
#     fetching the root store, when the list of trusted lists is fetched
#     but is not read as XML, points to no list, or holds more pointers
#     than CERTIFICATES_IN_USE_MAX_LISTS, in which case no list is
#     fetched.
#   certificates-in-use.sh extract <directory>
#     Writes each distinct certificate of the sources that were fetched,
#     every X509Certificate of a trusted list and every certificate of the
#     root store, to <directory>/certificates/<SHA-256>.der, the sources
#     of each to <directory>/membership.tsv, the count of values that are
#     not base64, per source, to <directory>/unreadable.tsv, and the
#     sources that are not read, with the reason, to
#     <directory>/malformed.tsv: a trusted list that is not read as XML,
#     and a source that holds more values than CERTIFICATES_IN_USE_MAX_VALUES,
#     5000 by default, none of which is then kept. Fails when no
#     certificate is found at all.
#   certificates-in-use.sh report <directory> <decoded>
#     Prints the report in Markdown, from <decoded>, the output of the
#     example decode_certificates of sigillum-pki over the certificates,
#     with the name comparison counts of ADR-0032 that
#     certificates-in-use-names.py gives. Fails when a certificate is
#     missing from <decoded>; never fails on the name comparison counts.
#
# A trusted list is read as XML by certificates-in-use-xml.py, with the
# expat parser of Python: one that is not well-formed or that declares a
# document type is not read.
#
# Exits with 2 on a usage error. Requires python3 for pointers, fetch,
# extract and the name comparison counts of report, timeout from GNU
# coreutils for the latter, curl for fetch, and openssl for report, which
# reads the subject and the issuer of refused certificates.
set -euo pipefail
# sort, uniq, comm and join compare octets alike.
export LC_ALL=C

usage() {
  sed -n '/^# Usage:/,/^# Exits/p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//' >&2
  exit 2
}

sha256() {
  if command -v sha256sum > /dev/null; then sha256sum; else shasum -a 256; fi
}

# xml <arguments>: runs certificates-in-use-xml.py, isolated from the
# environment and from the current directory.
xml() {
  if ! command -v python3 > /dev/null; then
    echo "certificates-in-use.sh: python3 is required" >&2
    exit 2
  fi
  python3 -I "$(dirname "${BASH_SOURCE[0]}")/certificates-in-use-xml.py" "$@"
}

# limit <variable> <default>: the limit set by the variable, or the
# default: on the pointers of a list of trusted lists, or on the values of
# a source.
limit() {
  local limit=${!1:-$2}
  [[ $limit =~ ^[0-9]{1,9}$ ]] || usage
  echo "$limit"
}

# download <location> <file>: prints the status of the source. The
# location is given to curl as one URL, never as an option nor as a
# pattern of several, with the protocols of CERTIFICATES_IN_USE_PROTOCOLS
# only, HTTPS and HTTP by default, a limit of 100 MiB, and at most 60
# seconds, without a retry, so that the 102 sources allowed at most stay
# within the limit of the job even when none answers.
download() {
  local status=0 protocols=${CERTIFICATES_IN_USE_PROTOCOLS:-=https,http}
  curl --silent --show-error --fail --location --connect-timeout 20 --max-time 60 \
    --proto "$protocols" --proto-redir "$protocols" --max-filesize 104857600 \
    --globoff --output "$2" --url "$1" 2> /dev/null || status=$?
  if [ "$status" -eq 0 ]; then
    echo fetched
  else
    rm -f "$2"
    echo "not fetched: curl exit $status"
  fi
}

fetch() {
  local dir=$1 lotl=$2 roots=$3 status territory location mime name broken=0 limit shortened base number
  limit=$(limit CERTIFICATES_IN_USE_MAX_LISTS 100)
  mkdir -p "$dir/sources"
  : > "$dir/sources.tsv"
  status=$(download "$lotl" "$dir/sources/EU.xml")
  if [ "$status" = fetched ]; then
    if ! xml pointers "$dir/sources/EU.xml" "$limit" > "$dir/pointers.tsv"; then
      status="fetched, not read as XML"
      broken=1
    elif [ ! -s "$dir/pointers.tsv" ]; then
      status="fetched, no pointer found"
      broken=1
    elif [ "$(wc -l < "$dir/pointers.tsv")" -gt "$limit" ]; then
      status="fetched, more than $limit pointers"
      broken=1
    fi
  fi
  printf 'EU\t%s\t%s\n' "$lotl" "$status" >> "$dir/sources.tsv"
  if [ "$status" = fetched ]; then
    while IFS=$'\t' read -r territory location mime; do
      # The list of trusted lists points to itself.
      [ "$location" = "$lotl" ] && continue
      # The name of a source is a file name: letters, digits, _ and -.
      # The territory is cut at 64 octets, and the MIME type below at 256
      # octets, with that cut noted, so that the name of a source stays
      # short.
      territory=${territory:0:64}
      name=${territory//[^A-Za-z0-9_-]/_}
      name=${name:-none}
      case $mime in
        none)
          name="$name (none)"
          status="not fetched: no MIME type"
          ;;
        *xml*)
          # A further list in XML of one territory, or a territory that
          # names the root store, is numbered from 2.
          base=$name
          number=1
          while [ "$name" = Mozilla ] || grep -qxF -- "$name" < <(cut -f1 "$dir/sources.tsv"); do
            number=$((number + 1))
            name=$base-$number
          done
          if [ "$location" = none ]; then
            status="not fetched: no location"
          elif [ "${#location}" -gt 4096 ]; then
            status="not fetched: location longer than 4,096 octets"
          else
            status=$(download "$location" "$dir/sources/$name.xml")
          fi
          ;;
        *)
          shorten 256 "$mime"
          if [ "${#mime}" -gt 256 ]; then shortened="$shortened (truncated, ${#mime} octets)"; fi
          name="$name ($shortened)"
          status="not fetched: not an XML list"
          ;;
      esac
      printf '%s\t%s\t%s\n' "$name" "$location" "$status" >> "$dir/sources.tsv"
    done < "$dir/pointers.tsv"
  fi
  status=$(download "$roots" "$dir/sources/Mozilla.pem")
  printf 'Mozilla\t%s\t%s\n' "$roots" "$status" >> "$dir/sources.tsv"
  if [ "$broken" -eq 1 ]; then
    echo "certificates-in-use.sh: the list of trusted lists is not usable: $(sed -n 1p "$dir/sources.tsv" | cut -f3)" >&2
    exit 1
  fi
}

# keep <directory> <source> <base64>: writes the certificate, or returns 1
# when the value is empty or not base64.
keep() {
  local dir=$1 source=$2 der hash
  der=$(mktemp)
  if ! printf '%s' "$3" | base64 -d > "$der" 2> /dev/null || [ ! -s "$der" ]; then
    rm -f "$der"
    return 1
  fi
  hash=$(sha256 < "$der" | cut -c1-64)
  mv "$der" "$dir/certificates/$hash.der"
  printf '%s\t%s\n' "$hash" "$source" >> "$dir/membership.tsv"
}

extract() {
  local dir=$1 name location status value unreadable file most code
  [ -f "$dir/sources.tsv" ] || usage
  most=$(limit CERTIFICATES_IN_USE_MAX_VALUES 5000)
  rm -rf "$dir/certificates"
  mkdir -p "$dir/certificates"
  : > "$dir/membership.tsv"
  : > "$dir/unreadable.tsv"
  : > "$dir/malformed.tsv"
  rm -f "$dir/values"
  while IFS=$'\t' read -r name location status; do
    [ "$status" = fetched ] || continue
    unreadable=0
    file=$dir/sources/$name.xml
    if [ -f "$file" ]; then
      code=0
      xml certificates "$file" "$most" > "$dir/values" || code=$?
      case $code in
        0) ;;
        3) printf '%s\tmore than %s values\n' "$name" "$most" >> "$dir/malformed.tsv" ;;
        *) printf '%s\tnot read as XML\n' "$name" >> "$dir/malformed.tsv" ;;
      esac
    fi
    file=$dir/sources/$name.pem
    if [ -f "$file" ]; then
      # A block without its end line counts as a value not in base64.
      awk '/-----BEGIN CERTIFICATE-----/ { if (inside) print ""; body = ""; inside = 1; next }
           /-----END CERTIFICATE-----/ { if (inside) print body; inside = 0; next }
           inside { gsub(/[ \t\r]/, ""); body = body $0 }
           END { if (inside) print "" }' "$file" > "$dir/values"
      if [ "$(wc -l < "$dir/values")" -gt "$most" ]; then
        printf '%s\tmore than %s values\n' "$name" "$most" >> "$dir/malformed.tsv"
        : > "$dir/values"
      fi
    fi
    if [ -f "$dir/values" ]; then
      while IFS= read -r value; do
        keep "$dir" "$name" "$value" || unreadable=$((unreadable + 1))
      done < "$dir/values"
      rm -f "$dir/values"
    fi
    if [ "$unreadable" -gt 0 ]; then
      printf '%s\t%s\n' "$name" "$unreadable" >> "$dir/unreadable.tsv"
    fi
  done < "$dir/sources.tsv"
  sort -u -o "$dir/membership.tsv" "$dir/membership.tsv"
  if [ ! -s "$dir/membership.tsv" ]; then
    echo "certificates-in-use.sh: no certificate was found in any source" >&2
    exit 1
  fi
}

# cell <text>: the text as the cell of a Markdown table, with backslashes
# and vertical bars escaped.
cell() {
  local text=${1//\\/\\\\}
  printf '%s' "${text//|/\\|}"
}

# shorten <octets> <text>: sets shortened to the text, cut to at most
# <octets> octets, and moved back by up to three octets so that the cut
# does not split a sequence of UTF-8.
shorten() {
  local at=$1 back=0
  shortened=$2
  [ "${#2}" -gt "$at" ] || return 0
  while [ "$back" -lt 3 ]; do
    case ${2:at:1} in
      [$'\x80'-$'\xbf']) at=$((at - 1)) back=$((back + 1)) ;;
      *) break ;;
    esac
  done
  shortened=${2:0:at}
}

# inert <text> [table]: text written by a third party, such as a location
# or a name, as a code span, so that no Markdown or HTML in it takes
# effect: a text longer than 4,096 octets is cut there, as shorten does,
# and followed by "(truncated, N octets)" after the span; each control
# character, a line break among them, becomes a space; the fence is one
# backtick longer than the longest run of backticks in the text, unless
# that run holds 31 backticks or more, in which case every backtick
# becomes an apostrophe, "(backticks replaced)" follows the span and the
# fence is one backtick, since GitHub does not read a fence of more than
# 80 backticks; and a space pads a text that starts or ends with a
# backtick or a space, unless it holds spaces only. With "table", vertical bars are escaped
# for the cell of a table, which unescapes them before it reads the code
# span. An empty text is "empty". Each step is one pass over the text,
# by tr, awk or sed, since the substitutions of bash 3.2 take time
# quadratic in the length of the text.
inert() {
  local text tick='`' fence='`' pad='' more='' replaced='' longest shortened
  if [ -z "$1" ]; then
    printf 'empty'
    return
  fi
  shorten 4096 "$1"
  text=$shortened
  if [ "${#1}" -gt 4096 ]; then more=" (truncated, ${#1} octets)"; fi
  if [[ $text == *[[:cntrl:]]* ]]; then
    text=$(printf '%s' "$text" | tr '[:cntrl:]' ' ')
  fi
  if [[ $text == *"$tick"* ]]; then
    longest=$(printf '%s' "$text" | tr -c "$tick" '\n' | awk '{ if (length > m) m = length } END { print m + 0 }')
    if [ "$longest" -ge 31 ]; then
      text=$(printf '%s' "$text" | tr "$tick" "'")
      replaced=' (backticks replaced)'
    else
      fence=$(printf "%$((longest + 1))s" '' | tr ' ' "$tick")
    fi
  fi
  if [[ $text == *[^\ ]* && ($text == [\`\ ]* || $text == *[\`\ ]) ]]; then pad=' '; fi
  if [ "${2:-}" = table ] && [[ $text == *'|'* ]]; then
    text=$(printf '%s' "$text" | sed 's/|/\\|/g')
  fi
  printf '%s%s%s%s%s%s%s' "$fence" "$pad" "$text" "$pad" "$fence" "$replaced" "$more"
}

# place <location> [table]: a location as inert text, or "no location"
# when the pointer gives none.
place() {
  if [ "$1" = none ]; then printf 'no location'; else inert "$1" "${2:-}"; fi
}

# name <field> <file>: the subject or the issuer of a certificate in DER,
# as a cell: "empty" for an empty name, "not read by OpenSSL" when OpenSSL
# does not read the certificate, the name as inert text otherwise.
name() {
  local text
  if ! text=$(openssl x509 -inform DER -in "$2" -noout "-$1" -nameopt RFC2253 2> /dev/null); then
    cell "not read by OpenSSL"
    return
  fi
  # LibreSSL writes a space after the equals sign.
  text=${text#"$1="}
  text=${text# }
  inert "$text" table
}

# names <certificates>: the section of the name comparison counts of
# ADR-0032, from certificates-in-use-names.py, which is stopped after
# CERTIFICATES_IN_USE_NAMES_TIMEOUT seconds, a whole number from 1 to
# 999999, or 600 when the variable holds anything else, and killed 10
# seconds later if it has not stopped. The counts are informational: when
# they cannot be computed in time, the section says so, the error goes
# to standard error, and the report goes on.
names() {
  local section seconds=${CERTIFICATES_IN_USE_NAMES_TIMEOUT:-600}
  [[ $seconds =~ ^[1-9][0-9]{0,5}$ ]] || seconds=600
  if command -v python3 > /dev/null && command -v timeout > /dev/null &&
    section=$(timeout -k 10 "$seconds" python3 -I "$(dirname "${BASH_SOURCE[0]}")/certificates-in-use-names.py" "$1"); then
    printf '%s\n' "$section"
  else
    echo "certificates-in-use.sh: the name comparison counts could not be computed" >&2
    echo "## Name comparison"
    echo
    echo "The name comparison counts could not be computed: the log of the step gives the error."
  fi
}

# curl_reason <status>: the meaning of the curl exit status of a source not
# fetched, in parentheses, or nothing for another status.
curl_reason() {
  case $1 in
    "not fetched: curl exit 6") printf ' (the host was not resolved)' ;;
    "not fetched: curl exit 7") printf ' (the connection failed)' ;;
    "not fetched: curl exit 22") printf ' (the server answered with an HTTP error)' ;;
    "not fetched: curl exit 28") printf ' (the time limit was reached)' ;;
    "not fetched: curl exit 35") printf ' (the TLS handshake failed)' ;;
    "not fetched: curl exit 56") printf ' (the connection failed while receiving data)' ;;
    "not fetched: curl exit 60") printf ' (the server certificate was not verified)' ;;
    "not fetched: curl exit 63") printf ' (the file is larger than 100 MiB)' ;;
  esac
}

# missing <directory>: the opening paragraph of the report, naming each
# source not fetched, other than a pointer to a list in a format other
# than XML, and each source fetched but not read, or saying that every
# source was fetched and read. The first source is the list of trusted
# lists.
missing() {
  local dir=$1 name location status reason source first=1 lines=()
  while IFS=$'\t' read -r name location status; do
    source="- $(inert "$name"), $(place "$location")"
    case $status in
      fetched | "not fetched: not an XML list") ;;
      "not fetched: "*)
        lines+=("$source: not fetched, ${status#not fetched: }$(curl_reason "$status")$(
          [ "$first" -eq 0 ] || printf ', so no trusted list was fetched').") ;;
      *) lines+=("$source: $(cell "$status").") ;;
    esac
    reason=$(SOURCE=$name awk -F '\t' '$1 == ENVIRON["SOURCE"] { print $2 }' "$dir/malformed.tsv")
    if [ -n "$reason" ]; then
      lines+=("$source: fetched, $(cell "$reason").")
    fi
    first=0
  done < "$dir/sources.tsv"
  if [ "${#lines[@]}" -eq 0 ]; then
    echo "Every source was fetched and read."
  else
    echo "Sources not fetched or not read, whose certificates no count of this report includes:"
    echo
    printf '%s\n' "${lines[@]}"
  fi
  if grep -q $'\tnot fetched: not an XML list$' "$dir/sources.tsv"; then
    echo
    echo "Pointers to lists in a format other than XML, such as PDF, are not fetched and are not listed here."
  fi
}

report() {
  local dir=$1 decoded=$2 table name location status count refused extra unreadable reason
  [ -f "$dir/malformed.tsv" ] || usage
  local hash source source_count kind message sources
  table=$(mktemp -d)
  # One line per certificate: SHA-256, result, kind and message, or the
  # records of an accepted certificate.
  awk -F '\t' '{ n = split($1, part, "/"); hash = part[n]; sub(/\.der$/, "", hash)
                 if ($2 == "accepted") print hash "\taccepted\t" $3
                 else print hash "\trefused\t" $3 "\t" $4 }' "$decoded" | sort -u > "$table/results"
  cut -f1 "$dir/membership.tsv" | sort -u > "$table/certificates"
  if [ -n "$(cut -f1 "$table/results" | sort -u | comm -23 "$table/certificates" -)" ]; then
    echo "certificates-in-use.sh: a certificate is missing from $decoded" >&2
    rm -rf "$table"
    exit 1
  fi
  # SHA-256, source, result, kind and message: one line per certificate
  # and source.
  join -t $'\t' <(sort "$dir/membership.tsv") "$table/results" > "$table/joined"

  echo "# Certificates in use"
  echo
  missing "$dir"
  echo
  echo "Each distinct certificate of the EU trusted lists and of the Mozilla root store, decoded with \`Certificate::from_der\` and \`Limits::default()\` of sigillum-pki."
  echo
  echo "## Sources"
  echo
  echo "| Source | Location | Status | Certificates | Refused |"
  echo "| --- | --- | --- | --- | --- |"
  while IFS=$'\t' read -r name location status; do
    count=$(SOURCE=$name awk -F '\t' '$2 == ENVIRON["SOURCE"]' "$table/joined" | wc -l | tr -d ' ')
    refused=$(SOURCE=$name awk -F '\t' '$2 == ENVIRON["SOURCE"] && $3 == "refused"' "$table/joined" | wc -l | tr -d ' ')
    unreadable=$(SOURCE=$name awk -F '\t' '$1 == ENVIRON["SOURCE"] { print $2 }' "$dir/unreadable.tsv")
    extra=""
    reason=$(SOURCE=$name awk -F '\t' '$1 == ENVIRON["SOURCE"] { print $2 }' "$dir/malformed.tsv")
    if [ -n "$reason" ]; then
      extra=", $reason"
    fi
    if [ -n "$unreadable" ]; then
      if [ "$unreadable" -eq 1 ]; then extra=", 1 value not in base64"; else extra=", $unreadable values not in base64"; fi
    fi
    echo "| $(inert "$name" table) | $(place "$location" table) | $(cell "$status$extra") | $count | $refused |"
  done < "$dir/sources.tsv"
  count=$(wc -l < "$table/results" | tr -d ' ')
  refused=$(awk -F '\t' '$2 == "refused"' "$table/results" | wc -l | tr -d ' ')
  echo "| All sources, distinct | | | $count | $refused |"
  echo
  echo "## Refusals"
  echo
  echo "Distinct certificates refused, per kind and message, and the certificates refused in each source."
  echo
  echo "| Kind | Message | Certificates | Per source |"
  echo "| --- | --- | --- | --- |"
  awk -F '\t' '$2 == "refused" { print $3 "\t" $4 }' "$table/results" | sort | uniq -c |
    sed -E 's/^ *([0-9]+) (.*)$/\2\t\1/' | while IFS=$'\t' read -r kind message count; do
      sources=""
      while read -r source_count source; do
        sources+="${sources:+, }$(inert "$source" table) $source_count"
      done < <(KIND=$kind MESSAGE=$message awk -F '\t' \
        '$3 == "refused" && $4 == ENVIRON["KIND"] && $5 == ENVIRON["MESSAGE"] { print $2 }' "$table/joined" | sort | uniq -c)
      echo "| $(cell "$kind") | $(cell "$message") | $count | $sources |"
    done
  echo
  echo "## Records"
  echo
  echo "Accepted with a record: $(awk -F '\t' '$2 == "accepted" && $3 != ""' "$table/results" | wc -l | tr -d ' ')."
  echo
  echo "| Kind | Records |"
  echo "| --- | --- |"
  awk -F '\t' '$2 == "accepted" && $3 != "" { n = split($3, r, ","); for (i = 1; i <= n; i++) { sub(/@.*/, "", r[i]); print r[i] } }' \
    "$table/results" | sort | uniq -c | while read -r count kind; do
      echo "| $(cell "$kind") | $count |"
    done
  echo
  names "$dir/certificates"
  echo
  echo "## Refused certificates"
  awk -F '\t' '$3 == "refused" { print $4 "\t" $5 }' "$table/joined" | sort -u | while IFS=$'\t' read -r kind message; do
    echo
    echo "### $kind: $message"
    echo
    echo "| Source | SHA-256 | Subject | Issuer |"
    echo "| --- | --- | --- | --- |"
    KIND=$kind MESSAGE=$message awk -F '\t' \
      '$3 == "refused" && $4 == ENVIRON["KIND"] && $5 == ENVIRON["MESSAGE"] { print $2 "\t" $1 }' "$table/joined" |
      sort | while IFS=$'\t' read -r source hash; do
        echo "| $(inert "$source" table) | $hash | $(name subject "$dir/certificates/$hash.der") | $(name issuer "$dir/certificates/$hash.der") |"
      done
  done
  rm -rf "$table"
}

[ $# -ge 1 ] || usage
command=$1
shift
case $command in
  pointers)
    [ $# -eq 1 ] || usage
    most=$(limit CERTIFICATES_IN_USE_MAX_LISTS 100)
    xml pointers "$1" "$most"
    ;;
  fetch) [ $# -eq 3 ] || usage; fetch "$1" "$2" "$3" ;;
  extract) [ $# -eq 1 ] || usage; extract "$1" ;;
  report) [ $# -eq 2 ] || usage; report "$1" "$2" ;;
  *) usage ;;
esac
