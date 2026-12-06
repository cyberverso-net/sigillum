#!/usr/bin/env bash
# Builds and runs testpki-demo, then verifies its output with OpenSSL: the
# ML-KEM-1024 certificate against the ML-DSA-87 root, and the SignedData.
# Prints the key usage of the ML-KEM certificate. Requires OpenSSL 3.5 or
# later, for ML-DSA and ML-KEM. See README.md.
#
# Usage: ./run-testpki-demo.sh [openssl]
set -euo pipefail

cd "$(dirname "$0")/testpki-demo"
openssl=${1:-openssl}
"$openssl" version

out=out
cargo run --locked --quiet -- "$out"
"$openssl" x509 -inform DER -in "$out/root.der" -out "$out/root.pem"
"$openssl" x509 -inform DER -in "$out/recipient.der" -out "$out/recipient.pem"
"$openssl" verify -x509_strict -CAfile "$out/root.pem" "$out/recipient.pem"
"$openssl" x509 -in "$out/recipient.pem" -noout -ext keyUsage
# The root signs the SignedData itself, and its key usage has keyCertSign
# and cRLSign only, so the purpose check is turned off.
"$openssl" cms -verify -binary -purpose any -inform DER -in "$out/signed.der" \
  -CAfile "$out/root.pem" -out /dev/null
