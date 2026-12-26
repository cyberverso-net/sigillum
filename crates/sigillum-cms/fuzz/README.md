# Fuzz targets of sigillum-cms

The project holds one target: `signed_attributes`, for the decoder of signed attributes that the re-encoding checks use.

The target `signed_attributes` gives the bytes to `SignedAttributes::from_der` (ADR-0024, rules 1, 2 and 5; threat P3), with a size limit of 4096 octets for `InputKind::Document`. A longer input must be refused as a limit exceeded, before any decoding. Every other refusal must be malformed, not supported or a limit exceeded. `SignedAttributes::from_der` reads only the attribute types that `SignedAttributes::build` writes, each once with a single value decoded to its structure, as its rustdoc lists, and requires content-type, with the value `id-data`, and message-digest (RFC 5652, section 5.3). An accepted input must be kept as the octets of the attributes, hold at least one attribute, decode again to the same value, and, when `der` and `x509-cert` decode it as a SET OF `Attribute`, give the same attribute types, in the same order, with one value each, whose DER is the octets that sigillum gives for that value. Every object identifier of an accepted input, the attribute types and those inside the values, is formatted and its arcs iterated with `const-oid` (ADR-0024, rule 4.7). It needs the nightly toolchain and `cargo-fuzz`:

```
cargo +nightly fuzz run signed_attributes corpus/signed_attributes seeds/signed_attributes -- -max_total_time=600
```

`seeds/signed_attributes` holds the signed attributes of a signature built by `sigillum-cms` with every attribute of #146, the same attributes from an earlier build whose `ESSCertIDv2` carries `issuerSerial`, which the decoder refuses as not supported (ETSI EN 319 122-1 V1.3.1, clause 6.3, requirement g), and sets written by hand: the attributes message-digest and content-type in the order of DER, the same two out of order, the same two under the IMPLICIT `[0]` tag of a `SignerInfo` instead of the SET tag, and a content-type attribute without values. The seeds added for the decoder of values are:

- `generalized-time.der`, built by `sigillum-cms` with a signing time in 2051, written as a GeneralizedTime;
- `sha384-reference.der`, built with a reference by SHA-384, so the `ESSCertIDv2` writes its `hashAlgorithm`;
- `sha256-null.der`, written by hand: an `ESSCertIDv2` whose `hashAlgorithm` is SHA-256 with NULL parameters, which RFC 5754, section 2, requires to be accepted;
- `signer-location-printable.der`, written by hand: a signer location with a country name and a postal address line as PrintableString;
- `signer-location-bmp.der`, written by hand: a signer location with a country name as PrintableString and a locality name as BMPString, which the decoder refuses as not supported;
- `policies.der`, written by hand: signing-certificate-v2 with policies, refused as not supported;
- `commitment-qualifiers.der`, written by hand: a commitment-type-indication with a qualifier, refused as not supported.

Each seed in the list above that is written by hand holds the content-type and message-digest attributes too, the latter with an empty OCTET STRING. `empty-values.der` holds only a content-type without values, which is refused before the required attributes are checked.
