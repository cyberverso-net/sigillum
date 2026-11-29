# Fuzz targets of sigillum-pki

The project holds four targets: `der_walk` for the DER length walk, `oid_dotted` and `oid_contents` for object identifiers in dotted text and in DER contents octets, and `algorithm_identifier` for the identifiers of digest and signature algorithms.

The target `der_walk` feeds arbitrary bytes to the DER length walk of the module `der_walk` (ADR-0024, rule 2). It runs the walk in both modes, `check` for the whole input and `leading_value_len` for the leading value, which must agree, and checks that a lower depth limit never accepts what a higher one refuses. It also gives the bytes to `check_object_identifier` and `ObjectIdentifier::from_contents`. Up to 39 contents octets, `from_contents` must refuse what the helper refuses, with the same error, and may refuse what the helper accepts only as not supported; beyond that, it must refuse them as not supported. The leading value that the walk accepts is then decoded with `der` 0.8, as a tree of values, as a certificate, with each `extnValue` walked and decoded on its own, and as a CRL. Every object identifier among the decoded values must pass `check_object_identifier`, and is parsed with `const-oid`, formatted and iterated (ADR-0024, rule 4.7). Every arc must be below 2^28. It needs the nightly toolchain and `cargo-fuzz`:

```
cargo +nightly fuzz run der_walk corpus/der_walk seeds/der_walk -- -dict=der_walk.dict -max_total_time=600
```

`seeds/der_walk` holds artefacts of the corpus in DER: the certificates `pki/root-ca` and `pki/signer-p256`, decoded from PEM, the CRL `crl/ca-ecdsa`, the OCSP response `ocsp/signer-p256` and the timestamp token `timestamps/valid`. It also holds values written by hand: a SEQUENCE of object identifiers, among them `1.2`, an arc of 128 and the arc 2^28 - 1, a `registeredID` under its implicit tag `[8]`, 32 nested SEQUENCEs, a value followed by zero padding, and tag numbers in the high tag number form. `der_walk.dict` holds identifier and length octets and subidentifiers at the limits of the walk.

The target `oid_dotted` gives the bytes, when they are UTF-8, to `ObjectIdentifier::from_dotted` (ADR-0024, rules 4.1 to 4.3 and 4.5). Every refusal must be not supported and carry no location, and `ObjectIdentifier::known` must accept exactly the text that `from_dotted` accepts. An accepted identifier must give the same identifier through `from_contents`, and `const-oid` must parse its contents and give back the text exactly. Its arcs are iterated, and each must be below 2^28 (rule 4.7). `seeds/oid_dotted` holds identifiers of the standards and the test arc, the arcs of the RustCrypto/formats#1520 family, the largest arc and 2^28, the edges under root 2, a leading zero and the longest text, of 156 characters. `oid_dotted.dict` holds arcs at the edges of each number of octets.

```
cargo +nightly fuzz run oid_dotted corpus/oid_dotted seeds/oid_dotted -- -dict=oid_dotted.dict -max_total_time=600
```

The target `oid_contents` gives the bytes to `ObjectIdentifier::from_contents` (rules 4.1, 4.4 and 4.5). A malformed refusal must be that of `check_object_identifier`, and every other refusal not supported. An accepted identifier must keep the bytes, `const-oid` must parse them, and its dotted form must give the same identifier through `from_dotted` and `known`. Its arcs are iterated, and each must be below 2^28. `seeds/oid_contents` holds valid contents, among them the arcs 128, 2^21 and 2^28 - 1 and the longest contents, of 39 octets, and refused ones: the arc 2^28, a leading 0x80 octet, an unterminated subidentifier and `88 37 03`, the example of ITU-T X.690 (02/2021), clause 8.19, which `const-oid` does not parse.

```
cargo +nightly fuzz run oid_contents corpus/oid_contents seeds/oid_contents -- -max_total_time=600
```

The target `algorithm_identifier` gives the bytes to `DigestAlgorithm::from_der` and `SignatureAlgorithm::from_der` (ADR-0024, rules 1, 2, 4.7 and 5), with a size limit of 256 octets for `InputKind::AlgorithmIdentifier`. A longer input must be refused by both as a limit exceeded, before any decoding. Every other refusal must be malformed, not supported or a limit exceeded, with no location, and an input that the length walk refuses as malformed must be refused as malformed by both. A decoded value that sigillum supports must encode to an identifier that the walk accepts and that decodes to the same value. For a supported signature algorithm, the digest of its digest algorithm is computed, and its JOSE name is asked with each curve and without one. A decoded value that sigillum excludes must be refused as not supported by `to_der` and by every other operation. When the walk accepts the input, it is decoded with `der` 0.8 as a tree of values, and every object identifier among them that passes `check_object_identifier` is parsed with `const-oid`, formatted and iterated, each arc below 2^28. `seeds/algorithm_identifier` holds identifiers of each kind: SHA-256 with absent and NULL parameters, SHA3-256, SHA-1 and MD5; RSA PKCS#1 v1.5 with SHA-256 and SHA3-512, ECDSA with SHA-384 and SHA3-256, Ed25519 and DSA with SHA-256; RIPEMD-160; RSASSA-PSS with SHA-256, as in the certificate `pki/signer-rsa-pss-sha256` of the corpus, with SHA-512 and the trailer field written out, with SHA3-512 with absent and SHA3-256 with NULL hash parameters, and with the default parameters. `algorithm_identifier.dict` holds object identifiers and the headers of the RSASSA-PSS fields.

```
cargo +nightly fuzz run algorithm_identifier corpus/algorithm_identifier seeds/algorithm_identifier -- -dict=algorithm_identifier.dict -max_total_time=600
```
