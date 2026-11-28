# Fuzz targets of sigillum-pki

The target `der_walk` feeds arbitrary bytes to the DER length walk of the module `der_walk` (ADR-0024, rule 2). It runs the walk in both modes, `check` for the whole input and `leading_value_len` for the leading value, which must agree, and checks that a lower depth limit never accepts what a higher one refuses. It also gives the bytes to `check_object_identifier` and `ObjectIdentifier::from_contents`, which must agree up to 39 contents octets; beyond that, `from_contents` must refuse them as not supported. The leading value that the walk accepts is then decoded with `der` 0.8, as a tree of values, as a certificate, with each `extnValue` walked and decoded on its own, and as a CRL. Every object identifier among the decoded values must pass `check_object_identifier`, and is parsed with `const-oid`, formatted and iterated (ADR-0024, rule 4.7). Every arc must be below 2^28. It needs the nightly toolchain and `cargo-fuzz`:

```
cargo +nightly fuzz run der_walk corpus/der_walk seeds/der_walk -- -dict=der_walk.dict -max_total_time=600
```

`seeds/der_walk` holds artefacts of the corpus in DER: the certificates `pki/root-ca` and `pki/signer-p256`, decoded from PEM, the CRL `crl/ca-ecdsa`, the OCSP response `ocsp/signer-p256` and the timestamp token `timestamps/valid`. It also holds values written by hand: a SEQUENCE of object identifiers, among them `1.2`, an arc of 128 and the arc 2^28 - 1, a `registeredID` under its implicit tag `[8]`, 32 nested SEQUENCEs, a value followed by zero padding, and tag numbers in the high tag number form. `der_walk.dict` holds identifier and length octets and subidentifiers at the limits of the walk.
