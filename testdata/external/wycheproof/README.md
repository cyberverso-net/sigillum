# Project Wycheproof vectors

These files are a subset of the test vectors of Project Wycheproof, copied without change from `testvectors_v1/` of https://github.com/C2SP/wycheproof at commit `65ca494727a52944c204441c860b039e6786b99b` of 2026-11-11. They are distributed under the Apache License 2.0, whose text, from the same commit, is in `LICENSE`. The repository has no NOTICE file.

The tests of `crates/sigillum-pki/tests/signature.rs` read them to check `SignatureAlgorithm::verify` without network access.

| File | Algorithm | SHA-256 |
| --- | --- | --- |
| `rsa_signature_2048_sha256_test.json` | RSA PKCS#1 v1.5 with SHA-256, 2048-bit keys | `94a917b01ff50fb874cfc05bf29b4af44868d944a6558201cf18380da93fb393` |
| `rsa_signature_3072_sha3_256_test.json` | RSA PKCS#1 v1.5 with SHA3-256, 3072-bit key | `6c9cd4409bbdc4037128109f22bb5e9e6ab4de3ee1a0a32cd8b3ce90b1f87024` |
| `rsa_signature_2048_sha384_test.json` | RSA PKCS#1 v1.5 with SHA-384, 2048-bit key | `c571c105d261c0ff588a2888a529f152563fb3b77894b7620d4e4f8f934f2c1d` |
| `rsa_signature_2048_sha512_test.json` | RSA PKCS#1 v1.5 with SHA-512, 2048-bit keys | `16ea24b039905d054bdb6004f5fd179374e150b7b6d73a7ba654b6d00eab12ef` |
| `rsa_signature_2048_sha3_384_test.json` | RSA PKCS#1 v1.5 with SHA3-384, 2048-bit key | `1385340c718fe974d746d47f79660220945375343c87a09a4cb2a4b549b60688` |
| `rsa_signature_2048_sha3_512_test.json` | RSA PKCS#1 v1.5 with SHA3-512, 2048-bit key | `5b4bdf46ba62134e61da3189b19b16dfd7119781a5632debd902561d2b9ff60c` |
| `rsa_pss_2048_sha256_mgf1_32_test.json` | RSASSA-PSS with SHA-256, MGF1 with SHA-256 and a 32-octet salt, 2048-bit key | `7f6efafc160f4816b96cbf1c12188a31051d7e3f001e27505d9edb5f2a0e325c` |
| `rsa_pss_2048_sha384_mgf1_48_test.json` | RSASSA-PSS with SHA-384, MGF1 with SHA-384 and a 48-octet salt, 2048-bit key | `66d464778b0b2f683a1d1a20e94f77e9472b8cc393b45f423fa08a48e677063c` |
| `rsa_pss_4096_sha512_mgf1_64_test.json` | RSASSA-PSS with SHA-512, MGF1 with SHA-512 and a 64-octet salt, 4096-bit key | `c93ceaa56a190c9fd4707441c5c6a75839f108202d88aec891697f9623042547` |
| `ecdsa_secp256r1_sha256_test.json` | ECDSA on P-256 with SHA-256, DER values | `182db4f3e230f6f9fa9f800d2a614dede30284b8e8438bbfe1171905402e9332` |
| `ecdsa_secp384r1_sha384_test.json` | ECDSA on P-384 with SHA-384, DER values | `8a5b3ae1760975143414811f13588c24d951d9d8c904195087ba327591dfe9cc` |
| `ecdsa_secp521r1_sha512_test.json` | ECDSA on P-521 with SHA-512, DER values | `0fa3bb09a2319242253028b53d555fb8ec2081d891271321205cdaeabb3eef3e` |
| `ecdsa_secp521r1_sha3_512_test.json` | ECDSA on P-521 with SHA3-512, DER values | `723321d83c00c3558fa248c8fd1e0303fecc033fc840c3c37fc293568da1fa41` |
| `ecdsa_secp521r1_shake256_test.json` | ECDSA on P-521 with SHAKE256, DER values | `f99346a04acd2b822bff44203cd7dc45e87d535e744377e5dce99ca66c0ac4ad` |
| `ed25519_test.json` | Ed25519 | `ea80ffebac085e21cb9d3e903e7fa2b448d96702da5b31f061d0b83b430b74b3` |
| `LICENSE` | The Apache License 2.0 | `58d1e17ffe5109a7ae296caafcadfdbe6a7d176f0bc4ab01e12a689b0499d8bd` |

The repository has no RSASSA-PSS vectors with SHA-3; the tests use values made with OpenSSL for those, described in `crates/sigillum-pki/tests/signature.rs`.

Each vector is valid, invalid or acceptable. The tests require a valid vector to verify and an invalid one to be refused, except in `ecdsa_secp521r1_shake256_test.json`: SHAKE256 is not admitted for ECDSA, so every vector of that file, valid or not, is refused as not supported. For the acceptable ones they require:

- RSA PKCS#1 v1.5, a `DigestInfo` without the NULL parameters (flag `MissingNull`): a signature mismatch, because the encoding is computed with NULL and compared.
- Ed25519, a public key of small order (flag `SmallOrderPublicKey`): not supported, as ADR-0019 decides.
- Ed25519, a public key of mixed order (flag `MixedOrderPublicKey`): a verification or a mismatch. Such a key is not of small order.
