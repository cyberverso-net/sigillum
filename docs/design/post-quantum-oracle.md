# Post-quantum algorithms and the DSS oracle

DSS 6.5.1, the release that `tools/dss-oracle` pins, cannot serve as test oracle for any stage of the post-quantum strategy of [ADR-0029](adr/0029-adopt-a-staged-post-quantum-strategy.md). It cannot load any ML-DSA certificate given to it, and it does not parse a CRL or an OCSP response signed with ML-DSA. It therefore validated none of the ML-DSA-87 chains, CRLs, OCSP responses, signatures and timestamp tokens of this study, nor the ML-DSA-65 chain, nor the timestamp token signed with SLH-DSA, and it cannot sign with an ML-DSA key. Its algorithm enumerations and its default policies contain neither ML-DSA nor SLH-DSA. ML-DSA-65 was tested with a certificate chain only. ML-DSA-44, CRLs, OCSP responses, signatures and timestamp tokens with ML-DSA-65, chains signed with SLH-DSA and Composite ML-DSA were not tested; what this document says of them is inferred from those enumerations and from the observed behaviour. This document records how that was established, the results, and what follows for each stage.

[ADR-0004](adr/0004-dss-as-test-oracle.md) makes DSS the test oracle, and [conformance.md](conformance.md) describes how it is used. Issue #246 asked what the pinned release does with post-quantum algorithms before stage A is planned, as decision 8 of ADR-0029 requires.

## Method

- **Oracle.** DSS 6.5.1 from Maven Central, run through `tools/dss-oracle` as of commit 345f26e9c, unchanged since on `main` ([ADR-0013](adr/0013-dss-oracle-command-line-tool.md)), built with `mvn -B verify`. The tool was not changed for the study.
- **Policy.** Every validation used the aligned policy, version 1, of [ADR-0023](adr/0023-validation-policy-of-the-dss-oracle.md), named `aligned-1` in `summary.json`.
- **Validation time.** 2026-12-15T10:00:00Z for every run.
- **Java runtime.** Temurin 21.0.13+9 (`java -version`: "Temurin-21.0.13+9 (build 21.0.13+9-LTS)"). One run was repeated on Temurin 27.0.1.1 (`java -version`: "Temurin-27.0.1.1+4 (build 27.0.1.1+4)") to check that the result does not depend on the runtime.
- **Artefacts.** Made with OpenSSL 4.1.1, an implementation independent of DSS, and each checked with OpenSSL before it was given to DSS.
- **Platform.** MacBook Pro (MacBookPro18,4), macOS 26.7.3.
- **Dates.** Observations made on 2026-12-05, completed on 2026-12-06.

DSS was observed as a black box. The study read only what DSS returns: the `summary.json` of the tool, the diagnostic data, the detailed and simple reports, and the messages of DSS. For case 7, it also listed the algorithm names in the policy files that DSS ships and the constants of two DSS enumerations, from the published JAR files. No DSS source, test resource or policy file is copied into the repository. The messages quoted below are short error strings of DSS or of the tool.

## Artefacts

The artefacts, the commands that made them and the raw results are not added to `testdata/` or elsewhere in the repository, as issue #246 requires. They can be made again with OpenSSL 4.1.1, as described below.

### Test PKI

All certificates have the subject prefix `C=EU, O=sigillum post-quantum test`, are valid from 2026-12-01T00:00:00Z to 2036-12-01T00:00:00Z, and carry a random 64-bit serial number. The algorithm identifiers are those of [RFC 9881](https://www.rfc-editor.org/rfc/rfc9881) for ML-DSA ([FIPS 204](https://doi.org/10.6028/NIST.FIPS.204)) and of [RFC 9814](https://www.rfc-editor.org/rfc/rfc9814) for SLH-DSA ([FIPS 205](https://doi.org/10.6028/NIST.FIPS.205)).

| Certificate | Key | Issued by | Extensions |
| --- | --- | --- | --- |
| Root ML-DSA-65 | ML-DSA-65 | Itself | CA: basicConstraints CA:TRUE, keyUsage keyCertSign and cRLSign, both critical; subject and authority key identifiers |
| CA ML-DSA-65 | ML-DSA-65 | Root ML-DSA-65 | CA |
| Signer ML-DSA-65 | ML-DSA-65 | CA ML-DSA-65 | Signer: basicConstraints CA:FALSE, keyUsage digitalSignature and nonRepudiation, both critical; key identifiers |
| Root ML-DSA-87 | ML-DSA-87 | Itself | CA |
| CA ML-DSA-87 | ML-DSA-87 | Root ML-DSA-87 | CA |
| Signer ML-DSA-87 | ML-DSA-87 | CA ML-DSA-87 | Signer |
| TSA ML-DSA-87 | ML-DSA-87 | CA ML-DSA-87 | TSA: basicConstraints CA:FALSE, keyUsage digitalSignature and extendedKeyUsage timeStamping, all critical; key identifiers |
| TSA SLH-DSA-SHA2-128s | SLH-DSA-SHA2-128s | CA ML-DSA-87 | TSA |
| OCSP ML-DSA-87 | ML-DSA-87 | CA ML-DSA-87 | OCSP: basicConstraints CA:FALSE, keyUsage digitalSignature and extendedKeyUsage OCSPSigning, all critical; `id-pkix-ocsp-nocheck`; key identifiers |

To make them again:

1. Write an extension file with one section for each profile of the table.
2. For each key, run `openssl genpkey -algorithm ML-DSA-65`, `ML-DSA-87` or `SLH-DSA-SHA2-128s`.
3. For each certificate, make a request with `openssl req -new` and the subject, then sign it with `openssl x509 -req`, with `-signkey` for a root and `-CA` and `-CAkey` otherwise, the extension section, `-not_before 20261201000000Z`, `-not_after 20361201000000Z` and a random serial number.
4. Convert each key to unencrypted PKCS#8 with `openssl pkcs8 -topk8 -nocrypt`, for the `--key` option of the `sign` mode.

OpenSSL verifies the chains: `openssl verify` of each signer certificate against its root and CA succeeds.

### Signed objects

| Artefact | How it is made |
| --- | --- |
| CAdES signature | `openssl cms -sign -cades -md sha512` over a 42-octet text file, with the Signer ML-DSA-87 key and certificate and the CA ML-DSA-87 certificate added, encapsulated, in DER. The signed attributes are content-type, message-digest and signing-time, which [ETSI EN 319 122-1 V1.3.1](https://www.etsi.org/deliver/etsi_en/319100_319199/31912201/01.03.01_60/en_31912201v010301p.pdf), clause 6.3, Table 1, requires at every level, with signing-certificate-v2 and S/MIME capabilities. The digest algorithm is SHA-512, which [RFC 9882](https://www.rfc-editor.org/rfc/rfc9882), section 3.3, requires implementations to support for ML-DSA |
| PAdES signature | A one-page PDF 1.7 with one signature field, written by a short script. The signature dictionary has `/Filter /Adobe.PPKLite`, `/SubFilter /ETSI.CAdES.detached` and `/M (D:20261215100000Z)`. The script writes the file with a placeholder of 40 000 octets for `/Contents` and a `/ByteRange` around it, signs the covered bytes with `openssl cms -sign -cades -binary -md sha512 -nosmimecap` as a detached signature, with the Signer ML-DSA-87 key and certificate and `-certfile` with the CA ML-DSA-87 certificate, and writes the DER signature into the placeholder. The signed attributes are content-type, signing-time, message-digest and signing-certificate-v2 |
| Timestamp tokens | Given the TSA ML-DSA-87 key, `openssl ts -reply` reports "signing not supported for this key type" and returns a response with the status rejection and "Error during signature generation." (log kept with the raw results). Each token is therefore made in two steps. A query made with `openssl ts -query -sha512 -cert -no_nonce` over the text file is answered by `openssl ts -reply` with a temporary self-signed ECDSA P-256 key, and the TSTInfo is taken out of the resulting ECDSA token with `openssl cms -verify -noverify -inform DER -out`. The TSA configuration has the policy 1.3.6.1.4.1.99999.1, an arbitrary test value, `signer_digest = sha512`, `digests = sha256, sha384, sha512`, `accuracy = secs:1`, `ordering = no`, `tsa_name = no`, `ess_cert_id_chain = no` and `ess_cert_id_alg = sha256`; the TSTInfo has no nonce. One TSTInfo, with serial number 3, is then signed twice, once with each TSA key, with `openssl cms -sign -cades -nodetach -binary -md sha512 -econtent_type 1.2.840.113549.1.9.16.1.4` ([RFC 3161](https://www.rfc-editor.org/rfc/rfc3161), section 2.4.2), with the TSA ML-DSA-87 or the TSA SLH-DSA-SHA2-128s key and certificate and the CA ML-DSA-87 certificate added. SHA-512 meets the rule of RFC 9814, section 4, for SLH-DSA-SHA2-128s with signed attributes |
| CRLs | `openssl ca -gencrl` for each root and CA, with a database that has no revoked entry, `default_md = default`, a CRL number and the authority key identifier as CRL extension, then `openssl crl -outform DER`. The four CRLs have CRL number 1, thisUpdate 2026-12-01T00:00:00Z, nextUpdate 2027-01-01T00:00:00Z and no revoked certificate. The configuration's `default_crl_days = 30` does not give these dates; `-crl_lastupdate 20261201000000Z -crl_nextupdate 20270101000000Z` does. The commands that made the CRLs were not kept, so this option is inferred from the dates |
| OCSP response | A request for Signer ML-DSA-87 made with `openssl ocsp -issuer -cert`, which uses SHA-1 in the CertID and adds a nonce by default, answered by `openssl ocsp` as responder with `-index` on a database that lists Signer ML-DSA-87 as valid, `-rsigner` and `-rkey` of OCSP ML-DSA-87, `-CA` CA ML-DSA-87 and `-ndays 30`. The response, produced at 2026-12-05T22:07:55Z, gives the status good, with nextUpdate 30 days after thisUpdate, echoes the nonce and carries the responder certificate. The commands that made the response were not kept; the SHA-1 CertID, the nonce and the 30 days are read from the response, and the options are inferred from them |

OpenSSL verifies every signed object: `openssl cms -verify` for the CAdES signature, the PAdES signature over its covered bytes, and both timestamp tokens; `openssl crl -verify` for the CRL; `openssl ocsp` for the response. For the timestamp tokens this checks the CMS layer only. The checks of RFC 3161 through `openssl ts -verify` fail for both tokens, with "provider signature not supported" at the initialisation of the ML-DSA-87 or SLH-DSA-SHA2-128s verification and "Verification: FAILED", while the intermediate ECDSA token passes them.

The PAdES artefact carries a signing-time attribute in its CMS signature. [ETSI EN 319 142-1 V1.2.1](https://www.etsi.org/deliver/etsi_en/319100_319199/31914201/01.02.01_60/en_31914201v010201p.pdf), clause 6.3, Table 1, states that this attribute shall not be present in a PAdES baseline signature. DSS did not flag it. In case 3, its checks of the signature structure, of the presence of signing-time and of message-digest ran and passed, and the signing time that it reports, 2026-12-15T10:00:00Z, is the value of `/M`, not the CMS signing-time, 2026-12-05T22:12:58Z. The outcome of case 3 comes from the missing signing certificate and the unknown algorithm, not from this attribute.

## Results

"Rejected" is the result of `tools/dss-oracle` when DSS cannot parse an input, as ADR-0013 defines it. An indication and a sub-indication are given only where DSS completed a validation. Every row comes from an observed run.

| Case | Runs | Observed result | Messages |
| --- | --- | --- | --- |
| 1. Chains signed with ML-DSA-65 and ML-DSA-87, `validate-certificate` | Each chain with its root as trust anchor. ML-DSA-87 repeated with the root in DER, and on Temurin 27. Signer ML-DSA-87 is also given with a classical trust anchor that DSS loads in the first runs of case 5 | Rejected in every run. The input named is the ML-DSA trust anchor or, with a classical trust anchor, the ML-DSA certificate under validation | "Unable to load CertificateFactory for the given byte[]. All security providers have failed." |
| 2. CAdES B-B, ML-DSA-87 with SHA-512, `validate-document` | With Root ML-DSA-87 as trust anchor | Rejected: the trust anchor cannot be loaded | As in case 1 |
| | With an RSA trust anchor unrelated to the chain | Validated: INDETERMINATE, NO_SIGNING_CERTIFICATE_FOUND. Format CAdES, level CAdES-BES | "There is no candidate for the signing certificate!", "The signature is not intact!", "The algorithm ? is not authorised for signature creation!" |
| 3. PAdES B-B, ML-DSA-87, `validate-document` | With Root ML-DSA-87 as trust anchor | Rejected: the trust anchor cannot be loaded | As in case 1 |
| | With an RSA trust anchor unrelated to the chain | Validated: INDETERMINATE, NO_SIGNING_CERTIFICATE_FOUND. Format PAdES, level PAdES-BES | As in case 2 |
| 4. Timestamp tokens signed with ML-DSA-87 and with SLH-DSA-SHA2-128s, `validate-timestamp` | Each token with its data, with Root ML-DSA-87 as trust anchor and CA ML-DSA-87 | Rejected for both tokens: the trust anchor cannot be loaded | As in case 1 |
| | Each token with its data, with an RSA trust anchor unrelated to the chain | Validated, both tokens: INDETERMINATE, NO_SIGNING_CERTIFICATE_FOUND. Message imprint SHA-512, data found and intact | Errors as in case 2, with "The algorithm ? is not authorised for time-stamp signature!" as the third. Warning: "The 'Signing Certificate' attribute contains references to other certificates than those present in the certificate chain!" |
| 5. CRL and OCSP response signed with ML-DSA-87, `validate-certificate` | Signer ML-DSA-87 as certificate under validation, with the CRL of CA ML-DSA-87, then with the OCSP response, and a classical trust anchor that DSS loads | Rejected in both runs: the certificate under validation cannot be loaded, before the CRL or the response is read | As in case 1 |
| | The same, with CA ML-DSA-87 and Root ML-DSA-87 as trust anchor | Rejected in both runs: the trust anchor cannot be loaded | As in case 1 |
| | A classical certificate whose chain DSS loads, `testdata/pki/signer-p256.pem` with `pki/ca-ecdsa` and the RSA trust anchor `pki/root-ca`, with the ML-DSA CRL, then with the ML-DSA OCSP response | Rejected in both runs: the input named is the CRL, then the OCSP response. DSS does not parse a CRL or an OCSP response whose signature algorithm is ML-DSA-87 | CRL: "Unsupported algorithm: 2.16.840.1.101.3.4.3.19". OCSP response: "DSS does not support the signature algorithm of the OCSP response: Unsupported algorithm: 2.16.840.1.101.3.4.3.19" |
| 6. `sign` with an ML-DSA-87 key | CAdES B-B, Signer ML-DSA-87 as signing certificate, with its PKCS#8 key and CA ML-DSA-87 | Failure of the tool, exit code 1: the signing certificate cannot be loaded | As in case 1 |
| | The same, with `--signature-algorithm ML_DSA_87` | Usage error, exit code 2: the `SignatureAlgorithm` enumeration of DSS 6.5.1 has no such value, and it has none for ML-DSA or SLH-DSA under any name | "--signature-algorithm is not a DSS signature algorithm: ML_DSA_87" |
| 7. Cryptographic suite of the aligned policy | Algorithm names in the four policy files of `dss-policy-jaxb` 6.5.1, and the deltas of ADR-0023 | Neither ML-DSA nor SLH-DSA appears in any policy file, so the aligned policy, whose deltas add only EdDSA, lists neither, with no date. The `EncryptionAlgorithm` enumeration of DSS 6.5.1 has the values RSA, RSASSA_PSS, DSA, ECDSA, PLAIN_ECDSA, X25519, X448, EDDSA and HMAC only | None |

The diagnostic data and reports of the runs that DSS completed, in cases 2 to 4, show the same pattern:

- DSS parses the CMS structure and, for PAdES, the PDF signature dictionary. It finds the signed content or the timestamped data and reports its digest as intact.
- The ML-DSA certificates carried in the SignedData do not appear as certificates. The only trace of the signing certificate is a reference from the signing-certificate-v2 attribute, recorded as an orphan certificate that matches nothing.
- The key length is reported as "?". The reports give the signature as not intact; for the two signatures, the diagnostic data also give SignatureIntact and SignatureValid as false. The signature algorithm is unknown to DSS, as the "?" in its error messages shows.

INDETERMINATE with NO_SIGNING_CERTIFICATE_FOUND is therefore not a result about the post-quantum signature. OpenSSL verifies each of these signatures, while DSS gave the same outcome for all four, two signatures and two timestamp tokens.

The Java platform can read these certificates. On Temurin 21.0.13+9, with Bouncy Castle 1.86, the version on the class path of `tools/dss-oracle`, registered as a provider, both the `CertificateFactory` of the JDK and that of Bouncy Castle, called directly, parse Root ML-DSA-65, Root ML-DSA-87 and TSA SLH-DSA-SHA2-128s, and each verifies the signature of both roots with their own key. The tool's message ends with "More detail in debug mode."; DSS was not run with debug logging, so its internal cause is not recorded here.

## Later DSS releases

No DSS release after 6.5.1 has been published. The releases page of [esig/dss](https://github.com/esig/dss/releases) was checked on 2026-12-05 and again on 2026-12-06: the latest release is 6.5.1, published on 2026-10-14. There are no later release notes that could change an answer.

## Conclusion for each stage of ADR-0029

| Stage | Content | DSS 6.5.1 as oracle | Basis |
| --- | --- | --- | --- |
| A | Verification of pure ML-DSA in CAdES, PAdES, certificates, CRLs, OCSP responses and timestamp tokens; encryption with ML-KEM through `KEMRecipientInfo` | Cannot serve | Cases 1 to 5 and 7, for ML-DSA-87. For ML-DSA-65, case 1 for certificates; the rest inferred from cases 1 and 7. For ML-DSA-44, which was not tested, inferred from case 7. DSS loads no ML-DSA certificate and parses no ML-DSA CRL or OCSP response, so none of the three seams of [conformance.md](conformance.md) can be compared. The structure that it does read, such as the message digest and the format, is not enough to check extraction without the certificates and the algorithm. `tools/dss-oracle` has no mode for encryption, so the ML-KEM part of stage A has no DSS oracle either |
| B | Creation of CAdES and PAdES signatures with pure ML-DSA and an external key holder | Cannot serve | Case 6: DSS cannot sign with an ML-DSA key. Cases 2 and 3: it cannot validate a CAdES or PAdES signature that sigillum would create with ML-DSA |
| C | Verification of SLH-DSA; Composite ML-DSA | Cannot serve | Case 4: DSS did not validate the SLH-DSA timestamp token. Case 7: its enumerations have no SLH-DSA. Chains signed with SLH-DSA and Composite ML-DSA were not tested; that DSS cannot serve for them is inferred from its enumerations, which have neither SLH-DSA nor a composite algorithm, and, for Composite ML-DSA, from its failure to load ML-DSA certificates |

Decision 8 of ADR-0029 applies to all three stages. Goal G1 of the [charter](../project/charter.md) is unchanged. A post-quantum stage is outside G1 until a DSS release validates its signatures, and a second oracle does not bring it within G1. Until then, the claim for the stage is narrower, and [conformance.md](conformance.md) states it: agreement with OpenSSL where OpenSSL supports the format, and known-answer vectors. The classical algorithms keep DSS as their oracle.

## Candidates for a second oracle

Issue #251 decides the second oracle in a separate ADR. This document does not choose one. The candidates are:

- **OpenSSL.** Release 4.1.1 made the keys, certificates, CRLs, OCSP response and CMS signatures of this study, with ML-DSA-65, ML-DSA-87 and SLH-DSA-SHA2-128s, and verified every artefact through `openssl cms`, `crl`, `ocsp` and `verify`. It did not make the PDF, which a script wrote. Its `ts` command could neither sign a timestamp token with ML-DSA nor verify, under the checks of RFC 3161, the ML-DSA-87 and SLH-DSA tokens; the tokens are TSTInfo structures from an ECDSA reply, signed again through `openssl cms`, and only their CMS layer was verified. It checks the cryptography and the X.509 path; it does not implement the validation of ETSI EN 319 102-1 V1.4.1.
- **Bouncy Castle, used directly.** Release 1.86, which DSS 6.5.1 already brings in, parses the three certificates tried, listed above. Its JAR files contain parameter classes for ML-DSA, SLH-DSA and ML-KEM, and CMS classes for `KEMRecipientInfo`.
- **A later DSS release**, if one adds ML-DSA before stage A is planned. None exists at the date of this document.
