# ADR-0028: Classify refused certificate encodings as malformed or not supported

- **Status:** Accepted
- **Date:** 2026-11-29, revised 2026-12-02
- **Issue:** #134, revised by #224

## Context

`Certificate::from_der` of `sigillum-pki` (#134) decodes certificates from untrusted DER. It must refuse what it cannot use, and it must tell a malformed input from a valid input outside the scope, as [ADR-0007](0007-asymmetric-scope.md) and decision 8 of [ADR-0026](0026-public-api-conventions.md) require: `Malformed` for an input that does not follow its encoding, and `NotSupported` for a valid input outside the scope, which verification reports as INDETERMINATE.

Three kinds of input fit neither kind of refusal plainly.

**Rules for CAs.** RFC 5280 states many rules as obligations of the CA that issues a certificate, not as properties of a well-formed encoding. Three of them concern what the decoder reads:

- section 4.1.2.2, on the serial number: "The serial number MUST be a positive integer assigned by the CA to each certificate", "Conforming CAs MUST NOT use serialNumber values longer than 20 octets", and, in a later paragraph of the same section: "Note: Non-conforming CAs may issue certificates with serial numbers that are negative or zero. Certificate users SHOULD be prepared to gracefully handle such certificates." The serial number in `authorityCertSerialNumber` of the authority key identifier is a `CertificateSerialNumber` too (section 4.2.1.1);
- section 4.1.2.5, on the validity: "CAs conforming to this profile MUST always encode certificate validity dates through the year 2049 as UTCTime", while "Conforming applications MUST be able to process validity dates that are encoded in either UTCTime or GeneralizedTime";
- section 4.2.1.9: "CAs MUST NOT include the pathLenConstraint field unless the cA boolean is asserted and the key usage extension asserts the keyCertSign bit."

A certificate that breaks such a rule is valid DER, and its fields can be read. Calling it malformed overstates what is wrong with it. Accepting it lets a later step build on a value that the CA was forbidden to issue.

Serial numbers of zero are in use. On 29 November 2026, two sources were read:

- the Mozilla root store, as published by the curl project in `cacert.pem` with the data of 5 November 2026: 6 of its 118 roots have serial number zero, all valid at that date;
- the EU trusted lists reached from the list of trusted lists of 9 November 2026: 1 of the 4,949 distinct certificates in 30 of the 31 national lists, history included, an expired timestamping certificate, has serial number zero. The Cypriot list could not be fetched.

No negative serial number was found in either source, and none longer than 20 octets.

**Valid encodings that the crates refuse.** `x509-cert` 0.3.0 and `der` 0.8.3 refuse some valid encodings, which the note of 2026-11-29 in [ADR-0011](0011-asn1-x509-cms-foundations.md) treats as not supported. A certificate that holds several such encodings, or one together with another fault, needs a rule that says when the refusal is still `NotSupported`.

**Universal types without checks.** `x509-cert` 0.3.0 keeps some values as they are, such as attribute values, the parameters of algorithms and the value of an `otherName`, so the decoder checks their contents by the rules of DER for their universal type (#134). For some universal types it has no check: RELATIVE-OID (13), VideotexString (21) and GeneralString (27), among the types of ITU-T X.680 (02/2021), clause 8.4, Table 1. Their rules are those of ITU-T X.690 (02/2021), clause 8.20 for RELATIVE-OID, and clause 8.23 with the character sets of the International Register for the two strings (X.680, clause 41, Table 8). Bouncy Castle 1.86, through which DSS is assumed to read certificates, parses all three (DIV-17 of [divergences.md](../divergences.md)).

**Deviations in certificates in use.** On 30 November 2026, `Certificate::from_der` as first decided here was run over the same two sources: the 118 roots of the Mozilla root store and the 4,949 distinct certificates of 30 of the 31 EU trusted lists. It refused 334 certificates, 30 of them still valid. Most refusals were faults of the issuing CA with one possible reading:

- `ecdsa-with-SHA256` with NULL parameters, 95;
- a DEFAULT value written out, `cA` FALSE in the basic constraints, 78, and `critical` FALSE in an extension, 7;
- trailing zero bits in a key usage, 8;
- characters outside the set of a string type, 27;
- attribute values of a type that their syntax does not allow, 26;
- validity dates before 2050 in GeneralizedTime, 54 in the lists and 1 Mozilla root.

A further 29 were the Entrust version extension, 1.2.840.113533.7.65.0, whose version string is a GeneralString, in an extension that sigillum does not recognise, and 5 were RSASSA-PSS parameters outside the closed list of sigillum. Refusing these makes certificates of qualified services in use unusable, although each has one reading that sigillum can keep without encoding it again.

[ADR-0019](0019-divergence-classes-and-intentional-restrictions.md), condition 3.1, requires every intentional restriction of class 3 to be decided in an ADR. The three choices are such restrictions.

## Decision

A certificate that is valid DER but breaks a rule that RFC 5280 sets for CAs is `NotSupported`, unless RFC 5280 asks certificate users to handle the breach gracefully, as for a serial number that is zero or negative, which is then accepted as a conformance finding. A value of a universal type that sigillum does not check is `NotSupported`. A breach of a rule on the encoding is `Malformed`, unless it is a deviation on the closed list of decision 1, observed in certificates in use, which is accepted as encoded with a record that path validation reports as a conformance finding.

A valid encoding that `x509-cert` 0.3.0 or `der` 0.8.3 refuses is a *gap*. The certificate is classified once, as a whole: it is `NotSupported` when it holds exactly one gap, or several gaps all of one kind on a closed list, and the certificate with them replaced in one pass by constant stand-ins passes every check with no refusal; it is `Malformed` otherwise. The subsections give the detail, and the precedence between the three decisions.

### 1. Rules for CAs

**Criterion.** A rule of RFC 5280 that the decoder checks is a *rule for CAs* when RFC 5280 states it as an obligation of the CA: a sentence whose subject is the CA ("CAs MUST", "Conforming CAs MUST NOT", "CAs conforming to this profile MUST"), or a rule for whose breach RFC 5280 tells certificate users how to behave. Every other rule the decoder checks is a *rule on the encoding*. That covers a rule stated on the certificate, a field or its value ("This field MUST", "The issuer field MUST", "A certificate MUST NOT"), and a constraint of the ASN.1 module, such as `SIZE (1..MAX)`.

On input that is valid DER, a breach of a rule for CAs is refused as `NotSupported`, unless RFC 5280 tells certificate users to handle the breach gracefully: the certificate is then accepted, its value kept as encoded, and the breach is a conformance finding under decision 4 of [ADR-0017](0017-defensive-api-rules.md), which never changes the indication. A breach of a rule on the encoding is refused as `Malformed`. A rule for CAs that the decoder does not check is left to path validation, which decides it with its own results.

**The rules checked, on each side,** each quoted from RFC 5280 as checked against the published text:

| Rule | Source | Side | Result |
| --- | --- | --- | --- |
| The serial number is not negative | Section 4.1.2.2: "CAs MUST force the serialNumber to be a non-negative integer", and the note: "Certificate users SHOULD be prepared to gracefully handle such certificates" | For CAs, handled gracefully by the note | Accepted, kept as encoded and compared by its octets; a conformance finding |
| The serial number is not zero | Section 4.1.2.2: "The serial number MUST be a positive integer assigned by the CA", and the same note, which names serial numbers "that are negative or zero" | For CAs, handled gracefully by the note | Accepted, kept as encoded and compared by its octets; a conformance finding |
| The serial number is at most 20 octets | Section 4.1.2.2: "Conforming CAs MUST NOT use serialNumber values longer than 20 octets" | For CAs | `NotSupported` (DIV-15): 21 contents octets without a leading zero octet, checked by the decoder; more than 21, which `x509-cert` refuses, is a gap of decision 3, off its list |
| The same three rules for `authorityCertSerialNumber` | Section 4.2.1.1, where the field is a `CertificateSerialNumber` | For CAs | As for the serial number: zero or negative accepted, a conformance finding; longer than 20 octets `NotSupported` (DIV-15) |
| `pathLenConstraint` only with `cA` | Section 4.2.1.9: "CAs MUST NOT include the pathLenConstraint field unless the cA boolean is asserted" | For CAs | `NotSupported` (DIV-16) |
| Validity dates through 2049 as UTCTime | Section 4.1.2.5: "CAs conforming to this profile MUST always encode certificate validity dates through the year 2049 as UTCTime" | For CAs | A gap of decision 3, on its list (DIV-14) |
| The `signature` of `tbsCertificate` equals `signatureAlgorithm` | Section 4.1.1.2: "This field MUST contain the same algorithm identifier as the signature field in the sequence tbsCertificate" | On the encoding | `Malformed` |
| Extensions only in version 3; unique identifiers only in version 2 or 3 | Section 4.1.2.9: "This field MUST only appear if the version is 3"; section 4.1.2.8: "These fields MUST only appear if the version is 2 or 3" | On the encoding | `Malformed` |
| The issuer is not empty | Section 4.1.2.4: "The issuer field MUST contain a non-empty distinguished name (DN)" | On the encoding | `Malformed` |
| No extension twice | Section 4.2: "A certificate MUST NOT include more than one instance of a particular extension" | On the encoding | `Malformed` |
| A key usage sets a bit | Section 4.2.1.3: "When the keyUsage extension appears in a certificate, at least one of the bits MUST be set to 1" | On the encoding | `Malformed` |
| A distribution point has `distributionPoint` or `cRLIssuer` | Section 4.2.1.13: "a DistributionPoint MUST NOT consist of only the reasons field; either distributionPoint or cRLIssuer MUST be present" | On the encoding | `Malformed` |
| Validity times with seconds and without fractions | Section 4.1.2.5.1 and 4.1.2.5.2: "MUST include seconds", "GeneralizedTime values MUST NOT include fractional seconds" | On the encoding | `Malformed` |
| Every `SEQUENCE SIZE (1..MAX) OF` and `SET SIZE (1..MAX) OF` holds an element | The ASN.1 modules of Appendix A | On the encoding | `Malformed` |
| The `nameAssigner` and `partyName` of an `ediPartyName` are not empty | Section 4.1.2.4, where each choice of `DirectoryString` has `SIZE (1..MAX)`, and section 4.2.1.6, where both fields are a `DirectoryString` | On the encoding | `Malformed`; an empty UniversalString there is no gap of decision 3 |
| An attribute value of a standard attribute type has the type and the lower or fixed size of its syntax | Appendix A.1, for example `X520countryName ::= PrintableString (SIZE (2))` and `EmailAddress ::= IA5String (SIZE (1..ub-emailaddress-length))` | On the encoding | Accepted with a record, under "Deviations accepted with a record" below; the upper bounds are not applied |
| `authorityCertIssuer` and `authorityCertSerialNumber` together | The constraint of ITU-T X.509 (10/2019), clause 9.2.2.1, which the ASN.1 module of RFC 5280, Appendix A.2, carries as a comment: `-- authorityCertIssuer and authorityCertSerialNumber MUST both be present or both be absent` | On the encoding | `Malformed` |

**Attribute values of names.** In every name that the decoder reads (the issuer, the subject, a `directoryName` and a `nameRelativeToCRLIssuer`), an attribute value of a standard attribute type of RFC 5280, Appendix A.1, must have the type and the size that its syntax gives. The syntaxes are:
- `X520name` for `name`, `surname`, `givenName`, `initials` and `generationQualifier`;
- `X520CommonName`, `X520LocalityName`, `X520StateOrProvinceName`, `X520OrganizationName`, `X520OrganizationalUnitName`, `X520Title` and `X520Pseudonym` for the attributes of those names.

Each of these is a CHOICE of TeletexString, PrintableString, UniversalString, UTF8String and BMPString with `SIZE (1..ub-...)`. The remaining syntaxes are `X520dnQualifier ::= PrintableString`, `X520countryName ::= PrintableString (SIZE (2))`, `X520SerialNumber ::= PrintableString (SIZE (1..ub-serial-number))`, `DomainComponent ::= IA5String` and `EmailAddress ::= IA5String (SIZE (1..ub-emailaddress-length))`, each quoted from Appendix A.1. The decoder checks the type, the lower bound and the fixed size of countryName. A `dnQualifier` and a `domainComponent`, for which the module gives no bound, may be empty. A breach is a rule on the encoding, accepted with a record under "Deviations accepted with a record" below. The gap rule of decision 3 for a UniversalString in a name applies with this check, which records a breach of the syntax and refuses nothing, so a UniversalString is a gap in an attribute value of any attribute type. An attribute type that Appendix A does not define is left to the checks of DER, whatever the type of its value.

**Upper bounds not applied.** The module says that "specifications of Upper Bounds MUST be regarded as mandatory". sigillum departs from it: the decoder does not apply the upper bounds `ub-*`, so a common name of 65 characters, above `ub-common-name`, is accepted. Certificates in use often exceed these bounds, and Bouncy Castle 1.86, through which DSS 6.5.1 is assumed to read certificates, keeps each attribute value as it is read, with no check of its length, so applying them would refuse certificates that DSS accepts. The maintainer decided this on 2026-11-29.

**The rules for CAs that the decoder does not check,** left to path validation, among those of the extensions that it decodes:

- unique identifiers: section 4.1.2.8, "CAs conforming to this profile MUST NOT generate certificates with unique identifiers", while applications "SHOULD be capable of parsing" them;
- the criticality of each extension, such as "Conforming CAs MUST mark this extension as non-critical" (sections 4.2.1.1 and 4.2.1.2) and the rule of section 4.2.1.9 that basic constraints are critical in a CA certificate;
- the presence of an extension, such as the `keyIdentifier` of the authority key identifier, which "MUST be included in all certificates generated by conforming CAs" (section 4.2.1.1), and basic constraints in a CA certificate (section 4.2.1.9);
- the second half of the rule of section 4.2.1.9, that `pathLenConstraint` needs the `keyCertSign` bit of the key usage.

A rule for CAs that the decoder starts to check later takes the side the criterion gives it, and is added to the table above.

**Serial numbers of zero or negative, on two grounds.** A serial number of zero is accepted on the evidence of certificates in use, given in the context: 6 of the 118 roots of the Mozilla root store, and 1 of the 4,949 distinct certificates of 30 of the 31 EU trusted lists. A negative serial number is accepted for consistency with the same note of RFC 5280, section 4.1.2.2, "Certificate users SHOULD be prepared to gracefully handle such certificates", which names both; no negative serial number was found in either source. Both are kept as encoded and compared by their octets.

**Conformance findings.** sigillum has no type for conformance findings yet. ADR-0017, decision 4, puts a list of findings beside the indication of a result. The first result that sigillum defines for certificates is that of path validation, #136, whose result names the check and the certificate for every certificate of the path; that story is to own the type. Until then, `Certificate::serial_number` and `AuthorityKeyIdentifier::authority_cert_serial_number` keep the octets as encoded, and the documentation of the first states the test: zero is the single octet `00`, and a negative value has bit 8 of its first octet set. #136 adopts the finding by applying that test to both, for each certificate of the path, the trust anchor included, and recording a finding that names the certificate and RFC 5280, section 4.1.2.2, with no change to the decoder.

**Deviations accepted with a record.** A deviation from DER or from a rule of RFC 5280 on the encoding is accepted as encoded, with a record, when all three of the following hold:

- (a) it is observed in certificates in use, with the counts recorded here;
- (b) it has one possible reading;
- (c) sigillum keeps the original octets, and compares and verifies over them, never encoding them again.

The list is closed, and grows only with evidence and a change of this record. Each deviation is detected positively, at its place in the schema, on the original octets, and only when the value is otherwise valid DER. The round trip of the decoder is not loosened in general. Where `x509-cert` 0.3.0 would encode a tolerated value in another way, the decoder decodes a copy in which that value has its DER form, with every other rule, and keeps the octets of the input. The DER of the certificate, `tbsCertificate`, the serial number, the names, the subject public key info and the signature value are those given, and errors and records are located in the input.

| Deviation | Where it is detected | Rule broken | Observed on 30 November 2026 | Record |
| --- | --- | --- | --- | --- |
| A character outside the set of a string type: a NumericString, PrintableString, IA5String or VisibleString outside its set, a UTF8String that is not UTF-8, or a BMPString with a surrogate, FFFE, FFFF, a signature FEFF in first place, or a control function that ITU-T X.690 (02/2021), clause 8.23.9, names (ESC, SO, SI and SS3, read as the cell 008F, with the cells of ISO/IEC 6429 and ISO/IEC 2022, which are not among the cited texts; the clause gives SO, SI and SS3 as examples, and other controls, such as SS2, are neither refused nor recorded, since ISO/IEC 2022 is not among the cited texts) | Wherever the check of contents reads the string: attribute values, the parameters of algorithms, the value of an `otherName` and every other value that `x509-cert` keeps as it is | ITU-T X.680 (02/2021), clause 41, Tables 8, 9 and 10, and clauses 41.15 and 41.16; ITU-T X.690 (02/2021), clauses 8.23.8 and 8.23.9 | 27: a VisibleString `explicitText` with Latin-1 octets, 25; a PrintableString with `ñ`, 1, and with `_`, 1. The first 26 are in the certificate policies and the subject alternative name, which sigillum does not recognise, so they are now accepted with no record, under decision 2; the last, a `serialNumber` attribute, is recorded. The UTF8String, BMPString and control cases were not observed, and are accepted as the same deviation | `CharacterSet` |
| An attribute value whose type or size the syntax of its standard attribute type does not allow, as listed under "Attribute values of names" | Every name that the decoder reads | RFC 5280, Appendix A.1 | 26, all of type: `countryName` as UTF8String, `domainComponent` as PrintableString, `emailAddress` and `serialNumber` as UTF8String. Empty values and a `countryName` of other than two characters were not observed, and are accepted as the same deviation | `AttributeSyntax` |
| `ecdsa-with-SHA256`, `ecdsa-with-SHA384` or `ecdsa-with-SHA512` with NULL parameters, `05 00` | The signature algorithm of the certificate, recorded once for the inner and the outer one, which are equal | RFC 5758, section 3.2: "the encoding MUST omit the parameters field" | 95, all `ecdsa-with-SHA256`; SHA-384 and SHA-512 were not observed, and are accepted as the same deviation. `ecdsa-with-SHA224` is excluded from sigillum, and is refused where it is used, whatever its parameters | `AlgorithmNullParameters` |
| A DEFAULT value written out: `cA` FALSE, `01 01 00`, as the first element of the basic constraints, and `critical` FALSE, `01 01 00`, in an extension | Those two places only | ITU-T X.690 (02/2021), clause 11.5: "The encoding of a set value or sequence value shall not include an encoding for any component value which is equal to its default value." | 78 and 7 | `ExplicitDefault` |
| Trailing zero bits in a key usage | The key usage only | ITU-T X.690 (02/2021), clause 11.2.2: "the bitstring shall have all trailing 0 bits removed before it is encoded" | 8 | `TrailingZeroBits` |
| A validity time in GeneralizedTime with a year of 1970 to 2049, without a fraction of a second | `notBefore` and `notAfter` | RFC 5280, section 4.1.2.5: "CAs conforming to this profile MUST always encode certificate validity dates through the year 2049 as UTCTime" | 54 in the lists and 1 Mozilla root, from 1999 to 2011 and in 2030 | `EarlyGeneralizedTime` |

**Still refused.** A truncated value is `Malformed` everywhere, since the length walk refuses it: 1 certificate, in the value of an extension that sigillum does not recognise. The following are refused outside such a value, which decision 2 checks by the length walk only:

- A BOOLEAN TRUE other than `FF` (ITU-T X.690 (02/2021), clause 11.1) is `Malformed`: 2 certificates, both expired.
- A `pathLenConstraint` without `cA` is `NotSupported` (DIV-16): 1 certificate on 30 November 2026, no longer in its list on 2 December 2026.
- A length impossible for the type, such as a BMPString of an odd number of octets or a UniversalString whose length is not a multiple of four, is `Malformed`.
- Any other DEFAULT value that `x509-cert` does not encode again as given, and trailing zero bits elsewhere than in a key usage, are `Malformed`, and so are parameters other than NULL for `ecdsa-with-SHA256`, `ecdsa-with-SHA384` and `ecdsa-with-SHA512`, and any parameters for the other ECDSA algorithms that sigillum supports. This leaves two earlier behaviours as they were, without a record: `ecdsa-with-SHA224`, an excluded algorithm, takes any parameters, and RSASSA-PSS accepts an explicit `trailerField` of 1, which RFC 4055, section 3.1, requires verifiers to accept, or `saltLength` of 20.
- A validity time in GeneralizedTime before 1970 stays a gap of decision 3 (DIV-14).

**Where a character fault stays refused.** Where `x509-cert` or `der` decodes a string itself, accepting a character outside its set would give a value other than the octets of the input, against condition (c). A fault stays `Malformed` there (DIV-18):

- in an IA5String general name, `rfc822Name`, `dNSName` or `uniformResourceIdentifier`, of the extensions that the decoder decodes;
- in the `DirectoryString` of an `ediPartyName`: a PrintableString or a UTF8String outside its set, and a BMPString with a surrogate or FFFF.

A TeletexString with an octet above 0x7F in the `DirectoryString` of an `ediPartyName` is also `Malformed`, since `der` 0.8.3 decodes a TeletexString there as ASCII text. The octet is valid T.61, so this is not a character fault but a valid encoding that the crates refuse, and an exception to decision 2. Whether it becomes a gap of decision 3, `NotSupported`, is left open.

**The record.** `Certificate::deviations` returns the deviations accepted, in order of offset, each a `Deviation` with its `DeviationKind` and the offset of the value in the input. It is the record of the decoder, not the type of conformance findings, which path validation (#136) owns. Path validation turns each record into a finding under decision 4 of ADR-0017, for each certificate of the path. A record never changes whether a certificate is accepted, nor any indication.

### 2. Universal types without checks

The decoder does not check RELATIVE-OID, VideotexString and GeneralString, and refuses a value of any of these types, wherever it appears, as `NotSupported` (DIV-17). The same holds for every universal type that the check of contents does not list, such as REAL, and for a value of a type that `der` does not decode, such as UniversalString, outside a place where decision 3 makes it a gap. A type is accepted once its rules of DER are checked, in a change that records it here or in a later record.

**Values of extensions that sigillum does not recognise.** The value of such an extension is checked by the length walk of [ADR-0024](0024-bounded-decoding-of-untrusted-input.md), with its checks of object identifiers, the count of values and the limits only. Its contents are not checked otherwise, and it holds no gap. sigillum reads nothing from it, so no value there passes as checked DER, and a value of a type that the decoder does not check is not refused. This removed the 29 refusals of the Entrust version extension. A character outside the set of a string type there is neither checked nor recorded.

**Exception: TeletexString.** TeletexString (20) is a choice of `DirectoryString` (RFC 5280, section 4.1.2.4), so certificates in use carry it. Its character sets are those of the registration entries that ITU-T X.680 (02/2021), clause 41, Table 8, lists for it, which come from ITU-T T.61 and the International Register. Neither is among the texts that sigillum cites. TeletexString is therefore accepted with its octets kept as they are, unchecked. No divergence row is needed: Bouncy Castle 1.86, through which DSS 6.5.1 is assumed to read certificates, parses TeletexString as an `ASN1T61String`, so both accept it.

### 3. Valid encodings that the decoder cannot decode

`x509-cert` 0.3.0 and `der` 0.8.3 refuse some valid encodings, which the note of 2026-11-29 in [ADR-0011](0011-asn1-x509-cms-foundations.md) treats as not supported. The decoder calls each such encoding a *gap*, and gives each gap a *kind*. The kinds are closed: a valid encoding that the crates refuse and that is not listed here is `Malformed`.

| Kind | Where it is a gap | Stand-in | Divergence | On the list |
| --- | --- | --- | --- | --- |
| UniversalString in a name | An attribute value of a `Name`: the issuer, the subject, a `directoryName` general name, a `nameRelativeToCRLIssuer`, of any attribute type; where the syntax of a standard attribute type does not admit it, or not empty, the breach is recorded under decision 1 | The UTF8String `a`; for an empty one, the empty UTF8String | DIV-10 | Yes |
| Early UTCTime | A validity time, `notBefore` or `notAfter`, in UTCTime with a year of 1950 to 1969 | The UTCTime `700101000000Z` | DIV-9 | Yes |
| Early GeneralizedTime | A validity time in GeneralizedTime with a year before 1970; from 1970 to 2049 it is a deviation accepted with a record (decision 1) | The UTCTime `700101000000Z` | DIV-14 | Yes |
| UniversalString elsewhere | The parameters of an algorithm, the value of an `otherName`, and, when not empty, a `DirectoryString` of an `ediPartyName` | The UTF8String `a`; for an empty one, the empty UTF8String | DIV-10 | No |
| ObjectDescriptor, EXTERNAL, GraphicString | A place whose type the schema leaves open: an attribute value, the parameters of an algorithm, the value of an `otherName` | An empty OCTET STRING | DIV-10 | No |
| TIME, EMBEDDED PDV, CHARACTER STRING, universal tags 31 to 36 (DATE, TIME-OF-DAY, DATE-TIME, DURATION, OID-IRI, RELATIVE-OID-IRI) | The same places | An empty OCTET STRING | None: Bouncy Castle 1.86 refuses them too (DIV-10) | No |
| Long serial number | A serial number of more than 21 contents octets, in the certificate or as `authorityCertSerialNumber` | A short INTEGER | DIV-15 | No |
| Unparsed object identifier | An OBJECT IDENTIFIER, or a `registeredID` at the place of a `GeneralName`, whose contents follow ITU-T X.690 (02/2021), clause 8.19.2, and that `const-oid` 0.10.2 does not parse, such as one with an arc of 2^28 or more | An identifier `1.2.3.4.n` that the certificate does not hold anywhere | DIV-2 | No |
| `x400Address` | The place of a `GeneralName`, found from the schema, never inside a value that `x509-cert` keeps as it is, such as that of an `otherName` | The `uniformResourceIdentifier` `a` | DIV-11 | No |
| Reason that is not named | The `reasons` of a distribution point with a bit beyond the named bits | Empty reasons | DIV-13 | No |

A `pathLenConstraint` above 255 (DIV-12), a bit of a key usage that is not named (DIV-13), the rules for CAs of decision 1 and the types of decision 2 are not gaps: the decoder itself refuses them as `NotSupported`, after `x509-cert` has read the value.

**Contents of the gaps.** The contents of a gap are checked where ITU-T X.690 (02/2021) gives a rule that the decoder can check: a UniversalString by clause 8.23.7, without the control functions of clause 8.23.9, an early time by the rules of its type, an object identifier by clause 8.19.2, DATE, TIME-OF-DAY and DATE-TIME by clauses 8.26.2 to 8.26.4 with the settings of ITU-T X.680 (02/2021), clause 38.4, OID-IRI and RELATIVE-OID-IRI as UTF-8 by clauses 8.21.2 and 8.22.2, and EXTERNAL, EMBEDDED PDV and CHARACTER STRING as constructed. The contents of ObjectDescriptor and GraphicString, whose character sets come from the International Register, of TIME and DURATION, whose notation sigillum does not implement, of EXTERNAL, EMBEDDED PDV and CHARACTER STRING beyond their form, and of an `x400Address`, are not checked: any value of these types is taken as a gap, since the decoder cannot check it.

**The rule.** The certificate is classified once, as a whole, its extension values included. It is `NotSupported` only when one of the following holds, and the input with all its gaps replaced in one pass, each by the stand-in of its kind, with each SET that holds one sorted again, passes every check of the decoder, the round trip included, with no refusal at all:

- it holds exactly one gap, of any kind;
- it holds two or more gaps, all of one kind that is on the list.

The outer `signatureAlgorithm` equals the inner `signature` octet for octet, compared on the original, so the two are one value, and the gaps of the outer one are not counted again. When the gap is the identifier of the signature algorithm, its stand-in makes the algorithm one that sigillum does not recognise, as the original is; that refusal is the gap's own, not another fault. A gap elsewhere in the algorithm, in its parameters or in an identifier within them, leaves the identifier of the algorithm as it is, and a refusal of the lookup is not exempted. Such a refusal may be another fault, such as an identifier of the algorithm that sigillum does not recognise, or the stand-in's own refusal inside the parameters, such as the digest of RSASSA-PSS, whose stand-in is just as unknown as the original. The decoder cannot tell a refusal that the stand-in itself causes inside the parameters of an algorithm apart from another fault, so such a certificate is `Malformed` by choice, which fails closed.

Every other case is `Malformed`: gaps of two or more kinds, two or more gaps of a kind off the list, a gap together with any other fault, and a substitution that gives any refusal, `NotSupported` included, such as a rule for CAs of decision 1 or a type of decision 2.

**An exception to ADR-0019, condition 3.2.** A certificate with gaps of two or more kinds, with two or more gaps of a kind off the list, with a gap together with any other refusal as not supported, such as a rule for CAs of decision 1 or a type of decision 2, or with one gap inside the parameters of a signature algorithm whose stand-in causes a refusal of the lookup of the algorithm, such as an unparsed digest of RSASSA-PSS, is valid, and each of its gaps or other refusals would be `NotSupported` alone, yet it is `Malformed`. This is an exception to condition 3.2 of [ADR-0019](0019-divergence-classes-and-intentional-restrictions.md), which asks for INDETERMINATE with "not supported", and to the note of 2026-11-29 in ADR-0011. The maintainer decided it on 2026-11-29: a classification that combines gaps of several kinds, or several identifiers, needs stand-ins that keep the equalities of the input and a schema mirrored in more detail, whose cost and risk of error outweigh the rare inputs it would serve. Both records carry a note that points here.

**Checks on the original.** Before any stand-in is put in place, the input itself passes the length walk and the limits of [ADR-0024](0024-bounded-decoding-of-untrusted-input.md), the check of the contents of every value, the comparison of the two signature algorithms as they are encoded (RFC 5280, section 4.1.1.2), and the DER order of each SET and of each SET OF under an implicit tag. A value of a type that the schema does not admit at its place, such as an ObjectDescriptor as a `subjectKeyIdentifier`, is not a gap and is `Malformed`.

**The list.** A kind is on the list when its stand-in is one constant, which carries nothing that the decoder compares, and certificates in use hold several values of the kind: a certificate that uses UniversalString usually does so in several attributes of both names, and one issued with a UTCTime of 1950 to 1969 may have both validity dates in that range. One stand-in for every gap of the kind can make distinct values equal, such as two attribute values of one relative distinguished name, or the two validity dates; a check that then fails gives `Malformed`, which fails closed. The decoder compares no two of these values: it does not order `notBefore` against `notAfter`, and it does not compare attribute values. Unparsed object identifiers stay off the list: their stand-ins would have to keep equal identifiers equal and distinct ones distinct, since the decoder compares them, for example to find a duplicate extension. A kind is added to the list only by a change of this record.

**Early GeneralizedTime.** RFC 5280, section 4.1.2.5, says that "Conforming applications MUST be able to process validity dates that are encoded in either UTCTime or GeneralizedTime". `x509-cert` 0.3.0 reads a GeneralizedTime before 2050 but writes it again as a UTCTime, so the certificate does not encode again to the octets it was read from. From 1970 to 2049, the decoder decodes the time through the UTCTime of the same instant and keeps the octets given, a deviation accepted with a record under decision 1. Before 1970, `der` refuses it, and a year before 1950 is outside `X509Time`, so the time stays a gap, `NotSupported`, an intentional restriction recorded as DIV-14, until a release of these crates reads it.

### 4. RSASSA-PSS parameters outside the closed list

In a certificate, a signature algorithm of RSASSA-PSS with valid parameters outside the closed list of `SignatureAlgorithm::RsaPss` decodes as the excluded algorithm `ExcludedSignature::RsaPssParameters`. Such parameters use a supported digest, with MGF1 over another digest that sigillum recognises, excluded ones such as MD5 and SHA-1 included, or another salt length, including a salt length left absent, 20 by default (RFC 4055, section 3.1). Every operation that uses the signature refuses it as not supported, as for the other excluded algorithms, so a certificate whose signature is never checked can still be read. Five certificates of the run carried such parameters, four of them still valid: three OCSP responder certificates with SHA-256 and a salt of 222 octets, a root with SHA-512 and a salt of 446 octets, and a scheme operator certificate with SHA-256 and the salt length absent. An unrecognised digest or mask generation function stays `NotSupported`, and a trailer field other than 1 stays `Malformed`. `SignatureAlgorithm::from_der`, used outside certificates, still refuses these parameters as not supported.

### Precedence

- A refusal by the crates is a gap of decision 3, even when the value also breaks a rule for CAs of decision 1, as an early GeneralizedTime and a serial number of more than 21 octets do.
- A type of decision 2 is a gap only at a place that decision 3 names; elsewhere it falls under decision 2.
- The refusals of decisions 1 and 2 are kept until every rule that can find the input malformed has run, so a malformed input is still refused as `Malformed`.
- A refusal of decision 3 is given only under its own condition, which excludes every other fault that the decoder can check. It does not exclude a fault in the contents of a gap that the decoder cannot check, listed above.

## Alternatives considered

| Option | Advantages | Disadvantages |
| --- | --- | --- |
| Rules for CAs as `Malformed` | Simple; refuses as firmly | Calls valid DER malformed, against the note of RFC 5280, section 4.1.2.2, which treats such certificates as non-conforming but to be handled; misleads a caller who reacts to the kind |
| Rules for CAs accepted without checks | Follows the encoding only; as DSS is predicted to behave | A later step may build on a value that the CA was forbidden to issue, such as a negative serial number in a revocation lookup or a path length on a certificate that is not a CA |
| Rules for CAs as `NotSupported` (chosen) | Fails closed; the kind says that the input is valid but outside what sigillum accepts; reported as INDETERMINATE, never as a failure | A divergence from DSS, recorded as DIV-15 and DIV-16 |
| Zero and negative serial numbers as `NotSupported`, as the other rules for CAs | One policy for every rule for CAs | Refuses 6 of the 118 roots of the Mozilla root store and a certificate of the EU trusted lists, against the note of RFC 5280, section 4.1.2.2 |
| Upper bounds of attribute values applied, as the module asks | Follows Appendix A.1 to the letter | Refuses certificates in use that exceed the bounds, which DSS accepts |
| Upper bounds of attribute values not applied (chosen) | Accepts the certificates in use; the types and lower bounds still hold | A departure from Appendix A.1 |
| Zero and negative serial numbers accepted, as a conformance finding (chosen) | Follows the note of RFC 5280; the certificates in use decode; equality on the encoded octets is unaffected | The finding waits for the result of path validation (#136); negative values are accepted with no instance observed |
| Unchecked types as `Malformed` | Simple | These values are valid ASN.1, and Bouncy Castle parses them |
| Unchecked types accepted without checks | No refusal of real certificates, such as Kerberos principal names in GeneralString | A value that sigillum has not checked would pass as checked DER, against threat P3 of the [threat model](../threat-model.md) |
| Unchecked types as `NotSupported` (chosen) | Fails closed; each type can be added once its checks exist | A divergence from DSS, recorded as DIV-17; certificates with these types are not supported |
| Gaps classified finely: each gap replaced by its own stand-in, identifiers kept equal or distinct, and the input `NotSupported` when the substituted input fails only as not supported | Keeps `NotSupported` for an input with several gaps of any kinds, or a gap and a rule for CAs | Mirrors more of the schema; several stand-ins must keep the equalities of the input, a source of subtle errors; harder to review |
| Gaps always `Malformed` | Simplest; no substitution | Calls valid DER malformed, against the note of 2026-11-29 in ADR-0011 |
| Exactly one gap and no other refusal | One stand-in, one decoding; fails closed | The most realistic inputs, several UniversalString values or two early validity dates, are `Malformed`; the limit would need a divergence row and a fixture of its own |
| The certificate and each extension value classified separately | Each extension decides on its own value | Inconsistent: gaps in two extensions are `NotSupported`, while one in the issuer and one in a `directoryName` of the same certificate are `Malformed` |
| Exactly one gap, or gaps all of one kind on a closed list, classified once over the whole certificate (chosen) | Constant stand-ins, one substitution and one decoding; the realistic inputs stay `NotSupported`; fails closed | Gaps of two kinds, or several of a kind off the list, are `Malformed`, although each would be `NotSupported` alone |
| Deviations of certificates in use as `Malformed`, as first decided | Follows DER and RFC 5280 to the letter | Refused 334 of 5,067 certificates of the EU trusted lists and the Mozilla root store, 30 of them still valid, for faults with one reading |
| Deviations accepted silently | No refusal; no new API | Hides a breach that path validation is to report under decision 4 of ADR-0017 |
| Round trip loosened in general, comparing values rather than octets | Accepts every encoding that decodes | Accepts faults with more than one reading; equality no longer rests on the octets given |
| A closed list of deviations, each detected positively and accepted with a record, the octets kept (chosen) | The certificates in use decode; each breach is reported; equality and signatures stay on the octets given | A closed list to maintain; a decoded copy for the deviations that `x509-cert` would encode in another way |
| Values of unrecognised extensions checked by the walk only (chosen) | sigillum reads nothing from them, so no check is lost for a value it uses; GeneralString and other unchecked types there no longer refuse the certificate | Faults of DER inside them are no longer reported |

## Consequences

The decoder of #134 refuses the inputs of decisions 1 and 2 as `NotSupported`, accepts zero and negative serial numbers, and DIV-15, DIV-16 and DIV-17 of [divergences.md](../divergences.md) cite this record. It checks the attribute values of the standard attribute types of names, without their upper bounds. It classifies its gaps by decision 3, which DIV-2 and DIV-9 to DIV-15 cite; the rows of the kinds off the list state that several gaps, or gaps of several kinds, are `Malformed`, and the rows of the rules and types that are not gaps state that they are `Malformed` with a gap. The decoders of CRLs, OCSP responses and timestamp tokens apply the same three decisions where they check a rule for CAs, keep values of these types, or meet the same refusals of the crates, with the same list. A zero or negative serial number is accepted in every certificate that sigillum decodes, and in a CRL entry or an OCSP `CertID` it is compared by its octets as encoded. Adding a check for one of the types, such as GeneralString, which can appear in the value of an `otherName` of the subject alternative names that #209 decodes, lifts its restriction and updates DIV-17. A fixture for each restriction is tracked in #219. Since #224, the decoder accepts the deviations of the closed list of decision 1 with a record, returned by `Certificate::deviations`, which path validation (#136) reports as conformance findings; DIV-19 is removed from the register, DIV-14 is narrowed to a GeneralizedTime before 1970, and DIV-18 to the strings that `x509-cert` or `der` decode. The values of unrecognised extensions are checked by the walk only, and DIV-17 no longer covers them. RSASSA-PSS parameters outside the closed list decode in a certificate as an excluded algorithm. A deviation is added to the list only with evidence from certificates in use and a change of this record; the scheduled run of the decoder over the trusted lists and the root store (#223) keeps the result of #224 as its baseline.

## Notes

- **2026-11-30.** Decision 1 is under revision after a run of the decoder over certificates in use: the 4,949 distinct certificates of 30 of the 31 EU trusted lists and the 118 roots of the Mozilla root store, of which it refused 334, 30 of them still valid. #224 revises decision 1 and moves this record to Accepted. Until then the record stays Proposed, and the decoder behaves as decided above.
- **2026-12-02.** #224 revises decision 1 with the deviations accepted with a record, revises decision 2 for the values of unrecognised extensions, narrows the early GeneralizedTime of decision 3 to a year before 1970, adds decision 4, and moves this record to Accepted. The run repeated on the tree of #224, over the 118 roots of the Mozilla root store and the 4,956 distinct certificates of the 31 EU trusted lists named by the list of trusted lists of 2026-12-01, the Cypriot list included, refused 3 certificates: two with a BOOLEAN TRUE encoded as `01`, both expired, and one with a truncated value in an extension that sigillum does not recognise, still valid.
