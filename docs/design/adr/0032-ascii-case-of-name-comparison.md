# ADR-0032: Compare distinguished names by the ASCII case of RFC 5280, section 7.1

- **Status:** Accepted
- **Date:** 2026-12-07
- **Issue:** #210

## Context

Path building links a certificate to its issuer by comparing the issuer name of the first with the subject name of the second, and name constraints ask whether a name lies within a subtree (RFC 5280, sections 4.1.2.4, 4.2.1.10 and 6.1). RFC 5280, section 7.1, sets the comparison: attribute values of type DirectoryString are prepared with the LDAP profile of StringPrep (RFC 4518), with case folding from RFC 3454, appendix B.2, and white space compression from RFC 4518, section 2.6.1, and are then compared exactly. The full profile needs the mapping and prohibition tables of RFC 3454 and Unicode normalisation form KC, which means Unicode data in the library, either as a new dependency or as tables of its own.

#210 asks for an ADR that chooses between the full profile, a stated subset with every other case undetermined, or binary comparison recorded as a divergence.

The choice was measured on the certificates in use, on 2026-12-06: the certificates published in the EU list of trusted lists and the 31 national lists, and the Mozilla roots, 5,173 distinct certificates. Each certificate was paired with every certificate whose subject key identifier equals its authority key identifier, and the two names were compared.

| Measure | Count |
| --- | ---: |
| Pairs of certificate and issuer candidate | 3,170 |
| Names equal octet for octet | 3,143 |
| Names that differ only in string type (PrintableString against UTF8String, ASCII text) | 2 |
| Names that differ only in letter case or white space | 0 |
| Names that differ because the same key is certified under another name | 25 |

The two pairs that differ in string type are true issuance relations, confirmed by signature verification with OpenSSL, and in both the candidate is the only issuer in the set. Binary comparison would leave these certificates without an issuer; one of the issuers is a root of the Mozilla store. The 25 other pairs are correctly not matches under any rule: the certificate also has a candidate with the same key and an identical name.

A second pass paired certificates by name alone. Ignoring string type, case and white space found four further name matches, between self-signed certificates of the same body with different keys. None is an issuance relation. A name match therefore selects candidates and never establishes a link by itself.

The set has limits. It holds mostly CA and service certificates, not the signing certificates of end entities, whose names vary more. It is one download. No difference was found that needs Unicode normalisation or the tables of RFC 3454, but the set cannot show that none exists.

For a value made only of the characters U+0020 to U+007E, the preparation of RFC 4518 changes nothing except letter case and spaces: the mapping step folds the letters A to Z and maps no other character of the range, normalisation form KC leaves ASCII unchanged, no character of the range is in a table of prohibited code points of RFC 3454 (A.1, C.3, C.4, C.5 and C.8), and RFC 4518, section 2.5, ignores bidirectional characters. For such values the rule of section 7.1 can be applied in full without Unicode data.

## Decision

1. **Three results.** A comparison of two names, or of two attribute values, gives *equal*, *different* or *undetermined*. Undetermined is never treated as a match.
2. **Names.** Two names are equal if their DER encodings are identical and no value in them holds a prohibited code point (decision 4). Otherwise they are compared as sequences of relative distinguished names, in order. Names with different numbers of relative distinguished names are different. Two relative distinguished names are compared as sets of attributes: they are different if their numbers of attributes or their sets of attribute types differ; otherwise each value is compared with the value of the same type. If a relative distinguished name holds two attributes of the same type, the comparison of the two relative distinguished names is equal if their encodings are identical and no value in them holds a prohibited code point, and undetermined otherwise. The names are equal if every value is equal, different if any value is different, and undetermined in every other case.
3. **Values in the ASCII case.** When both values are PrintableString or UTF8String, in either combination, and both contain only the characters U+0020 to U+007E, they are compared as RFC 5280, section 7.1, requires, whatever the attribute type, as section 4.1.2.6 allows for unfamiliar types: the string type is ignored, the letters A to Z are folded to lower case, and spaces are handled as RFC 4518, section 2.6.1, sets. The result is equal or different.
4. **Every other value.** Two values with identical encodings, tag included, are equal, unless a value of type UTF8String, BMPString or UniversalString holds a code point that RFC 4518, section 2.4, prohibits: a code point of tables A.1, C.3, C.4 or C.5 of RFC 3454, or U+FFFD. Preparation of such a value fails, and RFC 4518, section 2, makes the comparison Undefined, so the result is undetermined, as it is for every other pair of values. This covers values with any character outside U+0020 to U+007E, values in TeletexString, BMPString, UniversalString or IA5String, and values of any other type. No code point of PrintableString or IA5String is prohibited, and TeletexString is not transcoded, since RFC 4518, section 2.1, leaves its mapping to Unicode a local matter. Table C.8 is not checked: the Map step of RFC 4518, section 2.2, which comes before the Prohibit step, maps 13 of its 15 code points to nothing, and normalisation form KC replaces the other two, U+0340 and U+0341, by U+0300 and U+0301, so no code point of C.8 reaches the Prohibit step.
5. **Use in path building.** A candidate issuer is considered only when the names are equal. The key identifiers order the candidates and never replace the name comparison (RFC 5280, sections 4.2.1.1 and 6.1.3, step (a)(4)). The signature check decides among candidates with equal names.
6. **Use in name constraints.** A name is within a subtree when it has at least as many relative distinguished names as the subtree's name and its leading relative distinguished names compare equal to those of the subtree's name (RFC 5280, section 7.1). A name is within a permitted subtree only when that comparison is equal. An undetermined comparison against an excluded subtree fails the path. A name constraint never passes because a comparison was undetermined.
7. **Reporting.** When no path is found and an undetermined comparison excluded a candidate or failed a constraint, the result is INDETERMINATE with the reason "name comparison not supported", as an intentional restriction under [ADR-0019](0019-divergence-classes-and-intentional-restrictions.md). The restriction is recorded in [divergences.md](../divergences.md) and in [conformance.md](../conformance.md).
8. **No new dependency.** The library carries no normalisation crate and no Unicode data for name comparison beyond the four prohibition tables of decision 4, 418 entries of single code points and ranges, which are taken from the published text of RFC 3454 and checked against it by a test.
9. **Review on evidence.** The scheduled run over the certificates in use (#223) reports the counts of the table above and the number of undetermined comparisons. The decision is reviewed if a true issuance relation is found that this rule does not establish, and before the verification work of phase 2 in any case.

## Alternatives considered

| Option | Advantages | Disadvantages |
| --- | --- | --- |
| Full StringPrep with Unicode normalisation | Complete conformance with section 7.1 for every value | Unicode tables in the library, as a dependency to vet or as data to maintain; larger binaries on mobile and in the browser; a larger attack surface on attacker-controlled names; no certificate in the measured set needs it |
| Binary comparison, recorded as a divergence | Smallest code; no ambiguity | Loses two true issuance relations in the measured set, one under a Mozilla root; does not meet the case-insensitive comparison that section 7.1 requires |
| ASCII case of section 7.1, other values equal only if identical and free of prohibited code points, otherwise undetermined (chosen) | Conformant for the values that occur in practice; no normalisation and no Unicode data beyond the prohibition tables of RFC 3454; never reports a match that is not established; establishes every true relation of the measured set | Names that differ only by case, spaces or normalisation in non-ASCII values are not matched, and the path is INDETERMINATE where a full implementation would find it; table A.1 of RFC 3454 lists the code points unassigned in Unicode 3.2, so a name holding a character assigned in a later Unicode version is undetermined even when issuer and subject are identical, where DSS and OpenSSL accept it; a divergence from DSS to record |

## Consequences

- #210 becomes Ready with this rule. Its acceptance criteria gain the three results, the ASCII case, and the uses in path building and name constraints. Its test plan gains a test over the 95 characters of the range against the tables of RFC 3454, to show that the ASCII case equals the full preparation for them, a test that the prohibition tables equal those of the published RFC 3454, and pairs of identical values that hold a prohibited code point, which are undetermined.
- Path building (#135) depends on #210 as planned, and treats several candidates with equal names as normal.
- A new entry in divergences.md, DIV-19, records the restriction, with a fixture in which two names differ only in the case of a non-ASCII letter, and one in which a character assigned after Unicode 3.2 appears identically in the issuer name and in the subject of the CA.
- The scheduled run over the certificates in use gains the name comparison counts, so that the evidence for this decision is repeated every week.
- If the review of decision 9 finds true relations that need the full profile, a later ADR adds it. The three results of decision 1 allow that without a change to the public API, since undetermined cases can only become equal or different.
