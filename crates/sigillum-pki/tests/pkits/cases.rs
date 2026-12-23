//! The test cases of the NIST Public Key Interoperability Test Suite
//! (PKITS), version 1.0.1 of 14 April 2011, with their expected results.
//!
//! The sections, numbers, titles and expected results are those of
//! chapter 4 of the PKITS document, "Public Key Interoperability Test
//! Suite (PKITS) Certification Path Validation", version 1.0.1, whose
//! location and SHA-256 digest `source.txt` records. Only these facts are
//! recorded here; nothing of the suite itself is committed.
//!
//! Each expected result is the one that the document gives for the
//! default settings of its section 3: the trust anchor is the Trust
//! Anchor Root Certificate, `initial-policy-set` is any-policy, and the
//! `initial-explicit-policy`, `initial-policy-mapping-inhibit` and
//! `initial-inhibit-any-policy` indicators are false. These are the only
//! values of these inputs that ADR-0012 supports. Where the result depends
//! on whether the application processes the `policyConstraints`
//! extension, the result recorded is the one for an application that
//! does, as RFC 5280, section 6.1, requires. The title of most cases
//! begins with "Valid" or "Invalid", which agrees with its result. For
//! the cases whose title does not, the result is read from the text of
//! the case:
//!
//! - 4.4.1: the status of the end entity certificate cannot be
//!   determined, so the path does not validate;
//! - 4.8.1 to 4.8.3, 4.8.6, 4.8.10, 4.8.11, 4.8.13 to 4.8.20 and 4.12.3:
//!   with `initial-policy-set` any-policy and `initial-explicit-policy`
//!   false, the path validates;
//! - 4.8.4, 4.8.5, 4.8.7 to 4.8.9 and 4.8.12: the explicit policy
//!   indicator is set by `policyConstraints` and the
//!   `authorities-constrained-policy-set` is empty, so the path does not
//!   validate.
//!
//! Case 4.8.19 allows an application to reject the end entity
//! certificate, whose `explicitText` exceeds 200 characters; otherwise the
//! path validates, which is the result recorded. The cases of sections
//! 4.8 to 4.12 that the document also describes under other settings are
//! listed once, with the default settings.
//!
//! [`Expected`] is the result of PKITS under these settings, not the
//! result that sigillum is expected to give. ADR-0012 makes a path with a
//! `policyMappings` or `inhibitAnyPolicy` extension, or a
//! `policyConstraints` extension with `requireExplicitPolicy`,
//! INDETERMINATE with a "not supported" reason, whatever PKITS expects.
//! The mapping from these results to those of sigillum is left to the
//! comparison with path validation (#136d).

use Expected::{Invalid, Valid};

/// The result that the PKITS document expects for a case.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Expected {
    /// The path validates successfully.
    Valid,
    /// The path does not validate successfully.
    Invalid,
}

impl Expected {
    /// The word for the result in the listing.
    pub fn word(self) -> &'static str {
        match self {
            Valid => "valid",
            Invalid => "invalid",
        }
    }
}

/// A section of chapter 4 of the PKITS document.
#[derive(Debug)]
pub struct Section {
    /// Its number, such as `4.1`.
    pub number: &'static str,
    /// Its title.
    pub title: &'static str,
}

/// A test case of the PKITS document.
#[derive(Debug)]
pub struct Case {
    /// Its number, such as `4.1.1`.
    pub number: &'static str,
    /// Its title, such as `Valid Signatures Test1`.
    pub title: &'static str,
    /// Its expected result under the default settings.
    pub expected: Expected,
}

impl Case {
    /// The number of its section, such as `4.1` for `4.1.1`.
    pub fn section(&self) -> &'static str {
        match self.number.rfind('.') {
            Some(end) => &self.number[..end],
            None => self.number,
        }
    }

    /// The signed S/MIME message of the case, relative to the data
    /// directory: `smime/Signed` followed by the letters and digits of its
    /// title, and `.eml`.
    pub fn message_file(&self) -> String {
        let name: String = self
            .title
            .chars()
            .filter(char::is_ascii_alphanumeric)
            .collect();
        format!("smime/Signed{name}.eml")
    }
}

const fn section(number: &'static str, title: &'static str) -> Section {
    Section { number, title }
}

const fn case(number: &'static str, title: &'static str, expected: Expected) -> Case {
    Case {
        number,
        title,
        expected,
    }
}

/// The sections of chapter 4, in order.
pub const SECTIONS: [Section; 16] = [
    section("4.1", "Signature Verification"),
    section("4.2", "Validity Periods"),
    section("4.3", "Verifying Name Chaining"),
    section("4.4", "Basic Certificate Revocation Tests"),
    section("4.5", "Verifying Paths with Self-Issued Certificates"),
    section("4.6", "Verifying Basic Constraints"),
    section("4.7", "Key Usage"),
    section("4.8", "Certificate Policies"),
    section("4.9", "Require Explicit Policy"),
    section("4.10", "Policy Mappings"),
    section("4.11", "Inhibit Policy Mapping"),
    section("4.12", "Inhibit Any Policy"),
    section("4.13", "Name Constraints"),
    section("4.14", "Distribution Points"),
    section("4.15", "Delta-CRLs"),
    section("4.16", "Private Certificate Extensions"),
];

/// The test cases of chapter 4, in order.
#[rustfmt::skip]
pub const CASES: [Case; 224] = [
    // 4.1 Signature Verification
    case("4.1.1", "Valid Signatures Test1", Valid),
    case("4.1.2", "Invalid CA Signature Test2", Invalid),
    case("4.1.3", "Invalid EE Signature Test3", Invalid),
    case("4.1.4", "Valid DSA Signatures Test4", Valid),
    case("4.1.5", "Valid DSA Parameter Inheritance Test5", Valid),
    case("4.1.6", "Invalid DSA Signature Test6", Invalid),
    // 4.2 Validity Periods
    case("4.2.1", "Invalid CA notBefore Date Test1", Invalid),
    case("4.2.2", "Invalid EE notBefore Date Test2", Invalid),
    case("4.2.3", "Valid pre2000 UTC notBefore Date Test3", Valid),
    case("4.2.4", "Valid GeneralizedTime notBefore Date Test4", Valid),
    case("4.2.5", "Invalid CA notAfter Date Test5", Invalid),
    case("4.2.6", "Invalid EE notAfter Date Test6", Invalid),
    case("4.2.7", "Invalid pre2000 UTC EE notAfter Date Test7", Invalid),
    case("4.2.8", "Valid GeneralizedTime notAfter Date Test8", Valid),
    // 4.3 Verifying Name Chaining
    case("4.3.1", "Invalid Name Chaining EE Test1", Invalid),
    case("4.3.2", "Invalid Name Chaining Order Test2", Invalid),
    case("4.3.3", "Valid Name Chaining Whitespace Test3", Valid),
    case("4.3.4", "Valid Name Chaining Whitespace Test4", Valid),
    case("4.3.5", "Valid Name Chaining Capitalization Test5", Valid),
    case("4.3.6", "Valid Name Chaining UIDs Test6", Valid),
    case("4.3.7", "Valid RFC3280 Mandatory Attribute Types Test7", Valid),
    case("4.3.8", "Valid RFC3280 Optional Attribute Types Test8", Valid),
    case("4.3.9", "Valid UTF8String Encoded Names Test9", Valid),
    case("4.3.10", "Valid Rollover from PrintableString to UTF8String Test10", Valid),
    case("4.3.11", "Valid UTF8String Case Insensitive Match Test11", Valid),
    // 4.4 Basic Certificate Revocation Tests
    case("4.4.1", "Missing CRL Test1", Invalid),
    case("4.4.2", "Invalid Revoked CA Test2", Invalid),
    case("4.4.3", "Invalid Revoked EE Test3", Invalid),
    case("4.4.4", "Invalid Bad CRL Signature Test4", Invalid),
    case("4.4.5", "Invalid Bad CRL Issuer Name Test5", Invalid),
    case("4.4.6", "Invalid Wrong CRL Test6", Invalid),
    case("4.4.7", "Valid Two CRLs Test7", Valid),
    case("4.4.8", "Invalid Unknown CRL Entry Extension Test8", Invalid),
    case("4.4.9", "Invalid Unknown CRL Extension Test9", Invalid),
    case("4.4.10", "Invalid Unknown CRL Extension Test10", Invalid),
    case("4.4.11", "Invalid Old CRL nextUpdate Test11", Invalid),
    case("4.4.12", "Invalid pre2000 CRL nextUpdate Test12", Invalid),
    case("4.4.13", "Valid GeneralizedTime CRL nextUpdate Test13", Valid),
    case("4.4.14", "Valid Negative Serial Number Test14", Valid),
    case("4.4.15", "Invalid Negative Serial Number Test15", Invalid),
    case("4.4.16", "Valid Long Serial Number Test16", Valid),
    case("4.4.17", "Valid Long Serial Number Test17", Valid),
    case("4.4.18", "Invalid Long Serial Number Test18", Invalid),
    case("4.4.19", "Valid Separate Certificate and CRL Keys Test19", Valid),
    case("4.4.20", "Invalid Separate Certificate and CRL Keys Test20", Invalid),
    case("4.4.21", "Invalid Separate Certificate and CRL Keys Test21", Invalid),
    // 4.5 Verifying Paths with Self-Issued Certificates
    case("4.5.1", "Valid Basic Self-Issued Old With New Test1", Valid),
    case("4.5.2", "Invalid Basic Self-Issued Old With New Test2", Invalid),
    case("4.5.3", "Valid Basic Self-Issued New With Old Test3", Valid),
    case("4.5.4", "Valid Basic Self-Issued New With Old Test4", Valid),
    case("4.5.5", "Invalid Basic Self-Issued New With Old Test5", Invalid),
    case("4.5.6", "Valid Basic Self-Issued CRL Signing Key Test6", Valid),
    case("4.5.7", "Invalid Basic Self-Issued CRL Signing Key Test7", Invalid),
    case("4.5.8", "Invalid Basic Self-Issued CRL Signing Key Test8", Invalid),
    // 4.6 Verifying Basic Constraints
    case("4.6.1", "Invalid Missing basicConstraints Test1", Invalid),
    case("4.6.2", "Invalid cA False Test2", Invalid),
    case("4.6.3", "Invalid cA False Test3", Invalid),
    case("4.6.4", "Valid basicConstraints Not Critical Test4", Valid),
    case("4.6.5", "Invalid pathLenConstraint Test5", Invalid),
    case("4.6.6", "Invalid pathLenConstraint Test6", Invalid),
    case("4.6.7", "Valid pathLenConstraint Test7", Valid),
    case("4.6.8", "Valid pathLenConstraint Test8", Valid),
    case("4.6.9", "Invalid pathLenConstraint Test9", Invalid),
    case("4.6.10", "Invalid pathLenConstraint Test10", Invalid),
    case("4.6.11", "Invalid pathLenConstraint Test11", Invalid),
    case("4.6.12", "Invalid pathLenConstraint Test12", Invalid),
    case("4.6.13", "Valid pathLenConstraint Test13", Valid),
    case("4.6.14", "Valid pathLenConstraint Test14", Valid),
    case("4.6.15", "Valid Self-Issued pathLenConstraint Test15", Valid),
    case("4.6.16", "Invalid Self-Issued pathLenConstraint Test16", Invalid),
    case("4.6.17", "Valid Self-Issued pathLenConstraint Test17", Valid),
    // 4.7 Key Usage
    case("4.7.1", "Invalid keyUsage Critical keyCertSign False Test1", Invalid),
    case("4.7.2", "Invalid keyUsage Not Critical keyCertSign False Test2", Invalid),
    case("4.7.3", "Valid keyUsage Not Critical Test3", Valid),
    case("4.7.4", "Invalid keyUsage Critical cRLSign False Test4", Invalid),
    case("4.7.5", "Invalid keyUsage Not Critical cRLSign False Test5", Invalid),
    // 4.8 Certificate Policies
    case("4.8.1", "All Certificates Same Policy Test1", Valid),
    case("4.8.2", "All Certificates No Policies Test2", Valid),
    case("4.8.3", "Different Policies Test3", Valid),
    case("4.8.4", "Different Policies Test4", Invalid),
    case("4.8.5", "Different Policies Test5", Invalid),
    case("4.8.6", "Overlapping Policies Test6", Valid),
    case("4.8.7", "Different Policies Test7", Invalid),
    case("4.8.8", "Different Policies Test8", Invalid),
    case("4.8.9", "Different Policies Test9", Invalid),
    case("4.8.10", "All Certificates Same Policies Test10", Valid),
    case("4.8.11", "All Certificates AnyPolicy Test11", Valid),
    case("4.8.12", "Different Policies Test12", Invalid),
    case("4.8.13", "All Certificates Same Policies Test13", Valid),
    case("4.8.14", "AnyPolicy Test14", Valid),
    case("4.8.15", "User Notice Qualifier Test15", Valid),
    case("4.8.16", "User Notice Qualifier Test16", Valid),
    case("4.8.17", "User Notice Qualifier Test17", Valid),
    case("4.8.18", "User Notice Qualifier Test18", Valid),
    case("4.8.19", "User Notice Qualifier Test19", Valid),
    case("4.8.20", "CPS Pointer Qualifier Test20", Valid),
    // 4.9 Require Explicit Policy
    case("4.9.1", "Valid RequireExplicitPolicy Test1", Valid),
    case("4.9.2", "Valid RequireExplicitPolicy Test2", Valid),
    case("4.9.3", "Invalid RequireExplicitPolicy Test3", Invalid),
    case("4.9.4", "Valid RequireExplicitPolicy Test4", Valid),
    case("4.9.5", "Invalid RequireExplicitPolicy Test5", Invalid),
    case("4.9.6", "Valid Self-Issued requireExplicitPolicy Test6", Valid),
    case("4.9.7", "Invalid Self-Issued requireExplicitPolicy Test7", Invalid),
    case("4.9.8", "Invalid Self-Issued requireExplicitPolicy Test8", Invalid),
    // 4.10 Policy Mappings
    case("4.10.1", "Valid Policy Mapping Test1", Valid),
    case("4.10.2", "Invalid Policy Mapping Test2", Invalid),
    case("4.10.3", "Valid Policy Mapping Test3", Valid),
    case("4.10.4", "Invalid Policy Mapping Test4", Invalid),
    case("4.10.5", "Valid Policy Mapping Test5", Valid),
    case("4.10.6", "Valid Policy Mapping Test6", Valid),
    case("4.10.7", "Invalid Mapping From anyPolicy Test7", Invalid),
    case("4.10.8", "Invalid Mapping To anyPolicy Test8", Invalid),
    case("4.10.9", "Valid Policy Mapping Test9", Valid),
    case("4.10.10", "Invalid Policy Mapping Test10", Invalid),
    case("4.10.11", "Valid Policy Mapping Test11", Valid),
    case("4.10.12", "Valid Policy Mapping Test12", Valid),
    case("4.10.13", "Valid Policy Mapping Test13", Valid),
    case("4.10.14", "Valid Policy Mapping Test14", Valid),
    // 4.11 Inhibit Policy Mapping
    case("4.11.1", "Invalid inhibitPolicyMapping Test1", Invalid),
    case("4.11.2", "Valid inhibitPolicyMapping Test2", Valid),
    case("4.11.3", "Invalid inhibitPolicyMapping Test3", Invalid),
    case("4.11.4", "Valid inhibitPolicyMapping Test4", Valid),
    case("4.11.5", "Invalid inhibitPolicyMapping Test5", Invalid),
    case("4.11.6", "Invalid inhibitPolicyMapping Test6", Invalid),
    case("4.11.7", "Valid Self-Issued inhibitPolicyMapping Test7", Valid),
    case("4.11.8", "Invalid Self-Issued inhibitPolicyMapping Test8", Invalid),
    case("4.11.9", "Invalid Self-Issued inhibitPolicyMapping Test9", Invalid),
    case("4.11.10", "Invalid Self-Issued inhibitPolicyMapping Test10", Invalid),
    case("4.11.11", "Invalid Self-Issued inhibitPolicyMapping Test11", Invalid),
    // 4.12 Inhibit Any Policy
    case("4.12.1", "Invalid inhibitAnyPolicy Test1", Invalid),
    case("4.12.2", "Valid inhibitAnyPolicy Test2", Valid),
    case("4.12.3", "inhibitAnyPolicy Test3", Valid),
    case("4.12.4", "Invalid inhibitAnyPolicy Test4", Invalid),
    case("4.12.5", "Invalid inhibitAnyPolicy Test5", Invalid),
    case("4.12.6", "Invalid inhibitAnyPolicy Test6", Invalid),
    case("4.12.7", "Valid Self-Issued inhibitAnyPolicy Test7", Valid),
    case("4.12.8", "Invalid Self-Issued inhibitAnyPolicy Test8", Invalid),
    case("4.12.9", "Valid Self-Issued inhibitAnyPolicy Test9", Valid),
    case("4.12.10", "Invalid Self-Issued inhibitAnyPolicy Test10", Invalid),
    // 4.13 Name Constraints
    case("4.13.1", "Valid DN nameConstraints Test1", Valid),
    case("4.13.2", "Invalid DN nameConstraints Test2", Invalid),
    case("4.13.3", "Invalid DN nameConstraints Test3", Invalid),
    case("4.13.4", "Valid DN nameConstraints Test4", Valid),
    case("4.13.5", "Valid DN nameConstraints Test5", Valid),
    case("4.13.6", "Valid DN nameConstraints Test6", Valid),
    case("4.13.7", "Invalid DN nameConstraints Test7", Invalid),
    case("4.13.8", "Invalid DN nameConstraints Test8", Invalid),
    case("4.13.9", "Invalid DN nameConstraints Test9", Invalid),
    case("4.13.10", "Invalid DN nameConstraints Test10", Invalid),
    case("4.13.11", "Valid DN nameConstraints Test11", Valid),
    case("4.13.12", "Invalid DN nameConstraints Test12", Invalid),
    case("4.13.13", "Invalid DN nameConstraints Test13", Invalid),
    case("4.13.14", "Valid DN nameConstraints Test14", Valid),
    case("4.13.15", "Invalid DN nameConstraints Test15", Invalid),
    case("4.13.16", "Invalid DN nameConstraints Test16", Invalid),
    case("4.13.17", "Invalid DN nameConstraints Test17", Invalid),
    case("4.13.18", "Valid DN nameConstraints Test18", Valid),
    case("4.13.19", "Valid Self-Issued DN nameConstraints Test19", Valid),
    case("4.13.20", "Invalid Self-Issued DN nameConstraints Test20", Invalid),
    case("4.13.21", "Valid RFC822 nameConstraints Test21", Valid),
    case("4.13.22", "Invalid RFC822 nameConstraints Test22", Invalid),
    case("4.13.23", "Valid RFC822 nameConstraints Test23", Valid),
    case("4.13.24", "Invalid RFC822 nameConstraints Test24", Invalid),
    case("4.13.25", "Valid RFC822 nameConstraints Test25", Valid),
    case("4.13.26", "Invalid RFC822 nameConstraints Test26", Invalid),
    case("4.13.27", "Valid DN and RFC822 nameConstraints Test27", Valid),
    case("4.13.28", "Invalid DN and RFC822 nameConstraints Test28", Invalid),
    case("4.13.29", "Invalid DN and RFC822 nameConstraints Test29", Invalid),
    case("4.13.30", "Valid DNS nameConstraints Test30", Valid),
    case("4.13.31", "Invalid DNS nameConstraints Test31", Invalid),
    case("4.13.32", "Valid DNS nameConstraints Test32", Valid),
    case("4.13.33", "Invalid DNS nameConstraints Test33", Invalid),
    case("4.13.34", "Valid URI nameConstraints Test34", Valid),
    case("4.13.35", "Invalid URI nameConstraints Test35", Invalid),
    case("4.13.36", "Valid URI nameConstraints Test36", Valid),
    case("4.13.37", "Invalid URI nameConstraints Test37", Invalid),
    case("4.13.38", "Invalid DNS nameConstraints Test38", Invalid),
    // 4.14 Distribution Points
    case("4.14.1", "Valid distributionPoint Test1", Valid),
    case("4.14.2", "Invalid distributionPoint Test2", Invalid),
    case("4.14.3", "Invalid distributionPoint Test3", Invalid),
    case("4.14.4", "Valid distributionPoint Test4", Valid),
    case("4.14.5", "Valid distributionPoint Test5", Valid),
    case("4.14.6", "Invalid distributionPoint Test6", Invalid),
    case("4.14.7", "Valid distributionPoint Test7", Valid),
    case("4.14.8", "Invalid distributionPoint Test8", Invalid),
    case("4.14.9", "Invalid distributionPoint Test9", Invalid),
    case("4.14.10", "Valid No issuingDistributionPoint Test10", Valid),
    case("4.14.11", "Invalid onlyContainsUserCerts CRL Test11", Invalid),
    case("4.14.12", "Invalid onlyContainsCACerts CRL Test12", Invalid),
    case("4.14.13", "Valid onlyContainsCACerts CRL Test13", Valid),
    case("4.14.14", "Invalid onlyContainsAttributeCerts Test14", Invalid),
    case("4.14.15", "Invalid onlySomeReasons Test15", Invalid),
    case("4.14.16", "Invalid onlySomeReasons Test16", Invalid),
    case("4.14.17", "Invalid onlySomeReasons Test17", Invalid),
    case("4.14.18", "Valid onlySomeReasons Test18", Valid),
    case("4.14.19", "Valid onlySomeReasons Test19", Valid),
    case("4.14.20", "Invalid onlySomeReasons Test20", Invalid),
    case("4.14.21", "Invalid onlySomeReasons Test21", Invalid),
    case("4.14.22", "Valid IDP with indirectCRL Test22", Valid),
    case("4.14.23", "Invalid IDP with indirectCRL Test23", Invalid),
    case("4.14.24", "Valid IDP with indirectCRL Test24", Valid),
    case("4.14.25", "Valid IDP with indirectCRL Test25", Valid),
    case("4.14.26", "Invalid IDP with indirectCRL Test26", Invalid),
    case("4.14.27", "Invalid cRLIssuer Test27", Invalid),
    case("4.14.28", "Valid cRLIssuer Test28", Valid),
    case("4.14.29", "Valid cRLIssuer Test29", Valid),
    case("4.14.30", "Valid cRLIssuer Test30", Valid),
    case("4.14.31", "Invalid cRLIssuer Test31", Invalid),
    case("4.14.32", "Invalid cRLIssuer Test32", Invalid),
    case("4.14.33", "Valid cRLIssuer Test33", Valid),
    case("4.14.34", "Invalid cRLIssuer Test34", Invalid),
    case("4.14.35", "Invalid cRLIssuer Test35", Invalid),
    // 4.15 Delta-CRLs
    case("4.15.1", "Invalid deltaCRLIndicator No Base Test1", Invalid),
    case("4.15.2", "Valid delta-CRL Test2", Valid),
    case("4.15.3", "Invalid delta-CRL Test3", Invalid),
    case("4.15.4", "Invalid delta-CRL Test4", Invalid),
    case("4.15.5", "Valid delta-CRL Test5", Valid),
    case("4.15.6", "Invalid delta-CRL Test6", Invalid),
    case("4.15.7", "Valid delta-CRL Test7", Valid),
    case("4.15.8", "Valid delta-CRL Test8", Valid),
    case("4.15.9", "Invalid delta-CRL Test9", Invalid),
    case("4.15.10", "Invalid delta-CRL Test10", Invalid),
    // 4.16 Private Certificate Extensions
    case("4.16.1", "Valid Unknown Not Critical Certificate Extension Test1", Valid),
    case("4.16.2", "Invalid Unknown Critical Certificate Extension Test2", Invalid),
];
