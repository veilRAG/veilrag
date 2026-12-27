//! Built-in detector registry for VeilRAG.
//!
//! Defines the single canonical inventory of all 22 built-in detectors
//! (9 legacy personal-identifier detectors, 8 technical-secret detectors, and
//! 5 bilingual advisory context detectors) so scanner construction, membership
//! checks, and downstream accounting never drift into divergent ID lists.

use std::cmp::Ordering;

use crate::detector::Detector;
use crate::detectors::common::{
    AnthropicDetector, AwsAccessKeyIdDetector, ConnectionStringDetector, EmailDetector,
    GithubDetector, IbanDetector, JwtDetector, OpenAiDetector, PaymentCardDetector,
    PemPrivateKeyDetector, StripeDetector,
};
use crate::detectors::context::{
    BiometricDetector, EmploymentDetector, GeneticDetector, HealthDetector, UnionDetector,
};
use crate::detectors::spain::{
    CifDetector, DniDetector, NieDetector, NifDetector, NussDetector, SpainPhoneDetector,
};
use crate::finding::{DetectorId, Severity};
use crate::policy;
use crate::scanner::{DetectorMetadata, RegistrationError, ScanBudget, Scanner, ScannerBuilder};

/// Canonical enumeration of every built-in detector in [`DetectorId`] order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(usize)]
pub enum BuiltinDetector {
    Cif = 0,
    ContextBiometric = 1,
    ContextEmployment = 2,
    ContextGenetic = 3,
    ContextHealth = 4,
    ContextUnion = 5,
    Dni = 6,
    Email = 7,
    EsPhone = 8,
    Iban = 9,
    Nie = 10,
    Nif = 11,
    Nuss = 12,
    PaymentCard = 13,
    SecretAnthropic = 14,
    SecretAwsAccessKeyId = 15,
    SecretConnectionString = 16,
    SecretGithub = 17,
    SecretJwt = 18,
    SecretOpenAi = 19,
    SecretPemPrivateKey = 20,
    SecretStripe = 21,
}

/// Total number of canonical built-in detectors registered by [`builtin_scanner`].
pub const BUILTIN_DETECTOR_COUNT: usize = BuiltinDetector::ALL.len();

impl BuiltinDetector {
    /// All built-in detectors in canonical [`DetectorId`] order.
    pub const ALL: [Self; 22] = [
        Self::Cif,
        Self::ContextBiometric,
        Self::ContextEmployment,
        Self::ContextGenetic,
        Self::ContextHealth,
        Self::ContextUnion,
        Self::Dni,
        Self::Email,
        Self::EsPhone,
        Self::Iban,
        Self::Nie,
        Self::Nif,
        Self::Nuss,
        Self::PaymentCard,
        Self::SecretAnthropic,
        Self::SecretAwsAccessKeyId,
        Self::SecretConnectionString,
        Self::SecretGithub,
        Self::SecretJwt,
        Self::SecretOpenAi,
        Self::SecretPemPrivateKey,
        Self::SecretStripe,
    ];

    /// Zero-based canonical slot index matching this detector's position in [`Self::ALL`].
    pub const fn index(self) -> usize {
        self as usize
    }

    /// Returns the detector's canonical [`DetectorId`].
    pub const fn id(self) -> DetectorId {
        match self {
            Self::Cif => CifDetector::ID,
            Self::ContextBiometric => BiometricDetector::ID,
            Self::ContextEmployment => EmploymentDetector::ID,
            Self::ContextGenetic => GeneticDetector::ID,
            Self::ContextHealth => HealthDetector::ID,
            Self::ContextUnion => UnionDetector::ID,
            Self::Dni => DniDetector::ID,
            Self::Email => EmailDetector::ID,
            Self::EsPhone => SpainPhoneDetector::ID,
            Self::Iban => IbanDetector::ID,
            Self::Nie => NieDetector::ID,
            Self::Nif => NifDetector::ID,
            Self::Nuss => NussDetector::ID,
            Self::PaymentCard => PaymentCardDetector::ID,
            Self::SecretAnthropic => AnthropicDetector::ID,
            Self::SecretAwsAccessKeyId => AwsAccessKeyIdDetector::ID,
            Self::SecretConnectionString => ConnectionStringDetector::ID,
            Self::SecretGithub => GithubDetector::ID,
            Self::SecretJwt => JwtDetector::ID,
            Self::SecretOpenAi => OpenAiDetector::ID,
            Self::SecretPemPrivateKey => PemPrivateKeyDetector::ID,
            Self::SecretStripe => StripeDetector::ID,
        }
    }

    /// Returns the detector's canonical [`Severity`].
    pub const fn severity(self) -> Severity {
        match self {
            Self::Cif => CifDetector::SEVERITY,
            Self::ContextBiometric => BiometricDetector::SEVERITY,
            Self::ContextEmployment => EmploymentDetector::SEVERITY,
            Self::ContextGenetic => GeneticDetector::SEVERITY,
            Self::ContextHealth => HealthDetector::SEVERITY,
            Self::ContextUnion => UnionDetector::SEVERITY,
            Self::Dni => DniDetector::SEVERITY,
            Self::Email => EmailDetector::SEVERITY,
            Self::EsPhone => SpainPhoneDetector::SEVERITY,
            Self::Iban => IbanDetector::SEVERITY,
            Self::Nie => NieDetector::SEVERITY,
            Self::Nif => NifDetector::SEVERITY,
            Self::Nuss => NussDetector::SEVERITY,
            Self::PaymentCard => PaymentCardDetector::SEVERITY,
            Self::SecretAnthropic => AnthropicDetector::SEVERITY,
            Self::SecretAwsAccessKeyId => AwsAccessKeyIdDetector::SEVERITY,
            Self::SecretConnectionString => ConnectionStringDetector::SEVERITY,
            Self::SecretGithub => GithubDetector::SEVERITY,
            Self::SecretJwt => JwtDetector::SEVERITY,
            Self::SecretOpenAi => OpenAiDetector::SEVERITY,
            Self::SecretPemPrivateKey => PemPrivateKeyDetector::SEVERITY,
            Self::SecretStripe => StripeDetector::SEVERITY,
        }
    }

    /// Returns the detector's read-only [`DetectorMetadata`].
    pub const fn metadata(self) -> DetectorMetadata {
        DetectorMetadata::new(self.id(), self.severity())
    }

    /// Returns `true` if this detector produces advisory contextual findings.
    pub const fn is_advisory(self) -> bool {
        policy::is_advisory(self.id())
    }

    /// Resolves a [`DetectorId`] against the canonical built-in registry.
    pub const fn from_id(id: DetectorId) -> Option<Self> {
        let target = id.as_str().as_bytes();
        let mut index = 0usize;
        while index < Self::ALL.len() {
            let candidate = Self::ALL[index];
            if bytes_eq(candidate.id().as_str().as_bytes(), target) {
                return Some(candidate);
            }
            index += 1;
        }
        None
    }

    fn boxed(self) -> Box<dyn Detector> {
        match self {
            Self::Cif => Box::new(CifDetector),
            Self::ContextBiometric => Box::new(BiometricDetector),
            Self::ContextEmployment => Box::new(EmploymentDetector),
            Self::ContextGenetic => Box::new(GeneticDetector),
            Self::ContextHealth => Box::new(HealthDetector),
            Self::ContextUnion => Box::new(UnionDetector),
            Self::Dni => Box::new(DniDetector),
            Self::Email => Box::new(EmailDetector),
            Self::EsPhone => Box::new(SpainPhoneDetector),
            Self::Iban => Box::new(IbanDetector),
            Self::Nie => Box::new(NieDetector),
            Self::Nif => Box::new(NifDetector),
            Self::Nuss => Box::new(NussDetector),
            Self::PaymentCard => Box::new(PaymentCardDetector),
            Self::SecretAnthropic => Box::new(AnthropicDetector),
            Self::SecretAwsAccessKeyId => Box::new(AwsAccessKeyIdDetector),
            Self::SecretConnectionString => Box::new(ConnectionStringDetector),
            Self::SecretGithub => Box::new(GithubDetector),
            Self::SecretJwt => Box::new(JwtDetector),
            Self::SecretOpenAi => Box::new(OpenAiDetector),
            Self::SecretPemPrivateKey => Box::new(PemPrivateKeyDetector),
            Self::SecretStripe => Box::new(StripeDetector),
        }
    }
}

/// Canonical metadata table for all 22 built-in detectors in [`DetectorId`] order.
pub const BUILTIN_METADATA: [DetectorMetadata; BUILTIN_DETECTOR_COUNT] = build_builtin_metadata();

const fn build_builtin_metadata() -> [DetectorMetadata; BUILTIN_DETECTOR_COUNT] {
    let mut table = [BuiltinDetector::ALL[0].metadata(); BUILTIN_DETECTOR_COUNT];
    let mut index = 0usize;
    while index < BUILTIN_DETECTOR_COUNT {
        table[index] = BuiltinDetector::ALL[index].metadata();
        index += 1;
    }
    table
}

/// Returns the canonical slice of built-in [`DetectorMetadata`] in [`DetectorId`] order.
pub const fn builtin_metadata() -> &'static [DetectorMetadata] {
    &BUILTIN_METADATA
}

/// Returns `true` if `id` belongs to the canonical built-in detector registry.
pub const fn is_builtin(id: DetectorId) -> bool {
    BuiltinDetector::from_id(id).is_some()
}

/// Registers every canonical built-in detector onto `builder` once.
#[must_use]
pub fn register_builtins(mut builder: ScannerBuilder) -> ScannerBuilder {
    for detector in BuiltinDetector::ALL {
        builder = builder.register_boxed(detector.boxed());
    }
    builder
}

/// Builds a [`Scanner`] containing all 22 canonical built-in detectors with `budget`.
pub fn builtin_scanner(budget: ScanBudget) -> Result<Scanner, RegistrationError> {
    register_builtins(Scanner::builder().with_budget(budget)).build()
}

const fn bytes_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut index = 0usize;
    while index < left.len() {
        if left[index] != right[index] {
            return false;
        }
        index += 1;
    }
    true
}

const fn bytes_cmp(left: &[u8], right: &[u8]) -> Ordering {
    let min_len = if left.len() < right.len() {
        left.len()
    } else {
        right.len()
    };
    let mut index = 0usize;
    while index < min_len {
        if left[index] < right[index] {
            return Ordering::Less;
        }
        if left[index] > right[index] {
            return Ordering::Greater;
        }
        index += 1;
    }
    if left.len() < right.len() {
        Ordering::Less
    } else if left.len() > right.len() {
        Ordering::Greater
    } else {
        Ordering::Equal
    }
}

const fn starts_with(bytes: &[u8], prefix: &[u8]) -> bool {
    if bytes.len() < prefix.len() {
        return false;
    }
    let mut index = 0usize;
    while index < prefix.len() {
        if bytes[index] != prefix[index] {
            return false;
        }
        index += 1;
    }
    true
}

// Compile-time invariants ensuring the canonical table is strictly sorted,
// duplicate-free, aligned with `index()`, and partitioned into 9 legacy + 8 secret + 5 advisory.
const _: () = {
    assert!(BUILTIN_DETECTOR_COUNT == 22);
    let mut index = 0usize;
    let mut advisory_count = 0usize;
    let mut secret_count = 0usize;
    let mut legacy_count = 0usize;

    while index < BUILTIN_DETECTOR_COUNT {
        let entry = BuiltinDetector::ALL[index];
        assert!(entry.index() == index);
        if index > 0 {
            let prev = BuiltinDetector::ALL[index - 1].id().as_str().as_bytes();
            let curr = entry.id().as_str().as_bytes();
            assert!(matches!(bytes_cmp(prev, curr), Ordering::Less));
        }
        if entry.is_advisory() {
            advisory_count += 1;
        } else if starts_with(entry.id().as_str().as_bytes(), b"secret_") {
            secret_count += 1;
        } else {
            legacy_count += 1;
        }
        index += 1;
    }

    assert!(legacy_count == 9);
    assert!(secret_count == 8);
    assert!(advisory_count == 5);
};

#[cfg(test)]
mod tests {
    use std::error::Error;

    use super::{
        BUILTIN_DETECTOR_COUNT, BuiltinDetector, builtin_metadata, builtin_scanner, is_builtin,
        register_builtins,
    };
    use crate::detectors::spain::DniDetector;
    use crate::finding::{DetectorId, Severity};
    use crate::scanner::{RegistrationError, ScanBudget, Scanner};

    #[test]
    fn builtin_scanner_registers_exact_22_detectors_and_severities() -> Result<(), Box<dyn Error>> {
        let scanner = builtin_scanner(ScanBudget::default())?;
        let actual: Vec<(&str, Severity)> = scanner
            .detectors()
            .map(|meta| (meta.id().as_str(), meta.severity()))
            .collect();

        let expected = vec![
            ("cif", Severity::Medium),
            ("context_biometric", Severity::Low),
            ("context_employment", Severity::Low),
            ("context_genetic", Severity::Low),
            ("context_health", Severity::Low),
            ("context_union", Severity::Low),
            ("dni", Severity::High),
            ("email", Severity::Medium),
            ("es_phone", Severity::Medium),
            ("iban", Severity::Critical),
            ("nie", Severity::High),
            ("nif", Severity::High),
            ("nuss", Severity::High),
            ("payment_card", Severity::Critical),
            ("secret_anthropic", Severity::Critical),
            ("secret_aws_access_key_id", Severity::High),
            ("secret_connection_string", Severity::Critical),
            ("secret_github", Severity::Critical),
            ("secret_jwt", Severity::High),
            ("secret_openai", Severity::Critical),
            ("secret_pem_private_key", Severity::Critical),
            ("secret_stripe", Severity::Critical),
        ];

        assert_eq!(expected.len(), BUILTIN_DETECTOR_COUNT);
        assert_eq!(actual, expected);

        let from_metadata: Vec<(&str, Severity)> = builtin_metadata()
            .iter()
            .map(|meta| (meta.id().as_str(), meta.severity()))
            .collect();
        assert_eq!(from_metadata, expected);
        Ok(())
    }

    #[test]
    fn from_id_and_is_builtin_round_trip_and_reject_unknown_ids() -> Result<(), Box<dyn Error>> {
        for (slot, detector) in BuiltinDetector::ALL.into_iter().enumerate() {
            assert_eq!(detector.index(), slot);
            assert_eq!(BuiltinDetector::from_id(detector.id()), Some(detector));
            assert!(is_builtin(detector.id()));
            assert_eq!(detector.metadata().id(), detector.id());
            assert_eq!(detector.metadata().severity(), detector.severity());
            assert_eq!(
                detector.is_advisory(),
                crate::policy::is_advisory(detector.id())
            );
        }

        for unknown in [
            "unknown",
            "context",
            "context_other",
            "secret_unknown",
            "dni_v2",
            "secret_aws",
        ] {
            let id = DetectorId::new(unknown)?;
            assert_eq!(BuiltinDetector::from_id(id), None);
            assert!(!is_builtin(id));
        }
        Ok(())
    }

    #[test]
    fn register_builtins_rejects_duplicate_registration() {
        let result = register_builtins(Scanner::builder())
            .register(DniDetector)
            .build();
        assert_eq!(
            result.err(),
            Some(RegistrationError::DuplicateDetector(DniDetector::ID))
        );
    }

    #[test]
    fn builtin_scanner_preserves_custom_budget() -> Result<(), Box<dyn Error>> {
        let budget = ScanBudget::new(17, 5);
        let scanner = builtin_scanner(budget)?;
        assert_eq!(scanner.budget(), budget);
        Ok(())
    }
}
