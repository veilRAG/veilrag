//! Finding classification policies shared across scanning and downstream workflows.

use crate::detectors::context::{
    BiometricDetector, EmploymentDetector, GeneticDetector, HealthDetector, UnionDetector,
};
use crate::finding::DetectorId;

/// Returns `true` if `detector_id` is one of the five contracted advisory contextual
/// detector identifiers (`context_health`, `context_union`, `context_genetic`,
/// `context_biometric`, `context_employment`).
///
/// Advisory findings convey a human-review obligation rather than an actionable
/// rewrite target.
pub const fn is_advisory(detector_id: DetectorId) -> bool {
    const HEALTH: &[u8] = HealthDetector::ID.as_str().as_bytes();
    const UNION: &[u8] = UnionDetector::ID.as_str().as_bytes();
    const GENETIC: &[u8] = GeneticDetector::ID.as_str().as_bytes();
    const BIOMETRIC: &[u8] = BiometricDetector::ID.as_str().as_bytes();
    const EMPLOYMENT: &[u8] = EmploymentDetector::ID.as_str().as_bytes();

    matches!(
        detector_id.as_str().as_bytes(),
        HEALTH | UNION | GENETIC | BIOMETRIC | EMPLOYMENT
    )
}

#[cfg(test)]
mod tests {
    use super::is_advisory;
    use crate::detector::Detector;
    use crate::detectors::common::{EmailDetector, IbanDetector, PaymentCardDetector};
    use crate::detectors::context::{
        BiometricDetector, EmploymentDetector, GeneticDetector, HealthDetector, UnionDetector,
    };
    use crate::detectors::spain::{
        CifDetector, DniDetector, NieDetector, NifDetector, NussDetector, SpainPhoneDetector,
    };
    use crate::finding::{DetectorId, DetectorIdError};

    #[test]
    fn advisory_policy_matches_only_the_five_contracted_context_ids() -> Result<(), DetectorIdError>
    {
        for advisory_id in [
            HealthDetector.id(),
            UnionDetector.id(),
            GeneticDetector.id(),
            BiometricDetector.id(),
            EmploymentDetector.id(),
        ] {
            assert!(is_advisory(advisory_id), "expected advisory: {advisory_id}");
        }

        let actionable_ids = [
            DniDetector.id(),
            NieDetector.id(),
            NifDetector.id(),
            CifDetector.id(),
            NussDetector.id(),
            SpainPhoneDetector.id(),
            EmailDetector.id(),
            IbanDetector.id(),
            PaymentCardDetector.id(),
            DetectorId::new("secret_openai")?,
            DetectorId::new("secret_jwt")?,
            DetectorId::new("context")?,
            DetectorId::new("context_other")?,
            DetectorId::new("context_health_v2")?,
            DetectorId::new("health")?,
            DetectorId::new("employment")?,
        ];
        for id in actionable_ids {
            assert!(!is_advisory(id), "expected non-advisory: {id}");
        }

        Ok(())
    }
}
