//! Common personal-data and technical-secret detectors.

mod email;
mod entropy;
mod iban;
mod payment_card;
mod provider;
mod structured;

pub use email::{EmailDetector, find_email_candidates};
pub use iban::{
    IBAN_MAX_LEN, IBAN_MIN_LEN, IbanCandidate, IbanDetector, find_iban_candidates,
    iban_country_length, iban_mod97_is_valid, normalize_iban,
};
pub use payment_card::{
    PAYMENT_CARD_MAX_LEN, PAYMENT_CARD_MIN_LEN, PaymentCardDetector, find_payment_card_candidates,
    luhn_is_valid,
};
pub use provider::{
    AnthropicDetector, AwsAccessKeyIdDetector, GithubDetector, OpenAiDetector, StripeDetector,
};
pub use structured::{ConnectionStringDetector, JwtDetector, PemPrivateKeyDetector};
