//! Common European personal-data detectors.

mod email;
pub mod iban;
mod payment_card;

pub use email::{EmailDetector, find_email_candidates};
pub use payment_card::{
    PAYMENT_CARD_MAX_LEN, PAYMENT_CARD_MIN_LEN, PaymentCardDetector, find_payment_card_candidates,
    luhn_is_valid,
};
