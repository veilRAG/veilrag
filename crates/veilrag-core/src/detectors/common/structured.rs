//! Syntactic detectors for structured technical secrets.
//!
//! Covers unpadded JWTs (`secret_jwt`), exact line-anchored private PEM blocks
//! (`secret_pem_private_key`), and credential-bearing connection strings
//! (`secret_connection_string`). All detectors borrow the input slice, emit
//! metadata-only spans, and never decode, persist, log, or validate credentials
//! against external services.

mod connection_string;
mod jwt;
mod pem;

pub use connection_string::ConnectionStringDetector;
pub use jwt::JwtDetector;
pub use pem::PemPrivateKeyDetector;

/// Returns whether `byte` violates the shared single-line ASCII token boundary
/// rule (`A-Z`, `a-z`, `0-9`, `_`, or `-`).
#[inline]
pub(super) const fn is_ascii_token_word_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-'
}
