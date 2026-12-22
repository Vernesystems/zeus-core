//! `AIRKISS/1` closed-network transfer, airlock intent, and privacy-preserving retrieval protocols.
//!
//! Independently deployable inside Zeus with zero external application dependencies:
//!
//! * [`rx`] (`AIRKISS-RX`): unidirectional UDP + RFC 6330 RaptorQ transfer of streaming `ZEUSAB2`
//!   bundles with zero return packets.
//! * [`lock`] (`AIRKISS-LOCK`): outbound fixed-schema CBOR/JCS fetch-intent framing with host and
//!   topic allowlists, Shannon-entropy covert-channel screening, daily byte-budget enforcement, and
//!   Ed25519 signature verification.
//! * [`oblivious`] (`AIRKISS-OBLIVIOUS`): OHTTP (RFC 9458) HPKE (`X25519 + HKDF-SHA256 +
//!   AES-256-GCM`) request/response encapsulation implementing [`zeus_http::HttpTransport`], plus
//!   the [`oblivious::RetrievalPort`] trait and a reference single-server lattice/linear PIR
//!   client and server.

#![forbid(unsafe_code)]

pub mod lock;
pub mod oblivious;
pub mod rx;

use zeus_types::{ErrorEnvelope, ToEnvelope, codes};

/// Errors produced by `AIRKISS/1` transfer, airlock policy, and privacy-preserving retrieval layers.
///
/// User-facing `Display` messages stay plain-English and jargon-free; technical detail is kept in
/// structured error variants and debug logs.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum AirKissError {
    /// Network or UDP I/O error.
    #[error("network transfer error")]
    Io(#[from] std::io::Error),
    /// Forward-error-correction or packet-framing failure.
    #[error("transfer packet could not be verified or recovered")]
    Fec(#[from] zeus_fec::FecError),
    /// Bundle verification or decoding error.
    #[error("received bundle failed verification")]
    Artifact(#[from] zeus_artifact::ArtifactError),
    /// Signature or canonicalization error.
    #[error("signature or integrity check failed")]
    Verify(#[from] zeus_verify::VerifyError),
    /// Outbound request was rejected by airlock policy.
    #[error("request blocked by security policy: {0}")]
    PolicyDenied(&'static str),
    /// Daily outbound transfer allowance was exceeded.
    #[error("daily outbound request allowance exceeded")]
    BudgetExceeded,
    /// Cryptographic encapsulation or decryption failure.
    #[error("encrypted request or response could not be opened")]
    Crypto(&'static str),
    /// Malformed protocol frame or message.
    #[error("received an unexpected or malformed message: {0}")]
    Malformed(&'static str),
    /// Operation timed out waiting for data.
    #[error("transfer timed out before completion")]
    Timeout,
    /// Referenced corpus or item does not exist.
    #[error("requested record or collection was not found")]
    NotFound,
}

/// Result alias for `zeus-airkiss`.
pub type AirKissResult<T> = Result<T, AirKissError>;

impl ToEnvelope for AirKissError {
    fn to_envelope(&self) -> ErrorEnvelope {
        match self {
            Self::PolicyDenied(_) | Self::BudgetExceeded => {
                ErrorEnvelope::from_code(codes::POLICY_APPROVAL_DENIED, self.to_string())
            }
            Self::Fec(_) | Self::Artifact(_) | Self::Verify(_) | Self::Crypto(_) => {
                ErrorEnvelope::from_code(codes::INTEGRITY_HASH_MISMATCH, self.to_string())
            }
            Self::Malformed(_) => {
                ErrorEnvelope::from_code(codes::API_INVALID_PARAMS, self.to_string())
            }
            Self::Timeout => ErrorEnvelope::from_code(codes::NET_READ_TIMEOUT, self.to_string()),
            Self::NotFound => ErrorEnvelope::from_code(codes::API_NOT_FOUND, self.to_string()),
            Self::Io(_) => ErrorEnvelope::from_code(codes::NET_UNREACHABLE, self.to_string()),
        }
    }
}
