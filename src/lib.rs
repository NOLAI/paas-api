/// The current version of the API
pub const CURRENT_PROTOCOL_VERSION: &str = env!("CARGO_PKG_VERSION");
/// The minimal supported compatible version. Since 0.15.0 data is sent together with the public key it
/// is encrypted under, and the transcryptors derive other factors than before.
pub const MIN_SUPPORTED_VERSION: &str = "0.15.0";

/// Transcryptor config
pub mod config;
/// Batches in JSON
pub mod json_batch;
/// API paths
pub mod paths;
/// Managing PEP sessions
pub mod sessions;
/// Server status checks
pub mod status;
/// Pseudonym transcryption
pub mod transcrypt;
