/// Errors surfaced to JavaScript as typed exceptions.
///
/// Every variant carries a human readable `message`; JavaScript code can
/// branch on the variant (`MlsError.InvalidInput`, `MlsError.Protocol`, ...)
/// instead of parsing strings.
#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum MlsError {
    /// Bytes passed in could not be decoded, or an argument is out of range.
    #[error("invalid input: {message}")]
    InvalidInput { message: String },

    /// The requested cipher suite is not supported by the crypto provider.
    #[error("unsupported cipher suite: {cipher_suite}")]
    UnsupportedCipherSuite { cipher_suite: u16 },

    /// No group with this id is known to the client.
    #[error("group not found")]
    GroupNotFound,

    /// The serialized client state is corrupt or from an unknown version.
    #[error("invalid client state: {message}")]
    InvalidState { message: String },

    /// The MLS protocol rejected the operation (bad signature, wrong epoch,
    /// unknown member, pending commit, ...).
    #[error("mls protocol error: {message}")]
    Protocol { message: String },
}

impl MlsError {
    pub(crate) fn invalid_input(message: impl Into<String>) -> Self {
        Self::InvalidInput {
            message: message.into(),
        }
    }

    pub(crate) fn invalid_state(message: impl Into<String>) -> Self {
        Self::InvalidState {
            message: message.into(),
        }
    }
}

impl From<mls_rs::error::MlsError> for MlsError {
    fn from(err: mls_rs::error::MlsError) -> Self {
        Self::Protocol {
            message: err.to_string(),
        }
    }
}

impl From<mls_rs_codec::Error> for MlsError {
    fn from(err: mls_rs_codec::Error) -> Self {
        Self::invalid_input(err.to_string())
    }
}

/// Error type of the in-process storage providers. They cannot fail in
/// practice, but mls-rs requires an error type.
#[derive(Debug, thiserror::Error)]
#[error("storage error: {0}")]
pub struct StorageError(pub(crate) String);

impl mls_rs_core::error::IntoAnyError for StorageError {
    fn into_dyn_error(self) -> Result<Box<dyn std::error::Error + Send + Sync>, Self> {
        Ok(self.into())
    }
}
