use thiserror::Error;

#[derive(Debug, Error)]
pub enum ObolError {
    #[error("configuration error: {0}")]
    Config(String),

    #[error("database encryption key (DB_KEY) is not loaded in memory")]
    DbKeyLocked,

    #[error("cryptographic operation failed: {0}")]
    Crypto(String),

    #[error("authentication failed: {0}")]
    Auth(String),

    #[error("account or IP is temporarily locked until {0}")]
    RateLocked(String),

    #[error("forbidden: {0}")]
    Forbidden(String),

    #[error("validation error: {0}")]
    Validation(String),

    #[error("not found: {0}")]
    NotFound(String),

    #[error("conflict: {0}")]
    Conflict(String),
}

pub type Result<T> = std::result::Result<T, ObolError>;
