//! Error type shared by every crate.

use thiserror::Error;

pub type TricsResult<T, E = TricsError> = std::result::Result<T, E>;

#[derive(Debug, Error)]
pub enum TricsError {
    #[error("{entity} not found: {id}")]
    NotFound { entity: &'static str, id: String },

    #[error("invalid input: {0}")]
    Invalid(String),

    #[error("configuration error: {0}")]
    Config(String),

    #[error("storage error: {0}")]
    Storage(String),

    #[error("io error: {0}")]
    Io(#[from] std::io::Error),

    #[error("serialization error: {0}")]
    Serialization(String),

    #[error("git error: {0}")]
    Git(String),

    #[error("docker error: {0}")]
    Docker(String),

    #[error("network error: {0}")]
    Network(String),

    #[error("cancelled")]
    Cancelled,
}

impl TricsError {
    pub fn not_found(entity: &'static str, id: impl Into<String>) -> Self {
        Self::NotFound {
            entity,
            id: id.into(),
        }
    }

    pub fn invalid(message: impl Into<String>) -> Self {
        Self::Invalid(message.into())
    }

    pub fn storage(error: impl std::fmt::Display) -> Self {
        Self::Storage(error.to_string())
    }

    pub fn code(&self) -> &'static str {
        match self {
            Self::NotFound { .. } => "not_found",
            Self::Invalid(_) => "invalid_input",
            Self::Config(_) => "config_error",
            Self::Storage(_) => "storage_error",
            Self::Io(_) => "io_error",
            Self::Serialization(_) => "serialization_error",
            Self::Git(_) => "git_error",
            Self::Docker(_) => "docker_error",
            Self::Network(_) => "network_error",
            Self::Cancelled => "cancelled",
        }
    }
}

impl From<rusqlite::Error> for TricsError {
    fn from(error: rusqlite::Error) -> Self {
        Self::Storage(error.to_string())
    }
}

impl From<serde_json::Error> for TricsError {
    fn from(error: serde_json::Error) -> Self {
        Self::Serialization(error.to_string())
    }
}

impl From<toml::de::Error> for TricsError {
    fn from(error: toml::de::Error) -> Self {
        Self::Config(error.to_string())
    }
}

impl From<toml::ser::Error> for TricsError {
    fn from(error: toml::ser::Error) -> Self {
        Self::Config(error.to_string())
    }
}
