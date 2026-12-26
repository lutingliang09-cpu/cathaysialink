use thiserror::Error;

#[derive(Debug, Error)]
pub enum ProtoError {
    #[error("invalid protocol version: {0}")]
    InvalidVersion(u8),

    #[error("unknown frame type: {0:#x}")]
    UnknownFrameType(u8),

    #[error("frame payload too large: {0} bytes (max {1})")]
    PayloadTooLarge(usize, usize),

    #[error("incomplete frame: need {needed} bytes, got {available}")]
    IncompleteFrame { needed: usize, available: usize },

    #[error("malformed payload: {0}")]
    MalformedPayload(String),

    #[error("authentication failed: {0}")]
    AuthFailed(String),

    #[error("line rejected by server: {0}")]
    LineRejected(String),

    #[error("stream {0} closed")]
    StreamClosed(u32),

    #[error("reorder buffer limit exceeded ({0} bytes)")]
    BufferLimitExceeded(usize),

    #[error("no healthy carrier available")]
    NoHealthyCarrier,

    #[error("session closed")]
    SessionClosed,

    #[error("invalid URI: {0}")]
    InvalidUri(String),

    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
}

pub type Result<T> = std::result::Result<T, ProtoError>;
