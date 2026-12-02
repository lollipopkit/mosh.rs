use thiserror::Error;

/// Errors returned by the clean-room Mosh client library.
#[derive(Debug, Error)]
pub enum MoshError {
    #[error("invalid session key: {0}")]
    InvalidKey(&'static str),

    #[error("packet too short ({len} bytes)")]
    PacketTooShort { len: usize },

    #[error("packet authentication failed")]
    AuthenticationFailed,

    #[error("encryption failed")]
    EncryptionFailed,

    #[error("unexpected packet direction")]
    UnexpectedDirection,

    #[error("replayed or out-of-window sequence number: {seq}")]
    ReplaySequence { seq: u64 },

    #[error("sequence space exhausted")]
    SequenceExhausted,

    #[error("fragment malformed: {0}")]
    InvalidFragment(&'static str),

    #[error("zlib compression or decompression failed: {0}")]
    Compression(String),

    #[error("decompressed payload exceeds safety limit ({limit} bytes)")]
    PayloadTooLarge { limit: usize },

    #[error("protobuf decode error: {0}")]
    ProtobufDecode(#[from] prost::DecodeError),

    #[error("invalid bootstrap option: {0}")]
    InvalidBootstrapOption(&'static str),

    #[error("unsupported protocol version: {0}")]
    UnsupportedProtocolVersion(u32),

    #[error("unacknowledged send buffer limit exceeded")]
    SendBufferFull,

    #[error("UDP handshake timed out before receiving a response from mosh-server")]
    HandshakeTimeout,

    #[error("session closed")]
    SessionClosed,

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

pub type Result<T> = std::result::Result<T, MoshError>;
