use thiserror::Error;

/// Canonical error types across the Verimandate capability firewall,
/// MCP JSON-RPC interceptor, and Ed25519 Merkle flight recorder.
#[derive(Debug, Error)]
pub enum VeriError {
    #[error("mandate signature invalid: {0}")]
    InvalidMandateSignature(String),

    #[error("mandate expired at {0}")]
    MandateExpired(String),

    #[error("policy validation failed: {0}")]
    InvalidPolicy(String),

    #[error("non-loopback bind address refused: {0}")]
    NonLoopbackBind(String),

    #[error("flight recorder integrity error: {0}")]
    IntegrityFailure(String),

    #[error("mcp protocol error: {0}")]
    McpProtocol(String),

    #[error("io error: {0}")]
    Io(#[from] std::io::Error),

    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
}

pub type Result<T> = std::result::Result<T, VeriError>;
