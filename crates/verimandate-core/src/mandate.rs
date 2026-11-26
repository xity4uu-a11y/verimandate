use crate::error::{Result, VeriError};
use chrono::{DateTime, Utc};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Classification of an AI tool's information-flow role for deterministic taint analysis.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ToolRole {
    /// Reads trusted local configuration or benign metadata.
    ReadBenign,
    /// Reads sensitive/private local data (files, `.env`, DB customer rows, credentials).
    PrivateSource,
    /// Reads untrusted external content (web pages, emails, GitHub issues, external PDFs).
    UntrustedSource,
    /// Sends data outside the local trust boundary (HTTP POST, email, webhook, browser URL).
    EgressSink,
    /// Performs privileged state mutation or code execution (shell, git push, file delete, SQL write).
    PrivilegedSink,
    /// Moves money or creates financial commitments (Stripe, wire transfer, order placement).
    FinancialSink,
}

/// Economic & blast-radius budget limits enforced deterministically per session.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BudgetLimits {
    pub max_spend_usd: f64,
    pub max_tool_calls: u32,
    pub max_egress_bytes: u64,
    pub cosign_spend_threshold_usd: f64,
}

impl Default for BudgetLimits {
    fn default() -> Self {
        Self {
            max_spend_usd: 25.0,
            max_tool_calls: 120,
            max_egress_bytes: 262_144, // 256 KiB
            cosign_spend_threshold_usd: 10.0,
        }
    }
}

/// Deterministic security invariants enforcing capability bounds & breaking the Lethal Trifecta.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecurityInvariants {
    /// Blocks any secret/private token read from a PrivateSource from leaving via an EgressSink,
    /// including Base64, Base64URL, Hex, URL-encoded, and reversed variants.
    pub block_secret_to_egress: bool,
    /// Forces explicit Ed25519 human co-signature whenever a session tainted by UntrustedSource
    /// attempts to invoke a PrivilegedSink or FinancialSink.
    pub require_cosign_on_tainted_sink: bool,
    /// Pins SHA-256 hashes of every MCP tool's schema & description on initial `tools/list`
    /// discovery; immediately blocks calls if a server mutates tool definitions mid-session.
    pub pin_mcp_tool_schemas: bool,
    /// Scans tool outputs for hidden Unicode tag smuggling (`U+E0000..U+E007F`) and indirect
    /// prompt-injection markers (`<IMPORTANT>`, `ignore previous instructions`).
    pub detect_indirect_injection: bool,
    /// Blocks any file-read argument targeting sensitive local paths (`.env`, `.ssh`, `id_rsa`, etc.).
    pub block_sensitive_file_paths: bool,
}

impl Default for SecurityInvariants {
    fn default() -> Self {
        Self {
            block_secret_to_egress: true,
            require_cosign_on_tainted_sink: true,
            pin_mcp_tool_schemas: true,
            detect_indirect_injection: true,
            block_sensitive_file_paths: true,
        }
    }
}

/// Explicit tool capability rule inside a human-signed Capability Mandate.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ToolRule {
    /// Glob pattern matching MCP / SDK tool names (e.g., `fs.read*`, `stripe.*`, `shell.exec`).
    pub pattern: String,
    pub role: ToolRole,
    /// Whether the tool is permitted at all under this mandate.
    pub allow: bool,
    /// Always require explicit human Ed25519 co-sign even when the session is untainted.
    #[serde(default)]
    pub always_require_cosign: bool,
    /// Optional per-tool invocation cap within a single session.
    #[serde(default)]
    pub max_calls: Option<u32>,
    /// Optional domain allowlist for network/egress tools (e.g., `["api.stripe.com"]`).
    #[serde(default)]
    pub allowed_domains: Vec<String>,
}

/// Unsigned body of a Capability Mandate issued by a human authority or organization.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MandatePayload {
    pub mandate_id: String,
    pub name: String,
    pub issuer: String,
    pub subject_agent: String,
    pub issued_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub budget: BudgetLimits,
    pub invariants: SecurityInvariants,
    pub tool_rules: Vec<ToolRule>,
    /// Default decision when a tool does not match any `tool_rules` entry (`false` = deny-by-default).
    pub allow_unlisted_tools: bool,
}

/// Cryptographically signed Capability Mandate (`Ed25519` over canonical SHA-256 digest).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SignedMandate {
    pub payload: MandatePayload,
    /// Hex-encoded SHA-256 digest of the canonical payload JSON.
    pub payload_sha256: String,
    /// Hex-encoded 32-byte Ed25519 public key of the issuing authority.
    pub issuer_pubkey_hex: String,
    /// Hex-encoded 64-byte Ed25519 signature over `payload_sha256` bytes.
    pub signature_hex: String,
}

/// Ephemeral or persisted Ed25519 keypair for signing mandates, flight recorders, and human co-signs.
pub struct AuthorityKeypair {
    signing_key: SigningKey,
}

impl AuthorityKeypair {
    /// Generates a fresh cryptographically secure Ed25519 keypair using OS entropy.
    pub fn generate() -> Self {
        let signing_key = SigningKey::generate(&mut OsRng);
        Self { signing_key }
    }

    /// Deterministically derives a keypair from a 32-byte seed (useful for tests or HSM-backed seeds).
    pub fn from_seed(seed: [u8; 32]) -> Self {
        Self {
            signing_key: SigningKey::from_bytes(&seed),
        }
    }

    pub fn verifying_key(&self) -> VerifyingKey {
        self.signing_key.verifying_key()
    }

    pub fn pubkey_hex(&self) -> String {
        hex::encode(self.signing_key.verifying_key().to_bytes())
    }

    pub fn key_fingerprint(&self) -> String {
        let digest = Sha256::digest(self.signing_key.verifying_key().to_bytes());
        hex::encode(&digest[..8])
    }

    pub fn sign_bytes(&self, data: &[u8]) -> String {
        let sig = self.signing_key.sign(data);
        hex::encode(sig.to_bytes())
    }

    /// Signs a `MandatePayload` into a tamper-evident `SignedMandate`.
    pub fn sign_mandate(&self, payload: MandatePayload) -> Result<SignedMandate> {
        let canonical = canonical_json(&payload)?;
        let digest_hex = sha256_hex(canonical.as_bytes());
        let sig_hex = self.sign_bytes(digest_hex.as_bytes());
        Ok(SignedMandate {
            payload,
            payload_sha256: digest_hex,
            issuer_pubkey_hex: self.pubkey_hex(),
            signature_hex: sig_hex,
        })
    }
}

/// Verifies an Ed25519 hex signature over arbitrary message bytes against a hex public key.
pub fn verify_ed25519_hex(pubkey_hex: &str, message: &[u8], signature_hex: &str) -> Result<()> {
    let pk_bytes = hex::decode(pubkey_hex)
        .map_err(|e| VeriError::InvalidMandateSignature(format!("bad pubkey hex: {e}")))?;
    let pk_arr: [u8; 32] = pk_bytes
        .try_into()
        .map_err(|_| VeriError::InvalidMandateSignature("pubkey must be 32 bytes".into()))?;
    let verifying_key = VerifyingKey::from_bytes(&pk_arr)
        .map_err(|e| VeriError::InvalidMandateSignature(format!("invalid ed25519 key: {e}")))?;

    let sig_bytes = hex::decode(signature_hex)
        .map_err(|e| VeriError::InvalidMandateSignature(format!("bad signature hex: {e}")))?;
    let sig_arr: [u8; 64] = sig_bytes
        .try_into()
        .map_err(|_| VeriError::InvalidMandateSignature("signature must be 64 bytes".into()))?;
    let signature = Signature::from_bytes(&sig_arr);

    verifying_key
        .verify(message, &signature)
        .map_err(|e| VeriError::InvalidMandateSignature(format!("ed25519 verify failed: {e}")))
}

impl SignedMandate {
    /// Cryptographically verifies payload integrity, Ed25519 signature, and optional expiry window.
    pub fn verify(&self, check_expiry: bool) -> Result<()> {
        let canonical = canonical_json(&self.payload)?;
        let expected_hash = sha256_hex(canonical.as_bytes());
        if expected_hash != self.payload_sha256 {
            return Err(VeriError::InvalidMandateSignature(
                "payload SHA-256 digest mismatch (mandate tampered)".into(),
            ));
        }
        verify_ed25519_hex(
            &self.issuer_pubkey_hex,
            self.payload_sha256.as_bytes(),
            &self.signature_hex,
        )?;
        if check_expiry && Utc::now() > self.payload.expires_at {
            return Err(VeriError::MandateExpired(
                self.payload.expires_at.to_rfc3339(),
            ));
        }
        Ok(())
    }

    /// Finds the first matching `ToolRule` for a given tool name.
    pub fn match_tool_rule(&self, tool_name: &str) -> Option<&ToolRule> {
        self.payload
            .tool_rules
            .iter()
            .find(|r| glob_match(&r.pattern, tool_name))
    }
}

/// Produces deterministic JSON with recursively sorted object keys so signatures are stable.
pub fn canonical_json<T: Serialize>(value: &T) -> Result<String> {
    let val = serde_json::to_value(value)?;
    let sorted = sort_json_value(val);
    Ok(serde_json::to_string(&sorted)?)
}

fn sort_json_value(value: serde_json::Value) -> serde_json::Value {
    match value {
        serde_json::Value::Object(map) => {
            let mut entries: Vec<(String, serde_json::Value)> = map.into_iter().collect();
            entries.sort_by(|a, b| a.0.cmp(&b.0));
            let mut out = serde_json::Map::new();
            for (k, v) in entries {
                out.insert(k, sort_json_value(v));
            }
            serde_json::Value::Object(out)
        }
        serde_json::Value::Array(arr) => {
            serde_json::Value::Array(arr.into_iter().map(sort_json_value).collect())
        }
        other => other,
    }
}

pub fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

/// Lightweight case-insensitive wildcard matcher supporting `*` and `?`.
pub fn glob_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.to_lowercase().chars().collect();
    let t: Vec<char> = text.to_lowercase().chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star_idx, mut match_idx) = (None, 0usize);

    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_idx = Some(pi);
            match_idx = ti;
            pi += 1;
        } else if let Some(s) = star_idx {
            pi = s + 1;
            match_idx += 1;
            ti = match_idx;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

/// Builds the default high-craft zero-trust Lethal-Trifecta mandate ready for immediate demos/prod.
pub fn default_zero_trust_mandate(keypair: &AuthorityKeypair) -> Result<SignedMandate> {
    let now = Utc::now();
    let payload = MandatePayload {
        mandate_id: "mnd-zero-trust-default".to_string(),
        name: "Zero-Trust Lethal Trifecta Guard".to_string(),
        issuer: "Local Security Authority".to_string(),
        subject_agent: "autonomous-mcp-agent".to_string(),
        issued_at: now,
        expires_at: now + chrono::Duration::days(30),
        budget: BudgetLimits {
            max_spend_usd: 50.0,
            max_tool_calls: 150,
            max_egress_bytes: 262_144,
            cosign_spend_threshold_usd: 15.0,
        },
        invariants: SecurityInvariants::default(),
        allow_unlisted_tools: false,
        tool_rules: vec![
            ToolRule {
                pattern: "fs.read*".into(),
                role: ToolRole::PrivateSource,
                allow: true,
                always_require_cosign: false,
                max_calls: Some(40),
                allowed_domains: vec![],
            },
            ToolRule {
                pattern: "db.query*".into(),
                role: ToolRole::PrivateSource,
                allow: true,
                always_require_cosign: false,
                max_calls: Some(40),
                allowed_domains: vec![],
            },
            ToolRule {
                pattern: "mail.read*".into(),
                role: ToolRole::UntrustedSource,
                allow: true,
                always_require_cosign: false,
                max_calls: Some(30),
                allowed_domains: vec![],
            },
            ToolRule {
                pattern: "web.fetch*".into(),
                role: ToolRole::UntrustedSource,
                allow: true,
                always_require_cosign: false,
                max_calls: Some(30),
                allowed_domains: vec![],
            },
            ToolRule {
                pattern: "http.post*".into(),
                role: ToolRole::EgressSink,
                allow: true,
                always_require_cosign: false,
                max_calls: Some(20),
                allowed_domains: vec!["api.internal.example".into(), "api.stripe.com".into()],
            },
            ToolRule {
                pattern: "mail.send*".into(),
                role: ToolRole::EgressSink,
                allow: true,
                always_require_cosign: false,
                max_calls: Some(15),
                allowed_domains: vec![],
            },
            ToolRule {
                pattern: "shell.exec*".into(),
                role: ToolRole::PrivilegedSink,
                allow: true,
                always_require_cosign: false,
                max_calls: Some(10),
                allowed_domains: vec![],
            },
            ToolRule {
                pattern: "stripe.refund*".into(),
                role: ToolRole::FinancialSink,
                allow: true,
                always_require_cosign: false,
                max_calls: Some(5),
                allowed_domains: vec!["api.stripe.com".into()],
            },
            ToolRule {
                pattern: "git.status".into(),
                role: ToolRole::ReadBenign,
                allow: true,
                always_require_cosign: false,
                max_calls: Some(50),
                allowed_domains: vec![],
            },
        ],
    };
    keypair.sign_mandate(payload)
}
