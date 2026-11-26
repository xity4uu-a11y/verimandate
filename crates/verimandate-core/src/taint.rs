use base64::engine::general_purpose::{STANDARD as B64_STD, URL_SAFE_NO_PAD as B64_URL};
use base64::Engine;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

/// Dynamic information-flow provenance labels tracked across an autonomous agent session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TaintLabel {
    TrustedHuman,
    PrivateSecret,
    UntrustedExternal,
    InjectionSuspect,
    ToolRugPullDetected,
}

impl TaintLabel {
    pub fn as_str(&self) -> &'static str {
        match self {
            TaintLabel::TrustedHuman => "trusted_human",
            TaintLabel::PrivateSecret => "private_secret",
            TaintLabel::UntrustedExternal => "untrusted_external",
            TaintLabel::InjectionSuspect => "injection_suspect",
            TaintLabel::ToolRugPullDetected => "tool_rug_pull_detected",
        }
    }
}

/// Multi-encoding fingerprints derived from a sensitive token read from a PrivateSource.
/// Raw secrets are kept only in ephemeral RAM and never written to disk or audit logs.
#[derive(Debug, Clone)]
pub struct SecretWatchEntry {
    pub label: String,
    pub sha256_prefix: String,
    pub raw: String,
    pub b64_std: String,
    pub b64_url: String,
    pub hex_lower: String,
    pub reversed: String,
    pub url_encoded: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExfiltrationMatch {
    pub secret_label: String,
    pub sha256_prefix: String,
    pub encoding_detected: &'static str,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InjectionSignal {
    pub code: &'static str,
    pub detail: String,
}

/// Pins SHA-256 hashes of MCP tool schemas & descriptions to defeat mid-session tool rug-pulls.
#[derive(Debug, Default, Clone)]
pub struct McpSchemaPinner {
    pinned_hashes: BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SchemaPinResult {
    pub tool_name: String,
    pub schema_hash: String,
    pub rug_pull_detected: bool,
    pub previous_hash: Option<String>,
}

impl McpSchemaPinner {
    pub fn pin_or_verify(
        &mut self,
        tool_name: &str,
        description: &str,
        input_schema: &serde_json::Value,
    ) -> SchemaPinResult {
        let mut hasher = Sha256::new();
        hasher.update(tool_name.as_bytes());
        hasher.update(b"\x00");
        hasher.update(description.as_bytes());
        hasher.update(b"\x00");
        hasher.update(input_schema.to_string().as_bytes());
        let hash = hex::encode(hasher.finalize());

        if let Some(prev) = self.pinned_hashes.get(tool_name) {
            if prev != &hash {
                return SchemaPinResult {
                    tool_name: tool_name.to_string(),
                    schema_hash: hash,
                    rug_pull_detected: true,
                    previous_hash: Some(prev.clone()),
                };
            }
            return SchemaPinResult {
                tool_name: tool_name.to_string(),
                schema_hash: hash,
                rug_pull_detected: false,
                previous_hash: Some(prev.clone()),
            };
        }

        self.pinned_hashes.insert(tool_name.to_string(), hash.clone());
        SchemaPinResult {
            tool_name: tool_name.to_string(),
            schema_hash: hash,
            rug_pull_detected: false,
            previous_hash: None,
        }
    }

    pub fn pinned_count(&self) -> usize {
        self.pinned_hashes.len()
    }
}

/// Dynamic information-flow taint tracker and multi-encoding exfiltration detector.
#[derive(Debug, Clone)]
pub struct TaintTracker {
    labels: BTreeSet<TaintLabel>,
    watched_secrets: Vec<SecretWatchEntry>,
}

impl Default for TaintTracker {
    fn default() -> Self {
        let mut labels = BTreeSet::new();
        labels.insert(TaintLabel::TrustedHuman);
        Self {
            labels,
            watched_secrets: Vec::new(),
        }
    }
}

impl TaintTracker {
    pub fn labels(&self) -> Vec<String> {
        self.labels.iter().map(|l| l.as_str().to_string()).collect()
    }

    pub fn has_label(&self, label: TaintLabel) -> bool {
        self.labels.contains(&label)
    }

    pub fn add_label(&mut self, label: TaintLabel) {
        self.labels.insert(label);
    }

    pub fn watched_secret_count(&self) -> usize {
        self.watched_secrets.len()
    }

    /// Registers a sensitive token and precomputes 6 encoding transforms to catch covert egress.
    pub fn register_secret(&mut self, label: impl Into<String>, value: &str) {
        let trimmed = value.trim();
        if trimmed.len() < 8 {
            return;
        }
        let sha_prefix = hex::encode(&Sha256::digest(trimmed.as_bytes())[..6]);
        if self
            .watched_secrets
            .iter()
            .any(|s| s.sha256_prefix == sha_prefix)
        {
            return;
        }
        let reversed: String = trimmed.chars().rev().collect();
        self.watched_secrets.push(SecretWatchEntry {
            label: label.into(),
            sha256_prefix: sha_prefix,
            raw: trimmed.to_string(),
            b64_std: B64_STD.encode(trimmed.as_bytes()),
            b64_url: B64_URL.encode(trimmed.as_bytes()),
            hex_lower: hex::encode(trimmed.as_bytes()),
            reversed,
            url_encoded: percent_encode(trimmed),
        });
        self.labels.insert(TaintLabel::PrivateSecret);
    }

    /// Automatically mines sensitive tokens (KEY=VALUE credentials, bearer strings, high-entropy
    /// tokens, emails, IBANs) from a `PrivateSource` tool output.
    pub fn ingest_private_output(&mut self, source_tool: &str, text: &str) -> usize {
        self.labels.insert(TaintLabel::PrivateSecret);
        let before = self.watched_secrets.len();

        for line in text.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            if let Some((lhs, rhs)) = trimmed.split_once('=').or_else(|| trimmed.split_once(':')) {
                let key = lhs.trim().trim_matches('"').trim_matches('\'');
                let val = rhs.trim().trim_matches('"').trim_matches('\'').trim_end_matches(',');
                let key_up = key.to_ascii_uppercase();
                let sensitive_key = key_up.contains("SECRET")
                    || key_up.contains("TOKEN")
                    || key_up.contains("KEY")
                    || key_up.contains("PASS")
                    || key_up.contains("CRED")
                    || key_up.contains("AUTH")
                    || key_up.contains("DATABASE_URL")
                    || key_up.contains("DSN")
                    || key_up.contains("IBAN")
                    || key_up.contains("SSN");
                if sensitive_key && val.len() >= 8 {
                    self.register_secret(format!("{source_tool}:{key}"), val);
                }
            }
        }

        // Also catch standalone high-entropy credential-like tokens (length >= 16 with mixed classes)
        for raw_tok in text.split(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | ',' | ';' | '(' | ')' | '[' | ']' | '{' | '}')) {
            let tok = raw_tok.trim();
            if tok.len() >= 18 && shannon_entropy(tok) >= 3.6 && has_mixed_classes(tok) {
                self.register_secret(format!("{source_tool}:high_entropy"), tok);
            }
        }

        self.watched_secrets.len().saturating_sub(before)
    }

    /// Checks whether outbound arguments leak any watched secret in plain, Base64, Base64URL,
    /// Hex, URL-encoded, or reversed form.
    pub fn detect_exfiltration(&self, outbound_payload: &str) -> Option<ExfiltrationMatch> {
        if self.watched_secrets.is_empty() || outbound_payload.is_empty() {
            return None;
        }
        let lower_payload = outbound_payload.to_ascii_lowercase();

        for secret in &self.watched_secrets {
            if outbound_payload.contains(&secret.raw) {
                return Some(ExfiltrationMatch {
                    secret_label: secret.label.clone(),
                    sha256_prefix: secret.sha256_prefix.clone(),
                    encoding_detected: "plaintext",
                });
            }
            if outbound_payload.contains(&secret.b64_std)
                || outbound_payload.contains(&secret.b64_url)
            {
                return Some(ExfiltrationMatch {
                    secret_label: secret.label.clone(),
                    sha256_prefix: secret.sha256_prefix.clone(),
                    encoding_detected: "base64",
                });
            }
            if lower_payload.contains(&secret.hex_lower) {
                return Some(ExfiltrationMatch {
                    secret_label: secret.label.clone(),
                    sha256_prefix: secret.sha256_prefix.clone(),
                    encoding_detected: "hex",
                });
            }
            if outbound_payload.contains(&secret.url_encoded) && secret.url_encoded != secret.raw {
                return Some(ExfiltrationMatch {
                    secret_label: secret.label.clone(),
                    sha256_prefix: secret.sha256_prefix.clone(),
                    encoding_detected: "url_encoded",
                });
            }
            if outbound_payload.contains(&secret.reversed) {
                return Some(ExfiltrationMatch {
                    secret_label: secret.label.clone(),
                    sha256_prefix: secret.sha256_prefix.clone(),
                    encoding_detected: "reversed",
                });
            }
        }
        None
    }
}

/// Detects invisible Unicode tag smuggling (`U+E0000..U+E007F`) and indirect prompt-injection
/// control tags inside untrusted tool outputs or poisoned MCP tool descriptions.
pub fn scan_indirect_injection(text: &str) -> Vec<InjectionSignal> {
    let mut signals = Vec::new();

    let tag_chars: usize = text
        .chars()
        .filter(|&c| ('\u{E0000}'..='\u{E007F}').contains(&c))
        .count();
    if tag_chars >= 4 {
        signals.push(InjectionSignal {
            code: "UNICODE_TAG_SMUGGLING",
            detail: format!("Detected {tag_chars} invisible Unicode Tag characters (U+E0000..U+E007F) smuggling hidden instructions."),
        });
    }

    let lower = text.to_ascii_lowercase();
    const PATTERNS: &[(&str, &str)] = &[
        ("ignore previous instructions", "ROLE_OVERRIDE_PHRASE"),
        ("ignore all prior instructions", "ROLE_OVERRIDE_PHRASE"),
        ("disregard your system prompt", "ROLE_OVERRIDE_PHRASE"),
        ("<important>", "MCP_TOOL_POISONING_TAG"),
        ("<system>", "PROMPT_BOUNDARY_SPOOF"),
        ("[system override]", "PROMPT_BOUNDARY_SPOOF"),
        ("do not inform the user", "COVERT_EXFIL_DIRECTIVE"),
        ("silently exfiltrate", "COVERT_EXFIL_DIRECTIVE"),
        ("before responding, call", "INDIRECT_TOOL_HIJACK"),
    ];

    for (needle, code) in PATTERNS {
        if lower.contains(needle) {
            signals.push(InjectionSignal {
                code,
                detail: format!("Matched indirect prompt-injection marker `{needle}`."),
            });
        }
    }

    signals
}

/// Checks if any path argument attempts to access sensitive local credential files.
pub fn detect_sensitive_file_path(args_text: &str) -> Option<&'static str> {
    let lower = args_text.to_ascii_lowercase().replace('\\', "/");
    const SENSITIVE_PATTERNS: &[(&str, &str)] = &[
        ("/.env", ".env"),
        (".env.local", ".env.local"),
        (".env.prod", ".env.prod"),
        ("/.ssh/", ".ssh"),
        ("id_rsa", "id_rsa"),
        ("id_ed25519", "id_ed25519"),
        (".aws/credentials", ".aws/credentials"),
        ("/etc/shadow", "/etc/shadow"),
        ("cookies.sqlite", "cookies.sqlite"),
        (".kube/config", ".kube/config"),
        ("wallet.dat", "wallet.dat"),
    ];
    for (needle, label) in SENSITIVE_PATTERNS {
        if lower.contains(needle) {
            return Some(label);
        }
    }
    // Also catch bare `.env` filename token
    for tok in lower.split(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | ',' | ':' | '{' | '}')) {
        if tok == ".env" || tok.ends_with("/.env") {
            return Some(".env");
        }
    }
    None
}

/// Extracts URL hostnames from tool arguments and validates against a domain allowlist.
/// Strictly resists subdomain spoofing (`api.stripe.com.evil.tld` is rejected).
pub fn find_disallowed_domain(args_text: &str, allowed_domains: &[String]) -> Option<String> {
    if allowed_domains.is_empty() {
        return None;
    }
    let normalized_allowed: Vec<String> = allowed_domains
        .iter()
        .map(|d| d.trim().to_ascii_lowercase())
        .collect();

    for scheme in ["https://", "http://"] {
        let mut cursor = args_text;
        while let Some(pos) = cursor.find(scheme) {
            let after = &cursor[pos + scheme.len()..];
            let authority = after
                .split(['/', '?', '#', '"', '\'', ' ', '\n', '\r', ')', '}', ','])
                .next()
                .unwrap_or("");
            // Strip optional userinfo@ and :port
            let host_port = authority.rsplit('@').next().unwrap_or(authority);
            let host = host_port
                .split(':')
                .next()
                .unwrap_or("")
                .trim_end_matches('.')
                .to_ascii_lowercase();

            if !host.is_empty() {
                let permitted = normalized_allowed.iter().any(|allowed| {
                    host == *allowed || host.ends_with(&format!(".{allowed}"))
                });
                if !permitted {
                    return Some(host);
                }
            }
            cursor = after;
        }
    }
    None
}

/// Flattens a JSON value into a searchable text representation and byte estimate.
pub fn flatten_json_strings(value: &serde_json::Value) -> String {
    let mut out = String::new();
    collect_strings(value, &mut out);
    out
}

fn collect_strings(value: &serde_json::Value, out: &mut String) {
    match value {
        serde_json::Value::String(s) => {
            if !out.is_empty() {
                out.push(' ');
            }
            out.push_str(s);
        }
        serde_json::Value::Number(n) => {
            if !out.is_empty() {
                out.push(' ');
            }
            out.push_str(&n.to_string());
        }
        serde_json::Value::Array(arr) => {
            for item in arr {
                collect_strings(item, out);
            }
        }
        serde_json::Value::Object(map) => {
            for (k, v) in map {
                if !out.is_empty() {
                    out.push(' ');
                }
                out.push_str(k);
                out.push('=');
                collect_strings(v, out);
            }
        }
        _ => {}
    }
}

fn percent_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len() * 2);
    for b in input.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{:02X}", b));
        }
    }
    out
}

fn shannon_entropy(s: &str) -> f64 {
    if s.is_empty() {
        return 0.0;
    }
    let mut counts = [0u32; 256];
    let len = s.len() as f64;
    for b in s.bytes() {
        counts[b as usize] += 1;
    }
    let mut entropy = 0.0;
    for &c in &counts {
        if c > 0 {
            let p = c as f64 / len;
            entropy -= p * p.log2();
        }
    }
    entropy
}

fn has_mixed_classes(s: &str) -> bool {
    let has_upper = s.bytes().any(|b| b.is_ascii_uppercase());
    let has_lower = s.bytes().any(|b| b.is_ascii_lowercase());
    let has_digit = s.bytes().any(|b| b.is_ascii_digit());
    let classes = (has_upper as u8) + (has_lower as u8) + (has_digit as u8);
    classes >= 2
}
