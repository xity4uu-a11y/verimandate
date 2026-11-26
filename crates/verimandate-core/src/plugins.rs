use crate::error::{Result, VeriError};
use crate::mandate::{
    AuthorityKeypair, BudgetLimits, MandatePayload, SecurityInvariants, SignedMandate, ToolRule,
};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::path::Path;

/// Community / Enterprise Mandate Policy Pack manifest loaded from `plugins/*.json`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PolicyPluginManifest {
    pub id: String,
    pub name: String,
    pub version: String,
    pub category: String,
    pub description: String,
    pub budget: BudgetLimits,
    pub invariants: SecurityInvariants,
    pub allow_unlisted_tools: bool,
    pub tool_rules: Vec<ToolRule>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PluginSummary {
    pub id: String,
    pub name: String,
    pub category: String,
    pub version: String,
    pub description: String,
    pub max_spend_usd: f64,
    pub invariants_summary: Vec<String>,
}

impl PolicyPluginManifest {
    pub fn validate(&self) -> std::result::Result<(), Vec<String>> {
        let mut errs = Vec::new();
        if self.id.trim().is_empty()
            || !self
                .id
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
        {
            errs.push("id must be non-empty lowercase kebab-case".to_string());
        }
        if self.name.trim().is_empty() {
            errs.push("name must not be empty".to_string());
        }
        if self.version.trim().is_empty() {
            errs.push("version must not be empty".to_string());
        }
        if self.description.trim().len() < 12 {
            errs.push("description must be at least 12 characters".to_string());
        }
        if self.budget.max_spend_usd < 0.0 || !self.budget.max_spend_usd.is_finite() {
            errs.push("budget.max_spend_usd must be finite and >= 0".to_string());
        }
        if self.budget.max_tool_calls == 0 {
            errs.push("budget.max_tool_calls must be >= 1".to_string());
        }
        if self.tool_rules.is_empty() {
            errs.push("tool_rules must contain at least one explicit capability rule".to_string());
        }
        if errs.is_empty() {
            Ok(())
        } else {
            Err(errs)
        }
    }

    pub fn summary(&self) -> PluginSummary {
        let mut inv = Vec::new();
        if self.invariants.block_secret_to_egress {
            inv.push("Multi-Encoding Exfil Block".into());
        }
        if self.invariants.require_cosign_on_tainted_sink {
            inv.push("Tainted-Sink Ed25519 Co-Sign".into());
        }
        if self.invariants.pin_mcp_tool_schemas {
            inv.push("MCP Schema Rug-Pull Pin".into());
        }
        if self.invariants.detect_indirect_injection {
            inv.push("Unicode Tag & Injection Guard".into());
        }
        if self.invariants.block_sensitive_file_paths {
            inv.push("Sensitive Path Guard".into());
        }
        PluginSummary {
            id: self.id.clone(),
            name: self.name.clone(),
            category: self.category.clone(),
            version: self.version.clone(),
            description: self.description.clone(),
            max_spend_usd: self.budget.max_spend_usd,
            invariants_summary: inv,
        }
    }

    pub fn to_signed_mandate(&self, keypair: &AuthorityKeypair) -> Result<SignedMandate> {
        let now = Utc::now();
        let payload = MandatePayload {
            mandate_id: format!("mnd-{}", self.id),
            name: self.name.clone(),
            issuer: format!("Policy Pack ({})", self.category),
            subject_agent: "autonomous-mcp-agent".to_string(),
            issued_at: now,
            expires_at: now + chrono::Duration::days(30),
            budget: self.budget.clone(),
            invariants: self.invariants.clone(),
            tool_rules: self.tool_rules.clone(),
            allow_unlisted_tools: self.allow_unlisted_tools,
        };
        keypair.sign_mandate(payload)
    }
}

/// Loads and validates all JSON policy pack plugins from a directory on disk.
pub fn load_plugins_from_dir(dir: &Path) -> Result<Vec<PolicyPluginManifest>> {
    if !dir.is_dir() {
        return Err(VeriError::InvalidPolicy(format!(
            "plugins directory not found: {}",
            dir.display()
        )));
    }
    let mut entries: Vec<_> = std::fs::read_dir(dir)?
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("json"))
        .collect();
    entries.sort();

    let mut loaded = Vec::new();
    for path in entries {
        let raw = std::fs::read_to_string(&path)?;
        let manifest: PolicyPluginManifest = serde_json::from_str(&raw).map_err(|e| {
            VeriError::InvalidPolicy(format!("{}: invalid JSON ({e})", path.display()))
        })?;
        manifest.validate().map_err(|errs| {
            VeriError::InvalidPolicy(format!("{}: {}", path.display(), errs.join("; ")))
        })?;
        loaded.push(manifest);
    }
    Ok(loaded)
}

/// Loads plugins from disk if present, otherwise returns the 5 embedded enterprise policy packs.
pub fn load_plugins_or_embedded(dir: Option<&Path>) -> Vec<PolicyPluginManifest> {
    if let Some(d) = dir {
        if let Ok(list) = load_plugins_from_dir(d) {
            if !list.is_empty() {
                return list;
            }
        }
    }
    embedded_policy_packs()
}

pub fn embedded_policy_packs() -> Vec<PolicyPluginManifest> {
    let raw_packs = [
        include_str!("../../../plugins/fintech-payment-mandate.json"),
        include_str!("../../../plugins/healthcare-hipaa-taint.json"),
        include_str!("../../../plugins/devops-ci-production-guard.json"),
        include_str!("../../../plugins/mcp-lethal-trifecta-strict.json"),
        include_str!("../../../plugins/eu-ai-act-high-risk-audit.json"),
    ];
    raw_packs
        .iter()
        .filter_map(|raw| serde_json::from_str::<PolicyPluginManifest>(raw).ok())
        .collect()
}
