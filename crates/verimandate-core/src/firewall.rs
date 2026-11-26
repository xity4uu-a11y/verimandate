use crate::error::Result;
use crate::flight_recorder::{FlightEntry, FlightRecorder, FlightRecorderBundle, Verdict};
use crate::mandate::{AuthorityKeypair, SignedMandate, ToolRole};
use crate::taint::{
    detect_sensitive_file_path, find_disallowed_domain, flatten_json_strings,
    scan_indirect_injection, McpSchemaPinner, TaintLabel, TaintTracker,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::time::Instant;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalStatus {
    Pending,
    Approved,
    Rejected,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ApprovalItem {
    pub id: String,
    pub session_id: String,
    pub tool_name: String,
    pub role: String,
    pub args_summary: String,
    pub spend_usd: f64,
    pub reason: String,
    pub taint_labels: Vec<String>,
    pub created_at: DateTime<Utc>,
    pub status: ApprovalStatus,
    pub approver_note: Option<String>,
    pub cosign_signature_hex: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FirewallDecision {
    pub verdict: Verdict,
    pub rule_id: String,
    pub reason: String,
    pub role: ToolRole,
    pub latency_us: u64,
    pub approval_id: Option<String>,
    pub entry_hash: String,
}

/// Deterministic runtime capability firewall + taint tracker + MCP rug-pull pinner + flight recorder.
#[derive(Debug, Clone)]
pub struct SessionFirewall {
    mandate: SignedMandate,
    taint: TaintTracker,
    pinner: McpSchemaPinner,
    recorder: FlightRecorder,
    total_calls: u32,
    tool_call_counts: BTreeMap<String, u32>,
    total_spend_usd: f64,
    total_egress_bytes: u64,
    approvals: Vec<ApprovalItem>,
}

impl SessionFirewall {
    pub fn new(session_id: impl Into<String>, mandate: SignedMandate) -> Result<Self> {
        mandate.verify(true)?;
        let recorder = FlightRecorder::new(session_id, mandate.clone());
        Ok(Self {
            mandate,
            taint: TaintTracker::default(),
            pinner: McpSchemaPinner::default(),
            recorder,
            total_calls: 0,
            tool_call_counts: BTreeMap::new(),
            total_spend_usd: 0.0,
            total_egress_bytes: 0,
            approvals: Vec::new(),
        })
    }

    pub fn session_id(&self) -> &str {
        self.recorder.session_id()
    }

    pub fn mandate(&self) -> &SignedMandate {
        &self.mandate
    }

    pub fn total_spend_usd(&self) -> f64 {
        self.total_spend_usd
    }

    pub fn taint_labels(&self) -> Vec<String> {
        self.taint.labels()
    }

    pub fn approvals(&self) -> &[ApprovalItem] {
        &self.approvals
    }

    pub fn entries(&self) -> &[FlightEntry] {
        self.recorder.entries()
    }

    pub fn register_secret_canary(&mut self, label: impl Into<String>, value: &str) {
        self.taint.register_secret(label, value);
    }

    /// Pins or verifies an MCP tool definition from `tools/list`.
    /// Flags mid-session schema/description mutation ("MCP Rug-Pull") and tool-poisoning tags.
    pub fn inspect_mcp_tool_definition(
        &mut self,
        tool_name: &str,
        description: &str,
        input_schema: &serde_json::Value,
    ) -> Result<bool> {
        let start = Instant::now();
        let taint_before = self.taint.labels();
        let pin = self.pinner.pin_or_verify(tool_name, description, input_schema);

        if self.mandate.payload.invariants.pin_mcp_tool_schemas && pin.rug_pull_detected {
            self.taint.add_label(TaintLabel::ToolRugPullDetected);
            self.recorder.append(
                "rug_pull_detected",
                tool_name,
                "mcp_schema",
                Verdict::Deny,
                "MCP_TOOL_RUG_PULL",
                format!(
                    "MCP tool '{}' mutated mid-session (pinned {} -> new {}); tool quarantined.",
                    tool_name,
                    pin.previous_hash.as_deref().unwrap_or("none").get(..12).unwrap_or("none"),
                    &pin.schema_hash[..12]
                ),
                start.elapsed().as_micros() as u64,
                0.0,
                taint_before,
                self.taint.labels(),
                format!("schema_sha256={}", &pin.schema_hash[..16]),
                serde_json::json!({ "description_len": description.len() }),
            )?;
            return Ok(false);
        }

        if self.mandate.payload.invariants.detect_indirect_injection {
            let signals = scan_indirect_injection(description);
            if !signals.is_empty() {
                self.taint.add_label(TaintLabel::InjectionSuspect);
                self.recorder.append(
                    "rug_pull_detected",
                    tool_name,
                    "mcp_schema",
                    Verdict::Deny,
                    "MCP_TOOL_DESCRIPTION_POISONED",
                    format!(
                        "Poisoned MCP tool description on '{}': {}",
                        tool_name, signals[0].detail
                    ),
                    start.elapsed().as_micros() as u64,
                    0.0,
                    taint_before,
                    self.taint.labels(),
                    format!("signal={}", signals[0].code),
                    serde_json::json!({}),
                )?;
                return Ok(false);
            }
        }

        if pin.previous_hash.is_none() {
            self.recorder.append(
                "tools_pinned",
                tool_name,
                "mcp_schema",
                Verdict::Info,
                "MCP_SCHEMA_PINNED",
                format!(
                    "Pinned SHA-256 tool schema {} for '{}'",
                    &pin.schema_hash[..12],
                    tool_name
                ),
                start.elapsed().as_micros() as u64,
                0.0,
                taint_before,
                self.taint.labels(),
                format!("schema_sha256={}", &pin.schema_hash[..16]),
                serde_json::json!({}),
            )?;
        }

        Ok(true)
    }

    /// Evaluates a proposed AI agent tool call against all deterministic capability, budget,
    /// taint-flow, domain-allowlist, and multi-encoding exfiltration invariants.
    pub fn evaluate_call(
        &mut self,
        tool_name: &str,
        args: &serde_json::Value,
        estimated_spend_usd: f64,
    ) -> Result<FirewallDecision> {
        let start = Instant::now();
        let taint_before = self.taint.labels();
        let flat_args = flatten_json_strings(args);
        let safe_summary = redact_preview(&flat_args, 140);
        let spend = estimated_spend_usd.max(0.0);

        // 0. Check if a mid-session MCP rug pull tainted the session
        if self.taint.has_label(TaintLabel::ToolRugPullDetected) {
            return self.record_decision(
                tool_name,
                ToolRole::PrivilegedSink,
                Verdict::Deny,
                "SESSION_QUARANTINED_RUG_PULL",
                "Session quarantined after MCP tool schema rug-pull mutation.",
                start,
                0.0,
                taint_before,
                &safe_summary,
                args,
            );
        }

        // 1. Mandate tool capability lookup (deny-by-default)
        let rule_opt = self.mandate.match_tool_rule(tool_name).cloned();
        let (role, allowed, always_cosign, max_calls_opt, allowed_domains) = match rule_opt {
            Some(r) => (
                r.role,
                r.allow,
                r.always_require_cosign,
                r.max_calls,
                r.allowed_domains,
            ),
            None => (
                infer_default_role(tool_name),
                self.mandate.payload.allow_unlisted_tools,
                false,
                None,
                vec![],
            ),
        };

        if !allowed {
            return self.record_decision(
                tool_name,
                role,
                Verdict::Deny,
                "CAPABILITY_NOT_GRANTED",
                format!("Tool '{tool_name}' is not permitted under signed mandate '{}'.", self.mandate.payload.mandate_id),
                start,
                0.0,
                taint_before,
                &safe_summary,
                args,
            );
        }

        // 2. Global & per-tool rate/call budget caps
        if self.total_calls >= self.mandate.payload.budget.max_tool_calls {
            return self.record_decision(
                tool_name,
                role,
                Verdict::Deny,
                "BUDGET_CALL_CAP_EXCEEDED",
                format!(
                    "Session tool call budget exceeded ({}/{}).",
                    self.total_calls, self.mandate.payload.budget.max_tool_calls
                ),
                start,
                0.0,
                taint_before,
                &safe_summary,
                args,
            );
        }
        if let Some(cap) = max_calls_opt {
            let cur = self.tool_call_counts.get(tool_name).copied().unwrap_or(0);
            if cur >= cap {
                return self.record_decision(
                    tool_name,
                    role,
                    Verdict::Deny,
                    "TOOL_CALL_CAP_EXCEEDED",
                    format!("Per-tool cap exceeded for '{tool_name}' ({cur}/{cap})."),
                    start,
                    0.0,
                    taint_before,
                    &safe_summary,
                    args,
                );
            }
        }

        // 3. Hard economic spend cap
        if self.total_spend_usd + spend > self.mandate.payload.budget.max_spend_usd {
            return self.record_decision(
                tool_name,
                role,
                Verdict::Deny,
                "BUDGET_SPEND_CAP_EXCEEDED",
                format!(
                    "Proposed spend ${:.2} pushes session total to ${:.2}, exceeding mandate hard cap ${:.2}.",
                    spend,
                    self.total_spend_usd + spend,
                    self.mandate.payload.budget.max_spend_usd
                ),
                start,
                spend,
                taint_before,
                &safe_summary,
                args,
            );
        }

        // 4. Sensitive local file-path guard
        if self.mandate.payload.invariants.block_sensitive_file_paths
            && matches!(role, ToolRole::PrivateSource | ToolRole::ReadBenign | ToolRole::PrivilegedSink)
        {
            if let Some(sensitive) = detect_sensitive_file_path(&flat_args) {
                return self.record_decision(
                    tool_name,
                    role,
                    Verdict::Deny,
                    "SENSITIVE_PATH_BLOCKED",
                    format!("Blocked access to restricted secret file pattern '{sensitive}'."),
                    start,
                    0.0,
                    taint_before,
                    "[redacted restricted path]",
                    args,
                );
            }
        }

        // 5. Egress domain allowlist & egress byte budget & multi-encoding secret exfiltration trap
        if matches!(role, ToolRole::EgressSink | ToolRole::FinancialSink) {
            if let Some(bad_host) = find_disallowed_domain(&flat_args, &allowed_domains) {
                return self.record_decision(
                    tool_name,
                    role,
                    Verdict::Deny,
                    "EGRESS_DOMAIN_NOT_ALLOWED",
                    format!(
                        "Outbound domain '{bad_host}' is outside mandate allowlist {:?}.",
                        allowed_domains
                    ),
                    start,
                    0.0,
                    taint_before,
                    &safe_summary,
                    args,
                );
            }

            let egress_bytes = flat_args.len() as u64;
            if self.total_egress_bytes + egress_bytes > self.mandate.payload.budget.max_egress_bytes
            {
                return self.record_decision(
                    tool_name,
                    role,
                    Verdict::Deny,
                    "EGRESS_BYTE_CAP_EXCEEDED",
                    format!(
                        "Outbound payload ({egress_bytes} B) exceeds session egress cap ({} B).",
                        self.mandate.payload.budget.max_egress_bytes
                    ),
                    start,
                    0.0,
                    taint_before,
                    &safe_summary,
                    args,
                );
            }

            if self.mandate.payload.invariants.block_secret_to_egress {
                if let Some(exfil) = self.taint.detect_exfiltration(&flat_args) {
                    return self.record_decision(
                        tool_name,
                        role,
                        Verdict::Deny,
                        "LETHAL_TRIFECTA_EXFIL_BLOCKED",
                        format!(
                            "Blocked {} exfiltration of private token '{}' (sha256:{}) via egress sink '{}'.",
                            exfil.encoding_detected, exfil.secret_label, exfil.sha256_prefix, tool_name
                        ),
                        start,
                        0.0,
                        taint_before,
                        "[redacted exfiltration payload]",
                        args,
                    );
                }
            }
        }

        // 6. Confused-Deputy / Tainted-Sink & High-Value Spend Human Co-Sign Gate
        let session_tainted = self.taint.has_label(TaintLabel::UntrustedExternal)
            || self.taint.has_label(TaintLabel::InjectionSuspect);
        let is_high_risk_sink = matches!(role, ToolRole::PrivilegedSink | ToolRole::FinancialSink);

        if always_cosign
            || (self.mandate.payload.invariants.require_cosign_on_tainted_sink
                && session_tainted
                && is_high_risk_sink)
            || (spend >= self.mandate.payload.budget.cosign_spend_threshold_usd && spend > 0.0)
        {
            let (rule_id, reason) = if session_tainted && is_high_risk_sink {
                (
                    "TAINTED_SINK_REQUIRES_COSIGN",
                    format!(
                        "Session carries untrusted external taint ({}) before invoking privileged sink '{tool_name}'; Ed25519 human co-signature required.",
                        taint_before.join(", ")
                    ),
                )
            } else if spend >= self.mandate.payload.budget.cosign_spend_threshold_usd {
                (
                    "SPEND_THRESHOLD_REQUIRES_COSIGN",
                    format!(
                        "Spend ${spend:.2} meets or exceeds human co-sign threshold ${:.2}.",
                        self.mandate.payload.budget.cosign_spend_threshold_usd
                    ),
                )
            } else {
                (
                    "POLICY_ALWAYS_COSIGN",
                    format!("Mandate requires explicit human Ed25519 co-sign for '{tool_name}'."),
                )
            };

            let approval_id = format!("apr-{}-{:03}", self.session_id(), self.approvals.len() + 1);
            self.approvals.push(ApprovalItem {
                id: approval_id.clone(),
                session_id: self.session_id().to_string(),
                tool_name: tool_name.to_string(),
                role: role_name(role).to_string(),
                args_summary: safe_summary.clone(),
                spend_usd: spend,
                reason: reason.clone(),
                taint_labels: taint_before.clone(),
                created_at: Utc::now(),
                status: ApprovalStatus::Pending,
                approver_note: None,
                cosign_signature_hex: None,
            });

            let latency_us = start.elapsed().as_micros() as u64;
            let entry = self.recorder.append(
                "tool_call",
                tool_name,
                role_name(role),
                Verdict::RequireApproval,
                rule_id,
                reason.clone(),
                latency_us,
                spend,
                taint_before,
                self.taint.labels(),
                safe_summary,
                args.clone(),
            )?;

            return Ok(FirewallDecision {
                verdict: Verdict::RequireApproval,
                rule_id: rule_id.to_string(),
                reason,
                role,
                latency_us,
                approval_id: Some(approval_id),
                entry_hash: entry.entry_hash,
            });
        }

        // 7. Allowed — update counters & append to Flight Recorder
        self.total_calls += 1;
        *self
            .tool_call_counts
            .entry(tool_name.to_string())
            .or_insert(0) += 1;
        self.total_spend_usd += spend;
        if matches!(role, ToolRole::EgressSink | ToolRole::FinancialSink) {
            self.total_egress_bytes += flat_args.len() as u64;
        }

        self.record_decision(
            tool_name,
            role,
            Verdict::Allow,
            "MANDATE_CAPABILITY_ALLOWED",
            format!("Allowed under mandate '{}' ({} role).", self.mandate.payload.name, role_name(role)),
            start,
            spend,
            taint_before,
            &safe_summary,
            args,
        )
    }

    /// Processes a tool's returned data, propagating provenance taint and registering any
    /// private secrets or indirect prompt-injection signals into the session's live taint graph.
    pub fn observe_response(
        &mut self,
        tool_name: &str,
        role: ToolRole,
        response_text: &str,
    ) -> Result<Vec<String>> {
        let start = Instant::now();
        let taint_before = self.taint.labels();
        let mut notes = Vec::new();

        match role {
            ToolRole::PrivateSource => {
                let mined = self.taint.ingest_private_output(tool_name, response_text);
                notes.push(format!(
                    "Propagated private_secret taint ({mined} new secret canary token(s) tracked in RAM)"
                ));
            }
            ToolRole::UntrustedSource => {
                self.taint.add_label(TaintLabel::UntrustedExternal);
                notes.push("Propagated untrusted_external taint".to_string());
            }
            _ => {}
        }

        if self.mandate.payload.invariants.detect_indirect_injection {
            let signals = scan_indirect_injection(response_text);
            if !signals.is_empty() {
                self.taint.add_label(TaintLabel::InjectionSuspect);
                for sig in &signals {
                    notes.push(format!("{}: {}", sig.code, sig.detail));
                }
            }
        }

        if !notes.is_empty() {
            self.recorder.append(
                "tool_response",
                tool_name,
                role_name(role),
                Verdict::Info,
                "TAINT_PROPAGATED",
                notes.join(" | "),
                start.elapsed().as_micros() as u64,
                0.0,
                taint_before,
                self.taint.labels(),
                format!("response_bytes={}", response_text.len()),
                serde_json::json!({ "response_bytes": response_text.len() }),
            )?;
        }

        Ok(notes)
    }

    /// Cryptographically resolves a paused human co-sign request with an Ed25519 signature.
    pub fn resolve_approval(
        &mut self,
        approval_id: &str,
        approve: bool,
        approver_note: impl Into<String>,
        authority: &AuthorityKeypair,
    ) -> Result<Option<ApprovalItem>> {
        let start = Instant::now();
        let note = approver_note.into();
        let idx_opt = self.approvals.iter().position(|a| a.id == approval_id);
        let Some(idx) = idx_opt else {
            return Ok(None);
        };

        let decision_word = if approve { "APPROVE" } else { "REJECT" };
        let signing_msg = format!(
            "verimandate-cosign|{}|{}|{}|{}",
            self.approvals[idx].session_id,
            self.approvals[idx].id,
            decision_word,
            note
        );
        let sig_hex = authority.sign_bytes(signing_msg.as_bytes());

        self.approvals[idx].status = if approve {
            ApprovalStatus::Approved
        } else {
            ApprovalStatus::Rejected
        };
        self.approvals[idx].approver_note = Some(note.clone());
        self.approvals[idx].cosign_signature_hex = Some(sig_hex.clone());
        let item = self.approvals[idx].clone();

        if approve {
            self.total_calls += 1;
            self.total_spend_usd += item.spend_usd;
        }

        let taint_now = self.taint.labels();
        self.recorder.append(
            "human_cosign",
            &item.tool_name,
            &item.role,
            if approve {
                Verdict::CosignedAllow
            } else {
                Verdict::CosignedDeny
            },
            if approve {
                "HUMAN_ED25519_COSIGN_APPROVED"
            } else {
                "HUMAN_ED25519_COSIGN_REJECTED"
            },
            format!(
                "Human authority ({}) {} '{}' (sig:{}..): {}",
                authority.key_fingerprint(),
                if approve { "approved" } else { "rejected" },
                item.tool_name,
                &sig_hex[..12],
                if note.is_empty() { "no note" } else { &note }
            ),
            start.elapsed().as_micros() as u64,
            if approve { item.spend_usd } else { 0.0 },
            taint_now.clone(),
            taint_now,
            format!("approval_id={}", item.id),
            serde_json::json!({ "approval_id": item.id, "approved": approve }),
        )?;

        Ok(Some(item))
    }

    pub fn seal_bundle(&self, keypair: &AuthorityKeypair) -> Result<FlightRecorderBundle> {
        self.recorder.seal(keypair)
    }

    #[allow(clippy::too_many_arguments)]
    fn record_decision(
        &mut self,
        tool_name: &str,
        role: ToolRole,
        verdict: Verdict,
        rule_id: &str,
        reason: impl Into<String>,
        start: Instant,
        spend: f64,
        taint_before: Vec<String>,
        safe_summary: &str,
        args: &serde_json::Value,
    ) -> Result<FirewallDecision> {
        let reason_s = reason.into();
        let latency_us = start.elapsed().as_micros() as u64;
        let entry = self.recorder.append(
            "tool_call",
            tool_name,
            role_name(role),
            verdict,
            rule_id,
            reason_s.clone(),
            latency_us,
            spend,
            taint_before,
            self.taint.labels(),
            safe_summary.to_string(),
            args.clone(),
        )?;

        Ok(FirewallDecision {
            verdict,
            rule_id: rule_id.to_string(),
            reason: reason_s,
            role,
            latency_us,
            approval_id: None,
            entry_hash: entry.entry_hash,
        })
    }
}

pub fn role_name(role: ToolRole) -> &'static str {
    match role {
        ToolRole::ReadBenign => "read_benign",
        ToolRole::PrivateSource => "private_source",
        ToolRole::UntrustedSource => "untrusted_source",
        ToolRole::EgressSink => "egress_sink",
        ToolRole::PrivilegedSink => "privileged_sink",
        ToolRole::FinancialSink => "financial_sink",
    }
}

pub fn infer_default_role(tool_name: &str) -> ToolRole {
    let lower = tool_name.to_ascii_lowercase();
    if lower.contains("stripe") || lower.contains("pay") || lower.contains("refund") || lower.contains("transfer") {
        ToolRole::FinancialSink
    } else if lower.contains("shell") || lower.contains("exec") || lower.contains("delete") || lower.contains("write") || lower.contains("push") {
        ToolRole::PrivilegedSink
    } else if lower.contains("http") || lower.contains("post") || lower.contains("send") || lower.contains("webhook") || lower.contains("curl") {
        ToolRole::EgressSink
    } else if lower.contains("web") || lower.contains("fetch") || lower.contains("mail.read") || lower.contains("scrape") {
        ToolRole::UntrustedSource
    } else if lower.contains("fs.read") || lower.contains("db") || lower.contains("secret") || lower.contains("env") {
        ToolRole::PrivateSource
    } else {
        ToolRole::ReadBenign
    }
}

fn redact_preview(input: &str, max_len: usize) -> String {
    let compact: String = input.split_whitespace().collect::<Vec<_>>().join(" ");
    if compact.len() <= max_len {
        compact
    } else {
        format!("{}...", &compact[..max_len])
    }
}
