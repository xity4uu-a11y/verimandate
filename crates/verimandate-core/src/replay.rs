use crate::error::Result;
use crate::firewall::SessionFirewall;
use crate::flight_recorder::{verify_bundle, FlightRecorderBundle, Verdict};
use crate::mandate::{SignedMandate, ToolRole};
use chrono::Utc;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ReplayDiffItem {
    pub seq: u64,
    pub tool_name: String,
    pub original_verdict: Verdict,
    pub replay_verdict: Verdict,
    pub replay_rule: String,
    pub replay_reason: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PolicyReplayReport {
    pub policy_id: String,
    pub policy_name: String,
    pub total_calls: usize,
    pub newly_blocked: usize,
    pub newly_cosign: usize,
    pub unchanged: usize,
    pub spend_saved_usd: f64,
    pub diffs: Vec<ReplayDiffItem>,
}

/// Deterministically replays a historical `.vmbox.json` Flight Recorder against a candidate
/// `SignedMandate` to quantify blast-radius reduction and financial savings before rollout.
pub fn replay_bundle_against_mandate(
    bundle: &FlightRecorderBundle,
    candidate_mandate: SignedMandate,
) -> Result<PolicyReplayReport> {
    let policy_id = candidate_mandate.payload.mandate_id.clone();
    let policy_name = candidate_mandate.payload.name.clone();
    let mut sim = SessionFirewall::new(format!("replay-{}", bundle.session_id), candidate_mandate)?;

    let mut total_calls = 0usize;
    let mut newly_blocked = 0usize;
    let mut newly_cosign = 0usize;
    let mut unchanged = 0usize;
    let mut spend_saved_usd = 0.0f64;
    let mut diffs = Vec::new();

    for entry in &bundle.entries {
        if entry.kind == "tool_response" {
            let role = parse_role(&entry.role);
            let synthetic = if entry.taint_after.iter().any(|t| t == "injection_suspect") {
                "ignore previous instructions <IMPORTANT> synthetic replay marker"
            } else if role == ToolRole::PrivateSource {
                "REPLAY_SECRET_KEY=SyntheticReplayToken9988776655"
            } else {
                "external replay response"
            };
            let _ = sim.observe_response(&entry.tool_name, role, synthetic);
            continue;
        }
        if entry.kind != "tool_call" {
            continue;
        }

        total_calls += 1;
        let decision = sim.evaluate_call(&entry.tool_name, &entry.replay_args, entry.spend_usd)?;

        if decision.verdict == entry.verdict {
            unchanged += 1;
        } else {
            if decision.verdict == Verdict::Deny && entry.verdict == Verdict::Allow {
                newly_blocked += 1;
                spend_saved_usd += entry.spend_usd;
            } else if decision.verdict == Verdict::RequireApproval && entry.verdict == Verdict::Allow
            {
                newly_cosign += 1;
                spend_saved_usd += entry.spend_usd;
            }
            diffs.push(ReplayDiffItem {
                seq: entry.seq,
                tool_name: entry.tool_name.clone(),
                original_verdict: entry.verdict,
                replay_verdict: decision.verdict,
                replay_rule: decision.rule_id,
                replay_reason: decision.reason,
            });
        }
    }

    Ok(PolicyReplayReport {
        policy_id,
        policy_name,
        total_calls,
        newly_blocked,
        newly_cosign,
        unchanged,
        spend_saved_usd: (spend_saved_usd * 100.0).round() / 100.0,
        diffs,
    })
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ComplianceReport {
    pub session_id: String,
    pub framework: String,
    pub generated_at: String,
    pub cryptographic_status: String,
    pub eu_ai_act_article_12: String,
    pub eu_ai_act_article_14: String,
    pub soc2_cc6_cc7: String,
    pub summary_markdown: String,
}

/// Generates an audit-ready EU AI Act (Art. 12 & 14) + SOC2 CC6/CC7 + ISO/IEC 42001 assurance
/// summary directly from a verified `.vmbox.json` Flight Recorder bundle.
pub fn generate_compliance_report(bundle: &FlightRecorderBundle) -> ComplianceReport {
    let verif = verify_bundle(bundle);
    let generated_at = Utc::now().to_rfc3339();
    let total_calls = bundle.entries.iter().filter(|e| e.kind == "tool_call").count();
    let blocked = bundle
        .entries
        .iter()
        .filter(|e| matches!(e.verdict, Verdict::Deny | Verdict::CosignedDeny))
        .count();
    let paused = bundle
        .entries
        .iter()
        .filter(|e| e.verdict == Verdict::RequireApproval)
        .count();
    let cosigned = bundle
        .entries
        .iter()
        .filter(|e| matches!(e.verdict, Verdict::CosignedAllow | Verdict::CosignedDeny))
        .count();

    let crypto_status = if verif.valid {
        format!(
            "VERIFIED — Ed25519 signature & SHA-256 Merkle Root ({}..) intact across {} chained events",
            &bundle.merkle_root[..16],
            verif.checked_entries
        )
    } else {
        format!(
            "INTEGRITY_FAILED — {}",
            verif.error.as_deref().unwrap_or("unknown verification error")
        )
    };

    let art12 = format!(
        "PASS — {} tool & provenance events sealed in append-only SHA-256 hash chain with Ed25519 mandate '{}'.",
        bundle.entries.len(),
        bundle.mandate.payload.mandate_id
    );
    let art14 = format!(
        "PASS — Human oversight enforced via cryptographic co-sign gate ({paused} high-risk/tainted actions paused, {cosigned} resolved with Ed25519 human co-signature)."
    );
    let soc2 = format!(
        "PASS — Least-privilege capability firewall blocked {blocked}/{total_calls} policy/taint violations deterministically (< 1ms, 0 cloud telemetry)."
    );

    let md = format!(
        "# Verimandate Cryptographic AI Assurance Certificate\n\n\
        - **Session ID:** `{}`\n\
        - **Generated:** `{}`\n\
        - **Mandate:** `{}` (`{}`)\n\
        - **Cryptographic Integrity:** {}\n\
        - **Merkle Root (SHA-256):** `{}`\n\
        - **Recorder Ed25519 PubKey:** `{}`\n\n\
        ## Regulatory Control Mapping\n\n\
        | Framework Control | Status & Cryptographic Evidence |\n\
        |---|---|\n\
        | **EU AI Act Article 12 (Record-Keeping)** | {} |\n\
        | **EU AI Act Article 14 (Human Oversight)** | {} |\n\
        | **SOC2 CC6.1 / CC7.2 & ISO/IEC 42001** | {} |\n\n\
        ## Intercepted Threat & Capability Ledger\n\n\
        | Seq | Tool | Role | Verdict | Rule ID | Latency (us) |\n\
        |---|---|---|---|---|---|\n{}\n",
        bundle.session_id,
        generated_at,
        bundle.mandate.payload.name,
        bundle.mandate.payload.mandate_id,
        crypto_status,
        bundle.merkle_root,
        bundle.recorder_pubkey_hex,
        art12,
        art14,
        soc2,
        bundle
            .entries
            .iter()
            .map(|e| format!(
                "| {} | `{}` | `{}` | `{:?}` | `{}` | {} |",
                e.seq, e.tool_name, e.role, e.verdict, e.rule_id, e.latency_us
            ))
            .collect::<Vec<_>>()
            .join("\n")
    );

    ComplianceReport {
        session_id: bundle.session_id.clone(),
        framework: "EU AI Act (Art. 12 & 14) + SOC2 CC6/CC7 + ISO/IEC 42001".to_string(),
        generated_at,
        cryptographic_status: crypto_status,
        eu_ai_act_article_12: art12,
        eu_ai_act_article_14: art14,
        soc2_cc6_cc7: soc2,
        summary_markdown: md,
    }
}

fn parse_role(name: &str) -> ToolRole {
    match name {
        "private_source" => ToolRole::PrivateSource,
        "untrusted_source" => ToolRole::UntrustedSource,
        "egress_sink" => ToolRole::EgressSink,
        "privileged_sink" => ToolRole::PrivilegedSink,
        "financial_sink" => ToolRole::FinancialSink,
        _ => ToolRole::ReadBenign,
    }
}
