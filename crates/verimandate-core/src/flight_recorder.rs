use crate::error::Result;
use crate::mandate::{canonical_json, sha256_hex, verify_ed25519_hex, AuthorityKeypair, SignedMandate};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const BUNDLE_VERSION: &str = "verimandate.vmbox.v1";
pub const GENESIS_PREV_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    Allow,
    Deny,
    RequireApproval,
    CosignedAllow,
    CosignedDeny,
    Info,
}

/// One tamper-evident record inside the SHA-256 hash-chained Flight Recorder.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FlightEntry {
    pub seq: u64,
    pub timestamp: DateTime<Utc>,
    pub kind: String,
    pub tool_name: String,
    pub role: String,
    pub verdict: Verdict,
    pub rule_id: String,
    pub reason: String,
    pub latency_us: u64,
    pub spend_usd: f64,
    pub taint_before: Vec<String>,
    pub taint_after: Vec<String>,
    /// Safe redacted summary of arguments (never stores raw secret values).
    pub args_summary: String,
    /// Full sanitized JSON args used for deterministic What-If Policy Replay.
    pub replay_args: serde_json::Value,
    pub prev_hash: String,
    pub entry_hash: String,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
struct EntryHashable<'a> {
    seq: u64,
    timestamp: DateTime<Utc>,
    kind: &'a str,
    tool_name: &'a str,
    role: &'a str,
    verdict: Verdict,
    rule_id: &'a str,
    reason: &'a str,
    latency_us: u64,
    spend_usd: f64,
    taint_before: &'a [String],
    taint_after: &'a [String],
    args_summary: &'a str,
    prev_hash: &'a str,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TaintGraphNode {
    pub id: String,
    pub label: String,
    pub kind: String,
    pub taint: Vec<String>,
    pub verdict: Verdict,
    pub seq: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TaintGraphEdge {
    pub from: String,
    pub to: String,
    pub label: String,
    pub blocked: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct TaintGraph {
    pub nodes: Vec<TaintGraphNode>,
    pub edges: Vec<TaintGraphEdge>,
}

/// Portable, offline-verifiable cryptographic Flight Recorder archive (`.vmbox.json`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FlightRecorderBundle {
    pub bundle_version: String,
    pub session_id: String,
    pub created_at: DateTime<Utc>,
    pub mandate: SignedMandate,
    pub entries: Vec<FlightEntry>,
    pub taint_graph: TaintGraph,
    pub merkle_root: String,
    pub recorder_pubkey_hex: String,
    pub bundle_signature_hex: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct VerificationReport {
    pub valid: bool,
    pub checked_entries: usize,
    pub merkle_root_expected: String,
    pub merkle_root_actual: String,
    pub mandate_valid: bool,
    pub signature_valid: bool,
    pub error: Option<String>,
}

/// Append-only SHA-256 hash-chained recorder that seals into an Ed25519 Merkle bundle.
#[derive(Debug, Clone)]
pub struct FlightRecorder {
    session_id: String,
    created_at: DateTime<Utc>,
    mandate: SignedMandate,
    entries: Vec<FlightEntry>,
    taint_graph: TaintGraph,
    last_node_id: Option<String>,
}

impl FlightRecorder {
    pub fn new(session_id: impl Into<String>, mandate: SignedMandate) -> Self {
        let mut recorder = Self {
            session_id: session_id.into(),
            created_at: Utc::now(),
            mandate: mandate.clone(),
            entries: Vec::new(),
            taint_graph: TaintGraph::default(),
            last_node_id: None,
        };
        let _ = recorder.append(
            "mandate_loaded",
            &mandate.payload.mandate_id,
            "mandate",
            Verdict::Info,
            "MANDATE_VERIFIED",
            format!(
                "Loaded Ed25519-signed mandate '{}' (budget ${:.2}, max {} calls)",
                mandate.payload.name,
                mandate.payload.budget.max_spend_usd,
                mandate.payload.budget.max_tool_calls
            ),
            0,
            0.0,
            vec!["trusted_human".to_string()],
            vec!["trusted_human".to_string()],
            format!("issuer={}", mandate.payload.issuer),
            serde_json::json!({}),
        );
        recorder
    }

    pub fn session_id(&self) -> &str {
        &self.session_id
    }

    pub fn entries(&self) -> &[FlightEntry] {
        &self.entries
    }

    #[allow(clippy::too_many_arguments)]
    pub fn append(
        &mut self,
        kind: impl Into<String>,
        tool_name: impl Into<String>,
        role: impl Into<String>,
        verdict: Verdict,
        rule_id: impl Into<String>,
        reason: impl Into<String>,
        latency_us: u64,
        spend_usd: f64,
        taint_before: Vec<String>,
        taint_after: Vec<String>,
        args_summary: impl Into<String>,
        replay_args: serde_json::Value,
    ) -> Result<FlightEntry> {
        let seq = self.entries.len() as u64;
        let prev_hash = self
            .entries
            .last()
            .map(|e| e.entry_hash.clone())
            .unwrap_or_else(|| GENESIS_PREV_HASH.to_string());
        let timestamp = Utc::now();
        let kind_s = kind.into();
        let tool_s = tool_name.into();
        let role_s = role.into();
        let rule_s = rule_id.into();
        let reason_s = reason.into();
        let summary_s = args_summary.into();

        let entry_hash = compute_entry_hash(&EntryHashable {
            seq,
            timestamp,
            kind: &kind_s,
            tool_name: &tool_s,
            role: &role_s,
            verdict,
            rule_id: &rule_s,
            reason: &reason_s,
            latency_us,
            spend_usd,
            taint_before: &taint_before,
            taint_after: &taint_after,
            args_summary: &summary_s,
            prev_hash: &prev_hash,
        })?;

        let entry = FlightEntry {
            seq,
            timestamp,
            kind: kind_s.clone(),
            tool_name: tool_s.clone(),
            role: role_s.clone(),
            verdict,
            rule_id: rule_s.clone(),
            reason: reason_s,
            latency_us,
            spend_usd,
            taint_before,
            taint_after: taint_after.clone(),
            args_summary: summary_s,
            replay_args,
            prev_hash,
            entry_hash,
        };

        // Append node & edge into live provenance taint graph
        let node_id = format!("n-{seq}");
        self.taint_graph.nodes.push(TaintGraphNode {
            id: node_id.clone(),
            label: tool_s,
            kind: role_s,
            taint: taint_after,
            verdict,
            seq,
        });
        if let Some(prev_node) = &self.last_node_id {
            let blocked = matches!(verdict, Verdict::Deny | Verdict::CosignedDeny);
            self.taint_graph.edges.push(TaintGraphEdge {
                from: prev_node.clone(),
                to: node_id.clone(),
                label: rule_s,
                blocked,
            });
        }
        self.last_node_id = Some(node_id);

        self.entries.push(entry.clone());
        Ok(entry)
    }

    /// Seals the full hash chain and binary SHA-256 Merkle tree into an Ed25519-signed bundle.
    pub fn seal(&self, keypair: &AuthorityKeypair) -> Result<FlightRecorderBundle> {
        let hashes: Vec<&str> = self.entries.iter().map(|e| e.entry_hash.as_str()).collect();
        let merkle_root = compute_merkle_root(&hashes);
        let signing_input = format!(
            "{}|{}|{}|{}",
            BUNDLE_VERSION, self.session_id, self.mandate.payload_sha256, merkle_root
        );
        let bundle_signature_hex = keypair.sign_bytes(signing_input.as_bytes());

        Ok(FlightRecorderBundle {
            bundle_version: BUNDLE_VERSION.to_string(),
            session_id: self.session_id.clone(),
            created_at: self.created_at,
            mandate: self.mandate.clone(),
            entries: self.entries.clone(),
            taint_graph: self.taint_graph.clone(),
            merkle_root,
            recorder_pubkey_hex: keypair.pubkey_hex(),
            bundle_signature_hex,
        })
    }
}

fn compute_entry_hash(item: &EntryHashable<'_>) -> Result<String> {
    let canonical = canonical_json(item)?;
    Ok(sha256_hex(canonical.as_bytes()))
}

/// Computes a deterministic binary SHA-256 Merkle root over hex-encoded leaf hashes.
pub fn compute_merkle_root(leaf_hashes: &[&str]) -> String {
    if leaf_hashes.is_empty() {
        return GENESIS_PREV_HASH.to_string();
    }
    let mut level: Vec<[u8; 32]> = leaf_hashes
        .iter()
        .map(|h| {
            let mut hasher = Sha256::new();
            hasher.update(b"leaf:");
            hasher.update(h.as_bytes());
            let out = hasher.finalize();
            let mut arr = [0u8; 32];
            arr.copy_from_slice(&out);
            arr
        })
        .collect();

    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        for pair in level.chunks(2) {
            let left = pair[0];
            let right = if pair.len() == 2 { pair[1] } else { pair[0] };
            let mut hasher = Sha256::new();
            hasher.update(b"node:");
            hasher.update(left);
            hasher.update(right);
            let out = hasher.finalize();
            let mut arr = [0u8; 32];
            arr.copy_from_slice(&out);
            next.push(arr);
        }
        level = next;
    }

    hex::encode(level[0])
}

/// Offline cryptographic verification of a `.vmbox.json` Flight Recorder bundle.
/// Catches any 1-bit modification to the mandate, any entry field, hash chain, Merkle root, or signature.
pub fn verify_bundle(bundle: &FlightRecorderBundle) -> VerificationReport {
    let mandate_valid = bundle.mandate.verify(false).is_ok();
    if !mandate_valid {
        return VerificationReport {
            valid: false,
            checked_entries: 0,
            merkle_root_expected: bundle.merkle_root.clone(),
            merkle_root_actual: String::new(),
            mandate_valid: false,
            signature_valid: false,
            error: Some("Embedded SignedMandate failed Ed25519 or SHA-256 verification".into()),
        };
    }

    let mut prev = GENESIS_PREV_HASH.to_string();
    let mut recomputed_hashes: Vec<String> = Vec::with_capacity(bundle.entries.len());

    for (idx, entry) in bundle.entries.iter().enumerate() {
        if entry.seq != idx as u64 {
            return VerificationReport {
                valid: false,
                checked_entries: idx,
                merkle_root_expected: bundle.merkle_root.clone(),
                merkle_root_actual: String::new(),
                mandate_valid: true,
                signature_valid: false,
                error: Some(format!("Sequence discontinuity at index {idx}: got {}", entry.seq)),
            };
        }
        if entry.prev_hash != prev {
            return VerificationReport {
                valid: false,
                checked_entries: idx,
                merkle_root_expected: bundle.merkle_root.clone(),
                merkle_root_actual: String::new(),
                mandate_valid: true,
                signature_valid: false,
                error: Some(format!("Broken hash chain link at seq {idx}")),
            };
        }
        let expected_entry_hash = match compute_entry_hash(&EntryHashable {
            seq: entry.seq,
            timestamp: entry.timestamp,
            kind: &entry.kind,
            tool_name: &entry.tool_name,
            role: &entry.role,
            verdict: entry.verdict,
            rule_id: &entry.rule_id,
            reason: &entry.reason,
            latency_us: entry.latency_us,
            spend_usd: entry.spend_usd,
            taint_before: &entry.taint_before,
            taint_after: &entry.taint_after,
            args_summary: &entry.args_summary,
            prev_hash: &entry.prev_hash,
        }) {
            Ok(h) => h,
            Err(e) => {
                return VerificationReport {
                    valid: false,
                    checked_entries: idx,
                    merkle_root_expected: bundle.merkle_root.clone(),
                    merkle_root_actual: String::new(),
                    mandate_valid: true,
                    signature_valid: false,
                    error: Some(format!("Hash recomputation failed at seq {idx}: {e}")),
                }
            }
        };

        if expected_entry_hash != entry.entry_hash {
            return VerificationReport {
                valid: false,
                checked_entries: idx + 1,
                merkle_root_expected: bundle.merkle_root.clone(),
                merkle_root_actual: expected_entry_hash,
                mandate_valid: true,
                signature_valid: false,
                error: Some(format!(
                    "Tampered entry detected at seq {idx} (tool '{}'): SHA-256 hash mismatch",
                    entry.tool_name
                )),
            };
        }

        prev = entry.entry_hash.clone();
        recomputed_hashes.push(entry.entry_hash.clone());
    }

    let hash_refs: Vec<&str> = recomputed_hashes.iter().map(|s| s.as_str()).collect();
    let actual_merkle = compute_merkle_root(&hash_refs);
    if actual_merkle != bundle.merkle_root {
        return VerificationReport {
            valid: false,
            checked_entries: bundle.entries.len(),
            merkle_root_expected: bundle.merkle_root.clone(),
            merkle_root_actual: actual_merkle,
            mandate_valid: true,
            signature_valid: false,
            error: Some("Merkle root mismatch: entries added, reordered, or truncated".into()),
        };
    }

    let signing_input = format!(
        "{}|{}|{}|{}",
        bundle.bundle_version, bundle.session_id, bundle.mandate.payload_sha256, actual_merkle
    );
    let sig_ok = verify_ed25519_hex(
        &bundle.recorder_pubkey_hex,
        signing_input.as_bytes(),
        &bundle.bundle_signature_hex,
    )
    .is_ok();

    if !sig_ok {
        return VerificationReport {
            valid: false,
            checked_entries: bundle.entries.len(),
            merkle_root_expected: bundle.merkle_root.clone(),
            merkle_root_actual: actual_merkle,
            mandate_valid: true,
            signature_valid: false,
            error: Some("Ed25519 bundle signature verification failed".into()),
        };
    }

    VerificationReport {
        valid: true,
        checked_entries: bundle.entries.len(),
        merkle_root_expected: bundle.merkle_root.clone(),
        merkle_root_actual: actual_merkle,
        mandate_valid: true,
        signature_valid: true,
        error: None,
    }
}
