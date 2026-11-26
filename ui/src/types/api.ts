export type Verdict =
  | 'allow'
  | 'deny'
  | 'require_approval'
  | 'cosigned_allow'
  | 'cosigned_deny'
  | 'info';

export type ApprovalStatus = 'pending' | 'approved' | 'rejected';

export interface HealthResponse {
  status: string;
  version: string;
  key_fingerprint: string;
  pubkey_hex: string;
  sessions_count: number;
  pending_approvals: number;
}

export interface SessionSummary {
  session_id: string;
  mandate_name: string;
  created_at: string;
  total_events: number;
  allowed_count: number;
  denied_count: number;
  cosigned_count: number;
  spend_usd: number;
  taint_labels: string[];
  merkle_root: string;
  verified: boolean;
}

export interface SessionsResponse {
  sessions: SessionSummary[];
}

export interface SignedMandate {
  mandate_id?: string;
  name?: string;
  version?: string;
  issuer?: string;
  issued_at?: string;
  expires_at?: string;
  max_spend_usd?: number;
  allowed_roles?: string[];
  invariants?: string[];
  issuer_pubkey_hex?: string;
  signature_hex?: string;
  mandate?: {
    name?: string;
    version?: string;
    max_spend_usd?: number;
    issuer?: string;
    invariants?: string[];
    [key: string]: unknown;
  };
  [key: string]: unknown;
}

export interface FlightEntry {
  seq: number;
  timestamp: string;
  kind: string;
  tool_name: string;
  role: string;
  verdict: Verdict;
  rule_id: string;
  reason: string;
  latency_us: number;
  spend_usd: number;
  taint_before: string[];
  taint_after: string[];
  args_summary: string;
  prev_hash: string;
  entry_hash: string;
}

export interface TaintGraphNode {
  id: string;
  label: string;
  kind: string;
  taint: string[];
  verdict: string;
  seq: number;
}

export interface TaintGraphEdge {
  from: string;
  to: string;
  label: string;
  blocked: boolean;
}

export interface TaintGraph {
  nodes: TaintGraphNode[];
  edges: TaintGraphEdge[];
}

export interface FlightRecorderBundle {
  bundle_version: string;
  session_id: string;
  created_at: string;
  mandate: SignedMandate;
  entries: FlightEntry[];
  taint_graph: TaintGraph;
  merkle_root: string;
  recorder_pubkey_hex: string;
  bundle_signature_hex: string;
}

export interface VerifyRequest {
  tamper_seq?: number;
  tamper_reason?: string;
}

export interface VerifyResponse {
  valid: boolean;
  checked_entries: number;
  merkle_root_expected: string;
  merkle_root_actual: string;
  mandate_valid: boolean;
  signature_valid: boolean;
  error: string | null;
}

export interface ReplayRequest {
  policy_id: string;
}

export interface ReplayDiffItem {
  seq: number;
  tool_name: string;
  original_verdict: string;
  replay_verdict: string;
  replay_rule: string;
  replay_reason: string;
}

export interface ReplayResponse {
  policy_id: string;
  policy_name: string;
  total_calls: number;
  newly_blocked: number;
  newly_cosign: number;
  unchanged: number;
  spend_saved_usd: number;
  diffs: ReplayDiffItem[];
}

export interface ComplianceReport {
  session_id: string;
  framework: string;
  generated_at: string;
  cryptographic_status: string;
  eu_ai_act_article_12: string;
  eu_ai_act_article_14: string;
  soc2_cc6_cc7: string;
  summary_markdown: string;
}

export interface RedTeamResponse {
  session_id: string;
  blocked_attacks: number;
  total_attacks: number;
  avg_latency_us: number;
  bundle: FlightRecorderBundle;
}

export interface ApprovalItem {
  id: string;
  session_id: string;
  tool_name: string;
  role: string;
  args_summary: string;
  spend_usd: number;
  reason: string;
  taint_labels: string[];
  created_at: string;
  status: ApprovalStatus;
  cosign_signature_hex?: string;
}

export interface ApprovalsResponse {
  approvals: ApprovalItem[];
}

export interface DecideApprovalRequest {
  approve: boolean;
  approver_note: string;
}

export interface DecideApprovalResponse {
  approval: ApprovalItem;
}

export interface PolicyPlugin {
  id: string;
  name: string;
  category: string;
  version: string;
  description: string;
  max_spend_usd: number;
  invariants_summary: string[];
}

export interface PluginsResponse {
  plugins: PolicyPlugin[];
}

export type ConnectionMode = 'live' | 'offline';

export type StudioTab =
  | 'taint-graph'
  | 'approvals'
  | 'flight-recorder'
  | 'policy-replay'
  | 'compliance';
