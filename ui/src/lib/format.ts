import type { SignedMandate, Verdict } from '../types/api';

export type SemanticTone = 'pass' | 'warn' | 'fail' | 'neutral';

export function formatUsd(amount: number): string {
  if (!Number.isFinite(amount)) {
    return '$0.00';
  }
  return new Intl.NumberFormat('en-US', {
    style: 'currency',
    currency: 'USD',
    minimumFractionDigits: 2,
    maximumFractionDigits: 2
  }).format(amount);
}

export function formatLatencyUs(latencyUs: number): string {
  if (!Number.isFinite(latencyUs) || latencyUs < 0) {
    return '0 us';
  }
  if (latencyUs < 1000) {
    return `${Math.round(latencyUs)} us`;
  }
  return `${(latencyUs / 1000).toFixed(2)} ms`;
}

export function shortHash(hash: string, prefix = 10, suffix = 6): string {
  if (!hash) {
    return '--';
  }
  if (hash.length <= prefix + suffix + 3) {
    return hash;
  }
  return `${hash.slice(0, prefix)}...${hash.slice(-suffix)}`;
}

export function formatTimestamp(iso: string): string {
  if (!iso) {
    return '--';
  }
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) {
    return iso;
  }
  return date.toISOString().replace('T', ' ').replace(/\.\d{3}Z$/, ' UTC');
}

export function formatTimeShort(iso: string): string {
  if (!iso) {
    return '--';
  }
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) {
    return iso;
  }
  return date.toISOString().slice(11, 19);
}

export function getVerdictTone(verdict: string): SemanticTone {
  switch (verdict.toLowerCase()) {
    case 'allow':
    case 'cosigned_allow':
    case 'approved':
    case 'pass':
    case 'verified':
      return 'pass';
    case 'require_approval':
    case 'pending':
    case 'warn':
      return 'warn';
    case 'deny':
    case 'cosigned_deny':
    case 'rejected':
    case 'blocked':
    case 'tampered':
      return 'fail';
    default:
      return 'neutral';
  }
}

export function formatVerdictLabel(verdict: Verdict | string): string {
  switch (verdict.toLowerCase()) {
    case 'allow':
      return 'ALLOW';
    case 'deny':
      return 'DENY';
    case 'require_approval':
      return 'CO-SIGN REQUIRED';
    case 'cosigned_allow':
      return 'CO-SIGNED ALLOW';
    case 'cosigned_deny':
      return 'CO-SIGNED DENY';
    case 'info':
      return 'INFO';
    case 'approved':
      return 'APPROVED';
    case 'rejected':
      return 'REJECTED';
    case 'pending':
      return 'PENDING';
    default:
      return verdict.toUpperCase().replace(/_/g, ' ');
  }
}

export function formatKindLabel(kind: string): string {
  switch (kind) {
    case 'mandate_loaded':
      return 'Mandate Loaded';
    case 'tools_pinned':
      return 'Tools Pinned';
    case 'tool_call':
      return 'Tool Call';
    case 'tool_response':
      return 'Tool Response';
    case 'human_cosign':
      return 'Human Co-Sign';
    case 'rug_pull_detected':
      return 'Rug-Pull Detected';
    default:
      return kind
        .split('_')
        .filter(Boolean)
        .map((part) => part.charAt(0).toUpperCase() + part.slice(1))
        .join(' ');
  }
}

export interface ExtractedMandateInfo {
  name: string;
  version: string;
  issuer: string;
  maxSpendUsd: number | null;
  signatureHex: string;
  invariants: string[];
}

export function extractMandateInfo(mandate: SignedMandate | null | undefined): ExtractedMandateInfo {
  if (!mandate || typeof mandate !== 'object') {
    return {
      name: 'Unnamed Mandate',
      version: '1.0.0',
      issuer: 'verimandate-authority',
      maxSpendUsd: null,
      signatureHex: '',
      invariants: []
    };
  }

  const nested =
    mandate.mandate && typeof mandate.mandate === 'object' ? mandate.mandate : undefined;

  const name =
    (typeof mandate.name === 'string' && mandate.name) ||
    (typeof nested?.name === 'string' && nested.name) ||
    (typeof mandate.mandate_id === 'string' && mandate.mandate_id) ||
    'Active Mandate';

  const version =
    (typeof mandate.version === 'string' && mandate.version) ||
    (typeof nested?.version === 'string' && nested.version) ||
    '1.0.0';

  const issuer =
    (typeof mandate.issuer === 'string' && mandate.issuer) ||
    (typeof nested?.issuer === 'string' && nested.issuer) ||
    'verimandate-authority';

  const rawMaxSpend =
    typeof mandate.max_spend_usd === 'number'
      ? mandate.max_spend_usd
      : typeof nested?.max_spend_usd === 'number'
        ? nested.max_spend_usd
        : null;

  const signatureHex =
    typeof mandate.signature_hex === 'string' ? mandate.signature_hex : '';

  const rawInvariants = Array.isArray(mandate.invariants)
    ? mandate.invariants
    : Array.isArray(nested?.invariants)
      ? nested.invariants
      : [];

  const invariants = rawInvariants.filter((item): item is string => typeof item === 'string');

  return {
    name,
    version,
    issuer,
    maxSpendUsd: rawMaxSpend,
    signatureHex,
    invariants
  };
}

export function computeNewTaintLabels(before: string[], after: string[]): string[] {
  const beforeSet = new Set(before);
  return after.filter((label) => !beforeSet.has(label));
}
