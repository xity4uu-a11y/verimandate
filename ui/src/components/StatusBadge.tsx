import { formatVerdictLabel, getVerdictTone, type SemanticTone } from '../lib/format';

interface StatusBadgeProps {
  verdict: string;
  label?: string;
  tone?: SemanticTone;
}

export function StatusBadge({ verdict, label, tone }: StatusBadgeProps) {
  const resolvedTone = tone ?? getVerdictTone(verdict);
  const resolvedLabel = label ?? formatVerdictLabel(verdict);
  const toneClass = resolvedTone === 'neutral' ? '' : `pill-${resolvedTone}`;

  return <span className={`pill ${toneClass}`}>{resolvedLabel}</span>;
}

interface TaintPillProps {
  label: string;
  highlight?: boolean;
}

export function TaintPill({ label, highlight = true }: TaintPillProps) {
  return <span className={highlight ? 'pill-taint' : 'pill-taint-muted'}>{label}</span>;
}
