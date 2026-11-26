import { useMemo, useState } from 'react';
import { formatUsd } from '../lib/format';
import type { PolicyPlugin, ReplayResponse } from '../types/api';
import { PlayIcon } from './Icons';
import { StatusBadge } from './StatusBadge';

interface PolicyReplayViewProps {
  sessionId: string;
  plugins: PolicyPlugin[];
  selectedPolicyId: string;
  replayResult: ReplayResponse | null;
  replaying: boolean;
  onSelectPolicy: (policyId: string) => void;
  onRunReplay: (policyId: string) => Promise<void>;
}

export function PolicyReplayView({
  sessionId,
  plugins,
  selectedPolicyId,
  replayResult,
  replaying,
  onSelectPolicy,
  onRunReplay
}: PolicyReplayViewProps) {
  const [changedOnly, setChangedOnly] = useState(false);

  const visibleDiffs = useMemo(() => {
    if (!replayResult) {
      return [];
    }
    if (!changedOnly) {
      return replayResult.diffs;
    }
    return replayResult.diffs.filter((d) => d.original_verdict !== d.replay_verdict);
  }, [replayResult, changedOnly]);

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '16px' }}>
      {/* Policy Preset Selector */}
      <section className="panel" aria-label="What-If Policy Replay Simulator">
        <div className="panel-header">
          <div className="panel-title-group">
            <h2 className="panel-title">What-If Policy Replay Simulator</h2>
            <p className="panel-subtitle">
              Re-evaluate recorded session <span className="mono">{sessionId}</span> against any compliance policy preset without re-running the LLM.
            </p>
          </div>

          <button
            type="button"
            className="btn btn-primary"
            onClick={() => onRunReplay(selectedPolicyId)}
            disabled={replaying || !selectedPolicyId}
          >
            <PlayIcon size={13} />
            <span>{replaying ? 'Replaying Ledger...' : 'Run Policy Replay'}</span>
          </button>
        </div>

        <div className="panel-body">
          {plugins.length === 0 ? (
            <div className="empty-state">No compliance policy plugins loaded.</div>
          ) : (
            <div className="policy-grid">
              {plugins.map((plugin) => {
                const isSelected = plugin.id === selectedPolicyId;
                return (
                  <button
                    key={plugin.id}
                    type="button"
                    className={`policy-card ${isSelected ? 'policy-card-active' : ''}`}
                    onClick={() => onSelectPolicy(plugin.id)}
                  >
                    <div
                      style={{
                        display: 'flex',
                        alignItems: 'center',
                        justifyContent: 'space-between',
                        gap: '8px',
                        width: '100%'
                      }}
                    >
                      <span style={{ fontWeight: 600, fontSize: '13px' }}>{plugin.name}</span>
                      <span className="pill tabular">Cap {formatUsd(plugin.max_spend_usd)}</span>
                    </div>
                    <span className="mono panel-subtitle">
                      {plugin.id} · {plugin.category} · v{plugin.version}
                    </span>
                    <span style={{ fontSize: '12px', color: 'var(--text-secondary)' }}>
                      {plugin.description}
                    </span>
                    {plugin.invariants_summary.length > 0 && (
                      <ul className="policy-invariants">
                        {plugin.invariants_summary.slice(0, 3).map((inv) => (
                          <li key={inv}>{inv}</li>
                        ))}
                      </ul>
                    )}
                  </button>
                );
              })}
            </div>
          )}
        </div>
      </section>

      {/* Replay Diff Results */}
      {replayResult && (
        <>
          <div className="kpi-grid">
            <div className="kpi-card">
              <span className="kpi-label">Calls Evaluated</span>
              <span className="kpi-value tabular">{replayResult.total_calls}</span>
              <span className="kpi-sub mono">{replayResult.policy_id}</span>
            </div>
            <div className="kpi-card">
              <span className="kpi-label">Newly Blocked</span>
              <span className="kpi-value tabular" style={{ color: 'var(--fail-text)' }}>
                {replayResult.newly_blocked}
              </span>
              <span className="kpi-sub">Prevented side effects</span>
            </div>
            <div className="kpi-card">
              <span className="kpi-label">Newly Co-Sign</span>
              <span className="kpi-value tabular" style={{ color: 'var(--warn-text)' }}>
                {replayResult.newly_cosign}
              </span>
              <span className="kpi-sub">Escalated to HITL gate</span>
            </div>
            <div className="kpi-card">
              <span className="kpi-label">Unchanged</span>
              <span className="kpi-value tabular">{replayResult.unchanged}</span>
              <span className="kpi-sub">Consistent verdicts</span>
            </div>
            <div className="kpi-card">
              <span className="kpi-label">Spend Saved</span>
              <span className="kpi-value tabular" style={{ color: 'var(--pass-text)' }}>
                {formatUsd(replayResult.spend_saved_usd)}
              </span>
              <span className="kpi-sub">Blocked or gated outlay</span>
            </div>
          </div>

          <section className="panel" aria-label="Before and After Verdict Diff Table">
            <div className="panel-header">
              <div className="panel-title-group">
                <h2 className="panel-title">
                  Before / After Verdict Diff — {replayResult.policy_name}
                </h2>
                <p className="panel-subtitle">
                  Deterministic counterfactual comparison of every tool call in {sessionId}.
                </p>
              </div>

              <div className="segmented" role="group" aria-label="Filter verdict diffs">
                <button
                  type="button"
                  className={`segmented-btn ${!changedOnly ? 'segmented-btn-active' : ''}`}
                  onClick={() => setChangedOnly(false)}
                >
                  All Calls ({replayResult.diffs.length})
                </button>
                <button
                  type="button"
                  className={`segmented-btn ${changedOnly ? 'segmented-btn-active' : ''}`}
                  onClick={() => setChangedOnly(true)}
                >
                  Changed Only (
                  {replayResult.diffs.filter((d) => d.original_verdict !== d.replay_verdict).length}
                  )
                </button>
              </div>
            </div>

            {visibleDiffs.length === 0 ? (
              <div className="empty-state">
                All tool call verdicts matched the original session policy under {replayResult.policy_name}.
              </div>
            ) : (
              <div className="table-wrap">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>Seq</th>
                      <th>Tool</th>
                      <th>Original Verdict</th>
                      <th>Replay Verdict</th>
                      <th>Replay Rule</th>
                      <th>Replay Rationale</th>
                    </tr>
                  </thead>
                  <tbody>
                    {visibleDiffs.map((diff) => {
                      const changed = diff.original_verdict !== diff.replay_verdict;
                      return (
                        <tr key={diff.seq} className={changed ? 'row-selected' : ''}>
                          <td className="mono tabular">#{diff.seq}</td>
                          <td className="mono">{diff.tool_name}</td>
                          <td>
                            <StatusBadge verdict={diff.original_verdict} />
                          </td>
                          <td>
                            <div className="action-row" style={{ gap: '6px' }}>
                              <StatusBadge verdict={diff.replay_verdict} />
                              {changed && <span className="pill pill-warn">CHANGED</span>}
                            </div>
                          </td>
                          <td className="mono">{diff.replay_rule}</td>
                          <td>{diff.replay_reason}</td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )}
          </section>
        </>
      )}
    </div>
  );
}
