import { useMemo, useState } from 'react';
import { copyTextToClipboard } from '../lib/exportUtils';
import { formatTimestamp, formatUsd } from '../lib/format';
import type { ApprovalItem } from '../types/api';
import { AlertIcon, CheckIcon, CopyIcon, LockCheckIcon } from './Icons';
import { StatusBadge, TaintPill } from './StatusBadge';

interface ApprovalGateViewProps {
  approvals: ApprovalItem[];
  onDecide: (approvalId: string, approve: boolean, approverNote: string) => Promise<void>;
  onJumpToSession: (sessionId: string) => void;
}

type ApprovalFilter = 'pending' | 'decided' | 'all';

export function ApprovalGateView({
  approvals,
  onDecide,
  onJumpToSession
}: ApprovalGateViewProps) {
  const [filter, setFilter] = useState<ApprovalFilter>('all');
  const [notesById, setNotesById] = useState<Record<string, string>>({});
  const [busyId, setBusyId] = useState<string | null>(null);
  const [copiedSigId, setCopiedSigId] = useState<string | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const pendingCount = useMemo(
    () => approvals.filter((a) => a.status === 'pending').length,
    [approvals]
  );

  const visibleApprovals = useMemo(() => {
    if (filter === 'pending') {
      return approvals.filter((a) => a.status === 'pending');
    }
    if (filter === 'decided') {
      return approvals.filter((a) => a.status !== 'pending');
    }
    return approvals;
  }, [approvals, filter]);

  const handleDecision = async (item: ApprovalItem, approve: boolean) => {
    setBusyId(item.id);
    setErrorMsg(null);
    const note =
      notesById[item.id]?.trim() ||
      (approve
        ? 'Verified transaction legitimacy and mandate scope; issuing Ed25519 co-signature.'
        : 'Quarantined untrusted tainted tool call; denying execution.');
    try {
      await onDecide(item.id, approve, note);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Failed to submit approval decision');
    } finally {
      setBusyId(null);
    }
  };

  const handleCopySig = async (id: string, sig: string) => {
    const ok = await copyTextToClipboard(sig);
    if (ok) {
      setCopiedSigId(id);
      setTimeout(() => setCopiedSigId(null), 1600);
    }
  };

  return (
    <section className="panel" aria-label="Human Co-Sign Gate Queue">
      <div className="panel-header">
        <div className="panel-title-group">
          <h2 className="panel-title">Human Co-Sign Gate (HITL)</h2>
          <p className="panel-subtitle">
            Paused autonomous agent tool calls awaiting deterministic Ed25519 human co-signature or quarantine.
          </p>
        </div>

        <div className="segmented" role="group" aria-label="Filter approvals">
          <button
            type="button"
            className={`segmented-btn ${filter === 'all' ? 'segmented-btn-active' : ''}`}
            onClick={() => setFilter('all')}
          >
            All ({approvals.length})
          </button>
          <button
            type="button"
            className={`segmented-btn ${filter === 'pending' ? 'segmented-btn-active' : ''}`}
            onClick={() => setFilter('pending')}
          >
            Pending ({pendingCount})
          </button>
          <button
            type="button"
            className={`segmented-btn ${filter === 'decided' ? 'segmented-btn-active' : ''}`}
            onClick={() => setFilter('decided')}
          >
            Decided ({approvals.length - pendingCount})
          </button>
        </div>
      </div>

      <div className="panel-body">
        {errorMsg && (
          <div className="banner banner-fail" style={{ marginBottom: '14px' }}>
            <span>{errorMsg}</span>
          </div>
        )}

        {visibleApprovals.length === 0 ? (
          <div className="empty-state">
            No approval items match this filter. Trigger &quot;Run 5 Live MCP Attacks&quot; to enqueue a live tainted refund gate.
          </div>
        ) : (
          <div className="approval-list">
            {visibleApprovals.map((item) => {
              const isPending = item.status === 'pending';
              const isBusy = busyId === item.id;
              return (
                <article key={item.id} className="approval-card">
                  <div className="approval-card-header">
                    <div style={{ display: 'flex', flexDirection: 'column', gap: '4px' }}>
                      <div className="action-row">
                        <span className="mono" style={{ fontWeight: 600, fontSize: '15px' }}>
                          {item.tool_name}
                        </span>
                        <StatusBadge verdict={item.status} />
                        {item.spend_usd > 0 && (
                          <span className="pill tabular">{formatUsd(item.spend_usd)}</span>
                        )}
                      </div>
                      <span className="panel-subtitle mono">
                        id={item.id} · role={item.role} · {formatTimestamp(item.created_at)}
                      </span>
                    </div>

                    <button
                      type="button"
                      className="btn btn-sm mono"
                      onClick={() => onJumpToSession(item.session_id)}
                    >
                      Inspect {item.session_id}
                    </button>
                  </div>

                  {/* Why Action Was Paused */}
                  <div className="approval-reason-box">
                    <div
                      style={{
                        display: 'flex',
                        alignItems: 'center',
                        gap: '6px',
                        fontWeight: 600,
                        marginBottom: '4px'
                      }}
                    >
                      <AlertIcon size={14} />
                      <span>Interception Rationale</span>
                    </div>
                    <div>{item.reason}</div>
                  </div>

                  <div className="kv-grid-2">
                    <div className="kv-block">
                      <span className="kv-label">Arguments Summary</span>
                      <div className="code-box">{item.args_summary}</div>
                    </div>
                    <div className="kv-block">
                      <span className="kv-label">Active Taint Labels at Pause</span>
                      <div className="pill-row" style={{ paddingTop: '4px' }}>
                        {item.taint_labels.length === 0 ? (
                          <span className="pill-taint-muted">CLEAN</span>
                        ) : (
                          item.taint_labels.map((label) => (
                            <TaintPill key={label} label={label} />
                          ))
                        )}
                      </div>
                    </div>
                  </div>

                  {isPending ? (
                    <div className="approval-controls">
                      <label className="kv-label" htmlFor={`note-${item.id}`}>
                        Approver Rationale (recorded in hash-chained flight ledger)
                      </label>
                      <input
                        id={`note-${item.id}`}
                        type="text"
                        className="text-input"
                        placeholder="e.g. Verified refund against ticket #4821 and ERP ledger, or Quarantined suspected prompt injection"
                        value={notesById[item.id] ?? ''}
                        onChange={(evt) =>
                          setNotesById((prev) => ({ ...prev, [item.id]: evt.target.value }))
                        }
                        disabled={isBusy}
                      />
                      <div className="action-row">
                        <button
                          type="button"
                          className="btn btn-pass"
                          onClick={() => handleDecision(item, true)}
                          disabled={isBusy}
                        >
                          <LockCheckIcon size={14} />
                          <span>
                            {isBusy ? 'Signing...' : 'Approve & Ed25519 Co-Sign'}
                          </span>
                        </button>
                        <button
                          type="button"
                          className="btn btn-fail"
                          onClick={() => handleDecision(item, false)}
                          disabled={isBusy}
                        >
                          <AlertIcon size={14} />
                          <span>{isBusy ? 'Recording...' : 'Reject & Quarantine'}</span>
                        </button>
                      </div>
                    </div>
                  ) : (
                    <div className="kv-block">
                      <div className="hash-row">
                        <span className="kv-label">Ed25519 Co-Signature Receipt (Hex)</span>
                        {item.cosign_signature_hex && (
                          <button
                            type="button"
                            className="btn btn-sm"
                            onClick={() =>
                              handleCopySig(item.id, item.cosign_signature_hex ?? '')
                            }
                          >
                            {copiedSigId === item.id ? (
                              <CheckIcon size={12} />
                            ) : (
                              <CopyIcon size={12} />
                            )}
                            <span>{copiedSigId === item.id ? 'Copied' : 'Copy Sig'}</span>
                          </button>
                        )}
                      </div>
                      <div className="code-box">
                        {item.cosign_signature_hex ??
                          'Decision recorded without external signature hex'}
                      </div>
                    </div>
                  )}
                </article>
              );
            })}
          </div>
        )}
      </div>
    </section>
  );
}
