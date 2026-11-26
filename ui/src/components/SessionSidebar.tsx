import { formatTimeShort, formatUsd, shortHash } from '../lib/format';
import type { ConnectionMode, SessionSummary } from '../types/api';
import { RefreshIcon } from './Icons';
import { StatusBadge, TaintPill } from './StatusBadge';

interface SessionSidebarProps {
  sessions: SessionSummary[];
  activeSessionId: string | null;
  mode: ConnectionMode;
  reconnecting: boolean;
  onSelectSession: (sessionId: string) => void;
  onRefresh: () => void;
}

export function SessionSidebar({
  sessions,
  activeSessionId,
  mode,
  reconnecting,
  onSelectSession,
  onRefresh
}: SessionSidebarProps) {
  return (
    <aside className="sidebar" aria-label="Recorded forensic sessions">
      <div className="sidebar-header">
        <span className="sidebar-title">Recorded Sessions ({sessions.length})</span>
        <button
          type="button"
          className="btn btn-sm"
          onClick={onRefresh}
          disabled={reconnecting}
          title="Refresh sessions and probe daemon"
        >
          <RefreshIcon size={12} />
          <span>Sync</span>
        </button>
      </div>

      <div className="sidebar-list">
        {sessions.length === 0 ? (
          <div className="empty-state">No forensic sessions recorded yet.</div>
        ) : (
          sessions.map((session) => {
            const isActive = session.session_id === activeSessionId;
            return (
              <button
                key={session.session_id}
                type="button"
                className={`session-card ${isActive ? 'session-card-active' : ''}`}
                onClick={() => onSelectSession(session.session_id)}
              >
                <div className="session-card-top">
                  <span className="session-id">{session.session_id}</span>
                  <StatusBadge
                    verdict={session.verified ? 'verified' : 'tampered'}
                    label={session.verified ? 'VALID' : 'UNVERIFIED'}
                  />
                </div>
                <span className="session-mandate">{session.mandate_name}</span>
                <div className="session-meta-row tabular">
                  <span>
                    {session.total_events} events · {session.denied_count} blocked
                  </span>
                  <span>{formatUsd(session.spend_usd)}</span>
                </div>
                <div className="session-meta-row mono">
                  <span>root {shortHash(session.merkle_root, 8, 4)}</span>
                  <span>{formatTimeShort(session.created_at)}</span>
                </div>
                {session.taint_labels.length > 0 && (
                  <div className="pill-row">
                    {session.taint_labels.slice(0, 3).map((label) => (
                      <TaintPill key={label} label={label} highlight={false} />
                    ))}
                    {session.taint_labels.length > 3 && (
                      <span className="pill-taint-muted">
                        +{session.taint_labels.length - 3}
                      </span>
                    )}
                  </div>
                )}
              </button>
            );
          })
        )}
      </div>

      <div className="sidebar-footer">
        <div className="mode-row">
          <span>Data Source</span>
          <strong className="mono">{mode === 'live' ? '/api/*' : 'local-sim'}</strong>
        </div>
        {mode === 'offline' && (
          <span className="panel-subtitle">
            Rust Axum daemon not detected on same origin. Full SHA-256 flight recorder,
            tamper verifier, policy replay, and HITL co-sign work locally in preview mode.
          </span>
        )}
      </div>
    </aside>
  );
}
