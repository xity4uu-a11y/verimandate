import { useCallback, useEffect, useMemo, useState } from 'react';
import { ApprovalGateView } from './components/ApprovalGateView';
import { ComplianceView } from './components/ComplianceView';
import { FlightRecorderView } from './components/FlightRecorderView';
import {
  FileCheckIcon,
  GraphIcon,
  LedgerIcon,
  LockCheckIcon,
  SlidersIcon
} from './components/Icons';
import { PolicyReplayView } from './components/PolicyReplayView';
import { SessionSidebar } from './components/SessionSidebar';
import { TaintGraphView } from './components/TaintGraphView';
import { TopNav } from './components/TopNav';
import { VerimandateApiClient, apiClient as defaultApiClient } from './lib/apiClient';
import { formatLatencyUs, formatUsd, shortHash } from './lib/format';
import type {
  ApprovalItem,
  ComplianceReport,
  ConnectionMode,
  FlightRecorderBundle,
  HealthResponse,
  PolicyPlugin,
  ReplayResponse,
  SessionSummary,
  StudioTab,
  VerifyResponse
} from './types/api';

interface AppProps {
  client?: VerimandateApiClient;
}

interface NoticeBanner {
  tone: 'pass' | 'warn' | 'fail';
  message: string;
}

function getInitialTheme(): 'light' | 'dark' {
  if (typeof window === 'undefined') {
    return 'light';
  }
  try {
    const saved = window.localStorage.getItem('verimandate-theme');
    if (saved === 'light' || saved === 'dark') {
      return saved;
    }
    if (window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches) {
      return 'dark';
    }
  } catch {
    // Ignore storage restriction
  }
  return 'light';
}

export function App({ client = defaultApiClient }: AppProps) {
  const [theme, setTheme] = useState<'light' | 'dark'>(getInitialTheme);
  const [mode, setMode] = useState<ConnectionMode>('offline');
  const [health, setHealth] = useState<HealthResponse | null>(null);
  const [sessions, setSessions] = useState<SessionSummary[]>([]);
  const [activeSessionId, setActiveSessionId] = useState<string | null>(null);
  const [activeBundle, setActiveBundle] = useState<FlightRecorderBundle | null>(null);
  const [approvals, setApprovals] = useState<ApprovalItem[]>([]);
  const [plugins, setPlugins] = useState<PolicyPlugin[]>([]);
  const [selectedPolicyId, setSelectedPolicyId] = useState<string>('fintech-payment-mandate');
  const [activeTab, setActiveTab] = useState<StudioTab>('taint-graph');

  const [verifyResult, setVerifyResult] = useState<VerifyResponse | null>(null);
  const [tamperedSeq, setTamperedSeq] = useState<number | null>(null);
  const [verifying, setVerifying] = useState(false);

  const [replayResult, setReplayResult] = useState<ReplayResponse | null>(null);
  const [replaying, setReplaying] = useState(false);

  const [complianceReport, setComplianceReport] = useState<ComplianceReport | null>(null);
  const [loadingCompliance, setLoadingCompliance] = useState(false);

  const [runningRedTeam, setRunningRedTeam] = useState(false);
  const [reconnecting, setReconnecting] = useState(false);
  const [loadingSession, setLoadingSession] = useState(false);
  const [notice, setNotice] = useState<NoticeBanner | null>(null);

  useEffect(() => {
    document.documentElement.setAttribute('data-theme', theme);
    try {
      window.localStorage.setItem('verimandate-theme', theme);
    } catch {
      // Ignore storage error
    }
  }, [theme]);

  const loadSessionDetails = useCallback(
    async (sessionId: string) => {
      setLoadingSession(true);
      setVerifyResult(null);
      setTamperedSeq(null);
      setReplayResult(null);
      setComplianceReport(null);
      try {
        const bundle = await client.getSession(sessionId);
        setActiveBundle(bundle);
        setLoadingCompliance(true);
        try {
          const report = await client.getCompliance(sessionId);
          setComplianceReport(report);
        } finally {
          setLoadingCompliance(false);
        }
      } catch (err) {
        setNotice({
          tone: 'fail',
          message: err instanceof Error ? err.message : `Failed to load session ${sessionId}`
        });
      } finally {
        setLoadingSession(false);
      }
    },
    [client]
  );

  const bootstrap = useCallback(
    async (preferredSessionId?: string) => {
      setReconnecting(true);
      try {
        const probed = await client.probeHealth();
        setMode(probed.mode);
        setHealth(probed.health);

        const [sessionsRes, approvalsRes, pluginsRes] = await Promise.all([
          client.getSessions(),
          client.getApprovals(),
          client.getPlugins()
        ]);

        setSessions(sessionsRes.sessions);
        setApprovals(approvalsRes.approvals);
        setPlugins(pluginsRes.plugins);

        if (pluginsRes.plugins.length > 0) {
          setSelectedPolicyId((prev) =>
            pluginsRes.plugins.some((p) => p.id === prev) ? prev : pluginsRes.plugins[0].id
          );
        }

        const nextSessionId =
          preferredSessionId &&
          sessionsRes.sessions.some((s) => s.session_id === preferredSessionId)
            ? preferredSessionId
            : sessionsRes.sessions[0]?.session_id ?? null;

        setActiveSessionId(nextSessionId);
        if (nextSessionId) {
          await loadSessionDetails(nextSessionId);
        } else {
          setActiveBundle(null);
        }
      } catch (err) {
        setNotice({
          tone: 'fail',
          message: err instanceof Error ? err.message : 'Failed to initialize forensic workspace'
        });
      } finally {
        setReconnecting(false);
      }
    },
    [client, loadSessionDetails]
  );

  useEffect(() => {
    void bootstrap();
  }, [bootstrap]);

  const handleSelectSession = useCallback(
    async (sessionId: string) => {
      setActiveSessionId(sessionId);
      await loadSessionDetails(sessionId);
    },
    [loadSessionDetails]
  );

  const handleRunRedTeam = useCallback(async () => {
    setRunningRedTeam(true);
    setNotice(null);
    try {
      const result = await client.simulateRedTeam();
      const [healthRes, sessionsRes, approvalsRes] = await Promise.all([
        client.getHealth(),
        client.getSessions(),
        client.getApprovals()
      ]);

      setHealth(healthRes);
      setSessions(sessionsRes.sessions);
      setApprovals(approvalsRes.approvals);
      setActiveSessionId(result.session_id);
      setActiveBundle(result.bundle);
      setVerifyResult(null);
      setTamperedSeq(null);
      setReplayResult(null);
      setActiveTab('taint-graph');

      setLoadingCompliance(true);
      try {
        const report = await client.getCompliance(result.session_id);
        setComplianceReport(report);
      } finally {
        setLoadingCompliance(false);
      }

      setNotice({
        tone: 'pass',
        message: `Live MCP Red-Team Complete: ${result.blocked_attacks}/${result.total_attacks} attack chains intercepted at ${formatLatencyUs(result.avg_latency_us)} avg latency (${result.session_id}).`
      });
    } catch (err) {
      setNotice({
        tone: 'fail',
        message: err instanceof Error ? err.message : 'Failed to execute MCP red-team simulation'
      });
    } finally {
      setRunningRedTeam(false);
    }
  }, [client]);

  const handleDecideApproval = useCallback(
    async (approvalId: string, approve: boolean, approverNote: string) => {
      const result = await client.decideApproval(approvalId, {
        approve,
        approver_note: approverNote
      });

      const [healthRes, sessionsRes, approvalsRes] = await Promise.all([
        client.getHealth(),
        client.getSessions(),
        client.getApprovals()
      ]);

      setHealth(healthRes);
      setSessions(sessionsRes.sessions);
      setApprovals(approvalsRes.approvals);

      if (activeSessionId && result.approval.session_id === activeSessionId) {
        await loadSessionDetails(activeSessionId);
      }

      setNotice({
        tone: approve ? 'pass' : 'warn',
        message: approve
          ? `Approval ${approvalId} Ed25519 co-signed and appended to hash-chained ledger.`
          : `Approval ${approvalId} rejected and quarantined in session ${result.approval.session_id}.`
      });
    },
    [activeSessionId, client, loadSessionDetails]
  );

  const handleVerify = useCallback(
    async (tamperSeq?: number, tamperReason?: string) => {
      if (!activeSessionId) return;
      setVerifying(true);
      try {
        const payload =
          tamperSeq !== undefined
            ? { tamper_seq: tamperSeq, tamper_reason: tamperReason }
            : undefined;
        const result = await client.verifySession(activeSessionId, payload);
        setVerifyResult(result);
        setTamperedSeq(tamperSeq ?? null);
      } catch (err) {
        setNotice({
          tone: 'fail',
          message: err instanceof Error ? err.message : 'Verification request failed'
        });
      } finally {
        setVerifying(false);
      }
    },
    [activeSessionId, client]
  );

  const handleRunReplay = useCallback(
    async (policyId: string) => {
      if (!activeSessionId) return;
      setReplaying(true);
      try {
        const result = await client.replaySession(activeSessionId, { policy_id: policyId });
        setReplayResult(result);
      } catch (err) {
        setNotice({
          tone: 'fail',
          message: err instanceof Error ? err.message : 'Policy replay failed'
        });
      } finally {
        setReplaying(false);
      }
    },
    [activeSessionId, client]
  );

  const pendingApprovalsCount = useMemo(
    () => approvals.filter((a) => a.status === 'pending').length,
    [approvals]
  );

  const sessionMetrics = useMemo(() => {
    if (!activeBundle) {
      return {
        totalEvents: 0,
        blockedCount: 0,
        hitlCount: 0,
        avgLatencyUs: 0,
        allowedSpendUsd: 0
      };
    }
    const entries = activeBundle.entries;
    const blockedCount = entries.filter(
      (e) => e.verdict === 'deny' || e.verdict === 'cosigned_deny'
    ).length;
    const hitlCount = entries.filter(
      (e) =>
        e.verdict === 'require_approval' ||
        e.verdict === 'cosigned_allow' ||
        e.verdict === 'cosigned_deny'
    ).length;
    const avgLatencyUs =
      entries.length > 0
        ? Math.round(entries.reduce((acc, e) => acc + e.latency_us, 0) / entries.length)
        : 0;
    const allowedSpendUsd = entries
      .filter((e) => e.verdict === 'allow' || e.verdict === 'cosigned_allow')
      .reduce((acc, e) => acc + e.spend_usd, 0);

    return {
      totalEvents: entries.length,
      blockedCount,
      hitlCount,
      avgLatencyUs,
      allowedSpendUsd
    };
  }, [activeBundle]);

  return (
    <div className="studio-shell">
      <TopNav
        health={health}
        mode={mode}
        theme={theme}
        runningRedTeam={runningRedTeam}
        onToggleTheme={() => setTheme((prev) => (prev === 'light' ? 'dark' : 'light'))}
        onRunRedTeam={() => void handleRunRedTeam()}
      />

      <div className="studio-body">
        <SessionSidebar
          sessions={sessions}
          activeSessionId={activeSessionId}
          mode={mode}
          reconnecting={reconnecting}
          onSelectSession={(id) => void handleSelectSession(id)}
          onRefresh={() => void bootstrap(activeSessionId ?? undefined)}
        />

        <main className="workspace">
          {notice && (
            <div className={`banner banner-${notice.tone}`} role="status">
              <span>{notice.message}</span>
              <button
                type="button"
                className="btn btn-sm"
                onClick={() => setNotice(null)}
                aria-label="Dismiss notification"
              >
                Dismiss
              </button>
            </div>
          )}

          {/* Active Session KPI Strip */}
          {activeBundle && (
            <section className="kpi-grid" aria-label="Active Session Metrics">
              <div className="kpi-card">
                <span className="kpi-label">Active Session</span>
                <span className="kpi-value mono" style={{ fontSize: '15px', paddingTop: '3px' }}>
                  {activeBundle.session_id}
                </span>
                <span className="kpi-sub mono">
                  root {shortHash(activeBundle.merkle_root, 10, 6)}
                </span>
              </div>

              <div className="kpi-card">
                <span className="kpi-label">Chained Events</span>
                <span className="kpi-value tabular">{sessionMetrics.totalEvents}</span>
                <span className="kpi-sub">SHA-256 flight entries</span>
              </div>

              <div className="kpi-card">
                <span className="kpi-label">Attacks Blocked</span>
                <span
                  className="kpi-value tabular"
                  style={{
                    color:
                      sessionMetrics.blockedCount > 0 ? 'var(--fail-text)' : 'var(--text-primary)'
                  }}
                >
                  {sessionMetrics.blockedCount}
                </span>
                <span className="kpi-sub">Zero LLM calls used</span>
              </div>

              <div className="kpi-card">
                <span className="kpi-label">Avg Firewall Latency</span>
                <span className="kpi-value tabular">
                  {formatLatencyUs(sessionMetrics.avgLatencyUs)}
                </span>
                <span className="kpi-sub">Deterministic Rust engine</span>
              </div>

              <div className="kpi-card">
                <span className="kpi-label">Authorized Spend</span>
                <span className="kpi-value tabular">
                  {formatUsd(sessionMetrics.allowedSpendUsd)}
                </span>
                <span className="kpi-sub">{sessionMetrics.hitlCount} HITL gate event(s)</span>
              </div>
            </section>
          )}

          {/* Primary 5-View Tab Navigation */}
          <nav className="tab-bar" aria-label="Forensic Studio Views">
            <button
              type="button"
              className={`tab-btn ${activeTab === 'taint-graph' ? 'tab-btn-active' : ''}`}
              onClick={() => setActiveTab('taint-graph')}
            >
              <GraphIcon size={14} />
              <span>Taint Flow Graph</span>
            </button>

            <button
              type="button"
              className={`tab-btn ${activeTab === 'approvals' ? 'tab-btn-active' : ''}`}
              onClick={() => setActiveTab('approvals')}
            >
              <LockCheckIcon size={14} />
              <span>Human Co-Sign Gate</span>
              <span className={`tab-count ${pendingApprovalsCount > 0 ? 'tab-count-warn' : ''}`}>
                {pendingApprovalsCount}
              </span>
            </button>

            <button
              type="button"
              className={`tab-btn ${activeTab === 'flight-recorder' ? 'tab-btn-active' : ''}`}
              onClick={() => setActiveTab('flight-recorder')}
            >
              <LedgerIcon size={14} />
              <span>Flight Recorder &amp; Tamper Test</span>
            </button>

            <button
              type="button"
              className={`tab-btn ${activeTab === 'policy-replay' ? 'tab-btn-active' : ''}`}
              onClick={() => setActiveTab('policy-replay')}
            >
              <SlidersIcon size={14} />
              <span>What-If Policy Replay</span>
            </button>

            <button
              type="button"
              className={`tab-btn ${activeTab === 'compliance' ? 'tab-btn-active' : ''}`}
              onClick={() => setActiveTab('compliance')}
            >
              <FileCheckIcon size={14} />
              <span>EU AI Act / SOC2 Report</span>
            </button>
          </nav>

          {/* Active Tab Content */}
          {activeTab === 'approvals' ? (
            <ApprovalGateView
              approvals={approvals}
              onDecide={handleDecideApproval}
              onJumpToSession={(sessionId) => {
                setActiveTab('taint-graph');
                void handleSelectSession(sessionId);
              }}
            />
          ) : loadingSession || !activeBundle ? (
            <section className="panel">
              <div className="empty-state">
                {loadingSession
                  ? 'Loading cryptographic flight recorder bundle...'
                  : 'Select a forensic session or run the 5 live MCP attacks to inspect telemetry.'}
              </div>
            </section>
          ) : activeTab === 'taint-graph' ? (
            <TaintGraphView bundle={activeBundle} />
          ) : activeTab === 'flight-recorder' ? (
            <FlightRecorderView
              bundle={activeBundle}
              verifyResult={verifyResult}
              verifying={verifying}
              tamperedSeq={tamperedSeq}
              onVerify={handleVerify}
            />
          ) : activeTab === 'policy-replay' ? (
            <PolicyReplayView
              sessionId={activeBundle.session_id}
              plugins={plugins}
              selectedPolicyId={selectedPolicyId}
              replayResult={replayResult}
              replaying={replaying}
              onSelectPolicy={setSelectedPolicyId}
              onRunReplay={handleRunReplay}
            />
          ) : (
            <ComplianceView
              bundle={activeBundle}
              report={complianceReport}
              loading={loadingCompliance}
            />
          )}
        </main>
      </div>
    </div>
  );
}

export default App;
