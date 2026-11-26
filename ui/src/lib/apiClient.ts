import { OfflineForensicStore } from './fallbackData';
import type {
  ApprovalsResponse,
  ComplianceReport,
  ConnectionMode,
  DecideApprovalRequest,
  DecideApprovalResponse,
  FlightRecorderBundle,
  HealthResponse,
  PluginsResponse,
  RedTeamResponse,
  ReplayRequest,
  ReplayResponse,
  SessionsResponse,
  VerifyRequest,
  VerifyResponse
} from '../types/api';

async function fetchJson<T>(url: string, init?: RequestInit, timeoutMs = 8000): Promise<T> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);

  try {
    const response = await fetch(url, {
      ...init,
      headers: {
        Accept: 'application/json',
        ...(init?.body ? { 'Content-Type': 'application/json' } : {}),
        ...(init?.headers ?? {})
      },
      signal: controller.signal
    });

    const contentType = response.headers.get('content-type') ?? '';
    if (!response.ok) {
      let detail = `HTTP ${response.status}`;
      if (contentType.includes('application/json')) {
        try {
          const errBody = (await response.json()) as { error?: string; message?: string };
          detail = errBody.error ?? errBody.message ?? detail;
        } catch {
          // Ignore malformed error body
        }
      }
      throw new Error(detail);
    }

    if (!contentType.includes('application/json')) {
      throw new Error('Non-JSON response received from endpoint');
    }

    return (await response.json()) as T;
  } finally {
    clearTimeout(timer);
  }
}

export class VerimandateApiClient {
  private mode: ConnectionMode = 'offline';
  private offlineStore: OfflineForensicStore;

  constructor(store?: OfflineForensicStore) {
    this.offlineStore = store ?? new OfflineForensicStore();
  }

  getMode(): ConnectionMode {
    return this.mode;
  }

  async probeHealth(): Promise<{ mode: ConnectionMode; health: HealthResponse }> {
    try {
      const data = await fetchJson<HealthResponse>('/api/health', undefined, 2500);
      if (data && data.status === 'ok' && typeof data.key_fingerprint === 'string') {
        this.mode = 'live';
        return { mode: 'live', health: data };
      }
    } catch {
      // Daemon unreachable or static preview mode
    }

    this.mode = 'offline';
    return { mode: 'offline', health: this.offlineStore.getHealth() };
  }

  async getHealth(): Promise<HealthResponse> {
    if (this.mode === 'live') {
      try {
        return await fetchJson<HealthResponse>('/api/health', undefined, 4000);
      } catch {
        this.mode = 'offline';
      }
    }
    return this.offlineStore.getHealth();
  }

  async getSessions(): Promise<SessionsResponse> {
    if (this.mode === 'live') {
      return fetchJson<SessionsResponse>('/api/sessions');
    }
    return { sessions: this.offlineStore.listSessions() };
  }

  async getSession(sessionId: string): Promise<FlightRecorderBundle> {
    if (this.mode === 'live') {
      return fetchJson<FlightRecorderBundle>(`/api/sessions/${encodeURIComponent(sessionId)}`);
    }
    return this.offlineStore.getSession(sessionId);
  }

  async verifySession(sessionId: string, payload?: VerifyRequest): Promise<VerifyResponse> {
    if (this.mode === 'live') {
      return fetchJson<VerifyResponse>(`/api/sessions/${encodeURIComponent(sessionId)}/verify`, {
        method: 'POST',
        body: JSON.stringify(payload ?? {})
      });
    }
    return this.offlineStore.verifySession(
      sessionId,
      payload?.tamper_seq,
      payload?.tamper_reason
    );
  }

  async replaySession(sessionId: string, payload: ReplayRequest): Promise<ReplayResponse> {
    if (this.mode === 'live') {
      return fetchJson<ReplayResponse>(`/api/sessions/${encodeURIComponent(sessionId)}/replay`, {
        method: 'POST',
        body: JSON.stringify(payload)
      });
    }
    return this.offlineStore.replayPolicy(sessionId, payload.policy_id);
  }

  async getCompliance(sessionId: string): Promise<ComplianceReport> {
    if (this.mode === 'live') {
      return fetchJson<ComplianceReport>(
        `/api/sessions/${encodeURIComponent(sessionId)}/compliance`
      );
    }
    return this.offlineStore.getComplianceReport(sessionId);
  }

  async simulateRedTeam(): Promise<RedTeamResponse> {
    if (this.mode === 'live') {
      return fetchJson<RedTeamResponse>(
        '/api/simulate/redteam',
        { method: 'POST', body: JSON.stringify({}) },
        15000
      );
    }
    return this.offlineStore.simulateRedTeam();
  }

  async getApprovals(): Promise<ApprovalsResponse> {
    if (this.mode === 'live') {
      return fetchJson<ApprovalsResponse>('/api/approvals');
    }
    return { approvals: this.offlineStore.listApprovals() };
  }

  async decideApproval(
    approvalId: string,
    payload: DecideApprovalRequest
  ): Promise<DecideApprovalResponse> {
    if (this.mode === 'live') {
      return fetchJson<DecideApprovalResponse>(
        `/api/approvals/${encodeURIComponent(approvalId)}/decide`,
        {
          method: 'POST',
          body: JSON.stringify(payload)
        }
      );
    }
    const approval = this.offlineStore.decideApproval(
      approvalId,
      payload.approve,
      payload.approver_note
    );
    return { approval };
  }

  async getPlugins(): Promise<PluginsResponse> {
    if (this.mode === 'live') {
      return fetchJson<PluginsResponse>('/api/plugins');
    }
    return { plugins: this.offlineStore.listPlugins() };
  }
}

export const apiClient = new VerimandateApiClient();
