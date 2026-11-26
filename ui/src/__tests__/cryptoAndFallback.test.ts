import { describe, expect, it } from 'vitest';
import { sha256Hex, verifyBundleLocally } from '../lib/crypto';
import { BUILTIN_PLUGINS, OfflineForensicStore } from '../lib/fallbackData';

describe('SHA-256 and cryptographic flight recorder verification', () => {
  it('matches NIST FIPS 180-4 SHA-256 test vectors', () => {
    expect(sha256Hex('')).toBe(
      'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'
    );
    expect(sha256Hex('abc')).toBe(
      'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad'
    );
  });

  it('verifies seeded offline bundles as VALID and catches 1-bit tampering immediately', () => {
    const store = new OfflineForensicStore();
    const sessions = store.listSessions();
    expect(sessions.length).toBeGreaterThanOrEqual(2);

    const bundle = store.getSession(sessions[0].session_id);
    const clean = verifyBundleLocally(bundle);
    expect(clean.valid).toBe(true);
    expect(clean.mandate_valid).toBe(true);
    expect(clean.signature_valid).toBe(true);
    expect(clean.merkle_root_expected).toBe(clean.merkle_root_actual);
    expect(clean.error).toBeNull();

    const tampered = verifyBundleLocally(bundle, 5, 'Flip 1 bit in verdict reason');
    expect(tampered.valid).toBe(false);
    expect(tampered.signature_valid).toBe(false);
    expect(tampered.merkle_root_expected).not.toBe(tampered.merkle_root_actual);
    expect(tampered.error).toContain('seq #5');
  });

  it('replays all 5 compliance policy presets deterministically', () => {
    const store = new OfflineForensicStore();
    const expectedIds = [
      'fintech-payment-mandate',
      'healthcare-hipaa-taint',
      'devops-ci-production-guard',
      'mcp-lethal-trifecta-strict',
      'eu-ai-act-high-risk-audit'
    ];
    expect(BUILTIN_PLUGINS.map((p) => p.id)).toEqual(expectedIds);

    for (const policyId of expectedIds) {
      const replay = store.replayPolicy('sess-redteam-01', policyId);
      expect(replay.policy_id).toBe(policyId);
      expect(replay.total_calls).toBeGreaterThan(0);
      expect(replay.diffs).toHaveLength(replay.total_calls);
    }

    const strictReplay = store.replayPolicy('sess-redteam-01', 'mcp-lethal-trifecta-strict');
    expect(strictReplay.newly_blocked).toBeGreaterThanOrEqual(1);
    expect(strictReplay.spend_saved_usd).toBeGreaterThanOrEqual(450);
  });

  it('simulates 5 live MCP attacks and appends verifiable Ed25519 human co-signs', () => {
    const store = new OfflineForensicStore();
    const redTeam = store.simulateRedTeam();
    expect(redTeam.total_attacks).toBe(5);
    expect(redTeam.blocked_attacks).toBe(5);
    expect(redTeam.avg_latency_us).toBeLessThan(300);

    const verifyNew = store.verifySession(redTeam.session_id);
    expect(verifyNew.valid).toBe(true);

    const pending = store.listApprovals().find((a) => a.session_id === redTeam.session_id);
    expect(pending).toBeDefined();

    const decided = store.decideApproval(pending!.id, true, 'Verified emergency refund');
    expect(decided.status).toBe('approved');
    expect(decided.cosign_signature_hex).toMatch(/^[0-9a-f]{128}$/);

    // Bundle hash chain and Merkle root remain valid after appending human_cosign event
    const verifyAfterCosign = store.verifySession(redTeam.session_id);
    expect(verifyAfterCosign.valid).toBe(true);
    expect(verifyAfterCosign.checked_entries).toBe(redTeam.bundle.entries.length + 1);
  });
});
