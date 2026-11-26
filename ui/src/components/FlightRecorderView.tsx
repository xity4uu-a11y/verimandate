import { Fragment, useMemo, useState } from 'react';
import { copyTextToClipboard } from '../lib/exportUtils';
import {
  extractMandateInfo,
  formatKindLabel,
  formatLatencyUs,
  formatTimestamp,
  formatUsd,
  shortHash
} from '../lib/format';
import type { FlightRecorderBundle, VerifyResponse } from '../types/api';
import { AlertIcon, BrandShieldIcon, CheckIcon, CopyIcon } from './Icons';
import { StatusBadge, TaintPill } from './StatusBadge';

interface FlightRecorderViewProps {
  bundle: FlightRecorderBundle;
  verifyResult: VerifyResponse | null;
  verifying: boolean;
  tamperedSeq: number | null;
  onVerify: (tamperSeq?: number, tamperReason?: string) => Promise<void>;
}

export function FlightRecorderView({
  bundle,
  verifyResult,
  verifying,
  tamperedSeq,
  onVerify
}: FlightRecorderViewProps) {
  const defaultTargetSeq = useMemo(() => {
    const toolCall = bundle.entries.find((e) => e.verdict === 'deny' || e.kind === 'tool_call');
    return toolCall?.seq ?? bundle.entries[0]?.seq ?? 1;
  }, [bundle]);

  const [selectedTamperSeq, setSelectedTamperSeq] = useState<number>(defaultTargetSeq);
  const [tamperReason, setTamperReason] = useState<string>(
    'Flip 1 bit in logged firewall verdict reason'
  );
  const [expandedSeq, setExpandedSeq] = useState<number | null>(null);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  const effectiveTamperSeq = bundle.entries.some((e) => e.seq === selectedTamperSeq)
    ? selectedTamperSeq
    : defaultTargetSeq;

  const mandateInfo = useMemo(() => extractMandateInfo(bundle.mandate), [bundle.mandate]);

  const handleCopy = async (key: string, text: string) => {
    const ok = await copyTextToClipboard(text);
    if (ok) {
      setCopiedKey(key);
      setTimeout(() => setCopiedKey(null), 1600);
    }
  };

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '16px' }}>
      {/* Cryptographic Attestation & Tamper Verification Panel */}
      <section className="panel" aria-label="Cryptographic Flight Recorder Verification">
        <div className="panel-header">
          <div className="panel-title-group">
            <h2 className="panel-title">Cryptographic Flight Recorder &amp; Integrity Verifier</h2>
            <p className="panel-subtitle">
              SHA-256 hash-chained audit ledger sealed with Merkle root and Ed25519 recorder signature.
            </p>
          </div>

          <div className="action-row">
            {verifyResult ? (
              <StatusBadge
                verdict={verifyResult.valid ? 'verified' : 'tampered'}
                label={verifyResult.valid ? 'VERIFIED INTEGRITY' : 'TAMPERED'}
              />
            ) : (
              <StatusBadge verdict="info" label="READY TO VERIFY" />
            )}

            <button
              type="button"
              className="btn btn-pass"
              onClick={() => onVerify(undefined, undefined)}
              disabled={verifying}
            >
              <BrandShieldIcon size={14} />
              <span>{verifying ? 'Verifying...' : 'Verify Offline Integrity'}</span>
            </button>
          </div>
        </div>

        <div className="panel-body">
          <div className="crypto-grid">
            <div className="kv-block">
              <div className="hash-row">
                <span className="kv-label">Merkle Root (SHA-256)</span>
                <button
                  type="button"
                  className="btn btn-sm"
                  onClick={() => handleCopy('merkle', bundle.merkle_root)}
                >
                  {copiedKey === 'merkle' ? <CheckIcon size={12} /> : <CopyIcon size={12} />}
                  <span>{copiedKey === 'merkle' ? 'Copied' : 'Copy'}</span>
                </button>
              </div>
              <div className="code-box">{bundle.merkle_root}</div>
            </div>

            <div className="kv-block">
              <div className="hash-row">
                <span className="kv-label">Recorder Ed25519 Public Key</span>
                <button
                  type="button"
                  className="btn btn-sm"
                  onClick={() => handleCopy('pubkey', bundle.recorder_pubkey_hex)}
                >
                  {copiedKey === 'pubkey' ? <CheckIcon size={12} /> : <CopyIcon size={12} />}
                  <span>{copiedKey === 'pubkey' ? 'Copied' : 'Copy'}</span>
                </button>
              </div>
              <div className="code-box">{bundle.recorder_pubkey_hex}</div>
            </div>

            <div className="kv-block">
              <div className="hash-row">
                <span className="kv-label">Bundle Ed25519 Signature</span>
                <button
                  type="button"
                  className="btn btn-sm"
                  onClick={() => handleCopy('sig', bundle.bundle_signature_hex)}
                >
                  {copiedKey === 'sig' ? <CheckIcon size={12} /> : <CopyIcon size={12} />}
                  <span>{copiedKey === 'sig' ? 'Copied' : 'Copy'}</span>
                </button>
              </div>
              <div className="code-box">{bundle.bundle_signature_hex}</div>
            </div>

            <div className="kv-block">
              <span className="kv-label">Signed Mandate Envelope</span>
              <div className="code-box">
                name={mandateInfo.name} · v{mandateInfo.version} · issuer={mandateInfo.issuer}
                {mandateInfo.maxSpendUsd !== null
                  ? ` · max_spend=${formatUsd(mandateInfo.maxSpendUsd)}`
                  : ''}
              </div>
            </div>
          </div>

          {/* Verification Result Box */}
          {verifyResult && (
            <div
              className={`banner ${verifyResult.valid ? 'banner-pass' : 'banner-fail'}`}
              style={{
                marginTop: '16px',
                flexDirection: 'column',
                alignItems: 'stretch',
                gap: '10px'
              }}
              role="status"
            >
              <div
                style={{
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'space-between',
                  gap: '10px',
                  flexWrap: 'wrap'
                }}
              >
                <div style={{ display: 'flex', alignItems: 'center', gap: '8px', fontWeight: 600 }}>
                  {verifyResult.valid ? <CheckIcon size={15} /> : <AlertIcon size={15} />}
                  <span>
                    {verifyResult.valid
                      ? `Cryptographic Integrity Verified — All ${verifyResult.checked_entries} hash-chained entries match signed Merkle root.`
                      : `TAMPERED — Integrity verification failed across ${verifyResult.checked_entries} entries.`}
                  </span>
                </div>
                <div className="action-row">
                  <StatusBadge
                    verdict={verifyResult.mandate_valid ? 'pass' : 'fail'}
                    label={verifyResult.mandate_valid ? 'Mandate Valid' : 'Mandate Invalid'}
                  />
                  <StatusBadge
                    verdict={verifyResult.signature_valid ? 'pass' : 'fail'}
                    label={verifyResult.signature_valid ? 'Ed25519 Valid' : 'Ed25519 Invalid'}
                  />
                </div>
              </div>

              {verifyResult.error && (
                <div className="mono" style={{ fontSize: '12px' }}>
                  Diagnostic: {verifyResult.error}
                </div>
              )}

              <div className="crypto-grid">
                <div className="kv-block">
                  <span className="kv-label">Expected Merkle Root (Sealed)</span>
                  <div className="code-box">{verifyResult.merkle_root_expected}</div>
                </div>
                <div className="kv-block">
                  <span className="kv-label">Actual Recomputed Merkle Root</span>
                  <div className="code-box">{verifyResult.merkle_root_actual}</div>
                </div>
              </div>
            </div>
          )}
        </div>

        {/* 1-Bit Tamper Simulator Bar */}
        <div className="verify-controls">
          <div className="field-group">
            <label className="kv-label" htmlFor="tamper-seq-select">
              Target Log Entry
            </label>
            <select
              id="tamper-seq-select"
              className="select-input mono"
              value={effectiveTamperSeq}
              onChange={(evt) => setSelectedTamperSeq(Number(evt.target.value))}
            >
              {bundle.entries.map((entry) => (
                <option key={entry.seq} value={entry.seq}>
                  #{entry.seq} · {entry.tool_name} ({entry.verdict})
                </option>
              ))}
            </select>
          </div>

          <div className="field-group" style={{ flex: 1, minWidth: '240px' }}>
            <label className="kv-label" htmlFor="tamper-reason-input">
              Simulated Mutation Payload
            </label>
            <input
              id="tamper-reason-input"
              type="text"
              className="text-input"
              value={tamperReason}
              onChange={(evt) => setTamperReason(evt.target.value)}
            />
          </div>

          <button
            type="button"
            className="btn btn-fail"
            onClick={() => onVerify(effectiveTamperSeq, tamperReason)}
            disabled={verifying}
          >
            <AlertIcon size={14} />
            <span>Simulate 1-Bit Log Tamper</span>
          </button>
        </div>
      </section>

      {/* Full Hash-Chained Ledger Table */}
      <section className="panel" aria-label="Hash-Chained Flight Ledger">
        <div className="panel-header">
          <div className="panel-title-group">
            <h2 className="panel-title">Immutable Hash-Chained Flight Ledger</h2>
            <p className="panel-subtitle">
              Click any entry row to expand full SHA-256 prev_hash, entry_hash, and argument payload.
            </p>
          </div>
          <span className="nav-pill tabular">
            bundle v{bundle.bundle_version} · {bundle.entries.length} entries
          </span>
        </div>

        <div className="table-wrap">
          <table className="data-table">
            <thead>
              <tr>
                <th>Seq</th>
                <th>Kind</th>
                <th>Tool / Role</th>
                <th>Verdict</th>
                <th>Rule ID</th>
                <th>Latency</th>
                <th>Spend</th>
                <th>Taint After</th>
                <th>Prev -&gt; Entry Hash</th>
              </tr>
            </thead>
            <tbody>
              {bundle.entries.map((entry) => {
                const isExpanded = expandedSeq === entry.seq;
                const isTamperAffected =
                  verifyResult !== null &&
                  !verifyResult.valid &&
                  tamperedSeq !== null &&
                  entry.seq >= tamperedSeq;

                return (
                  <Fragment key={entry.seq}>
                    <tr
                      className={`row-clickable ${isTamperAffected ? 'row-tampered' : isExpanded ? 'row-selected' : ''}`}
                      onClick={() => setExpandedSeq(isExpanded ? null : entry.seq)}
                    >
                      <td className="mono tabular">
                        #{entry.seq}
                        {tamperedSeq === entry.seq && verifyResult && !verifyResult.valid
                          ? ' [MUTATED]'
                          : ''}
                      </td>
                      <td>{formatKindLabel(entry.kind)}</td>
                      <td>
                        <div className="mono" style={{ fontWeight: 500 }}>
                          {entry.tool_name}
                        </div>
                        <div className="panel-subtitle mono">{entry.role}</div>
                      </td>
                      <td>
                        <StatusBadge verdict={entry.verdict} />
                      </td>
                      <td className="mono">{entry.rule_id}</td>
                      <td className="mono tabular">{formatLatencyUs(entry.latency_us)}</td>
                      <td className="mono tabular">{formatUsd(entry.spend_usd)}</td>
                      <td>
                        <div className="pill-row">
                          {entry.taint_after.length === 0 ? (
                            <span className="pill-taint-muted">CLEAN</span>
                          ) : (
                            entry.taint_after.slice(0, 2).map((label) => (
                              <TaintPill key={label} label={label} highlight={false} />
                            ))
                          )}
                          {entry.taint_after.length > 2 && (
                            <span className="pill-taint-muted">
                              +{entry.taint_after.length - 2}
                            </span>
                          )}
                        </div>
                      </td>
                      <td className="mono">
                        {shortHash(entry.prev_hash, 6, 4)} -&gt; {shortHash(entry.entry_hash, 6, 4)}
                      </td>
                    </tr>
                    {isExpanded && (
                      <tr>
                        <td colSpan={9} style={{ backgroundColor: 'var(--bg-subtle)' }}>
                          <div className="inspector-stack" style={{ padding: '6px 4px' }}>
                            <div className="kv-grid-2">
                              <div className="kv-block">
                                <span className="kv-label">Timestamp (UTC)</span>
                                <span className="mono">{formatTimestamp(entry.timestamp)}</span>
                              </div>
                              <div className="kv-block">
                                <span className="kv-label">Arguments Summary</span>
                                <span className="mono">{entry.args_summary || '(none)'}</span>
                              </div>
                            </div>
                            <div className="kv-block">
                              <span className="kv-label">Rationale</span>
                              <span>{entry.reason}</span>
                            </div>
                            <div className="crypto-grid">
                              <div className="kv-block">
                                <span className="kv-label">Full prev_hash</span>
                                <div className="code-box">{entry.prev_hash}</div>
                              </div>
                              <div className="kv-block">
                                <span className="kv-label">Full entry_hash</span>
                                <div className="code-box">{entry.entry_hash}</div>
                              </div>
                            </div>
                          </div>
                        </td>
                      </tr>
                    )}
                  </Fragment>
                );
              })}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
