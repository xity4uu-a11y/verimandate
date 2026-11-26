import { useState } from 'react';
import { copyTextToClipboard, downloadTextFile } from '../lib/exportUtils';
import { formatTimestamp } from '../lib/format';
import type { ComplianceReport, FlightRecorderBundle } from '../types/api';
import { CheckIcon, CopyIcon, DownloadIcon } from './Icons';
import { SafeMarkdown } from './SafeMarkdown';
import { StatusBadge } from './StatusBadge';

interface ComplianceViewProps {
  bundle: FlightRecorderBundle;
  report: ComplianceReport | null;
  loading: boolean;
}

export function ComplianceView({ bundle, report, loading }: ComplianceViewProps) {
  const [copiedMd, setCopiedMd] = useState(false);

  const handleCopyMarkdown = async () => {
    if (!report) return;
    const ok = await copyTextToClipboard(report.summary_markdown);
    if (ok) {
      setCopiedMd(true);
      setTimeout(() => setCopiedMd(false), 1800);
    }
  };

  const handleDownloadMd = () => {
    if (!report) return;
    downloadTextFile(
      `verimandate-assurance-${bundle.session_id}.md`,
      report.summary_markdown,
      'text/markdown;charset=utf-8'
    );
  };

  const handleDownloadVmbox = () => {
    downloadTextFile(
      `${bundle.session_id}.vmbox.json`,
      JSON.stringify(bundle, null, 2),
      'application/json;charset=utf-8'
    );
  };

  if (loading && !report) {
    return (
      <section className="panel">
        <div className="empty-state">Generating cryptographic compliance assurance report...</div>
      </section>
    );
  }

  if (!report) {
    return (
      <section className="panel">
        <div className="empty-state">Compliance assurance data unavailable for this session.</div>
      </section>
    );
  }

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '16px' }}>
      {/* Executive Assurance Header & Export Controls */}
      <section className="panel" aria-label="EU AI Act and SOC2 Compliance Assurance Report">
        <div className="panel-header">
          <div className="panel-title-group">
            <h2 className="panel-title">EU AI Act &amp; SOC 2 Cryptographic Assurance Report</h2>
            <p className="panel-subtitle">
              {report.framework} · Generated {formatTimestamp(report.generated_at)}
            </p>
          </div>

          <div className="action-row">
            <StatusBadge
              verdict={
                report.cryptographic_status.toLowerCase().includes('verif') ||
                report.cryptographic_status.toLowerCase().includes('pass')
                  ? 'verified'
                  : 'tampered'
              }
              label={report.cryptographic_status}
            />
            <button type="button" className="btn" onClick={handleCopyMarkdown}>
              {copiedMd ? <CheckIcon size={13} /> : <CopyIcon size={13} />}
              <span>{copiedMd ? 'Copied Markdown' : 'Copy Markdown'}</span>
            </button>
            <button type="button" className="btn" onClick={handleDownloadMd}>
              <DownloadIcon size={13} />
              <span>Download .md</span>
            </button>
            <button type="button" className="btn btn-primary" onClick={handleDownloadVmbox}>
              <DownloadIcon size={13} />
              <span>Download .vmbox.json</span>
            </button>
          </div>
        </div>

        <div className="panel-body" style={{ display: 'flex', flexDirection: 'column', gap: '16px' }}>
          {/* 3 Regulatory Attestation Cards */}
          <div className="compliance-grid">
            <div className="attestation-card">
              <span className="kv-label">EU AI Act — Article 12</span>
              <span className="attestation-title">Automatic Logging &amp; Record-Keeping</span>
              <span className="attestation-body">{report.eu_ai_act_article_12}</span>
            </div>

            <div className="attestation-card">
              <span className="kv-label">EU AI Act — Article 14</span>
              <span className="attestation-title">Human Oversight &amp; Co-Sign Control</span>
              <span className="attestation-body">{report.eu_ai_act_article_14}</span>
            </div>

            <div className="attestation-card">
              <span className="kv-label">SOC 2 Type II — CC6 / CC7</span>
              <span className="attestation-title">Logical Access &amp; Anomaly Detection</span>
              <span className="attestation-body">{report.soc2_cc6_cc7}</span>
            </div>
          </div>

          {/* Cryptographic Anchors */}
          <div className="crypto-grid">
            <div className="kv-block">
              <span className="kv-label">Session Merkle Root</span>
              <div className="code-box">{bundle.merkle_root}</div>
            </div>
            <div className="kv-block">
              <span className="kv-label">Ed25519 Recorder Public Key</span>
              <div className="code-box">{bundle.recorder_pubkey_hex}</div>
            </div>
          </div>
        </div>
      </section>

      {/* Safe Markdown Evidence Preview */}
      <section className="panel" aria-label="Assurance Evidence Markdown Preview">
        <div className="panel-header">
          <div className="panel-title-group">
            <h2 className="panel-title">Audit Evidence Document</h2>
            <p className="panel-subtitle">
              Rendered deterministically via pure React AST nodes (zero raw HTML injection).
            </p>
          </div>
          <span className="nav-pill mono">{bundle.session_id}.md</span>
        </div>

        <div className="panel-body">
          <SafeMarkdown markdown={report.summary_markdown} />
        </div>
      </section>
    </div>
  );
}
