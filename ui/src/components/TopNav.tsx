import { useState } from 'react';
import { copyTextToClipboard } from '../lib/exportUtils';
import type { ConnectionMode, HealthResponse } from '../types/api';
import {
  BoltIcon,
  BrandShieldIcon,
  CheckIcon,
  KeyIcon,
  MoonIcon,
  PlayIcon,
  SunIcon
} from './Icons';

interface TopNavProps {
  health: HealthResponse | null;
  mode: ConnectionMode;
  theme: 'light' | 'dark';
  runningRedTeam: boolean;
  onToggleTheme: () => void;
  onRunRedTeam: () => void;
}

export function TopNav({
  health,
  mode,
  theme,
  runningRedTeam,
  onToggleTheme,
  onRunRedTeam
}: TopNavProps) {
  const [copiedKey, setCopiedKey] = useState(false);

  const fingerprint = health?.key_fingerprint ?? 'ed25519:loading';
  const pubkey = health?.pubkey_hex ?? '';

  const handleCopyKey = async () => {
    if (!pubkey) return;
    const ok = await copyTextToClipboard(pubkey);
    if (ok) {
      setCopiedKey(true);
      setTimeout(() => setCopiedKey(false), 1800);
    }
  };

  return (
    <header className="topnav">
      <div className="topnav-left">
        <div className="brand-lockup">
          <span className="brand-mark">
            <BrandShieldIcon size={16} />
          </span>
          <div className="brand-title-col">
            <span className="brand-name">verimandate</span>
            <span className="brand-sub">Forensic Studio v{health?.version ?? '1.0.0'}</span>
          </div>
        </div>

        <button
          type="button"
          className="nav-pill nav-pill-btn mono"
          onClick={handleCopyKey}
          title={pubkey ? `Click to copy Ed25519 public key: ${pubkey}` : 'Ed25519 signing key'}
        >
          {copiedKey ? <CheckIcon size={13} /> : <KeyIcon size={13} />}
          <span>{copiedKey ? 'Copied Ed25519 Pubkey' : fingerprint}</span>
        </button>

        <span className="nav-pill tabular">
          <BoltIcon size={13} />
          <span>0 LLM tokens · &lt; 0.3ms Firewall</span>
        </span>
      </div>

      <div className="topnav-right">
        <span
          className="nav-pill"
          title={
            mode === 'live'
              ? 'Connected to live Rust Axum verimandate daemon'
              : 'Running interactive offline cryptographic preview'
          }
        >
          <span
            className={`status-dot ${mode === 'live' ? 'status-dot-live' : 'status-dot-offline'}`}
          />
          <span>{mode === 'live' ? 'Live Rust Daemon' : 'Offline Preview'}</span>
        </span>

        <button
          type="button"
          className="btn btn-primary"
          onClick={onRunRedTeam}
          disabled={runningRedTeam}
        >
          <PlayIcon size={13} />
          <span>{runningRedTeam ? 'Executing 5 Attack Chains...' : 'Run 5 Live MCP Attacks'}</span>
        </button>

        <button
          type="button"
          className="btn btn-icon"
          onClick={onToggleTheme}
          aria-label={theme === 'light' ? 'Switch to dark mode' : 'Switch to light mode'}
          title={theme === 'light' ? 'Switch to dark mode' : 'Switch to light mode'}
        >
          {theme === 'light' ? <MoonIcon size={15} /> : <SunIcon size={15} />}
        </button>
      </div>
    </header>
  );
}
