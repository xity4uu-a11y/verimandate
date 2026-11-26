import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import { App } from '../App';
import { SafeMarkdown } from '../components/SafeMarkdown';
import { VerimandateApiClient } from '../lib/apiClient';
import { OfflineForensicStore } from '../lib/fallbackData';

describe('Zero-XSS rendering and end-to-end Forensic Studio flows', () => {
  it('renders XSS payloads in SafeMarkdown strictly as inert text nodes', () => {
    const maliciousMarkdown = [
      '# Audit <script>window.__xss = true;</script>',
      '',
      '- **Payload:** `<img src=x onerror="window.__xss=true">`',
      '- Raw tag: <svg onload="alert(1)">test</svg>',
      '',
      '| Tool | Args |',
      '| --- | --- |',
      '| `shell.exec` | <script>alert(1)</script> |'
    ].join('\n');

    const { container } = render(<SafeMarkdown markdown={maliciousMarkdown} />);
    expect(container.querySelector('script')).toBeNull();
    expect(container.querySelector('img')).toBeNull();
    expect(container.querySelector('svg')).toBeNull();
    expect(container.textContent).toContain('<script>window.__xss = true;</script>');
    expect(container.textContent).toContain('<img src=x onerror="window.__xss=true">');
  });

  it('runs interactive offline flows across all 5 studio tabs without XSS or runtime errors', async () => {
    // Force offline fallback cleanly by rejecting fetch
    const fetchSpy = vi
      .spyOn(globalThis, 'fetch')
      .mockRejectedValue(new Error('Offline test mode'));

    const client = new VerimandateApiClient(new OfflineForensicStore());
    const { container } = render(<App client={client} />);

    // Wait for initial offline session load
    await waitFor(() => {
      expect(screen.getByText('Taint Flow Provenance Graph')).toBeInTheDocument();
    });
    expect(screen.getByText('Offline Preview')).toBeInTheDocument();

    // Tab 2: Human Co-Sign Gate — approve a pending item with an XSS-shaped note
    fireEvent.click(screen.getByRole('button', { name: /Human Co-Sign Gate/i }));
    await waitFor(() => {
      expect(screen.getByText('Human Co-Sign Gate (HITL)')).toBeInTheDocument();
    });

    const noteInputs = screen.getAllByPlaceholderText(/Verified refund/i);
    fireEvent.change(noteInputs[0], {
      target: { value: 'Verified <script>alert("xss")</script> ticket' }
    });
    const approveButtons = screen.getAllByRole('button', { name: /Approve & Ed25519 Co-Sign/i });
    fireEvent.click(approveButtons[0]);

    await waitFor(() => {
      expect(screen.getByText(/Ed25519 co-signed and appended/i)).toBeInTheDocument();
    });
    expect(container.querySelector('script')).toBeNull();

    // Tab 3: Flight Recorder & Tamper Test
    fireEvent.click(screen.getByRole('button', { name: /Flight Recorder/i }));
    await waitFor(() => {
      expect(screen.getByText(/Cryptographic Flight Recorder/i)).toBeInTheDocument();
    });

    fireEvent.click(screen.getByRole('button', { name: /Verify Offline Integrity/i }));
    await waitFor(() => {
      expect(screen.getByText(/VERIFIED INTEGRITY/i)).toBeInTheDocument();
    });

    fireEvent.click(screen.getByRole('button', { name: /Simulate 1-Bit Log Tamper/i }));
    await waitFor(() => {
      expect(screen.getByText(/TAMPERED — Integrity verification failed/i)).toBeInTheDocument();
    });

    // Tab 4: What-If Policy Replay Simulator
    fireEvent.click(screen.getByRole('button', { name: /What-If Policy Replay/i }));
    await waitFor(() => {
      expect(screen.getByText('What-If Policy Replay Simulator')).toBeInTheDocument();
    });

    fireEvent.click(screen.getByRole('button', { name: /MCP Lethal Trifecta Strict/i }));
    fireEvent.click(screen.getByRole('button', { name: /Run Policy Replay/i }));
    await waitFor(() => {
      expect(screen.getByText(/Before \/ After Verdict Diff/i)).toBeInTheDocument();
    });

    // Tab 5: EU AI Act / SOC2 Report
    fireEvent.click(screen.getByRole('button', { name: /EU AI Act \/ SOC2 Report/i }));
    await waitFor(() => {
      expect(screen.getByText(/EU AI Act & SOC 2 Cryptographic Assurance Report/i)).toBeInTheDocument();
    });
    expect(screen.getByRole('button', { name: /Copy Markdown/i })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /Download \.vmbox\.json/i })).toBeInTheDocument();

    // Trigger Run 5 Live MCP Attacks button in TopNav
    fireEvent.click(screen.getByRole('button', { name: /Run 5 Live MCP Attacks/i }));
    await waitFor(() => {
      expect(screen.getByText(/5\/5 attack chains intercepted/i)).toBeInTheDocument();
    });

    fetchSpy.mockRestore();
  });
});
