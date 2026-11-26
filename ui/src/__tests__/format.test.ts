import { describe, expect, it } from 'vitest';
import {
  computeNewTaintLabels,
  extractMandateInfo,
  formatKindLabel,
  formatLatencyUs,
  formatTimestamp,
  formatUsd,
  formatVerdictLabel,
  getVerdictTone,
  shortHash
} from '../lib/format';

describe('format utilities', () => {
  it('formats USD currency consistently', () => {
    expect(formatUsd(0)).toBe('$0.00');
    expect(formatUsd(450)).toBe('$450.00');
    expect(formatUsd(2400.5)).toBe('$2,400.50');
    expect(formatUsd(Number.NaN)).toBe('$0.00');
  });

  it('formats microsecond and millisecond firewall latencies', () => {
    expect(formatLatencyUs(84)).toBe('84 us');
    expect(formatLatencyUs(299.4)).toBe('299 us');
    expect(formatLatencyUs(1250)).toBe('1.25 ms');
    expect(formatLatencyUs(-5)).toBe('0 us');
  });

  it('abbreviates long SHA-256 digests safely', () => {
    const hash = 'a'.repeat(64);
    expect(shortHash(hash, 8, 4)).toBe('aaaaaaaa...aaaa');
    expect(shortHash('short')).toBe('short');
    expect(shortHash('')).toBe('--');
  });

  it('formats ISO timestamps in UTC', () => {
    expect(formatTimestamp('2026-11-26T10:14:01.102Z')).toBe('2026-11-26 10:14:01 UTC');
    expect(formatTimestamp('not-a-date')).toBe('not-a-date');
  });

  it('maps verdicts to semantic tones and uppercase labels', () => {
    expect(getVerdictTone('allow')).toBe('pass');
    expect(getVerdictTone('cosigned_allow')).toBe('pass');
    expect(getVerdictTone('require_approval')).toBe('warn');
    expect(getVerdictTone('deny')).toBe('fail');
    expect(getVerdictTone('cosigned_deny')).toBe('fail');
    expect(getVerdictTone('info')).toBe('neutral');

    expect(formatVerdictLabel('require_approval')).toBe('CO-SIGN REQUIRED');
    expect(formatVerdictLabel('cosigned_allow')).toBe('CO-SIGNED ALLOW');
    expect(formatKindLabel('rug_pull_detected')).toBe('Rug-Pull Detected');
  });

  it('extracts mandate metadata from flat and nested shapes', () => {
    const flat = extractMandateInfo({
      name: 'fintech-payment-mandate',
      version: '1.0.0',
      max_spend_usd: 500,
      issuer: 'verimandate-authority',
      invariants: ['cap $500']
    });
    expect(flat.name).toBe('fintech-payment-mandate');
    expect(flat.maxSpendUsd).toBe(500);
    expect(flat.invariants).toEqual(['cap $500']);

    const nested = extractMandateInfo({
      mandate: {
        name: 'nested-hipaa',
        max_spend_usd: 100
      }
    });
    expect(nested.name).toBe('nested-hipaa');
    expect(nested.maxSpendUsd).toBe(100);
  });

  it('computes newly added taint labels accurately', () => {
    expect(
      computeNewTaintLabels(
        ['UNTRUSTED_WEB'],
        ['UNTRUSTED_WEB', 'PII_RESTRICTED', 'HIGH_VALUE_SPEND']
      )
    ).toEqual(['PII_RESTRICTED', 'HIGH_VALUE_SPEND']);
  });
});
