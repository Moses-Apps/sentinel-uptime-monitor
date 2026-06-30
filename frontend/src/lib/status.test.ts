import { describe, it, expect } from 'vitest';
import { deriveHealth, formatDuration, stateLabel, timeAgo } from './status';
import type { Check, Endpoint } from '../api/client';

function endpoint(over: Partial<Endpoint> = {}): Endpoint {
  return {
    id: 'e1',
    profile_id: 'p1',
    name: 'API',
    kind: 'public',
    url: 'https://x.test',
    method: 'GET',
    expected_status_codes: [200],
    expected_body_regex: null,
    interval_seconds: 60,
    timeout_seconds: 10,
    request_headers: {},
    is_enabled: true,
    created_at: '2026-06-30T00:00:00Z',
    updated_at: '2026-06-30T00:00:00Z',
    ...over,
  };
}

function check(over: Partial<Check>): Check {
  return {
    id: Math.random().toString(36),
    endpoint_id: 'e1',
    checked_at: '2026-06-30T00:00:00Z',
    status: 'up',
    status_code: 200,
    latency_ms: 100,
    error: null,
    ...over,
  };
}

describe('deriveHealth', () => {
  it('returns unknown with no checks', () => {
    expect(deriveHealth(endpoint(), []).state).toBe('unknown');
  });

  it('reports disabled regardless of history', () => {
    const h = deriveHealth(endpoint({ is_enabled: false }), [check({ status: 'down' })]);
    expect(h.state).toBe('disabled');
  });

  it('uses the most recent check by timestamp, not array order', () => {
    const checks = [
      check({ checked_at: '2026-06-30T00:00:10Z', status: 'down' }),
      check({ checked_at: '2026-06-30T00:00:30Z', status: 'up' }),
      check({ checked_at: '2026-06-30T00:00:20Z', status: 'down' }),
    ];
    const h = deriveHealth(endpoint(), checks);
    expect(h.state).toBe('up');
    expect(h.last?.checked_at).toBe('2026-06-30T00:00:30Z');
  });

  it('collects finite latencies oldest→newest and drops nulls', () => {
    const checks = [
      check({ checked_at: '2026-06-30T00:00:30Z', latency_ms: 300 }),
      check({ checked_at: '2026-06-30T00:00:10Z', latency_ms: 100 }),
      check({ checked_at: '2026-06-30T00:00:20Z', latency_ms: null }),
    ];
    expect(deriveHealth(endpoint(), checks).latencies).toEqual([100, 300]);
  });
});

describe('stateLabel', () => {
  it('maps every state to a non-empty label', () => {
    expect(stateLabel('up')).toBe('Up');
    expect(stateLabel('down')).toBe('Down');
    expect(stateLabel('disabled')).toBe('Disabled');
    expect(stateLabel('unknown')).toBe('Unknown');
  });
});

describe('timeAgo', () => {
  const now = Date.parse('2026-06-30T12:00:00Z');
  it('formats recent and older times', () => {
    expect(timeAgo('2026-06-30T11:59:55Z', now)).toBe('just now');
    expect(timeAgo('2026-06-30T11:58:00Z', now)).toBe('2m ago');
    expect(timeAgo('2026-06-30T10:00:00Z', now)).toBe('2h ago');
  });
});

describe('formatDuration', () => {
  const now = Date.parse('2026-06-30T12:00:00Z');
  it('returns a dash for missing/invalid starts', () => {
    expect(formatDuration(null, now)).toBe('—');
    expect(formatDuration('not-a-date', now)).toBe('—');
  });
  it('formats seconds, minutes, and hours with the red threshold crossing', () => {
    expect(formatDuration('2026-06-30T11:59:48Z', now)).toBe('12s');
    expect(formatDuration('2026-06-30T11:55:48Z', now)).toBe('4m 12s'); // < 5m → yellow band
    expect(formatDuration('2026-06-30T11:53:30Z', now)).toBe('6m 30s'); // >= 5m → red band
    expect(formatDuration('2026-06-30T10:57:00Z', now)).toBe('1h 03m');
  });
  it('never goes negative for a future start', () => {
    expect(formatDuration('2026-06-30T12:00:30Z', now)).toBe('0s');
  });
});
