/** T13: RIPEstat and urlscan pivots. */
import { afterEach, beforeEach, describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { ctxFor, postCtx, jsonRes, mockFetch, type Handler } from './helpers';
import { onRequestPost as pivot } from '../worker/api/graph/pivot';
import { resetRateLimitMemory } from '../worker/_lib/ratelimit';
import { normalize } from '../shared/graph/normalize';
import type { PivotResult } from '../shared/graph/normalize/pivot';
import { SRC } from '../shared/graph/sources';

type Fn = (c: never) => Response | Promise<Response>;
const call = async (source: string, type: string, value: string, env: Record<string, unknown> = {}) => {
  const res = await (pivot as unknown as Fn)(postCtx(`/api/graph/pivot?${new URLSearchParams({ source, type, value })}`, { env }));
  const text = await res.text();
  return { status: res.status, text, data: (JSON.parse(text) as { data: PivotResult }).data };
};
const steps = (data: PivotResult) => normalize('pivot', data, { collectedAt: '2026-06-01T12:00:00.000Z' }).steps;
const KEY = { URLSCAN_API_KEY: 'scan-secret-value' };

let mf: ReturnType<typeof mockFetch> | undefined;
beforeEach(() => resetRateLimitMemory());
afterEach(() => mf?.restore());

describe('RIPEstat pivot', () => {
  const ripe = (prefixes: unknown, holder: unknown = 'EXAMPLE-NET Example Networks'): Handler => (u) => {
    if (u.hostname !== 'stat.ripe.net') return undefined;
    assert.equal(u.searchParams.get('sourceapp'), 'spectrix');
    assert.equal(u.searchParams.get('resource'), 'AS64500');
    if (u.pathname === '/data/as-overview/data.json') return jsonRes({ data: { holder, announced: true } });
    if (u.pathname === '/data/announced-prefixes/data.json') return jsonRes({ data: { prefixes } });
    return undefined;
  };

  it('asn → holder and at most 25 prefixes, in at most 4 fetches', async () => {
    mf = mockFetch([ripe(Array.from({ length: 40 }, (_, i) => ({ prefix: `198.51.${i}.0/24` })))]);
    const { data } = await call('ripestat', 'asn', 'as64500');
    assert.ok(mf.calls.length <= 4);
    assert.equal(mf.calls.length, 2);
    assert.deepEqual(data.delta.edges, []);
    assert.deepEqual(data.delta.entities.map((e) => e.id), ['asn:AS64500']);
    const { holder, prefixes } = data.delta.entities[0].attrs;
    assert.equal(holder, 'EXAMPLE-NET Example Networks');
    assert.equal(String(prefixes).split(', ').length, 25);
    assert.ok(String(prefixes).startsWith('198.51.0.0/24, 198.51.1.0/24'));
    assert.deepEqual(steps(data).map((s) => [s.status, s.entityId]), [['complete', 'asn:AS64500']]);
  });

  it('an unknown ASN is complete and empty; an outage is a failed step', async () => {
    mf = mockFetch([ripe([], '')]);
    const empty = await call('ripestat', 'asn', 'AS64500');
    assert.deepEqual(empty.data.delta, { entities: [], edges: [], steps: [] });
    assert.equal(steps(empty.data)[0].status, 'complete');
    mf.restore();
    mf = mockFetch([() => new Response('', { status: 503 })]);
    assert.equal(steps((await call('ripestat', 'asn', 'AS64500')).data)[0].status, 'failed');
  });

  it('covers ASNs only', async () => {
    mf = mockFetch([]);
    assert.equal((await call('ripestat', 'domain', 'evil.example')).status, 400);
  });
});

describe('urlscan pivot', () => {
  const sent: { url: URL; key: string }[] = [];
  const scan = (results: unknown): Handler => (u, init) => {
    if (u.hostname !== 'urlscan.io') return undefined;
    sent.push({ url: u, key: (init?.headers as Record<string, string>)['API-Key'] });
    return jsonRes({ results });
  };
  const hit = (o: { domain?: string; ip?: string; asn?: string; time?: string; uuid?: string }) => ({
    task: { time: o.time ?? '2025-03-04T05:06:07.000Z', uuid: o.uuid ?? '0190a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5b', url: 'https://evil.example/login' },
    page: { domain: o.domain ?? 'evil.example', ip: o.ip ?? '203.0.113.5', asn: o.asn ?? 'AS64500', asnname: 'EXAMPLE-NET' },
    result: 'https://urlscan.io/api/v1/result/0190a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5b/',
  });
  beforeEach(() => { sent.length = 0; });

  it('without a key the step is skipped and nothing is sent', async () => {
    mf = mockFetch([]);
    const { data } = await call('urlscan', 'domain', 'evil.example');
    assert.deepEqual(steps(data).map((s) => [s.status, s.detail]), [['skipped', 'No URLSCAN_API_KEY configured']]);
    assert.equal(mf.calls.length, 0);
  });

  it('domain → dated resolves_to and announced_by, from one search request', async () => {
    mf = mockFetch([scan([
      hit({}),
      hit({ time: '2025-01-01T00:00:00.000Z', uuid: 'not-a-uuid' }),
      hit({ ip: '203.0.113.9', asn: 'AS64501', time: '2024-06-01T00:00:00Z' }),
      hit({ domain: 'other.example', ip: '198.51.100.1' }),
      { page: null },
    ])]);
    const { data, text } = await call('urlscan', 'domain', 'evil.example', KEY);
    assert.ok(mf.calls.length <= 4);
    assert.equal(mf.calls.length, 1);
    assert.equal(sent[0].url.pathname, '/api/v1/search/');
    assert.equal(sent[0].url.searchParams.get('q'), 'page.domain:"evil.example"');
    assert.equal(sent[0].key, 'scan-secret-value');
    assert.ok(!mf.calls.some((c) => c.includes('/result/')));
    assert.ok(!text.includes('scan-secret-value'));

    const edges = Object.fromEntries(data.delta.edges.map((e) => [`${e.from} ${e.relation} ${e.to}`, e.evidence[0]]));
    assert.deepEqual(Object.keys(edges).sort(), [
      'domain:evil.example resolves_to ip:203.0.113.5',
      'domain:evil.example resolves_to ip:203.0.113.9',
      'ip:203.0.113.5 announced_by asn:AS64500',
      'ip:203.0.113.9 announced_by asn:AS64501',
    ]);
    const ev = edges['domain:evil.example resolves_to ip:203.0.113.5'];
    assert.deepEqual([ev.source, ev.basis, ev.reliability], [SRC.urlscan, 'reported', 'medium']);
    assert.deepEqual([ev.firstSeen, ev.lastSeen], ['2025-01-01T00:00:00.000Z', '2025-03-04T05:06:07.000Z']);
    assert.equal(ev.link, 'https://urlscan.io/result/0190a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5b/');
    assert.equal(edges['ip:203.0.113.9 announced_by asn:AS64501'].lastSeen, '2024-06-01T00:00:00.000Z');
    assert.ok(!data.delta.entities.some((e) => e.id === 'domain:other.example'));
  });

  it('ip → domains seen on that address', async () => {
    mf = mockFetch([scan([hit({}), hit({ domain: 'second.example' }), hit({ ip: '203.0.113.99' })])]);
    const { data } = await call('urlscan', 'ip', '203.0.113.5', KEY);
    assert.equal(sent[0].url.searchParams.get('q'), 'page.ip:"203.0.113.5"');
    assert.deepEqual(data.delta.edges.map((e) => `${e.from} ${e.relation} ${e.to}`).sort(), [
      'domain:evil.example resolves_to ip:203.0.113.5',
      'domain:second.example resolves_to ip:203.0.113.5',
      'ip:203.0.113.5 announced_by asn:AS64500',
    ]);
  });

  it('no scans is complete and empty; a spent budget is skipped', async () => {
    mf = mockFetch([scan([])]);
    const env = { ...KEY, URLSCAN_RPM: '1' };
    const empty = await call('urlscan', 'domain', 'evil.example', env);
    assert.deepEqual(empty.data.delta, { entities: [], edges: [], steps: [] });
    assert.deepEqual(steps(empty.data).map((s) => [s.status, s.result]), [['complete', 'ok']]);
    const spent = steps((await call('urlscan', 'domain', 'two.example', env)).data)[0];
    assert.equal(spent.status, 'skipped');
    assert.match(spent.detail ?? '', /budget/i);
    assert.equal(mf.calls.length, 1);
  });

  it('has a daily cap under the free key\'s 1,000 searches a day', async () => {
    mf = mockFetch([scan([])]);
    const env = { ...KEY, URLSCAN_DAILY: '1' };
    assert.equal(steps((await call('urlscan', 'domain', 'one.example', env)).data)[0].status, 'complete');
    const spent = steps((await call('urlscan', 'domain', 'two.example', env)).data)[0];
    assert.equal(spent.status, 'skipped');
    assert.match(spent.detail ?? '', /daily request budget reached \(1\/day\)/i);
    assert.equal(mf.calls.length, 1);
  });
});
