/** T11: pivot endpoint with ThreatFox (worker/api/graph/pivot.ts, shared/graph/normalize/pivot.ts). */
import { afterEach, beforeEach, describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { ctxFor, postCtx, jsonRes, mockFetch, type Handler } from './helpers';
import { onRequestPost as pivot } from '../worker/api/graph/pivot';
import { callInternal } from '../worker/_lib/internal';
import { costFor, resetRateLimitMemory } from '../worker/_lib/ratelimit';
import { resolve } from '../worker/routes';
import { makeEntity } from '../shared/graph/ids';
import { normalize } from '../shared/graph/normalize';
import { abusechDate, type PivotResult } from '../shared/graph/normalize/pivot';
import { planFor } from '../shared/graph/plan';
import { PIVOT_SOURCES, SRC } from '../shared/graph/sources';

type Fn = (c: never) => Response | Promise<Response>;
const call = async (query: Record<string, string>, env: Record<string, unknown> = {}) => {
  const res = await (pivot as unknown as Fn)(postCtx(`/api/graph/pivot?${new URLSearchParams(query)}`, { env }));
  const text = await res.text();
  return { status: res.status, text, body: JSON.parse(text) as { ok: boolean; data: PivotResult; error?: { code: string; message: string } } };
};
const KEY = { ABUSECH_AUTH_KEY: 'abuse-secret-value' };
const NAME = 'ThreatFox (malware IOCs)';
const tf = (fn: (body: Record<string, unknown>, init?: RequestInit) => Response): Handler => (u, init) =>
  u.hostname === 'threatfox-api.abuse.ch' ? fn(JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>, init) : undefined;
const ioc = (o: Record<string, unknown> = {}) => ({
  id: '41', ioc: 'evil.example', threat_type_desc: 'Botnet C2', malware_printable: 'Cobalt Strike', malware_malpedia: 'https://malpedia.caad.fkie.fraunhofer.de/details/win.cobalt_strike',
  confidence_level: 75, first_seen: '2020-12-08 13:36:27 UTC', last_seen: '2021-01-02 03:04:05 UTC', reference: 'https://example.org/report', ...o,
});

let mf: ReturnType<typeof mockFetch> | undefined;
beforeEach(() => resetRateLimitMemory());
afterEach(() => mf?.restore());

describe('pivot endpoint', () => {
  it('is routed, costs 2 and cannot be reached through callInternal', async () => {
    assert.ok(resolve('POST', '/api/graph/pivot').handler);
    assert.equal(costFor('/api/graph/pivot'), 4);
    const ctx = { request: new Request('https://app.test/api/phishing/urls'), env: {} as never, waitUntil: () => {} };
    const r = await callInternal(ctx, '/api/graph/pivot', { body: { source: 'threatfox', type: 'domain', value: 'evil.example' } });
    assert.equal(r.ok, false);
    if (!r.ok) assert.equal(r.code, 'BAD_REQUEST');
  });

  it('rejects an unknown source, type or value, and a type the source does not cover', async () => {
    mf = mockFetch([]);
    for (const q of [
      { source: 'nope', type: 'domain', value: 'evil.example' },
      { source: 'threatfox', type: 'planet', value: 'evil.example' },
      { source: 'threatfox', type: 'ip', value: 'not-an-ip' },
      { source: 'threatfox', type: 'email', value: 'a@evil.example' },
      { source: 'threatfox', type: 'domain', value: '' },
    ]) {
      const r = await call(q, KEY);
      assert.equal(r.status, 400, JSON.stringify(q));
      assert.equal(r.body.error?.code, 'INVALID_INPUT');
    }
    assert.equal(mf.calls.length, 0);
  });

  it('without a key the source is a skipped step, not a clean result', async () => {
    mf = mockFetch([]);
    const r = await call({ source: 'threatfox', type: 'domain', value: 'Evil.Example' });
    assert.equal(r.status, 200);
    assert.deepEqual(r.body.data.entity, { id: 'domain:evil.example', type: 'domain', value: 'evil.example' });
    assert.deepEqual(r.body.data.providers.map((p) => [p.name, p.ok, p.skipped, p.error]), [[NAME, false, true, 'No ABUSECH_AUTH_KEY configured']]);
    assert.equal(mf.calls.length, 0);
    const delta = normalize('pivot', r.body.data, { collectedAt: '2026-06-01T12:00:00.000Z' });
    assert.deepEqual(delta.edges, []);
    assert.deepEqual(delta.steps.map((s) => [s.status, s.detail, s.entityId, s.source]), [['skipped', 'No ABUSECH_AUTH_KEY configured', 'domain:evil.example', NAME]]);
  });

  it('a spent budget is a skipped step and no request is sent', async () => {
    mf = mockFetch([tf(() => jsonRes({ query_status: 'no_result' }))]);
    const env = { ...KEY, THREATFOX_DAILY: '1' };
    assert.equal((await call({ source: 'threatfox', type: 'domain', value: 'one.example' }, env)).body.data.providers[0].ok, true);
    const r = await call({ source: 'threatfox', type: 'domain', value: 'two.example' }, env);
    assert.equal(r.body.data.providers[0].skipped, true);
    assert.match(r.body.data.providers[0].error ?? '', /budget/i);
    assert.equal(mf.calls.length, 1);
  });

  it('"no result" is complete with zero edges', async () => {
    mf = mockFetch([tf(() => jsonRes({ query_status: 'no_result', data: 'Your search did not yield any results' }))]);
    const r = await call({ source: 'threatfox', type: 'domain', value: 'evil.example' }, KEY);
    assert.deepEqual(r.body.data.delta, { entities: [], edges: [], steps: [] });
    const delta = normalize('pivot', r.body.data, { collectedAt: '2026-06-01T12:00:00.000Z' });
    assert.deepEqual(delta.steps.map((s) => [s.status, s.result]), [['complete', 'ok']]);
  });

  it('any other status, or an HTTP error, is a failed step', async () => {
    mf = mockFetch([tf((b) => (b.search_term === 'a.example' ? jsonRes({ query_status: 'illegal_search_term' }) : new Response('', { status: 500 })))]);
    for (const value of ['a.example', 'b.example']) {
      const r = await call({ source: 'threatfox', type: 'domain', value }, KEY);
      const p = r.body.data.providers[0];
      assert.deepEqual([p.ok, p.skipped ?? false], [false, false], value);
      assert.deepEqual(r.body.data.delta.edges, []);
      assert.equal(normalize('pivot', r.body.data, { collectedAt: '2026-06-01T12:00:00.000Z' }).steps[0].status, 'failed');
    }
  });

  it('a hit yields a dated member_of_family edge and never the key', async () => {
    let sent: { body: Record<string, unknown>; key: string } | undefined;
    mf = mockFetch([tf((body, init) => {
      sent = { body, key: (init?.headers as Record<string, string>)['Auth-Key'] };
      return jsonRes({ query_status: 'ok', data: [ioc(), ioc({ id: '42', confidence_level: 100, first_seen: '2020-11-01 00:00:00 UTC', last_seen: null, reference: null }), ioc({ malware_printable: 'Unknown malware' })] });
    })]);
    const r = await call({ source: 'threatfox', type: 'domain', value: 'evil.example' }, KEY);
    assert.deepEqual(sent, { body: { query: 'search_ioc', search_term: 'evil.example', exact_match: true }, key: 'abuse-secret-value' });
    assert.ok(!r.text.includes('abuse-secret-value'));

    const { delta } = r.body.data;
    assert.deepEqual(delta.entities.map((e) => e.id).sort(), ['domain:evil.example', 'malware:cobalt strike']);
    assert.equal(delta.entities.find((e) => e.type === 'domain')!.attrs.threatfoxConfidence, 100);
    assert.equal(delta.entities.find((e) => e.type === 'malware')!.label, 'Cobalt Strike');
    assert.equal(delta.edges.length, 1);
    const [edge] = delta.edges;
    assert.deepEqual([edge.from, edge.relation, edge.to], ['domain:evil.example', 'member_of_family', 'malware:cobalt strike']);
    const [ev] = edge.evidence;
    assert.deepEqual([ev.source, ev.basis, ev.reliability], [SRC.threatfox, 'reported', 'high']);
    assert.deepEqual([ev.firstSeen, ev.lastSeen], ['2020-11-01T00:00:00.000Z', '2021-01-02T03:04:05.000Z']);
    assert.equal(ev.link, 'https://example.org/report');
  });

  // An exact search for a bare IP answers no_result (checked live 2026-11-21): IPs are searched without exact_match.
  it('an IP matches its ip:port indicators and no other address', async () => {
    let body: Record<string, unknown> | undefined;
    mf = mockFetch([tf((b) => {
      body = b;
      return jsonRes({ query_status: 'ok', data: [ioc({ ioc: '203.0.113.5:443', malware_printable: 'Emotet' }), ioc({ ioc: '203.0.113.50:80', malware_printable: 'QakBot' })] });
    })]);
    const r = await call({ source: 'threatfox', type: 'ip', value: '203.0.113.5' }, KEY);
    assert.equal(body?.exact_match, false);
    assert.deepEqual(r.body.data.delta.edges.map((e) => e.to), ['malware:emotet']);
  });
});

describe('pivot plumbing', () => {
  it('converts abuse.ch dates to ISO', () => {
    assert.equal(abusechDate('2020-12-08 13:36:27 UTC'), '2020-12-08T13:36:27.000Z');
    assert.equal(abusechDate('2020-12-08 13:36:27'), '2020-12-08T13:36:27.000Z');
    assert.equal(abusechDate('2019-01-19'), '2019-01-19T00:00:00.000Z');
    for (const bad of [null, undefined, '', 'yesterday', 12]) assert.equal(abusechDate(bad), null);
  });

  it('plans one pivot step per source that covers the entity type', () => {
    const now = Date.parse('2026-06-01T12:00:00Z');
    const steps = (type: Parameters<typeof makeEntity>[0], raw: string, expanded = {}) => planFor({ ...makeEntity(type, raw)!, expanded }, { now, deep: true }).filter((s) => s.normalizer === 'pivot');
    for (const [type, raw] of [['ip', '203.0.113.5'], ['domain', 'evil.example'], ['url', 'https://evil.example/a'], ['hash', 'a'.repeat(64)], ['email', 'a@evil.example'], ['malware', 'Emotet']] as const) {
      const want = PIVOT_SOURCES.filter((s) => s.types.includes(type)).map((s) => s.id);
      assert.deepEqual(steps(type, raw).map((s) => s.sourceId), want, type);
    }
    const s = steps('domain', 'evil.example').find((x) => x.sourceId === 'threatfox')!;
    assert.deepEqual([s.id, s.path, s.method, s.active, s.costly], ['threatfox:domain:evil.example', '/api/graph/pivot', 'POST', false, false]);
    assert.equal(s.params, undefined);
    assert.deepEqual(s.body, { source: 'threatfox', type: 'domain', value: 'evil.example' });
    assert.ok(!steps('domain', 'evil.example', { threatfox: new Date(now - 3_600_000).toISOString() }).some((x) => x.sourceId === 'threatfox'));
  });
});

describe('runner and pivots', () => {
  const NOW = Date.parse('2026-06-01T12:00:00Z');
  const seed = makeEntity('domain', 'evil.example')!;
  const run = async (providers: PivotResult['providers']) => {
    const { runSteps } = await import('../src/pages/investigate/runner');
    const data: PivotResult = { source: 'threatfox', entity: { id: seed.id, type: 'domain', value: seed.value }, delta: { entities: [], edges: [], steps: [] }, providers };
    const [step] = planFor(seed, { now: NOW }).filter((s) => s.sourceId === 'threatfox');
    const r = await runSteps({ entities: { [seed.id]: structuredClone(seed) }, edges: {} }, seed.id, [step], { api: async () => ({ data }), normalize, now: () => NOW, sleep: async () => {} });
    return { expanded: r.graph.entities[seed.id].expanded, statuses: r.steps.map((s) => s.status) };
  };

  it('a skipped or failed pivot is shown but does not count as an expand', async () => {
    assert.deepEqual(await run([{ name: 'ThreatFox (malware IOCs)', ok: false, ms: 0, skipped: true, error: 'No ABUSECH_AUTH_KEY configured' }]), { expanded: {}, statuses: ['skipped'] });
    assert.deepEqual(await run([{ name: 'ThreatFox (malware IOCs)', ok: false, ms: 3, error: 'Upstream provider timed out.' }]), { expanded: {}, statuses: ['failed'] });
  });

  it('an answered pivot stamps the entity', async () => {
    const r = await run([{ name: 'ThreatFox (malware IOCs)', ok: true, ms: 3 }]);
    assert.deepEqual(r, { expanded: { threatfox: new Date(NOW).toISOString() }, statuses: ['complete'] });
  });
});
