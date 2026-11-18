/** T15: OTX pivot (passive DNS and pulses). */
import { afterEach, beforeEach, describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { ctxFor, postCtx, jsonRes, mockFetch, type Handler } from './helpers';
import { onRequestPost as pivot } from '../worker/api/graph/pivot';
import { resetRateLimitMemory } from '../worker/_lib/ratelimit';
import { applyAttribution } from '../shared/graph/attribution';
import { mergeDelta } from '../shared/graph/merge';
import { normalize } from '../shared/graph/normalize';
import type { PivotResult } from '../shared/graph/normalize/pivot';
import { planFor } from '../shared/graph/plan';
import { makeEntity } from '../shared/graph/ids';
import { SRC } from '../shared/graph/sources';
import { emptyGraph } from '../shared/graph/types';

type Fn = (c: never) => Response | Promise<Response>;
const call = async (type: string, value: string, env: Record<string, unknown> = {}) => {
  const res = await (pivot as unknown as Fn)(postCtx(`/api/graph/pivot?${new URLSearchParams({ source: 'otx', type, value })}`, { env }));
  const text = await res.text();
  return { status: res.status, text, data: (JSON.parse(text) as { data: PivotResult }).data };
};
const AT = '2026-06-01T12:00:00.000Z';
const read = (data: PivotResult) => normalize('pivot', data, { collectedAt: AT });
const KEY = { OTX_API_KEY: 'otx-secret-value' };
const ATTACK = { groups: [], software: [] };

const sent: { path: string; key: string }[] = [];
const otx = (o: { pulses?: unknown; pdns?: unknown }): Handler => (u, init) => {
  if (u.hostname !== 'otx.alienvault.com') return undefined;
  sent.push({ path: u.pathname, key: (init?.headers as Record<string, string>)['X-OTX-API-KEY'] });
  if (u.pathname.endsWith('/general')) return jsonRes({ indicator: 'x', pulse_info: { count: 0, pulses: o.pulses ?? [] } });
  if (u.pathname.endsWith('/passive_dns')) return jsonRes({ count: 0, passive_dns: o.pdns ?? [] });
  return undefined;
};

let mf: ReturnType<typeof mockFetch> | undefined;
beforeEach(() => { resetRateLimitMemory(); sent.length = 0; });
afterEach(() => mf?.restore());

describe('OTX pivot', () => {
  it('is planned for domains and IPs only', () => {
    const ids = (type: 'domain' | 'ip' | 'url' | 'hash', value: string) => planFor({ ...makeEntity(type, value)!, expanded: {} }, { now: Date.parse(AT), allowActive: true, deep: true }).map((s) => s.sourceId);
    assert.ok(ids('domain', 'evil.example').includes('otx'));
    assert.ok(ids('ip', '203.0.113.5').includes('otx'));
    assert.ok(!ids('url', 'https://evil.example/a').includes('otx'));
    assert.ok(!ids('hash', 'a'.repeat(64)).includes('otx'));
  });

  it('without a key the step is skipped and nothing is sent', async () => {
    mf = mockFetch([]);
    const { data } = await call('domain', 'evil.example');
    assert.deepEqual(read(data).steps.map((s) => [s.status, s.detail, s.entityId]), [['skipped', 'No OTX_API_KEY configured', 'domain:evil.example']]);
    assert.deepEqual(data.delta, { entities: [], edges: [], steps: [] });
    assert.equal(mf.calls.length, 0);
  });

  it('domain → dated resolves_to from passive DNS', async () => {
    mf = mockFetch([otx({ pdns: [
      { hostname: 'evil.example', address: '203.0.113.5', record_type: 'A', first: '2024-01-02T03:04:05', last: '2024-02-03T04:05:06' },
      { hostname: 'EVIL.example', address: '203.0.113.5', record_type: 'A', first: '2023-06-01T00:00:00', last: '2024-01-01T00:00:00' },
      { hostname: 'evil.example', address: '2001:db8::1', record_type: 'AAAA', first: '2025-01-01 10:00:00', last: null },
      { hostname: 'evil.example', address: 'cdn.other.example', record_type: 'CNAME', first: '2024-01-01T00:00:00', last: '2024-01-01T00:00:00' },
      { hostname: 'unrelated.example', address: '198.51.100.1', record_type: 'A' },
      null,
    ] })]);
    const { data, text } = await call('domain', 'evil.example', KEY);
    assert.deepEqual(sent.map((s) => s.path).sort(), ['/api/v1/indicators/domain/evil.example/general', '/api/v1/indicators/domain/evil.example/passive_dns']);
    assert.ok(sent.every((s) => s.key === 'otx-secret-value'));
    assert.ok(!text.includes('otx-secret-value'));

    const edges = Object.fromEntries(data.delta.edges.map((e) => [`${e.from} ${e.relation} ${e.to}`, e.evidence]));
    assert.deepEqual(Object.keys(edges).sort(), ['domain:evil.example resolves_to ip:2001:db8::1', 'domain:evil.example resolves_to ip:203.0.113.5']);
    const [ev] = edges['domain:evil.example resolves_to ip:203.0.113.5'];
    assert.deepEqual([ev.source, ev.basis, ev.reliability, ev.detail], [SRC.otxPdns, 'reported', 'medium', 'A']);
    assert.deepEqual([ev.firstSeen, ev.lastSeen], ['2023-06-01T00:00:00.000Z', '2024-02-03T04:05:06.000Z']);
    const [v6] = edges['domain:evil.example resolves_to ip:2001:db8::1'];
    assert.deepEqual([v6.firstSeen, v6.lastSeen], ['2025-01-01T10:00:00.000Z', null]);
    assert.ok(!data.delta.entities.some((e) => e.id === 'domain:unrelated.example'));
    assert.equal(data.delta.claims, undefined);
    assert.deepEqual(read(data).steps.map((s) => [s.status, s.result]), [['complete', 'ok']]);
  });

  it('asks about a subdomain as a hostname and an address by its family', async () => {
    mf = mockFetch([otx({ pdns: [{ hostname: 'a.example', address: '203.0.113.5', first: '2024-01-01T00:00:00Z', last: '2024-01-02T00:00:00+00:00' }, { hostname: 'b.example', address: '203.0.113.9' }] })]);
    await call('domain', 'login.evil.example', KEY);
    assert.ok(sent.every((s) => s.path.startsWith('/api/v1/indicators/hostname/login.evil.example/')));
    sent.length = 0;
    const { data } = await call('ip', '203.0.113.5', KEY);
    assert.ok(sent.every((s) => s.path.startsWith('/api/v1/indicators/IPv4/203.0.113.5/')));
    assert.deepEqual(data.delta.edges.map((e) => `${e.from} ${e.relation} ${e.to}`), ['domain:a.example resolves_to ip:203.0.113.5']);
    assert.deepEqual([data.delta.edges[0].evidence[0].firstSeen, data.delta.edges[0].evidence[0].lastSeen], ['2024-01-01T00:00:00.000Z', '2024-01-02T00:00:00.000Z']);
    sent.length = 0;
    await call('ip', '2001:db8::1', KEY);
    assert.ok(sent.every((s) => s.path.startsWith('/api/v1/indicators/IPv6/')));
  });

  it('pulses become tags and claims; an adversary alone does not create an actor node', async () => {
    mf = mockFetch([otx({ pulses: [
      { id: '1', name: 'Phishing  kit wave', adversary: 'Fancy Example', tags: ['phishing'] },
      { id: '2', name: 'Phishing kit wave', adversary: 'fancy example' },
      { id: '3', name: 'IOC dump', adversary: '' },
      { id: '4', name: '', adversary: 'x'.repeat(200) },
    ] })]);
    const { data } = await call('domain', 'evil.example', KEY);
    assert.deepEqual(data.delta.edges, []);
    assert.deepEqual(data.delta.entities.map((e) => [e.id, e.tags, e.attrs]), [['domain:evil.example', ['pulse:Phishing kit wave', 'pulse:IOC dump'], { otxPulses: 4 }]]);
    assert.deepEqual(data.delta.claims, [{ kind: 'actor', name: 'Fancy Example', source: SRC.otxPulse, subjectId: 'domain:evil.example', confidence: null }]);

    const delta = applyAttribution(emptyGraph(), read(data), ATTACK);
    assert.ok(!delta.entities.some((e) => e.type === 'actor'));
    assert.deepEqual(delta.edges, []);
    const graph = mergeDelta(emptyGraph(), delta, Date.parse(AT)).graph;
    assert.deepEqual(Object.keys(graph.entities), ['domain:evil.example']);
    assert.ok(graph.entities['domain:evil.example'].tags.includes('actor?:Fancy Example (OTX pulses)'));

    // A second, independent source naming the same actor is what makes the node.
    const second = applyAttribution(graph, { entities: [], edges: [], steps: read(data).steps, claims: [{ kind: 'actor', name: 'Fancy Example', source: SRC.threatfox, subjectId: 'domain:evil.example', confidence: 50 }] }, ATTACK);
    assert.deepEqual(second.edges.map((e) => [e.to, e.evidence.every((ev) => ev.basis === 'inferred')]), [['actor:fancy example', true]]);
  });

  it('nothing known is complete and empty; an outage is a failed step', async () => {
    mf = mockFetch([otx({})]);
    const empty = await call('domain', 'evil.example', KEY);
    assert.deepEqual(empty.data.delta, { entities: [], edges: [], steps: [] });
    assert.deepEqual(read(empty.data).steps.map((s) => s.status), ['complete']);
    mf.restore();
    mf = mockFetch([() => new Response('', { status: 503 })]);
    assert.deepEqual(read((await call('domain', 'two.example', KEY)).data).steps.map((s) => s.status), ['failed']);
  });

  it('draws the budget once per upstream request and is skipped when it is spent', async () => {
    mf = mockFetch([otx({})]);
    const env = { ...KEY, OTX_DAILY: '3' };
    assert.equal(read((await call('domain', 'one.example', env)).data).steps[0].status, 'complete');
    const spent = read((await call('domain', 'two.example', env)).data).steps[0];
    assert.equal(spent.status, 'skipped');
    assert.match(spent.detail ?? '', /budget/i);
    assert.equal(mf.calls.length, 2);
  });

  it('covers domains and IPs only', async () => {
    mf = mockFetch([]);
    assert.equal((await call('hash', 'a'.repeat(64), KEY)).status, 400);
  });
});
