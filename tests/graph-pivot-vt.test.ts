/** T18: VirusTotal relationship pivots (passive DNS resolutions, communicating files). */
import { afterEach, beforeEach, describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { ctxFor, postCtx, jsonRes, mockFetch, type Handler } from './helpers';
import { onRequestPost as pivot } from '../worker/api/graph/pivot';
import { resetRateLimitMemory } from '../worker/_lib/ratelimit';
import { normalize } from '../shared/graph/normalize';
import type { PivotResult } from '../shared/graph/normalize/pivot';
import { planFor } from '../shared/graph/plan';
import { makeEntity } from '../shared/graph/ids';
import { PIVOT_SOURCES, SRC } from '../shared/graph/sources';

type Fn = (c: never) => Response | Promise<Response>;
const call = async (source: string, type: string, value: string, env: Record<string, unknown> = {}) => {
  const res = await (pivot as unknown as Fn)(postCtx(`/api/graph/pivot?${new URLSearchParams({ source, type, value })}`, { env }));
  const text = await res.text();
  return { status: res.status, text, data: (JSON.parse(text) as { data: PivotResult }).data };
};
const AT = '2026-06-01T12:00:00.000Z';
const read = (data: PivotResult) => normalize('pivot', data, { collectedAt: AT });
const KEY = { VIRUSTOTAL_API_KEY: 'vt-secret-value' };
const SHA1 = 'a'.repeat(64);
const SHA2 = 'b'.repeat(64);

const sent: { path: string; limit: string | null; key: string }[] = [];
const vt = (reply: (u: URL) => Response): Handler => (u, init) => {
  if (u.hostname !== 'www.virustotal.com') return undefined;
  sent.push({ path: u.pathname, limit: u.searchParams.get('limit'), key: (init?.headers as Record<string, string>)['x-apikey'] });
  return reply(u);
};
const edgesOf = (data: PivotResult) => Object.fromEntries(data.delta.edges.map((e) => [`${e.from} ${e.relation} ${e.to}`, e.evidence]));

let mf: ReturnType<typeof mockFetch> | undefined;
beforeEach(() => { resetRateLimitMemory(); sent.length = 0; });
afterEach(() => mf?.restore());

describe('VirusTotal relationship pivots', () => {
  const VT = ['vt-files', 'vt-resolutions'];
  const planned = (type: 'domain' | 'ip' | 'url' | 'hash', value: string, opts: { deep?: boolean } = {}) =>
    planFor({ ...makeEntity(type, value)!, expanded: {} }, { now: Date.parse(AT), allowActive: true, ...opts });

  it('are planned only for a deep expand, for domains and IPs', () => {
    const vtIds = (steps: ReturnType<typeof planned>) => steps.map((s) => s.sourceId).filter((id) => VT.includes(id)).sort();
    assert.deepEqual(vtIds(planned('domain', 'evil.example')), []);
    assert.deepEqual(vtIds(planned('ip', '203.0.113.5')), []);
    assert.deepEqual(vtIds(planned('domain', 'evil.example', { deep: true })), VT);
    assert.deepEqual(vtIds(planned('ip', '203.0.113.5', { deep: true })), VT);
    assert.deepEqual(vtIds(planned('url', 'https://evil.example/a', { deep: true })), []);
    assert.deepEqual(vtIds(planned('hash', SHA1, { deep: true })), []);
    const step = planned('domain', 'evil.example', { deep: true }).find((s) => s.sourceId === 'vt-resolutions')!;
    assert.deepEqual([step.path, step.costly, step.active, step.normalizer], ['/api/graph/pivot', true, false, 'pivot']);
    assert.deepEqual([step.method, step.body], ['POST', { source: 'vt-resolutions', type: 'domain', value: 'evil.example' }]);
    assert.ok(PIVOT_SOURCES.filter((s) => VT.includes(s.id)).every((s) => s.costly && s.evidenceSource === SRC.virustotal));
  });

  it('without a key the step is skipped and nothing is sent', async () => {
    mf = mockFetch([]);
    const { data } = await call('vt-resolutions', 'domain', 'evil.example');
    assert.deepEqual(read(data).steps.map((s) => [s.status, s.detail, s.entityId]), [['skipped', 'No VIRUSTOTAL_API_KEY configured', 'domain:evil.example']]);
    assert.deepEqual(data.delta, { entities: [], edges: [], steps: [] });
    assert.equal(mf.calls.length, 0);
  });

  it('resolutions of a domain → dated resolves_to, one request', async () => {
    mf = mockFetch([vt(() => jsonRes({ data: [
      { id: 'x', type: 'resolution', attributes: { date: 1704164645, host_name: 'evil.example', ip_address: '203.0.113.5' } },
      { attributes: { date: 1685577600, host_name: 'EVIL.example', ip_address: '203.0.113.5' } },
      { attributes: { date: null, host_name: 'evil.example', ip_address: '2001:db8::1' } },
      { attributes: { date: 1704164645, host_name: 'unrelated.example', ip_address: '198.51.100.1' } },
      { attributes: { date: 1704164645, host_name: 'evil.example', ip_address: 'not an ip' } },
      { attributes: null },
      null,
    ] }))]);
    const { data, text } = await call('vt-resolutions', 'domain', 'Evil.Example', KEY);
    assert.deepEqual(sent, [{ path: '/api/v3/domains/evil.example/resolutions', limit: '40', key: 'vt-secret-value' }]);
    assert.ok(!text.includes('vt-secret-value'));

    const edges = edgesOf(data);
    assert.deepEqual(Object.keys(edges).sort(), ['domain:evil.example resolves_to ip:2001:db8::1', 'domain:evil.example resolves_to ip:203.0.113.5']);
    const [ev] = edges['domain:evil.example resolves_to ip:203.0.113.5'];
    assert.deepEqual([ev.source, ev.basis, ev.reliability], [SRC.virustotal, 'reported', 'medium']);
    assert.deepEqual([ev.firstSeen, ev.lastSeen], ['2023-06-01T00:00:00.000Z', '2024-01-02T03:04:05.000Z']);
    const [v6] = edges['domain:evil.example resolves_to ip:2001:db8::1'];
    assert.deepEqual([v6.firstSeen, v6.lastSeen], [null, null]);
    assert.ok(!data.delta.entities.some((e) => e.id === 'domain:unrelated.example'));
    assert.deepEqual(read(data).steps.map((s) => [s.label, s.status, s.result]), [['VirusTotal (passive DNS)', 'complete', 'ok']]);
  });

  it('resolutions of an IP use the ip_addresses collection', async () => {
    mf = mockFetch([vt(() => jsonRes({ data: [{ attributes: { date: 1704164645, host_name: 'evil.example', ip_address: '203.0.113.5' } }] }))]);
    const { data } = await call('vt-resolutions', 'ip', '203.0.113.5', KEY);
    assert.equal(sent[0].path, '/api/v3/ip_addresses/203.0.113.5/resolutions');
    assert.deepEqual(Object.keys(edgesOf(data)), ['domain:evil.example resolves_to ip:203.0.113.5']);
  });

  it('communicating files → communicates_with from each file, rated on the file', async () => {
    mf = mockFetch([vt(() => jsonRes({ data: [
      { id: SHA1, type: 'file', attributes: { sha256: SHA1.toUpperCase(), meaningful_name: ' loader.exe ', last_analysis_stats: { malicious: 41, suspicious: 1, harmless: 0, undetected: 28 }, popular_threat_classification: { suggested_threat_label: 'trojan.agenttesla/msil' } } },
      { id: SHA2, type: 'file', attributes: {} },
      { id: 'd41d8cd98f00b204e9800998ecf8427e', attributes: {} },
      { id: 'nonsense' },
      null,
    ] }))]);
    const { data } = await call('vt-files', 'domain', 'evil.example', KEY);
    assert.deepEqual(sent.map((s) => s.path), ['/api/v3/domains/evil.example/communicating_files']);

    const edges = edgesOf(data);
    assert.deepEqual(Object.keys(edges).sort(), [`hash:${SHA1} communicates_with domain:evil.example`, `hash:${SHA2} communicates_with domain:evil.example`]);
    const [ev] = edges[`hash:${SHA1} communicates_with domain:evil.example`];
    assert.deepEqual([ev.source, ev.basis, ev.detail, ev.link], [SRC.virustotal, 'reported', '41 of 70 engines flag the file', `https://www.virustotal.com/gui/file/${SHA1}`]);
    const file = data.delta.entities.find((e) => e.id === `hash:${SHA1}`)!;
    assert.deepEqual(file.attrs, { name: 'loader.exe', vtMalicious: 41, vtThreatLabel: 'trojan.agenttesla/msil' });
    assert.deepEqual(data.delta.entities.find((e) => e.id === `hash:${SHA2}`)!.attrs, { name: null, vtMalicious: null, vtThreatLabel: null });
    assert.equal(edges[`hash:${SHA2} communicates_with domain:evil.example`][0].detail, null);
    assert.ok(!data.delta.entities.some((e) => e.type === 'malware'), 'no family is inferred from a label');
    assert.deepEqual(data.delta.entities.find((e) => e.id === 'domain:evil.example')!.attrs, {});
  });

  it('draws on the virustotal budget once per call; a spent budget is a skipped step', async () => {
    mf = mockFetch([vt(() => jsonRes({ data: [] }))]);
    const env = { ...KEY, VIRUSTOTAL_RPM: '3' }; // 2 for pivots and link lookups, 1 held for attachment hash lookups
    assert.equal((await call('vt-resolutions', 'domain', 'one.example', env)).data.providers[0].ok, true);
    assert.equal((await call('vt-files', 'domain', 'one.example', env)).data.providers[0].ok, true);
    const third = await call('vt-resolutions', 'domain', 'two.example', env);
    assert.equal(third.status, 200);
    assert.deepEqual(read(third.data).steps.map((s) => s.status), ['skipped']);
    assert.match(third.data.providers[0].error ?? '', /budget reached \(2\/min, 1 more held for attachment lookups\)/i);
    assert.equal(mf.calls.length, 2, 'the third call sent nothing');
  });

  it('a 403 is a failed step that says the relationship is not on the public API', async () => {
    mf = mockFetch([vt(() => jsonRes({ error: { code: 'ForbiddenError', message: 'You are not authorized to perform the requested operation' } }, 403))]);
    const { status, data, text } = await call('vt-files', 'ip', '203.0.113.5', KEY);
    assert.equal(status, 200);
    assert.deepEqual(data.delta, { entities: [], edges: [], steps: [] });
    const steps = read(data).steps;
    assert.deepEqual(steps.map((s) => [s.label, s.status, s.entityId]), [['VirusTotal (communicating files)', 'failed', 'ip:203.0.113.5']]);
    assert.match(steps[0].detail ?? '', /communicating files are not available on the public API/);
    assert.ok(!text.includes('vt-secret-value'));
  });

  it('an unknown indicator (404) and an empty list are complete with no edges', async () => {
    mf = mockFetch([vt((u) => (u.pathname.includes('unknown.example') ? jsonRes({ error: { code: 'NotFoundError', message: 'Domain "unknown.example" not found' } }, 404) : jsonRes({ data: [] })))]);
    for (const value of ['unknown.example', 'quiet.example']) {
      const { data } = await call('vt-resolutions', 'domain', value, KEY);
      assert.deepEqual(data.delta, { entities: [], edges: [], steps: [] });
      assert.deepEqual(read(data).steps.map((s) => s.status), ['complete']);
    }
  });

  it('a 404 that does not name the indicator (a path VirusTotal does not serve) is a failed step, not a clean result', async () => {
    for (const body of [{ error: { code: 'NotFoundError', message: 'Resource not found.' } }, {}]) {
      mf?.restore();
      mf = mockFetch([vt(() => jsonRes(body, 404))]);
      const { data } = await call('vt-files', 'domain', 'evil.example', KEY);
      assert.deepEqual(read(data).steps.map((s) => [s.status, s.detail]), [['failed', 'VirusTotal does not serve the communicating files of this domain (HTTP 404).']]);
    }
  });

  it('other upstream errors are failed steps', async () => {
    mf = mockFetch([vt(() => jsonRes({}, 500))]);
    const { data } = await call('vt-resolutions', 'domain', 'evil.example', KEY);
    assert.deepEqual(read(data).steps.map((s) => [s.status, s.detail]), [['failed', 'VirusTotal returned HTTP 500.']]);
  });

  it('rejects entity types the source cannot be asked about', async () => {
    mf = mockFetch([]);
    assert.equal((await (pivot as unknown as Fn)(postCtx(`/api/graph/pivot?source=vt-files&type=hash&value=${SHA1}`, { env: KEY }) as never)).status, 400);
    assert.equal(mf.calls.length, 0);
  });
});
