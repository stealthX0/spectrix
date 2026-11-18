/** T12: URLhaus pivot (worker/_lib/intel/urlhausPivot.ts, urlhausDelta). */
import { afterEach, beforeEach, describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { ctxFor, postCtx, jsonRes, mockFetch, type Handler } from './helpers';
import { onRequestPost as pivot } from '../worker/api/graph/pivot';
import { resetRateLimitMemory } from '../worker/_lib/ratelimit';
import { normalize } from '../shared/graph/normalize';
import type { PivotResult } from '../shared/graph/normalize/pivot';
import { SRC } from '../shared/graph/sources';

type Fn = (c: never) => Response | Promise<Response>;
const call = async (type: string, value: string, env: Record<string, unknown> = { ABUSECH_AUTH_KEY: 'abuse-secret-value' }) => {
  const res = await (pivot as unknown as Fn)(postCtx(`/api/graph/pivot?${new URLSearchParams({ source: 'urlhaus', type, value })}`, { env }));
  const text = await res.text();
  return { status: res.status, text, data: (JSON.parse(text) as { data: PivotResult }).data };
};
const seen: { path: string; form: Record<string, string>; key: string }[] = [];
const uh = (fn: (path: string) => Response): Handler => (u, init) => {
  if (u.hostname !== 'urlhaus-api.abuse.ch') return undefined;
  seen.push({ path: u.pathname, form: Object.fromEntries(new URLSearchParams(String(init?.body ?? ''))), key: (init?.headers as Record<string, string>)['Auth-Key'] });
  return fn(u.pathname);
};
const steps = (data: PivotResult) => normalize('pivot', data, { collectedAt: '2026-06-01T12:00:00.000Z' }).steps;
const SHA = 'b'.repeat(64);
const MD5 = 'c'.repeat(32);

let mf: ReturnType<typeof mockFetch> | undefined;
beforeEach(() => { resetRateLimitMemory(); seen.length = 0; });
afterEach(() => mf?.restore());

describe('URLhaus pivot', () => {
  it('hash → delivering URLs, dated', async () => {
    mf = mockFetch([uh(() => jsonRes({ query_status: 'ok', urls: [
      { url: 'http://evil.example/a.exe', url_status: 'online', firstseen: '2024-01-02 03:04:05 UTC', lastseen: '2024-02-03 04:05:06 UTC', urlhaus_reference: 'https://urlhaus.abuse.ch/url/1/' },
      { url: 'not a url' },
    ] }))]);
    const { data, text } = await call('hash', SHA.toUpperCase());
    assert.deepEqual(seen, [{ path: '/v1/payload/', form: { sha256_hash: SHA }, key: 'abuse-secret-value' }]);
    assert.ok(!text.includes('abuse-secret-value'));
    assert.equal(data.delta.edges.length, 1);
    const [e] = data.delta.edges;
    assert.deepEqual([e.from, e.relation, e.to], ['url:http://evil.example/a.exe', 'delivers', `hash:${SHA}`]);
    const [ev] = e.evidence;
    assert.deepEqual([ev.source, ev.basis, ev.firstSeen, ev.lastSeen, ev.link], [SRC.urlhaus, 'reported', '2024-01-02T03:04:05.000Z', '2024-02-03T04:05:06.000Z', 'https://urlhaus.abuse.ch/url/1/']);
    assert.equal(steps(data)[0].status, 'complete');
  });

  it('an MD5 uses the md5 field and a SHA-1 is skipped without a request', async () => {
    mf = mockFetch([uh(() => jsonRes({ query_status: 'no_results' }))]);
    await call('hash', MD5);
    assert.deepEqual(seen.map((s) => s.form), [{ md5_hash: MD5 }]);
    const { data } = await call('hash', 'd'.repeat(40));
    assert.equal(seen.length, 1);
    assert.deepEqual(steps(data).map((s) => [s.status, s.detail]), [['skipped', 'URLhaus looks up MD5 and SHA-256 hashes only']]);
  });

  for (const [type, value] of [['domain', 'evil.example'], ['ip', '203.0.113.5']] as const) {
    it(`${type} → listed URLs on that host`, async () => {
      mf = mockFetch([uh(() => jsonRes({ query_status: 'ok', urls: [{ url: `http://${value}/x`, date_added: '2024-01-02 03:04:05 UTC', threat: 'malware_download', url_status: 'offline' }] }))]);
      const { data } = await call(type, value);
      assert.deepEqual(seen.map((s) => [s.path, s.form]), [['/v1/host/', { host: value }]]);
      const [e] = data.delta.edges;
      assert.deepEqual([e.from, e.relation, e.to], [`url:http://${value}/x`, 'hosted_on', `${type}:${value}`]);
      assert.deepEqual([e.evidence[0].source, e.evidence[0].basis, e.evidence[0].firstSeen], [SRC.urlhaus, 'reported', '2024-01-02T03:04:05.000Z']);
      assert.deepEqual(data.delta.entities.find((x) => x.type === 'url')!.tags, ['threat:malware_download']);
    });
  }

  it('url → payload hashes', async () => {
    mf = mockFetch([uh(() => jsonRes({ query_status: 'ok', urlhaus_reference: 'https://urlhaus.abuse.ch/url/9/', payloads: [
      { firstseen: '2024-03-04', response_sha256: SHA, response_md5: MD5, signature: 'Emotet', file_type: 'exe' },
      { response_md5: MD5 },
      { response_sha256: 'zz' },
    ] }))]);
    const { data } = await call('url', 'http://evil.example/a.exe');
    assert.deepEqual(seen.map((s) => [s.path, s.form]), [['/v1/url/', { url: 'http://evil.example/a.exe' }]]);
    assert.deepEqual(data.delta.edges.map((e) => [e.from, e.relation, e.to]).sort(), [
      ['url:http://evil.example/a.exe', 'delivers', `hash:${SHA}`],
      ['url:http://evil.example/a.exe', 'delivers', `hash:${MD5}`],
    ].sort());
    assert.equal(data.delta.edges[0].evidence[0].link, 'https://urlhaus.abuse.ch/url/9/');
    assert.equal(data.delta.edges.find((e) => e.to === `hash:${SHA}`)!.evidence[0].firstSeen, '2024-03-04T00:00:00.000Z');
  });

  it('caps at 25 results', async () => {
    mf = mockFetch([uh(() => jsonRes({ query_status: 'ok', urls: Array.from({ length: 40 }, (_, i) => ({ url: `http://evil.example/${i}` })) }))]);
    assert.equal((await call('domain', 'evil.example')).data.delta.edges.length, 25);
  });

  it('an empty result is complete; other answers fail; no key is skipped', async () => {
    mf = mockFetch([uh((path) => (path === '/v1/host/' ? jsonRes({ query_status: 'no_results' }) : jsonRes({ query_status: 'invalid_url' })))]);
    const empty = await call('domain', 'evil.example');
    assert.deepEqual(empty.data.delta, { entities: [], edges: [], steps: [] });
    assert.deepEqual(steps(empty.data).map((s) => [s.status, s.result]), [['complete', 'ok']]);
    assert.equal(steps((await call('url', 'http://evil.example/')).data)[0].status, 'failed');
    const calls = mf.calls.length;
    assert.deepEqual(steps((await call('domain', 'evil.example', {})).data).map((s) => [s.status, s.detail]), [['skipped', 'No ABUSECH_AUTH_KEY configured']]);
    assert.equal(mf.calls.length, calls);
  });
});
