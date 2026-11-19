/**
 * Every lookup takes its input (IP, domain, hostname, URL, e-mail address, hash, CIDR…) in a JSON POST body, never in
 * the query string, so the indicator stays out of request URLs (Cloudflare logs and traces, proxies, browser history).
 */
import { afterEach, describe, it } from 'node:test';
import assert from 'node:assert/strict';
import worker from '../worker/index';
import { resolve } from '../worker/routes';
import { bodyParams, PARAMS_BODY_MAX_BYTES } from '../worker/_lib/input';
import { callInternal } from '../worker/_lib/internal';
import { resetRateLimitMemory } from '../worker/_lib/ratelimit';
import { planFor } from '../shared/graph/plan';
import { makeEntity } from '../shared/graph/ids';
import { jsonRes, mockFetch } from './helpers';

const env = { ASSETS: { fetch: async () => new Response('asset') } } as never;
const exec = { waitUntil: () => {}, passThroughOnException: () => {} } as never;
const BODY_ONLY = [
  '/api/url/lookup', '/api/email/ipqs', '/api/email/usercheck', '/api/graph/pivot',
  '/api/ip/lookup', '/api/dns/lookup', '/api/dns/propagation', '/api/domain/whois', '/api/domain/ssl', '/api/domain/http',
  '/api/email/auth', '/api/file/hash', '/api/network/latency', '/api/network/subnet', '/api/util/ip-convert', '/api/util/ip-range',
];
const post = (path: string, body: string, query = '') =>
  new Request(`https://app.test${path}${query}`, { method: 'POST', headers: { 'content-type': 'application/json' }, body });

let restore = () => {};
afterEach(() => { restore(); restore = () => {}; resetRateLimitMemory(); });

describe('lookups take their input in a POST body', () => {
  it('have no GET route, and a GET with the indicator in the query string is refused before any lookup', async () => {
    const m = mockFetch([]);
    restore = m.restore;
    for (const path of BODY_ONLY) {
      assert.equal(resolve('GET', path).handler, null, path);
      assert.ok(resolve('POST', path).handler, path);
      const res = await worker.fetch(new Request(`https://app.test${path}?email=victim@example.org&q=https://example.org/reset?token=abc&value=x&domain=example.org&name=example.org&target=example.org&hash=${'a'.repeat(64)}&cidr=10.0.0.0/8`), env, exec);
      assert.equal(res.status, 405, path);
    }
    assert.equal(m.calls.length, 0);
  });

  it('ignore an indicator sent in the query string of a POST', async () => {
    const m = mockFetch([]);
    restore = m.restore;
    const res = await worker.fetch(post('/api/email/usercheck', '{}', '?email=victim@example.org'), { ...(env as object), USERCHECK_API_KEY: 'k' } as never, exec);
    assert.equal(res.status, 400);
    assert.equal(m.calls.length, 0);
  });

  it('answer from the body', async () => {
    const m = mockFetch([(u) => (u.hostname === 'api.usercheck.com' ? jsonRes({ status: 200, email: 'a@example.org', domain: 'example.org', mx: true, disposable: false }) : undefined)]);
    restore = m.restore;
    const res = await worker.fetch(post('/api/email/usercheck', JSON.stringify({ email: 'a@example.org' })), { ...(env as object), USERCHECK_API_KEY: 'k' } as never, exec);
    assert.equal(res.status, 200);
    assert.equal(((await res.json()) as { data: { email: string } }).data.email, 'a@example.org');
  });
});

describe('bodyParams', () => {
  it('reads string, number and boolean fields and drops everything else', async () => {
    const u = await bodyParams(post('/x', JSON.stringify({ q: 'https://example.org/a', active: 0, deep: true, nested: { a: 1 }, list: [1] })));
    assert.deepEqual(Object.fromEntries(u.searchParams), { q: 'https://example.org/a', active: '0', deep: 'true' });
  });

  it('treats an empty body as no parameters and ignores the query string', async () => {
    assert.equal((await bodyParams(post('/x', '', '?q=https://example.org'))).search, '');
  });

  it('rejects a body that is not a JSON object, and one over the size cap', async () => {
    for (const bad of ['not json', '[1,2]', '"text"', 'null']) {
      await assert.rejects(bodyParams(post('/x', bad)), (e: { status?: number }) => e.status === 400, bad);
    }
    await assert.rejects(bodyParams(post('/x', JSON.stringify({ q: 'a'.repeat(PARAMS_BODY_MAX_BYTES) }))), (e: { status?: number }) => e.status === 413);
  });
});

describe('internal calls and graph steps', () => {
  it('an internal e-mail lookup works with a body and no longer with query parameters', async () => {
    const m = mockFetch([(u) => (u.hostname === 'api.usercheck.com' ? jsonRes({ status: 200, email: 'a@example.org', domain: 'example.org' }) : undefined)]);
    restore = m.restore;
    const ctx = { request: new Request('https://app.test/api/phishing/sender', { method: 'POST' }), env: { USERCHECK_API_KEY: 'k' } as never, waitUntil: () => {} };
    assert.equal((await callInternal(ctx, '/api/email/usercheck', { body: { email: 'a@example.org' } })).ok, true);
    assert.equal((await callInternal(ctx, '/api/email/usercheck', { params: { email: 'a@example.org' } })).ok, false);
  });

  it('graph steps for URLs, addresses and pivots carry the value in the body, never in params', () => {
    const now = Date.parse('2026-06-01T12:00:00Z');
    for (const [type, value] of [['url', 'https://example.org/reset?token=abc'], ['email', 'victim@example.org'], ['domain', 'example.org']] as const) {
      const steps = planFor({ ...makeEntity(type, value)!, expanded: {} }, { now, allowActive: true, deep: true });
      for (const s of steps.filter((x) => BODY_ONLY.includes(x.path))) {
        for (const one of [s, ...(s.fallback ? [s.fallback] : [])]) {
          assert.equal(one.method, 'POST', one.id);
          assert.equal(one.params, undefined, one.id);
          assert.ok(one.body, one.id);
        }
      }
    }
  });
});
