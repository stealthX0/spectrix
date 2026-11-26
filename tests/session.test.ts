import { afterEach, describe, it, mock } from 'node:test';
import assert from 'node:assert/strict';
import realWorker from '../worker/index';
import { issueSession, sessionTtlMs, SESSION_HEADER, verifySession } from '../worker/_lib/session';
import { resetRateLimitMemory } from '../worker/_lib/ratelimit';
import { jsonRes, mockFetch, TEST_SESSION_SECRET } from './helpers';

const SECRET = TEST_SESSION_SECRET;
const env = (extra: Record<string, unknown> = {}) => ({ ASSETS: { fetch: async () => new Response('asset') }, SESSION_SECRET: SECRET, ...extra }) as never;
const exec = { waitUntil: () => {}, passThroughOnException: () => {} } as never;
const lookup = (headers: Record<string, string> = {}) =>
  new Request('https://app.test/api/network/subnet', { method: 'POST', headers: { 'content-type': 'application/json', ...headers }, body: JSON.stringify({ cidr: '10.0.0.0/24' }) });
const issue = (headers: Record<string, string> = { origin: 'https://app.test' }) => new Request('https://app.test/api/session', { method: 'POST', headers });
const errorCode = async (res: Response) => ((await res.json()) as { error: { code: string; message: string } }).error;

let restore = () => {};
afterEach(() => { restore(); restore = () => {}; resetRateLimitMemory(); });

describe('page session tokens', () => {
  it('are issued to a page on this site and accepted on lookups', async () => {
    const res = await realWorker.fetch(issue(), env(), exec);
    assert.equal(res.status, 200);
    const { data } = (await res.json()) as { data: { token: string; expiresAt: number; ttlSeconds: number } };
    assert.equal(data.ttlSeconds, 15 * 60);
    assert.ok(data.expiresAt > Date.now());
    const ok = await realWorker.fetch(lookup({ [SESSION_HEADER]: data.token }), env(), exec);
    assert.equal(ok.status, 200);
  });

  it('are refused to requests without a matching Origin (pasted links, bare scripts, other sites)', async () => {
    for (const headers of [{}, { origin: 'https://evil.example' }] as Record<string, string>[]) {
      const res = await realWorker.fetch(issue(headers), env(), exec);
      assert.equal(res.status, 403);
      assert.equal((await errorCode(res)).code, 'SESSION_REQUIRED');
    }
    assert.equal((await realWorker.fetch(issue({ origin: 'https://partner.example' }), env({ ALLOWED_ORIGINS: 'https://partner.example' }), exec)).status, 200);
    assert.equal((await realWorker.fetch(new Request('https://app.test/api/session', { headers: { origin: 'https://app.test' } }), env(), exec)).status, 405);
  });

  it('a lookup without a token, or with an expired, forged or foreign one, is refused before anything runs', async () => {
    const m = mockFetch([]);
    restore = m.restore;
    const expired = (await issueSession(SECRET, Date.now() - 120_000, 60_000)).token;
    const valid = (await issueSession(SECRET, Date.now(), 60_000)).token;
    const [exp, nonce, sig] = valid.split('.');
    const cases: [string | null, string][] = [
      [null, 'missing'],
      [expired, 'expired'],
      [`${Number(exp) + 3_600_000}.${nonce}.${sig}`, 'lifetime extended'],
      [`${exp}.${nonce}.${sig.slice(0, -2)}AA`, 'signature changed'],
      [(await issueSession('another-secret-0123456789abcdefghij', Date.now(), 60_000)).token, 'signed with another key'],
      ['not-a-token', 'garbage'],
    ];
    for (const [token, label] of cases) {
      const res = await realWorker.fetch(lookup(token ? { [SESSION_HEADER]: token } : {}), env(), exec);
      assert.equal(res.status, 401, label);
      const err = await errorCode(res);
      assert.equal(err.code, 'SESSION_REQUIRED', label);
      if (label === 'expired') assert.match(err.message, /expired/);
    }
    assert.equal(m.calls.length, 0);
  });

  it('without SESSION_SECRET the API refuses lookups and says why, instead of running unprotected', async () => {
    for (const secret of [undefined, 'too-short']) {
      const res = await realWorker.fetch(lookup(), env({ SESSION_SECRET: secret }), exec);
      assert.equal(res.status, 503);
      assert.equal((await errorCode(res)).code, 'SESSION_NOT_CONFIGURED');
      assert.equal((await realWorker.fetch(issue(), env({ SESSION_SECRET: secret }), exec)).status, 503);
    }
  });

  it('the health probe and CORS preflight need no token, and preflight allows the token header', async () => {
    assert.equal((await realWorker.fetch(new Request('https://app.test/api/health'), env({ SESSION_SECRET: undefined }), exec)).status, 200);
    const pre = await realWorker.fetch(new Request('https://app.test/api/ip/lookup', { method: 'OPTIONS', headers: { origin: 'https://app.test' } }), env(), exec);
    assert.equal(pre.status, 204);
    assert.match(pre.headers.get('access-control-allow-headers') ?? '', new RegExp(SESSION_HEADER));
  });

  it('verifySession and the lifetime setting', async () => {
    const now = 1_000_000;
    const { token, expiresAt } = await issueSession(SECRET, now, 60_000);
    assert.equal(expiresAt, now + 60_000);
    assert.equal(await verifySession(SECRET, token, now + 59_999), 'ok');
    assert.equal(await verifySession(SECRET, token, now + 60_000), 'expired');
    assert.equal(await verifySession(SECRET, null, now), 'missing');
    assert.equal(await verifySession(SECRET, 'a.b', now), 'invalid');
    assert.equal(await verifySession(SECRET, 'x'.repeat(300), now), 'invalid');
    assert.notEqual((await issueSession(SECRET, now, 60_000)).token, token, 'every token has a fresh random nonce');
    assert.equal(sessionTtlMs({}), 15 * 60_000);
    assert.equal(sessionTtlMs({ SESSION_TTL_MIN: '5' }), 5 * 60_000);
    assert.equal(sessionTtlMs({ SESSION_TTL_MIN: '0' }), 15 * 60_000);
    assert.equal(sessionTtlMs({ SESSION_TTL_MIN: 'abc' }), 15 * 60_000);
  });
});

describe('browser session client', () => {
  it('fetches a token once, sends it with each call, and renews and retries once when the API refuses it', async () => {
    const { sessionFetch } = await import('../src/lib/session');
    let issued = 0;
    const seen: (string | null)[] = [];
    let refuseNext = false;
    const m = mock.method(globalThis, 'fetch', async (input: RequestInfo | URL, init?: RequestInit) => {
      const path = String(input);
      if (path === '/api/session') return jsonRes({ ok: true, data: { token: `t${++issued}`, expiresAt: 0, ttlSeconds: 900 } });
      seen.push(new Headers(init?.headers).get(SESSION_HEADER));
      if (refuseNext) { refuseNext = false; return jsonRes({ ok: false, error: { code: 'SESSION_REQUIRED', message: 'expired' } }, 401); }
      return jsonRes({ ok: true, data: {} });
    });
    restore = () => m.mock.restore();
    assert.equal((await sessionFetch('/api/a', { method: 'POST' })).status, 200);
    assert.equal((await sessionFetch('/api/b', { method: 'POST' })).status, 200);
    assert.deepEqual(seen, ['t1', 't1']);
    refuseNext = true;
    assert.equal((await sessionFetch('/api/c', { method: 'POST' })).status, 200);
    assert.deepEqual(seen, ['t1', 't1', 't1', 't2']);
    assert.equal(issued, 2);
  });
});
