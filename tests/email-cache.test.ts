import { afterEach, describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { ctxFor, postCtx, jsonRes, mockFetch } from './helpers';
import { onRequestPost as ipqs } from '../worker/api/email/ipqs';
import { onRequestPost as usercheck } from '../worker/api/email/usercheck';
import { EMAIL_CACHE_TTL_S } from '../worker/_lib/cache';
import { resetRateLimitMemory } from '../worker/_lib/ratelimit';

/** A stand-in for the Workers Cache API that records what is written. */
function fakeCache() {
  const puts: { key: string; cacheControl: string | null }[] = [];
  const store = {
    match: async () => undefined,
    put: async (req: Request, res: Response) => { puts.push({ key: req.url, cacheControl: res.headers.get('cache-control') }); },
  };
  (globalThis as { caches?: unknown }).caches = { default: store };
  return puts;
}

type Fn = (c: never) => Promise<Response>;
const run = async (h: unknown, path: string, env: Record<string, unknown>) => {
  const waits: Promise<unknown>[] = [];
  const ctx = { ...(postCtx(path, { env }) as object), waitUntil: (p: Promise<unknown>) => void waits.push(p) };
  const res = await (h as Fn)(ctx as never);
  await Promise.all(waits);
  return res;
};

let mf: ReturnType<typeof mockFetch> | undefined;
afterEach(() => { mf?.restore(); delete (globalThis as { caches?: unknown }).caches; resetRateLimitMemory(); });

describe('e-mail reputation cache', () => {
  const ADDRESS = 'Victim.Person@Example.org';

  it('IPQS: the cache key holds a SHA-256 of the address, never the address, and the TTL is short', async () => {
    const puts = fakeCache();
    mf = mockFetch([(u) => (u.hostname === 'www.ipqualityscore.com' ? jsonRes({ success: true, valid: true, fraud_score: 10 }) : undefined)]);
    const res = await run(ipqs, `/api/email/ipqs?email=${encodeURIComponent(ADDRESS)}`, { IPQS_API_KEY: 'k123' });
    assert.equal(res.status, 200);
    assert.equal(puts.length, 1);
    const key = decodeURIComponent(puts[0].key);
    assert.match(key, /ipqs:[0-9a-f]{64}$/);
    assert.ok(!/victim|person|example\.org|@/i.test(key), key);
    assert.equal(puts[0].cacheControl, `public, max-age=${EMAIL_CACHE_TTL_S}`);
    assert.ok(EMAIL_CACHE_TTL_S <= 3600);
  });

  it('UserCheck: the same rule applies', async () => {
    const puts = fakeCache();
    mf = mockFetch([(u) => (u.hostname === 'api.usercheck.com' ? jsonRes({ domain: 'example.org', mx: true, disposable: false }) : undefined)]);
    const res = await run(usercheck, `/api/email/usercheck?email=${encodeURIComponent(ADDRESS)}`, { USERCHECK_API_KEY: 'uc' });
    assert.equal(res.status, 200);
    const key = decodeURIComponent(puts[0].key);
    assert.match(key, /usercheck:[0-9a-f]{64}$/);
    assert.ok(!/victim|person|example\.org|@/i.test(key), key);
    assert.equal(puts[0].cacheControl, `public, max-age=${EMAIL_CACHE_TTL_S}`);
  });

  it('the same address in another letter case maps to the same entry', async () => {
    const puts = fakeCache();
    mf = mockFetch([(u) => (u.hostname === 'api.usercheck.com' ? jsonRes({ domain: 'example.org' }) : undefined)]);
    await run(usercheck, `/api/email/usercheck?email=${encodeURIComponent(ADDRESS)}`, { USERCHECK_API_KEY: 'uc' });
    await run(usercheck, `/api/email/usercheck?email=${encodeURIComponent(ADDRESS.toLowerCase())}`, { USERCHECK_API_KEY: 'uc' });
    assert.equal(puts[0].key, puts[1].key);
  });
});
