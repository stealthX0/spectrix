import { afterEach, describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { ctxFor, jsonRes, mockFetch, postCtx } from './helpers';
import { cacheKey } from '../worker/_lib/cache';
import { onRequestPost as ipLookup } from '../worker/api/ip/lookup';
import { onRequestPost as whois } from '../worker/api/domain/whois';
import { onRequestPost as fileHash } from '../worker/api/file/hash';
import { onRequestPost as ipqs } from '../worker/api/email/ipqs';
import { onRequestPost as usercheck } from '../worker/api/email/usercheck';
import { resetRateLimitMemory } from '../worker/_lib/ratelimit';

/** A stand-in for the Workers Cache API that records every read and write. */
function fakeCache() {
  const log = { reads: 0, writes: 0 };
  (globalThis as { caches?: unknown }).caches = {
    default: {
      match: async () => { log.reads++; return undefined; },
      put: async () => { log.writes++; },
    },
  };
  return log;
}

type Fn = (c: never) => Promise<Response>;
const run = async (h: unknown, ctx: object) => {
  const waits: Promise<unknown>[] = [];
  const res = await (h as Fn)({ ...ctx, waitUntil: (p: Promise<unknown>) => void waits.push(p) } as never);
  await Promise.all(waits);
  return res;
};

let mf: ReturnType<typeof mockFetch> | undefined;
afterEach(() => { mf?.restore(); delete (globalThis as { caches?: unknown }).caches; resetRateLimitMemory(); });

describe('lookup results are never cached', () => {
  const cases: [string, unknown, () => object][] = [
    ['IP lookup', ipLookup, () => postCtx('/api/ip/lookup?q=45.33.32.20')],
    ['WHOIS', whois, () => postCtx('/api/domain/whois?domain=suspicious-example.com')],
    ['file hash', fileHash, () => postCtx(`/api/file/hash?hash=${'a'.repeat(64)}`)],
    ['IPQS', ipqs, () => postCtx('/api/email/ipqs?email=victim.person%40example.org', { env: { IPQS_API_KEY: 'k123' } })],
    ['UserCheck', usercheck, () => postCtx('/api/email/usercheck?email=victim.person%40example.org', { env: { USERCHECK_API_KEY: 'uc' } })],
  ];

  for (const [name, handler, ctx] of cases) {
    it(`${name}: nothing is read from or written to the edge cache, and the response says no-store`, async () => {
      const log = fakeCache();
      mf = mockFetch([() => jsonRes({ success: true, valid: true, objectClassName: 'domain', ldhName: 'suspicious-example.com', events: [] })]);
      const res = await run(handler, ctx());
      assert.equal(log.reads, 0);
      assert.equal(log.writes, 0);
      assert.equal(res.headers.get('cache-control'), 'no-store');
      const body = await res.json() as { meta?: Record<string, unknown> };
      if (body.meta) assert.ok(!('cached' in body.meta), 'responses no longer carry a cache flag');
    });
  }

  it('the remaining cache helper (public feed only) hashes its keys', async () => {
    const k = await cacheKey('openphish:feed');
    assert.match(k, /^openphish:[0-9a-f]{64}$/);
    assert.match(await cacheKey('nolabel'), /^k:[0-9a-f]{64}$/);
  });
});
