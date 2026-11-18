import { afterEach, describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { ctxFor, jsonRes, mockFetch } from './helpers';
import { cacheKey } from '../worker/_lib/cache';
import { onRequestGet as ipLookup } from '../worker/api/ip/lookup';
import { onRequestGet as whois } from '../worker/api/domain/whois';
import { resetRateLimitMemory } from '../worker/_lib/ratelimit';

/** A stand-in for the Workers Cache API that records the keys written. */
function fakeCache() {
  const keys: string[] = [];
  const store = {
    match: async () => undefined,
    put: async (req: Request) => { keys.push(decodeURIComponent(req.url)); },
  };
  (globalThis as { caches?: unknown }).caches = { default: store };
  return keys;
}

const run = async (h: unknown, path: string) => {
  const waits: Promise<unknown>[] = [];
  const ctx = { ...(ctxFor(path) as object), waitUntil: (p: Promise<unknown>) => void waits.push(p) };
  const res = await (h as (c: never) => Promise<Response>)(ctx as never);
  await Promise.all(waits);
  return res;
};

let mf: ReturnType<typeof mockFetch> | undefined;
afterEach(() => { mf?.restore(); delete (globalThis as { caches?: unknown }).caches; resetRateLimitMemory(); });

describe('cache keys', () => {
  it('keep the endpoint label and hash everything else', async () => {
    const k = await cacheKey('ip:45.33.32.20:nnnn');
    assert.match(k, /^ip:[0-9a-f]{64}$/);
    assert.ok(!k.includes('45.33.32.20'));
    assert.equal(k, await cacheKey('ip:45.33.32.20:nnnn'));
    assert.notEqual(k, await cacheKey('ip:45.33.32.20:knnn'));
    assert.match(await cacheKey('nolabel'), /^k:[0-9a-f]{64}$/);
  });

  it('an IP lookup never writes the IP into the cache key', async () => {
    const keys = fakeCache();
    mf = mockFetch([() => jsonRes({})]);
    await run(ipLookup, '/api/ip/lookup?q=45.33.32.20');
    assert.ok(keys.length > 0);
    for (const key of keys) {
      assert.match(key, /\/ip:[0-9a-f]{64}$/);
      assert.ok(!key.includes('45.33.32.20'), key);
    }
  });

  it('a WHOIS lookup never writes the domain into the cache key', async () => {
    const keys = fakeCache();
    mf = mockFetch([() => jsonRes({ objectClassName: 'domain', ldhName: 'suspicious-example.com', events: [] })]);
    await run(whois, '/api/domain/whois?domain=suspicious-example.com');
    assert.ok(keys.length > 0);
    for (const key of keys) {
      assert.match(key, /\/rdap:[0-9a-f]{64}$/);
      assert.ok(!/suspicious-example/.test(key), key);
    }
  });
});
