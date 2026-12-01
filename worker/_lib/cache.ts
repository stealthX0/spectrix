import { sha256Hex } from './providers';

/**
 * Thin wrapper over the Workers Cache API. Works without any binding; silently no-ops if the Cache API is unavailable
 * (e.g. under plain Node in tests).
 *
 * ONLY for public data that contains nothing a user submitted (today: the OpenPhish feed download). Lookup results are
 * never cached: they carry the indicators analysts look up, and the cache is shared by every user of the deployment.
 */
/**
 * Bump when the shape of any cached value changes. The Cache API outlives deployments, so without a
 * version an old Worker's entries (same key, old JSON shape) are served to the new code until their TTL ends.
 */
export const CACHE_VERSION = 'v3';

export interface CacheCtx { waitUntil(p: Promise<unknown>): void }

/** The stored key: the label before the first ':' followed by a SHA-256 of the whole logical key. */
export async function cacheKey(key: string): Promise<string> {
  const colon = key.indexOf(':');
  const label = colon > 0 ? key.slice(0, colon) : 'k';
  return `${label}:${await sha256Hex(key)}`;
}

export interface Cacheable<T> { value: T; /** seconds; 0 disables caching of this result */ ttl: number }

export async function cached<T>(
  ctx: CacheCtx,
  key: string,
  compute: () => Promise<Cacheable<T>>,
): Promise<{ value: T; hit: boolean }> {
  const store: Cache | undefined = typeof caches !== 'undefined' ? (caches as unknown as { default?: Cache }).default : undefined;
  if (!store) return { value: (await compute()).value, hit: false };

  const req = new Request(`https://cache.internal.invalid/${CACHE_VERSION}/${await cacheKey(key)}`);
  try {
    const hit = await store.match(req);
    if (hit) return { value: (await hit.json()) as T, hit: true };
  } catch { /* cache failures must never break a lookup */ }

  const { value, ttl } = await compute();
  if (ttl > 0) {
    try {
      const res = new Response(JSON.stringify(value), {
        headers: { 'content-type': 'application/json', 'cache-control': `public, max-age=${ttl}` },
      });
      ctx.waitUntil(store.put(req, res));
    } catch { /* ignore */ }
  }
  return { value, hit: false };
}

/** The stored value for `key` without computing anything (null when absent, expired or the Cache API is unavailable). */
export async function peekCached<T>(key: string): Promise<T | null> {
  const store: Cache | undefined = typeof caches !== 'undefined' ? (caches as unknown as { default?: Cache }).default : undefined;
  if (!store) return null;
  try {
    const hit = await store.match(new Request(`https://cache.internal.invalid/${CACHE_VERSION}/${await cacheKey(key)}`));
    return hit ? ((await hit.json()) as T) : null;
  } catch { return null; }
}
