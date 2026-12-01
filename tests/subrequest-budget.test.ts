/**
 * Subrequest budget of POST /api/phishing/urls: the Workers Free plan allows 50 subrequests per invocation.
 *
 * Every outbound fetch is counted for a deliberately worst-case investigation: every provider key configured and every
 * provider answering, a cold isolate (OpenPhish and every threat feed downloaded), urlscan without a stored verdict
 * (a second request), and, when "Visit the links" is ticked, a link that redirects through 8 different domains, so the
 * trace runs to its hop limit and the final destination gets its own full lookup.
 *
 * RDAP is fetched with redirect: 'follow' and rdap.org always redirects to the registry's RDAP server; on Cloudflare
 * every followed redirect is another subrequest, so each RDAP call is counted as 2.
 */
import { beforeEach, describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { ctxFor, jsonRes, mockFetch } from './helpers';
import { feedWorld } from './fixtures/feeds';
import { resetFeedMemory } from '../worker/_lib/feeds';
import { resetRateLimitMemory } from '../worker/_lib/ratelimit';
import { onRequestPost as phishingUrls } from '../worker/api/phishing/urls';

const FREE_PLAN_SUBREQUESTS = 50;
const KEYS = { VIRUSTOTAL_API_KEY: 'k', GOOGLE_SAFE_BROWSING_API_KEY: 'k', PULSEDIVE_API_KEY: 'k', ABUSECH_AUTH_KEY: 'k', URLSCAN_API_KEY: 'k' };
const PUBLIC_V4 = '93.184.215.14';
const PUBLIC_V6 = '2606:2800:21f:cb07:6820:80da:af6b:8b2c';

/** Answers every provider successfully; the link redirects hop by hop through `hops` different domains. */
function worstWorld(hops: number) {
  const hopHost = (i: number) => `hop${i}.redirect-chain-test.com`;
  return [
    feedWorld(),
    (u: URL) => {
      if (/cloudflare-dns\.com|dns\.google/.test(u.hostname)) {
        const type = u.searchParams.get('type');
        return jsonRes({ Status: 0, Answer: [{ name: `${u.searchParams.get('name')}.`, type: type === 'AAAA' ? 28 : 1, TTL: 300, data: type === 'AAAA' ? PUBLIC_V6 : PUBLIC_V4 }] });
      }
      const m = u.hostname.match(/^hop(\d+)\.redirect-chain-test\.com$/) ?? (u.hostname === 'start.redirect-chain-test.com' ? ['', '-1'] : null);
      if (m) {
        const i = Number(m[1]) + 1;
        return new Response(null, { status: 302, headers: { location: `https://${hopHost(i)}/step` } });
      }
      if (u.hostname === 'openphish.com') return new Response('https://listed.example/phish\n');
      if (u.hostname === 'urlscan.io' && u.pathname.startsWith('/api/v1/search')) return jsonRes({ results: [{ task: { uuid: '0f1e2d3c-0000-4000-8000-000000000000', url: 'https://x/', time: '2026-11-01T00:00:00Z' }, page: { url: 'https://x/' } }] });
      if (u.hostname === 'urlscan.io') return jsonRes({ verdicts: { overall: { malicious: false, score: 0 } } });
      if (u.hostname === 'www.virustotal.com') return jsonRes({ data: { attributes: { last_analysis_stats: { malicious: 0, suspicious: 0, harmless: 70, undetected: 10 }, last_analysis_date: 1_790_000_000 } } });
      if (u.hostname === 'urlhaus-api.abuse.ch') return jsonRes({ query_status: 'no_results' });
      if (u.hostname === 'rdap.org') return jsonRes({ events: [{ eventAction: 'registration', eventDate: '2015-01-01T00:00:00Z' }] });
      if (u.hostname === 'tranco-list.eu') return jsonRes({ ranks: [] });
      return jsonRes({});
    },
  ];
}

/** Counting fakes: production binds the RATE_LIMIT KV namespace, and the Cache API shares the subrequest quota. */
function counters() {
  const n = { kvGet: 0, kvPut: 0, cacheMatch: 0, cachePut: 0 };
  const kv = new Map<string, string>();
  const RATE_LIMIT = {
    get: async (k: string) => { n.kvGet++; return kv.get(k) ?? null; },
    put: async (k: string, v: string) => { n.kvPut++; kv.set(k, v); },
  };
  const store = new Map<string, string>();
  const cache = {
    match: async (r: Request) => { n.cacheMatch++; const v = store.get(r.url); return v === undefined ? undefined : new Response(v); },
    put: async (r: Request, res: Response) => { n.cachePut++; store.set(r.url, await res.text()); },
  };
  return { n, RATE_LIMIT, cache };
}

async function measure(opts: { active: boolean; maxDeep: number; links: number; warm?: boolean; env?: Record<string, string> }) {
  const mf = mockFetch(worstWorld(8));
  const c = counters();
  const g = globalThis as { caches?: unknown };
  const hadCaches = 'caches' in g;
  const prevCaches = g.caches;
  g.caches = { default: c.cache };
  try {
    const body = {
      links: Array.from({ length: opts.links }, (_, i) => ({ url: i === 0 ? 'https://start.redirect-chain-test.com/go' : `https://link${i}.other-site-test.com/x`, sources: ['anchor'] })),
      // `deep` names the links to look up, so a 4-lookup call really makes 4 lookups (plain links rank too low otherwise).
      maxDeep: opts.maxDeep, deep: Array.from({ length: opts.maxDeep }, (_, i) => (i === 0 ? 'https://start.redirect-chain-test.com/go' : `https://link${i}.other-site-test.com/x`)),
      ...(opts.active ? { active: true } : {}),
    };
    const call = async () => {
      const ctx = ctxFor('/api/phishing/urls', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body), env: { ...KEYS, ...opts.env, RATE_LIMIT: c.RATE_LIMIT } });
      const res = await (phishingUrls as (x: never) => Promise<Response>)(ctx as never);
      const text = await res.text();
      assert.equal(res.status, 200, text);
      await Promise.all((ctx as unknown as { waits?: Promise<unknown>[] }).waits ?? []);
      return JSON.parse(text) as { data: { lookups: Record<string, unknown> } };
    };
    if (opts.warm) { await call(); mf.calls.length = 0; Object.assign(c.n, { kvGet: 0, kvPut: 0, cacheMatch: 0, cachePut: 0 }); }
    const out = await call() as unknown as { data: { lookups: Record<string, unknown>; lookupData?: Record<string, { providers: { name: string; error?: string; skipped?: boolean }[]; trace: { hops: unknown[]; error?: string } | null }> } };
    const data = Object.values(out.data.lookupData ?? {});
    const allowanceSkips = data.flatMap((d) => d.providers.filter((x) => x.skipped && /allowance/.test(x.error ?? '')).map((x) => x.name));
    const hops = data.map((d) => d.trace?.hops.length ?? 0);
    const lookups = Object.keys(out.data.lookups).length;
    const rdap = mf.calls.filter((x) => x.includes('rdap.org')).length;
    const byHost: Record<string, number> = {};
    for (const x of mf.calls) { const h = new URL(x).hostname.replace(/^hop\d+\./, 'hopN.'); byHost[h] = (byHost[h] ?? 0) + 1; }
    const fetches = mf.calls.length + rdap;
    const cacheOps = c.n.cacheMatch + c.n.cachePut;
    const kvOps = c.n.kvGet + c.n.kvPut;
    return { fetches, cacheOps, kvOps, total: fetches + cacheOps + kvOps, byHost, n: c.n, allowanceSkips, hops, lookups };
  } finally {
    mf.restore();
    if (hadCaches) g.caches = prevCaches; else delete g.caches;
  }
}

beforeEach(() => { resetRateLimitMemory(); resetFeedMemory(); });

describe('Workers Free plan: subrequests of one /api/phishing/urls call', () => {
  const CASES = [
    ['passive, 1 lookup, cold', { active: false, maxDeep: 1, links: 1 }],
    ['passive, 1 lookup, warm', { active: false, maxDeep: 1, links: 1, warm: true }],
    ['active, 1 lookup, cold (the page)', { active: true, maxDeep: 1, links: 1 }],
    ['active, 1 lookup, warm', { active: true, maxDeep: 1, links: 1, warm: true }],
    ['active, 4 lookups, cold (API max)', { active: true, maxDeep: 4, links: 4 }],
    ['passive, 4 lookups, warm (API max)', { active: false, maxDeep: 4, links: 4, warm: true }],
  ] as const;

  for (const [label, o] of CASES) {
    it(`${label}: fetches, followed redirects and Cache API calls stay within 50`, async () => {
      const m = await measure(o);
      console.log(`${label}: fetch+redirects ${m.fetches} + cache ${m.cacheOps} = ${m.fetches + m.cacheOps} (KV ${m.kvOps}, own 1,000 limit) lookups ${m.lookups} hops ${JSON.stringify(m.hops)} skipped ${JSON.stringify(m.allowanceSkips)}`);
      assert.ok(m.fetches + m.cacheOps <= FREE_PLAN_SUBREQUESTS, `${m.fetches + m.cacheOps} subrequests: ${JSON.stringify(m.byHost)}`);
      assert.ok(m.lookups >= 1, 'at least one full lookup always runs');
      assert.ok(m.kvOps < 1000, 'KV stays far inside its own per-invocation limit');
    });
  }

  it('the final destination keeps its core reputation checks; only context sources give way, as visible steps', async () => {
    const m = await measure({ active: true, maxDeep: 1, links: 1 });
    for (const core of ['URLhaus', 'Google Safe Browsing', 'VirusTotal', 'ThreatFox', 'Cloudflare Security DNS']) {
      assert.ok(!m.allowanceSkips.some((n) => n.startsWith(core)), `${core} kept`);
    }
    assert.ok(m.allowanceSkips.every((n) => /^(Pulsedive|urlscan|RDAP|Tranco)/.test(n)), JSON.stringify(m.allowanceSkips));
    assert.ok(m.hops[0] >= 3, 'the trace still follows several redirects');
  });

  it('a paid plan (SUBREQUEST_LIMIT) follows every allowed redirect and skips nothing', async () => {
    const m = await measure({ active: true, maxDeep: 1, links: 1, env: { SUBREQUEST_LIMIT: '1000' } });
    assert.deepEqual(m.allowanceSkips, []);
    assert.equal(m.hops[0], 5, 'TRACE_MAX_HOPS defaults to 5');
  });
});

describe('subrequest allowance', () => {
  it('the internal header can lower the allowance, never raise it', async () => {
    const { budgetFor, SUBREQUEST_HEADER } = await import('../worker/_lib/subrequests');
    const req = (v?: string) => new Request('https://app.test/', { headers: v === undefined ? {} : { [SUBREQUEST_HEADER]: v } });
    assert.equal(budgetFor({} as never, req()).limit, 47);
    assert.equal(budgetFor({} as never, req('10')).limit, 10);
    assert.equal(budgetFor({} as never, req('9999')).limit, 47);
    assert.equal(budgetFor({ SUBREQUEST_LIMIT: '1000' } as never, req()).limit, 997);
  });
});

describe('Microsoft 365 endpoint service: a ClientRequestId per deployment', () => {
  const GUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
  const idOf = (calls: string[]) => new URL(calls.find((c) => c.includes('endpoints.office.com'))!).searchParams.get('ClientRequestId');

  it('generates one GUID, keeps it in KV, and every later isolate of the deployment reuses it', async () => {
    const { FEEDS, loadFeed, M365_CLIENT_ID_KV_KEY } = await import('../worker/_lib/feeds');
    const def = FEEDS.find((f) => f.id === 'm365endpoints')!;
    const kv = new Map<string, string>();
    const RATE_LIMIT = { get: async (k: string) => kv.get(k) ?? null, put: async (k: string, v: string) => void kv.set(k, v) };
    const mf = mockFetch([feedWorld()]);
    try {
      await loadFeed({ env: { RATE_LIMIT } as never, waitUntil: () => undefined }, def, 0);
      const first = idOf(mf.calls);
      assert.match(first ?? '', GUID);
      assert.equal(kv.get(M365_CLIENT_ID_KV_KEY), first);
      resetFeedMemory(); // a new isolate
      mf.calls.length = 0;
      await loadFeed({ env: { RATE_LIMIT } as never, waitUntil: () => undefined }, def, 0);
      assert.equal(idOf(mf.calls), first, 'the stored GUID is reused');
    } finally { mf.restore(); }
  });

  it('M365_CLIENT_REQUEST_ID overrides; without KV each isolate uses its own random GUID (never a shared constant)', async () => {
    const { FEEDS, loadFeed } = await import('../worker/_lib/feeds');
    const def = FEEDS.find((f) => f.id === 'm365endpoints')!;
    const mf = mockFetch([feedWorld()]);
    try {
      const own = '11111111-2222-4333-8444-555555555555';
      await loadFeed({ env: { M365_CLIENT_REQUEST_ID: own } as never, waitUntil: () => undefined }, def, 0);
      assert.equal(idOf(mf.calls), own);
      const ids = new Set<string | null>();
      for (let i = 0; i < 2; i++) {
        resetFeedMemory(); mf.calls.length = 0;
        await loadFeed({ env: {} as never, waitUntil: () => undefined }, def, 0);
        ids.add(idOf(mf.calls));
      }
      assert.equal(ids.size, 2);
      for (const id of ids) assert.match(id ?? '', GUID);
    } finally { mf.restore(); }
  });
});
