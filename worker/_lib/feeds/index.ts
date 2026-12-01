/**
 * Threat-feed hub: public block and context lists, downloaded once, indexed in memory and checked by every URL and IP
 * lookup. Generalises worker/_lib/openphish.ts to any list.
 *
 * - Only fixed feed hosts are contacted; nothing an analyst submits is ever sent to a feed host or cached. The feed
 *   download itself is public data, so `cached()` may share it across isolates.
 * - Each download draws on the feed's daily budget in PROVIDER_BUDGETS (worker/_lib/ratelimit.ts), and only when a real
 *   download happens. A failed refresh or a spent budget falls back to the previous copy, reported as stale; with no copy
 *   at all the lookup shows the feed as a failed step, never as a clean answer.
 * - `weight` decides what a listing may do: only `confirmed` (curated, low false-positive) lists can make something
 *   Malicious on their own; `strong` and `weak` only add risk; `context` adds an information note (e.g. "Microsoft 365
 *   infrastructure") and never risk.
 * - An operator can switch any feed off with FEEDS_DISABLED="torexit,spamhausdrop" (shown as a skipped step).
 * - Kind `domain` is supported (a host or its parents down to the registrable domain) but no domain list is configured
 *   today: Phishing.Database was removed (volunteer-run, and too large to parse within the Workers Free plan's CPU limit).
 *   Measure a candidate list's parse cost before adding it.
 * - A failed refresh is not retried by every lookup: the isolate waits FAILURE_BACKOFF_MS before trying the feed host
 *   again (so an outage cannot burn the day's download budget in minutes), and a fresh isolate with no copy of its own
 *   falls back to the previous refresh slot's shared copy, reported as stale.
 */
import { ApiError } from '../errors';
import { USER_AGENT } from '../safeFetch';
import { cached, peekCached } from '../cache';
import { takeProviderBudget } from '../ratelimit';
import type { Env } from '../env';
import { parseCIDR, parseIP, normalizeIP } from '../../../shared/ip';
import { skipped, track } from '../providers';
import type { ProviderStatus, UrlSignal } from '../../../shared/types';
import { ALLOWANCE_REASON, type SubrequestBudget } from '../subrequests';

export type FeedKind = 'ip' | 'cidr' | 'domain';
export type FeedWeight = 'confirmed' | 'strong' | 'weak' | 'context';

export interface FeedDef {
  /** Also the PROVIDER_BUDGETS key. */
  id: string;
  /** Shown as the provider step. */
  label: string;
  /**
   * Fixed https URL(s), never user input. Several URLs (e.g. IPv4 and IPv6 halves of a list) are one download and one
   * budget unit. Called only to download (it may need prepare() to have run first).
   */
  url(env: Env): string | readonly string[];
  /** How many URLs url() returns (default 1), for subrequest accounting without calling url(). */
  parts?: number;
  kind: FeedKind;
  freshMs: number;
  maxBytes: number;
  weight: FeedWeight;
  /** Plain-language meaning of a listing, for the finding's detail. */
  means: string;
  /** Runs before a download (the Microsoft 365 list makes sure this deployment's ClientRequestId exists). */
  prepare?(env: Env): Promise<void>;
  /** `now` lets a parser drop entries that are no longer current (Feodo's long-offline C2s). */
  parse(text: string, now: number): string[];
  /** An empty list is a valid answer (nothing current), not a sign the download broke. */
  allowEmpty?: true;
}

const MAX_ITEMS = 500_000;
const lines = (t: string): string[] => t.split(/\r?\n/).map((l) => l.trim()).filter((l) => l && !l.startsWith('#') && !l.startsWith(';'));
const ipOnly = (s: string): string | null => normalizeIP(s.trim());
/** A clean lower-case host name, or null: the parser helper for `domain` lists. */
export const domainOnly = (s: string): string | null => {
  const d = s.trim().toLowerCase().replace(/\.$/, '');
  return /^(?=.{3,253}$)(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{2,63}$/.test(d) ? d : null;
};
const isGuid = (s: string | undefined): s is string => !!s && /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(s);
/**
 * The ClientRequestId this deployment sends to Microsoft's 365 endpoint web service. Microsoft asks every client for its
 * own GUID (learn.microsoft.com, "Office 365 IP Address and URL web service"); a GUID shared by every Spectrix deployment
 * would pool their requests, and their 429s, under one client. Order: M365_CLIENT_REQUEST_ID if it is a GUID; else one
 * generated once and kept in the RATE_LIMIT KV namespace (so every isolate of this deployment reuses it: one write ever,
 * one read per refresh); else, without KV (previews), one random GUID per isolate.
 */
export const M365_CLIENT_ID_KV_KEY = 'm365:client-request-id';
let m365ClientId: string | null = null;
export async function prepareM365ClientId(env: Env): Promise<void> {
  if (isGuid(env.M365_CLIENT_REQUEST_ID) || m365ClientId) return;
  if (env.RATE_LIMIT) {
    try {
      const stored = await env.RATE_LIMIT.get(M365_CLIENT_ID_KV_KEY);
      if (isGuid(stored ?? undefined)) { m365ClientId = stored!; return; }
      const fresh = crypto.randomUUID();
      await env.RATE_LIMIT.put(M365_CLIENT_ID_KV_KEY, fresh);
      m365ClientId = fresh;
      return;
    } catch { /* KV unavailable: fall through to a per-isolate GUID */ }
  }
  m365ClientId = crypto.randomUUID();
}
/** The GUID for the next request (prepareM365ClientId runs first; a per-isolate GUID if it has not). */
export function m365ClientIdFor(env: Env): string {
  if (isGuid(env.M365_CLIENT_REQUEST_ID)) return env.M365_CLIENT_REQUEST_ID;
  m365ClientId ??= crypto.randomUUID();
  return m365ClientId;
}

/**
 * A Feodo entry counts only if the C2 was online within this many days. The live list (checked 29 Nov 2026) keeps
 * entries marked "offline" whose last activity was 8+ months earlier, on cloud addresses (AWS, DigitalOcean) that are
 * reassigned within days: treating those as confirmed C2s would call an innocent new tenant Malicious.
 */
export const FEODO_MAX_AGE_DAYS = 30;

/**
 * Feodo Tracker IP blocklist: an array of { ip_address, status, last_online: "YYYY-MM-DD", … }. Keeps addresses that are
 * online now or were online within FEODO_MAX_AGE_DAYS; an entry with no readable last_online counts only if "online".
 */
export function parseFeodo(text: string, now = Date.now()): string[] {
  let rows: unknown;
  try { rows = JSON.parse(text); } catch { throw new ApiError(502, 'UPSTREAM_ERROR', 'Feodo Tracker list is not valid JSON.'); }
  if (!Array.isArray(rows)) throw new ApiError(502, 'UPSTREAM_ERROR', 'Feodo Tracker list has an unexpected shape.');
  const out: string[] = [];
  for (const r of rows) {
    if (!r || typeof r !== 'object') continue;
    const row = r as { ip_address?: unknown; status?: unknown; last_online?: unknown };
    const ip = ipOnly(String(row.ip_address ?? ''));
    if (!ip) continue;
    const seen = typeof row.last_online === 'string' ? Date.parse(`${row.last_online.trim().slice(0, 10)}T23:59:59Z`) : NaN;
    const current = Number.isFinite(seen) ? now - seen <= FEODO_MAX_AGE_DAYS * 86_400_000 : String(row.status ?? '').toLowerCase() === 'online';
    if (current) out.push(ip);
  }
  return out;
}

/** Spamhaus DROP JSON: one JSON object per line with `cidr`; the last line is a metadata record without one. */
export function parseSpamhausDrop(text: string): string[] {
  return lines(text).map((l) => {
    try { const c = (JSON.parse(l) as { cidr?: unknown }).cidr; return typeof c === 'string' && parseCIDR(c) ? c : null; } catch { return null; }
  }).filter((x): x is string => !!x);
}

/** Microsoft 365 endpoints web service: [{ ips?: string[] }] → every IPv4 / IPv6 range Microsoft lists. */
export function parseM365Endpoints(text: string): string[] {
  let rows: unknown;
  try { rows = JSON.parse(text); } catch { throw new ApiError(502, 'UPSTREAM_ERROR', 'Microsoft 365 endpoint list is not valid JSON.'); }
  if (!Array.isArray(rows)) throw new ApiError(502, 'UPSTREAM_ERROR', 'Microsoft 365 endpoint list has an unexpected shape.');
  const out = new Set<string>();
  for (const r of rows) for (const ip of (r && typeof r === 'object' && Array.isArray((r as { ips?: unknown }).ips) ? (r as { ips: unknown[] }).ips : [])) if (typeof ip === 'string' && parseCIDR(ip)) out.add(ip);
  return [...out];
}

export const FEEDS: readonly FeedDef[] = [
  {
    id: 'feodo', label: 'Feodo Tracker (botnet C2)', kind: 'ip', weight: 'confirmed', freshMs: 30 * 60_000, maxBytes: 2_000_000,
    // Few or no current C2s is a real answer (the list held 5 entries, none recent, on 29 Nov 2026).
    url: () => 'https://feodotracker.abuse.ch/downloads/ipblocklist.json', parse: parseFeodo, allowEmpty: true,
    means: 'abuse.ch Feodo Tracker lists this address as a botnet command-and-control server (Emotet, QakBot, Dridex and similar loaders).',
  },
  {
    id: 'spamhausdrop', label: 'Spamhaus DROP', kind: 'cidr', weight: 'strong', freshMs: 60 * 60_000, maxBytes: 1_000_000,
    // IPv4 and IPv6 lists, same NDJSON format (1,727 and 90 ranges on 29 Nov 2026).
    url: () => ['https://www.spamhaus.org/drop/drop_v4.json', 'https://www.spamhaus.org/drop/drop_v6.json'], parts: 2, parse: parseSpamhausDrop,
    means: 'Spamhaus DROP lists the network as hijacked or run by criminals ("Don’t Route Or Peer"). Legitimate traffic from it is rare.',
  },
  {
    id: 'torexit', label: 'Tor exit nodes', kind: 'ip', weight: 'weak', freshMs: 30 * 60_000, maxBytes: 500_000,
    url: () => 'https://check.torproject.org/torbulkexitlist', parse: (t) => lines(t).map(ipOnly).filter((x): x is string => !!x),
    means: 'The address is a Tor exit node: whoever used it is anonymised. Common in account-takeover sign-ins, but also used by privacy-minded people.',
  },
  {
    id: 'm365endpoints', label: 'Microsoft 365 IP ranges', kind: 'cidr', weight: 'context', freshMs: 6 * 60 * 60_000, maxBytes: 2_000_000,
    url: (env) => `https://endpoints.office.com/endpoints/Worldwide?ClientRequestId=${m365ClientIdFor(env)}`, prepare: prepareM365ClientId,
    parse: parseM365Endpoints,
    means: 'The address is in a range Microsoft publishes for Microsoft 365. Mail and sign-ins relayed by Microsoft come from these ranges, so the address says little about the real sender.',
  },
];

/* ------------------------------------------------------------------ index */

interface CidrEntry { version: 4 | 6; base: bigint; prefix: number }
export interface FeedIndex { id: string; fetchedAt: number; size: number; set: Set<string>; cidrs: CidrEntry[] }
export interface LoadedFeed { index: FeedIndex; stale: boolean }

export function buildFeedIndex(def: FeedDef, items: string[], fetchedAt: number): FeedIndex {
  const set = new Set<string>();
  const cidrs: CidrEntry[] = [];
  for (const it of items.slice(0, MAX_ITEMS)) {
    if (def.kind === 'cidr') {
      const c = parseCIDR(it);
      if (c) cidrs.push({ version: c.version as 4 | 6, base: c.base, prefix: c.prefix });
    } else set.add(it.toLowerCase());
  }
  return { id: def.id, fetchedAt, size: def.kind === 'cidr' ? cidrs.length : set.size, set, cidrs };
}

const BITS = { 4: 32n, 6: 128n } as const;
function inCidr(ip: { version: number; value: bigint }, c: CidrEntry): boolean {
  if (ip.version !== c.version) return false;
  const shift = BITS[c.version] - BigInt(c.prefix);
  return (ip.value >> shift) === (c.base >> shift);
}

/**
 * Whether the index lists the IP, or the host name or one of its parents down to the registrable domain (never a bare
 * public or shared-hosting suffix such as github.io, which would match every site on it).
 */
export function matchFeed(def: FeedDef, idx: FeedIndex, q: { ip?: string | null; domain?: string | null; registrable?: string | null }): boolean {
  if (q.ip && (def.kind === 'ip' || def.kind === 'cidr')) {
    const p = parseIP(q.ip);
    if (!p) return false;
    if (def.kind === 'ip') return idx.set.has(normalizeIP(q.ip) ?? q.ip);
    return idx.cidrs.some((c) => inCidr(p, c));
  }
  if (q.domain && def.kind === 'domain') {
    const host = q.domain.toLowerCase().replace(/\.$/, '');
    const floor = (q.registrable ?? host).toLowerCase();
    const labels = host.split('.');
    for (let i = 0; i < labels.length - 1; i++) {
      const cand = labels.slice(i).join('.');
      if (cand.length < floor.length) break;
      if (idx.set.has(cand)) return true;
    }
  }
  return false;
}

/* ------------------------------------------------------------------ loading */

const memo = new Map<string, FeedIndex>();
const inflight = new Map<string, Promise<FeedIndex>>();
/** The last failed refresh per feed: retried only after FAILURE_BACKOFF_MS. */
const failures = new Map<string, { at: number; error: unknown }>();
export const FAILURE_BACKOFF_MS = 2 * 60_000;
/**
 * Bump when what a feed download yields changes (a parser now filters, a list gains a part): shared copies outlive a deploy
 * by up to two refresh intervals, and an old copy would otherwise be served as current (v2: Feodo filtered to recent
 * C2s, Spamhaus DROP with IPv6).
 */
const FEED_FORMAT = 2;
const slotKey = (def: FeedDef, slot: number): string => `feed:v${FEED_FORMAT}:${def.id}:${slot}`;

/** One URL's body, bounded: a truncated list would silently miss entries, so an oversized one is an error. */
async function fetchBounded(def: FeedDef, url: string): Promise<string> {
  let res: Response;
  try {
    res = await fetch(url, { headers: { 'user-agent': USER_AGENT, accept: 'application/json, text/plain' }, signal: AbortSignal.timeout(10_000) });
  } catch (e) {
    const timeout = e instanceof Error && (e.name === 'TimeoutError' || e.name === 'AbortError');
    throw new ApiError(timeout ? 504 : 502, timeout ? 'UPSTREAM_TIMEOUT' : 'UPSTREAM_ERROR', `${def.label} ${timeout ? 'timed out' : 'unreachable'}.`);
  }
  if (!res.ok) throw new ApiError(502, 'UPSTREAM_ERROR', `${def.label} returned HTTP ${res.status}.`);
  const reader = res.body?.getReader();
  if (!reader) throw new ApiError(502, 'UPSTREAM_ERROR', `${def.label} returned no body.`);
  const chunks: Uint8Array[] = [];
  let bytes = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    bytes += value.byteLength;
    if (bytes > def.maxBytes) { await reader.cancel().catch(() => undefined); throw new ApiError(502, 'UPSTREAM_ERROR', `${def.label} is larger than expected.`); }
    chunks.push(value);
  }
  const all = new Uint8Array(bytes);
  let off = 0;
  for (const c of chunks) { all.set(c, off); off += c.byteLength; }
  return new TextDecoder().decode(all);
}

async function download(env: Env, def: FeedDef, now: number): Promise<string[]> {
  if (def.prepare) await def.prepare(env);
  const urls = ([] as string[]).concat(def.url(env));
  // Every part must arrive: half a list (IPv4 without IPv6) would be a silent miss, so one failed part fails the refresh.
  const texts = await Promise.all(urls.map((u) => fetchBounded(def, u)));
  const items = texts.flatMap((t) => def.parse(t, now));
  if (!items.length && !def.allowEmpty) throw new ApiError(502, 'UPSTREAM_ERROR', `${def.label} was empty.`);
  // A list longer than the index can hold would silently miss entries: an error, like an oversized download.
  if (items.length > MAX_ITEMS) throw new ApiError(502, 'UPSTREAM_ERROR', `${def.label} has more entries than expected (${items.length}).`);
  return items;
}

export const feedDisabled = (env: Env, id: string): boolean => (env.FEEDS_DISABLED ?? '').split(',').map((s) => s.trim().toLowerCase()).includes(id);

export async function loadFeed(ctx: { env: Env; waitUntil(p: Promise<unknown>): void }, def: FeedDef, now = Date.now()): Promise<LoadedFeed> {
  const prev = memo.get(def.id);
  if (prev && now - prev.fetchedAt < def.freshMs) return { index: prev, stale: false };
  // A refresh failed moments ago: do not hit the feed host (or draw the budget) again on every lookup.
  const failed = failures.get(def.id);
  if (failed && now >= failed.at && now - failed.at < FAILURE_BACKOFF_MS) {
    if (prev) return { index: prev, stale: true };
    throw failed.error;
  }
  const slot = Math.floor(now / def.freshMs);
  try {
    let p = inflight.get(def.id);
    if (!p) {
      p = (async () => {
        // One time slot per refresh interval, so isolates share a copy; the budget is only spent on a real download. The
        // copy outlives its slot by one interval so a later isolate can fall back to it when its own refresh fails.
        const { value } = await cached<{ fetchedAt: number; items: string[] }>(ctx, slotKey(def, slot), async () => {
          const budget = await takeProviderBudget(ctx.env, def.id, now);
          if (!budget.ok) throw new ApiError(502, 'PROVIDER_BUDGET', budget.why ?? `${def.label} download budget reached.`);
          return { value: { fetchedAt: now, items: await download(ctx.env, def, now) }, ttl: Math.floor((2 * def.freshMs) / 1000) };
        });
        return buildFeedIndex(def, value.items, value.fetchedAt);
      })().finally(() => inflight.delete(def.id));
      inflight.set(def.id, p);
    }
    const idx = await p;
    memo.set(def.id, idx);
    failures.delete(def.id);
    return { index: idx, stale: false };
  } catch (e) {
    failures.set(def.id, { at: now, error: e });
    if (prev) return { index: prev, stale: true };
    // A fresh isolate has no copy of its own: use the previous slot's shared copy, if the cache still holds it.
    const older = await peekCached<{ fetchedAt: number; items: string[] }>(slotKey(def, slot - 1));
    if (older && Array.isArray(older.items) && (older.items.length || def.allowEmpty)) {
      const idx = buildFeedIndex(def, older.items, Number(older.fetchedAt) || now - def.freshMs);
      memo.set(def.id, idx);
      return { index: idx, stale: true };
    }
    throw e;
  }
}

/** The feeds a check of this indicator consults (also what the URL lookup reserves subrequests for). */
export function feedsToCheck(q: { ip?: string | null; domain?: string | null; anyResolved: boolean }, kinds?: FeedKind[]): FeedDef[] {
  return FEEDS.filter((d) => {
    if (kinds && !kinds.includes(d.kind)) return false;
    if (d.kind === 'domain') return !!q.domain;
    // A context list (Microsoft 365 ranges) only describes the address itself, never a domain's resolved addresses.
    return !!q.ip || (q.anyResolved && d.weight !== 'context');
  });
}

/**
 * Subrequests a check of this feed may make now: none while this isolate holds a fresh copy; otherwise the shared-cache
 * read and write, one download per URL, and a read of the previous slot if the refresh fails (Cache API calls share the
 * subrequest quota).
 */
export function feedLoadCost(def: FeedDef, _env: Env, now = Date.now()): number {
  const prev = memo.get(def.id);
  if (prev && now - prev.fetchedAt < def.freshMs) return 0;
  // Inside the failure back-off loadFeed makes no request at all.
  const failed = failures.get(def.id);
  if (failed && now >= failed.at && now - failed.at < FAILURE_BACKOFF_MS) return 0;
  // Never url(): for the Microsoft 365 list it would pick a client GUID before prepare() had read the deployment's own.
  return (def.parts ?? 1) + 3;
}

/** Test hook. */
export function resetFeedMemory(): void {
  memo.clear();
  inflight.clear();
  failures.clear();
  m365ClientId = null;
}

/* ------------------------------------------------------------------ checking */

export interface FeedHit { id: string; label: string; weight: FeedWeight; means: string; stale: boolean; via: 'direct' | 'resolved' }

/**
 * Checks every feed for one indicator, each as a visible provider step. `resolved` are the addresses a domain resolves
 * to: a hit there is reported, but one level weaker and never as confirmation (shared hosting puts many sites on one IP).
 */
export async function checkFeeds(
  ctx: { env: Env; waitUntil(p: Promise<unknown>): void },
  providers: ProviderStatus[],
  q: { ip?: string | null; domain?: string | null; registrable?: string | null; resolved?: string[] },
  opts: { suffix?: string; kinds?: FeedKind[]; now?: number; budget?: SubrequestBudget } = {},
): Promise<FeedHit[]> {
  const hits: FeedHit[] = [];
  const resolved = (q.resolved ?? []).slice(0, 8);
  const wanted = feedsToCheck({ ip: q.ip, domain: q.domain, anyResolved: resolved.length > 0 }, opts.kinds);
  await Promise.all(wanted.map(async (def) => {
    const name = `${def.label}${opts.suffix ?? ''}`;
    if (feedDisabled(ctx.env, def.id)) { skipped(providers, name, 'Switched off with FEEDS_DISABLED'); return; }
    if (opts.budget && !opts.budget.take(feedLoadCost(def, ctx.env, opts.now))) { skipped(providers, name, ALLOWANCE_REASON); return; }
    await track(providers, name, async () => {
      const { index, stale } = await loadFeed(ctx, def, opts.now);
      if (matchFeed(def, index, q)) hits.push({ id: def.id, label: def.label, weight: def.weight, means: def.means, stale, via: 'direct' });
      else if (def.kind !== 'domain' && def.weight !== 'context' && resolved.some((ip) => matchFeed(def, index, { ip }))) hits.push({ id: def.id, label: def.label, weight: def.weight, means: def.means, stale, via: 'resolved' });
      if (stale) throw new ApiError(502, 'UPSTREAM_ERROR', `Checked against a copy from ${new Date(index.fetchedAt).toISOString()}: the refresh failed.`);
      return true;
    });
  }));
  return hits;
}

const SEVERITY: Record<Exclude<FeedWeight, 'context'>, UrlSignal['severity']> = { confirmed: 'critical', strong: 'high', weak: 'medium' };
const WEAKER: Record<UrlSignal['severity'], UrlSignal['severity']> = { critical: 'high', high: 'medium', medium: 'low', low: 'low', info: 'info' };

/** The URL findings for feed hits. Only a direct hit on a `confirmed` feed carries `confirmed`. */
export function feedSignals(hits: FeedHit[]): UrlSignal[] {
  return hits.map((h) => {
    if (h.weight === 'context') return { id: `feed-${h.id}`, severity: 'info', source: `feed-${h.id}`, title: `In ${h.label}`, detail: h.means };
    const direct = h.via === 'direct';
    const severity = direct ? SEVERITY[h.weight] : WEAKER[SEVERITY[h.weight]];
    return {
      id: `feed-${h.id}${direct ? '' : '-resolved'}`, severity, source: `feed-${h.id}`,
      title: direct ? `Listed by ${h.label}` : `The domain resolves to an address listed by ${h.label}`,
      detail: `${h.means}${direct ? '' : ' The listing is for an address the domain resolves to, not for the domain itself; shared hosting can put unrelated sites on one address.'}${h.stale ? ' Matched a cached copy older than the refresh interval.' : ''}`,
      ...(direct && h.weight === 'confirmed' ? { confirmed: true } : {}),
    };
  });
}
