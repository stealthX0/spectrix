import type { Env } from './env';

export interface RateResult { allowed: boolean; limit: number; remaining: number; resetSeconds: number }

const DEFAULT_WINDOW_SECONDS = 60;
const memory = new Map<string, { count: number; expires: number }>();

/**
 * Fixed-window, cost-weighted limiter.
 *
 * - `store: 'shared'` (default) with a `RATE_LIMIT` KV binding: the counter is shared across isolates (KV is eventually
 *   consistent, so treat the limit as approximate). Used for provider budgets (IPQS, VirusTotal, …).
 * - `store: 'local'`, or no KV binding: per-isolate memory. Used for the per-client request limiter, which runs on every
 *   API call: keeping it out of KV saves roughly half the KV writes (the free tier allows 1,000 writes a day).
 * - If KV fails (e.g. the daily write allowance is used up) the counter falls back to per-isolate memory instead of
 *   letting everything through.
 * For hard guarantees add a Cloudflare WAF rate-limiting rule.
 */
export async function rateLimit(
  env: Env,
  clientId: string,
  cost: number,
  now = Date.now(),
  opts: { limit?: number; windowSeconds?: number; store?: 'shared' | 'local' } = {},
): Promise<RateResult> {
  const WINDOW_SECONDS = opts.windowSeconds ?? DEFAULT_WINDOW_SECONDS;
  const limit = opts.limit ?? Math.max(1, Number(env.RATE_LIMIT_PER_MIN) || 60);
  const windowId = Math.floor(now / 1000 / WINDOW_SECONDS);
  const key = `rl:${clientId}:${windowId}`;
  const resetSeconds = (windowId + 1) * WINDOW_SECONDS - Math.floor(now / 1000);

  const local = (): number => {
    if (memory.size > 5000) for (const [k, v] of memory) if (v.expires < now) memory.delete(k);
    const entry = memory.get(key) ?? { count: 0, expires: now + WINDOW_SECONDS * 2000 };
    if (entry.count + cost <= limit) memory.set(key, { count: entry.count + cost, expires: entry.expires });
    return entry.count;
  };

  let used = 0;
  if (env.RATE_LIMIT && opts.store !== 'local') {
    try {
      used = Number((await env.RATE_LIMIT.get(key)) ?? 0);
      if (used + cost <= limit) {
        await env.RATE_LIMIT.put(key, String(used + cost), { expirationTtl: Math.max(60, WINDOW_SECONDS * 2) });
      }
    } catch (e) {
      // KV unavailable or its daily write allowance spent: keep counting in this isolate rather than allowing everything.
      console.warn(`[ratelimit] KV unavailable, counting per isolate: ${e instanceof Error ? e.message : String(e)}`);
      used = local();
    }
  } else {
    used = local();
  }

  const allowed = used + cost <= limit;
  return { allowed, limit, remaining: Math.max(0, limit - used - (allowed ? cost : 0)), resetSeconds };
}

/** Endpoint cost weights: probes that make outbound requests cost more. */
export function costFor(pathname: string): number {
  if (pathname.startsWith('/api/network/latency')) return 5;
  if (pathname.startsWith('/api/domain/http')) return 3;
  if (pathname.startsWith('/api/domain/ssl')) return 3;
  if (pathname.startsWith('/api/dns/propagation')) return 2;
  if (pathname.startsWith('/api/ip/lookup')) return 2;
  if (pathname.startsWith('/api/file/upload')) return 15;
  if (pathname.startsWith('/api/file/hybrid/submit')) return 15; // the whole file, forwarded to the sandbox
  if (pathname.startsWith('/api/file/bazaar')) return 10; // the whole file, forwarded to MalwareBazaar
  if (pathname.startsWith('/api/file/translate')) return 2; // one translator call (Azure's character budget applies on top)
  if (pathname.startsWith('/api/file/')) return 3;
  if (pathname.startsWith('/api/url/lookup')) return 3;
  if (pathname.startsWith('/api/url/sandbox/capture')) return 5; // automatic on every URL lookup; browsers are limited by the 6-per-10-min allowance and the unit budget
  if (pathname.startsWith('/api/url/sandbox/live')) return 10; // starts one URL Sandbox session (one browser for analysis + live view)
  if (pathname.startsWith('/api/url/sandbox/snapshot')) return 3; // one screenshot (and the final re-analysis) on a running browser
  if (pathname.startsWith('/api/url/sandbox/end')) return 1; // closing must stay cheap so it is never refused
  if (pathname.startsWith('/api/email/auth')) return 2;
  if (pathname.startsWith('/api/email/usercheck')) return 2;
  if (pathname.startsWith('/api/email/ipqs')) return 2;
  if (pathname.startsWith('/api/phishing/sender')) return 2; // one upstream lookup per call
  if (pathname.startsWith('/api/phishing/parse')) return 2; // CPU-heavy parsing, no outbound requests
  if (pathname.startsWith('/api/phishing/urls')) return 8; // OpenPhish feed + up to 4 full URL lookups (DEEP_HARD_CAP; the page asks for 1), each fanning out to many providers
  if (pathname.startsWith('/api/phishing/attachments')) return 2; // one hash per request (fans out to up to four providers)
  if (pathname.startsWith('/api/graph/pivot')) return 4; // one source per call, but each draws on a shared daily quota
  if (pathname.startsWith('/api/health')) return 0;
  return 1;
}

/** Test hook: clears the in-memory fallback counters and held slots. */
export function resetRateLimitMemory(): void {
  memory.clear();
  slots.clear();
}

/* ------------------------------------------------------------------ held slots */

/**
 * A slot held until a deadline, in the same store as the counters (KV when bound, per-isolate memory otherwise or when KV
 * fails). Used where a limit is about what is RUNNING rather than how often something started: the sandbox holds one
 * slot per client while that client's fresh live browser runs. `owner` identifies the holder, so only it can release the
 * slot early; otherwise the slot frees itself at `until`. Approximate across isolates, like the counters.
 */
export interface HeldSlot { owner: string; until: number }
const slots = new Map<string, HeldSlot>();
const slotKey = (name: string) => `slot:${name}`;

export async function readSlot(env: Env, name: string, now = Date.now()): Promise<HeldSlot | null> {
  let held: HeldSlot | null = slots.get(slotKey(name)) ?? null;
  if (env.RATE_LIMIT) {
    try {
      // With KV readable, KV is the truth (another isolate may have released the slot).
      const raw = await env.RATE_LIMIT.get(slotKey(name));
      const v = raw ? (JSON.parse(raw) as Partial<HeldSlot>) : null;
      held = v && typeof v.owner === 'string' && typeof v.until === 'number' ? { owner: v.owner, until: v.until } : null;
    } catch (e) {
      console.warn(`[ratelimit] KV unavailable, reading slot per isolate: ${e instanceof Error ? e.message : String(e)}`);
    }
  }
  return held && held.until > now ? held : null;
}

export async function holdSlot(env: Env, name: string, owner: string, until: number, now = Date.now()): Promise<void> {
  if (slots.size > 5000) for (const [k, v] of slots) if (v.until < now) slots.delete(k);
  slots.set(slotKey(name), { owner, until });
  if (env.RATE_LIMIT) {
    try {
      // KV's shortest TTL is 60 s; `until` inside the value is what counts.
      await env.RATE_LIMIT.put(slotKey(name), JSON.stringify({ owner, until }), { expirationTtl: Math.max(60, Math.ceil((until - now) / 1000) + 5) });
    } catch (e) {
      console.warn(`[ratelimit] KV unavailable, holding slot per isolate: ${e instanceof Error ? e.message : String(e)}`);
    }
  }
}

/**
 * Takes the slot for `owner` unless someone else holds it; returns the other holder when it is taken. The per-isolate
 * check-and-set runs before any await, so concurrent requests in one isolate cannot both win; across isolates (KV) it is
 * approximate, like everything else here.
 */
export async function claimSlot(env: Env, name: string, owner: string, until: number, now = Date.now()): Promise<HeldSlot | null> {
  const local = slots.get(slotKey(name));
  if (local && local.until > now && local.owner !== owner) return local;
  slots.set(slotKey(name), { owner, until });
  const held = env.RATE_LIMIT ? await readSlot(env, name, now) : null;
  if (held && held.owner !== owner) {
    if (slots.get(slotKey(name))?.owner === owner) slots.delete(slotKey(name));
    return held;
  }
  await holdSlot(env, name, owner, until, now);
  return null;
}

/** Releases the slot when `owner` holds it; returns whether it did. */
export async function releaseSlot(env: Env, name: string, owner: string, now = Date.now()): Promise<boolean> {
  const held = await readSlot(env, name, now);
  if (!held || held.owner !== owner) return false;
  slots.delete(slotKey(name));
  if (env.RATE_LIMIT) {
    try {
      await env.RATE_LIMIT.delete(slotKey(name));
    } catch (e) {
      console.warn(`[ratelimit] KV unavailable, releasing slot per isolate: ${e instanceof Error ? e.message : String(e)}`);
    }
  }
  return true;
}

/**
 * Upstream free-tier quotas. These are *global* budgets: once a provider's budget is spent the lookup simply skips that
 * provider instead of burning the key or getting it throttled. Defaults match the free tiers; raise them for paid keys with
 * <PROVIDER>_RPM / <PROVIDER>_DAILY vars. Without a RATE_LIMIT KV binding the counters are per-isolate, so they are best-effort.
 *
 * Two shares keep one investigation or one client from starving everyone else (26 Nov review, F-04):
 *  - `clientDaily`: what one client (cf-connecting-ip) may draw per UTC day, on top of the global cap. Override with
 *    <PROVIDER>_CLIENT_DAILY. Applies only when the caller passes the client id.
 *  - `reserveRpm`: per-minute capacity held back for priority calls. VirusTotal keeps one request a minute for attachment
 *    hash lookups (/api/file/hash), so a burst of link lookups cannot skip the same investigation's file checks.
 */
const PROVIDER_BUDGETS: Record<string, { rpm?: number; daily?: number; unit?: string; clientDaily?: number; reserveRpm?: number }> = {
  virustotal: { rpm: 4, daily: 450, reserveRpm: 1 }, // free tier: 4/min, 500/day; one request a minute is held for attachment hash lookups
  abuseipdb: { daily: 900 }, // free tier: 1000/day
  pulsedive: {},
  apilayer: {}, // WHOIS fallback: no built-in cap (free plan is 3,000/month); set APILAYER_DAILY to add one
  hybridanalysis: { daily: 180 }, // conservative: Hybrid Analysis free keys are quota-limited and vary by account
  // MalwareBazaar uploads from the File page (every dropped file); a courtesy cap, abuse.ch publishes none
  mbupload: { daily: 200, clientDaily: 50 },
  safebrowsing: { daily: 9000 }, // Lookup API: 10,000 requests/day
  // Search quota of a free key (GET /api/v1/quotas, checked 2026-11-21): 120/min, 1,000/hour, 1,000/day, shared by the URL
  // lookup and the graph pivot. 20/min also stays under the lower anonymous limit; 900/day leaves headroom for the
  // approximate KV counter. Raise with URLSCAN_RPM / URLSCAN_DAILY for a paid key.
  urlscan: { rpm: 20, daily: 900 },
  usercheck: {}, // plan quotas differ; set USERCHECK_DAILY to add a cap
  // when spent, the sender address check falls back to UserCheck; raise with IPQS_DAILY on a paid plan. One client may use
  // at most 10 a day, so a single session cannot leave everyone on the fallback for the rest of the day.
  ipqs: { daily: 35, clientDaily: 10 },
  openphish: { daily: 300 }, // feed downloads only (the parsed feed is reused for ~30 minutes), never per-URL
  threatfox: { daily: 500 }, // graph pivots; daily only, so each call costs a single KV write
  // ThreatFox checks inside URL, IP and hash lookups, drawn separately so lookups cannot spend the graph pivots' share.
  threatfoxlookup: { daily: 1500, clientDaily: 300 },
  // Threat-feed hub (worker/_lib/feeds): list downloads only, never per lookup. Each list is reused for its refresh
  // interval (30 min to 6 h) and shared across isolates where the Cache API stores entries; daily-only, one KV write each.
  feodo: { daily: 48 },
  spamhausdrop: { daily: 24 }, // Spamhaus asks for at most one download an hour
  torexit: { daily: 48 },
  phishdb: { daily: 48 },
  m365endpoints: { daily: 24 }, // Microsoft answers 429 when the web service is polled too often
  otx: { daily: 1000 }, // graph pivots, two requests each; OTX publishes no limit, so this is a courtesy cap
  // Graph pivots to VirusTotal relationships, drawn before `virustotal`: pivots alone cannot spend the VirusTotal quota
  // that URL and file lookups rely on. The browser plans them for a deep expand only, but the worker cannot tell.
  vtpivot: { daily: 100 },
  // Azure Translator free tier (F0): 2,000,000 characters a month, enforced by Azure (it refuses, never bills, once spent;
  // the browser's translator is offered). No cap of our own; set AZURETRANSLATOR_DAILY to add a daily character cap (cost = characters).
  azuretranslator: { unit: 'characters' },
  tranco: { rpm: 30, daily: 3000 }, // Tranco rank API: no key; its public limit is about one request a second
  observatory: { daily: 500 }, // Mozilla HTTP Observatory: no key, no published quota (one fresh scan per host per minute); courtesy cap
  // Browserless Free: 1,000 units a month (1 unit per 30 s of browser time), enforced by Browserless (new sessions are
  // refused once spent). No daily cap of our own; set BROWSERLESS_DAILY to add one (cost = the call's worst-case unit
  // estimate, shared/sandbox.ts UNIT_COST).
  browserless: { unit: 'units' },
};

/** The client a budget share is charged to: the address Cloudflare saw. Null off Cloudflare, where no share applies. */
export const budgetClientOf = (request: Request): string | null => request.headers.get('cf-connecting-ip');

interface BudgetWindow { name: 'min' | 'day'; limit: number; seconds: number }
interface WindowState { allowed: boolean; used: number; resetSeconds: number }

/**
 * Checks several fixed windows of one counter and, when all allow `cost`, adds it to every one with ONE store write: the
 * per-minute and daily counts of a provider live in a single KV value, which halves the KV writes per provider call.
 * Falls back to per-isolate memory when KV is missing or fails, like rateLimit().
 */
async function takeWindows(env: Env, key: string, windows: BudgetWindow[], cost: number, now: number): Promise<WindowState[]> {
  const ids = windows.map((w) => Math.floor(now / 1000 / w.seconds));
  const reset = windows.map((w, i) => (ids[i] + 1) * w.seconds - Math.floor(now / 1000));
  const fromMemory = (): WindowState[] => {
    if (memory.size > 5000) for (const [k, v] of memory) if (v.expires < now) memory.delete(k);
    const keys = windows.map((w, i) => `rl:${key}:${w.name}:${ids[i]}`);
    const used = keys.map((k) => memory.get(k)?.count ?? 0);
    const allowed = windows.every((w, i) => used[i] + cost <= w.limit);
    if (allowed) keys.forEach((k, i) => memory.set(k, { count: used[i] + cost, expires: now + windows[i].seconds * 2000 }));
    return windows.map((w, i) => ({ allowed: used[i] + cost <= w.limit, used: used[i], resetSeconds: reset[i] }));
  };
  if (!env.RATE_LIMIT) return fromMemory();
  try {
    const raw = await env.RATE_LIMIT.get(`pb2:${key}`);
    const stored = raw ? (JSON.parse(raw) as Record<string, [number, number]>) : {};
    const used = windows.map((w, i) => (stored[w.name]?.[0] === ids[i] ? Number(stored[w.name][1]) || 0 : 0));
    const states = windows.map((w, i) => ({ allowed: used[i] + cost <= w.limit, used: used[i], resetSeconds: reset[i] }));
    if (states.every((x) => x.allowed)) {
      const next: Record<string, [number, number]> = {};
      windows.forEach((w, i) => { next[w.name] = [ids[i], used[i] + cost]; });
      await env.RATE_LIMIT.put(`pb2:${key}`, JSON.stringify(next), { expirationTtl: Math.max(60, Math.max(...windows.map((w) => w.seconds)) * 2) });
    }
    return states;
  } catch (e) {
    console.warn(`[ratelimit] KV unavailable, counting per isolate: ${e instanceof Error ? e.message : String(e)}`);
    return fromMemory();
  }
}

export interface BudgetOptions {
  /** The client to charge a per-client share to (see budgetClientOf); without it only the global caps apply. */
  clientId?: string | null;
  /** A priority call may use the per-minute capacity held back by `reserveRpm` (VirusTotal: attachment hash lookups). */
  priority?: boolean;
}

/** `cost` is what this call draws: 1 request by default, or e.g. the characters sent for a character-budgeted provider. */
export async function takeProviderBudget(env: Env, provider: string, now = Date.now(), cost = 1, opts: BudgetOptions = {}): Promise<{ ok: boolean; why?: string; retryAfter?: number; remaining?: number; limit?: number }> {
  const base = PROVIDER_BUDGETS[provider] ?? {};
  const vars = env as unknown as Record<string, string | undefined>;
  const override = (suffix: string): number | undefined => {
    const n = Number(vars[`${provider.toUpperCase()}_${suffix}`]);
    return Number.isFinite(n) && n > 0 ? Math.floor(n) : undefined;
  };
  const rpm = override('RPM') ?? base.rpm;
  const daily = override('DAILY') ?? base.daily;
  const clientDaily = override('CLIENT_DAILY') ?? base.clientDaily;
  const unit = base.unit ?? 'request';
  // Non-priority calls stop short of the reserved per-minute capacity (never below one request a minute).
  const rpmFor = rpm && base.reserveRpm && !opts.priority ? Math.max(1, rpm - base.reserveRpm) : rpm;

  // The client's own share first: a refused share must not spend the global budget.
  if (clientDaily && opts.clientId) {
    const [c] = await takeWindows(env, `pbc:${provider}:${opts.clientId}`, [{ name: 'day', limit: clientDaily, seconds: 86_400 }], cost, now);
    if (!c.allowed) return { ok: false, remaining: 0, limit: clientDaily, why: `Your daily share of this provider is used up (${clientDaily}/day per client); resets at 00:00 UTC` };
  }

  const windows: BudgetWindow[] = [
    ...(rpmFor ? [{ name: 'min' as const, limit: rpmFor, seconds: 60 }] : []),
    ...(daily ? [{ name: 'day' as const, limit: daily, seconds: 86_400 }] : []),
  ];
  if (!windows.length) return { ok: true };
  const states = await takeWindows(env, `pb:${provider}`, windows, cost, now);
  const minute = rpmFor ? states[0] : null;
  const day = daily ? states[states.length - 1] : null;
  if (minute && !minute.allowed) {
    const reserved = rpmFor !== rpm ? `, ${rpm! - rpmFor!} more held for attachment lookups` : '';
    return { ok: false, why: `Request budget reached (${rpmFor}/min${reserved}); retry in ${minute.resetSeconds}s`, retryAfter: Math.max(1, minute.resetSeconds) };
  }
  if (day && !day.allowed) {
    const remaining = Math.max(0, daily! - day.used);
    return { ok: false, remaining, limit: daily, why: unit === 'request' ? `Daily request budget reached (${daily}/day); resets at 00:00 UTC` : `Daily ${unit} budget reached (${remaining.toLocaleString('en')} of ${daily!.toLocaleString('en')} left, ${cost.toLocaleString('en')} needed); resets at 00:00 UTC` };
  }
  if (day) return { ok: true, remaining: Math.max(0, daily! - day.used - cost), limit: daily };
  return { ok: true };
}
