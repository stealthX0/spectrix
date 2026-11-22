/**
 * Shared plumbing for the URL sandbox endpoints (worker/api/url/sandbox/*): target validation before anything reaches
 * Browserless, the per-client limits, and the page binding of sealed browser handles.
 */
import { ApiError, badInput } from './errors';
import type { Env } from './env';
import { assertPublicTarget } from './safeFetch';
import { traceUrl, type TraceResult } from './trace';
import { rateLimit, readSlot, releaseSlot, takeProviderBudget, type HeldSlot } from './ratelimit';
import { SESSION_HEADER, sessionNonce, sessionSecret } from './session';
import { BUSY_MESSAGE, closeBrowser, openHandle, type SandboxHandle } from './browserless';
import { parseTargetUrl, type ParsedUrl } from '../../shared/url';
import type { ProviderStatus } from '../../shared/types';
import type { SandboxStatus } from '../../shared/pageCapture';

export const STEP = {
  trace: 'Redirect pre-check',
  capture: 'Browserless capture',
  extract: 'Page extraction',
  network: 'Network log',
  screenshot: 'Screenshot',
  tls: 'TLS certificate',
  downloads: 'Download hashes',
  rawHtml: 'Raw HTML',
  live: 'Browserless live view',
} as const;

export const NOT_CONFIGURED = 'No BROWSERLESS_API_KEY configured';

export const clientOf = (request: Request): string =>
  request.headers.get('cf-connecting-ip') ?? request.headers.get('x-forwarded-for')?.split(',')[0]?.trim() ?? 'unknown';

/** The page token's nonce and the signing secret, needed to seal or open a browser handle (null when either is missing). */
export function pageBinding(request: Request, env: Env): { secret: string; nonce: string } | null {
  const secret = sessionSecret(env);
  const nonce = sessionNonce(request.headers.get(SESSION_HEADER));
  return secret && nonce ? { secret, nonce } : null;
}

export async function openRequestHandle(request: Request, env: Env, sealed: string, now: number): Promise<SandboxHandle | null> {
  const b = pageBinding(request, env);
  if (!b || !sealed) return null;
  return openHandle(b.secret, b.nonce, sealed, now);
}

/** Validates the submitted URL without visiting it: http(s) only, a public host whose every address is globally routable. */
export async function validateTarget(raw: string): Promise<ParsedUrl> {
  const parsed = parseTargetUrl(raw);
  if (!parsed.ok) throw badInput(parsed.error);
  await assertPublicTarget(parsed.value.lookupUrl);
  return parsed.value;
}

/**
 * The server-side redirect pre-trace, run before any Browserless call: every hop is checked like the submitted URL
 * (worker/_lib/trace.ts), and a hop that resolves to a private, loopback, link-local or metadata address refuses the
 * whole request. A chain that is still redirecting at the tracer's hop limit (8) is refused too: its remaining hops
 * were never checked, and the remote browser would follow them.
 */
export async function preTrace(p: ParsedUrl, providers: ProviderStatus[]): Promise<TraceResult> {
  const t0 = Date.now();
  const trace = await traceUrl(p.lookupUrl);
  if (trace.hopLimitReached) {
    // The chain goes on beyond what was checked, and the remote browser would keep following it: refuse rather than
    // hand Browserless a chain whose later hops were never SSRF-checked.
    throw new ApiError(403, 'TARGET_NOT_ALLOWED', `The redirect chain is longer than ${trace.hops.length} hops, so the sandbox cannot check where it ends and will not open it.`);
  }
  if (!trace.finalUrl) {
    // The trace stops without a destination either because the server could not be reached (the remote browser may
    // still reach it) or because a hop was refused by the SSRF guard. Re-check the last hop to tell the two apart.
    const last = trace.hops[trace.hops.length - 1];
    if (last) {
      try {
        await assertPublicTarget(last.url);
      } catch (e) {
        if (e instanceof ApiError && e.status >= 400 && e.status < 500) throw new ApiError(403, 'TARGET_NOT_ALLOWED', `A redirect leads to a target the sandbox will not open: ${e.message}`);
      }
    }
  }
  providers.push({ name: STEP.trace, ok: !trace.error || trace.hops.length > 0, ms: Date.now() - t0, ...(trace.error ? { error: trace.error } : {}) });
  return trace;
}

/**
 * Per-client limits on top of the global unit budget, so one client cannot take every browser slot or the day's units.
 * capture: 6 per 10 minutes, plus the per-client daily unit cap (clientUnits). The live view's limit is about what is
 * running, not how often it started: see liveSlotState.
 * Counters are shared through KV when bound (approximate: KV is eventually consistent).
 */
export async function clientAllowance(env: Env, client: string, now: number): Promise<{ ok: boolean; why?: string; retryAfter?: number }> {
  const r = await rateLimit(env, `sbx:capture:${client}`, 1, now, { limit: 6, windowSeconds: 600, store: 'shared' });
  return r.allowed ? { ok: true } : { ok: false, why: `Sandbox capture limit for this client reached (6 per 10 minutes); retry in ${r.resetSeconds}s`, retryAfter: r.resetSeconds };
}

/** Default per-client daily unit cap (BROWSERLESS_CLIENT_DAILY overrides it). */
export const CLIENT_DAILY_UNITS = 8;

/**
 * Draws `units` from this client's daily unit cap and then from the global Browserless budget (takeProviderBudget), so
 * one anonymous client cannot spend the whole day's units. Uses the same fixed-window counters; resets at 00:00 UTC.
 * Trade-off: a client that hits its cap after the global draw failed has still used up its own allowance for those
 * units (the counters cannot be refunded), and clients behind one shared IP share one cap.
 */
export async function takeSandboxBudget(env: Env, client: string, now: number, units: number): Promise<{ ok: boolean; why?: string; remaining?: number; limit?: number }> {
  const n = Number((env as unknown as Record<string, string | undefined>).BROWSERLESS_CLIENT_DAILY);
  const cap = Number.isFinite(n) && n > 0 ? Math.floor(n) : CLIENT_DAILY_UNITS;
  const mine = await rateLimit(env, `sbx:units:${client}`, units, now, { limit: cap, windowSeconds: 86_400, store: 'shared' });
  if (!mine.allowed) {
    return { ok: false, why: `This client’s daily sandbox allowance is used up (${mine.remaining} of ${cap} units left, ${units} needed); resets at 00:00 UTC` };
  }
  return takeProviderBudget(env, 'browserless', now, units);
}

/** The shared-store slot a client's fresh live browser holds while it runs. */
export const liveSlotName = (client: string): string => `sbx:live:${client}`;

/**
 * One fresh live browser per client at a time: free unless the client has one running (its slot expires at the
 * browser's deadline and is released by /end). Reading does not take the slot; live.ts holds it only once validation,
 * the pre-trace and the budget have passed.
 */
export async function liveSlotState(env: Env, client: string, now: number): Promise<{ ok: true } | { ok: false; why: string; retryAfter: number }> {
  const held = await readSlot(env, liveSlotName(client), now);
  return held ? liveSlotRefusal(held, now) : { ok: true };
}

/** The refusal shown while another live browser of this client holds the slot. */
export function liveSlotRefusal(held: HeldSlot, now: number): { ok: false; why: string; retryAfter: number } {
  const retryAfter = Math.max(1, Math.ceil((held.until - now) / 1000));
  return { ok: false, why: `A live sandbox from this client is still running; end it or wait ${retryAfter}s`, retryAfter };
}

/** Releases the live slot named in a handle, if that handle's browser holds it. */
export async function releaseLiveSlot(env: Env, h: SandboxHandle, now: number): Promise<boolean> {
  return h.slot && h.id ? releaseSlot(env, h.slot, h.id, now) : false;
}

/** A random id for a new browser handle (binds the live slot to the browser that holds it). */
export const newBrowserId = (): string => {
  const b = crypto.getRandomValues(new Uint8Array(12));
  return [...b].map((x) => x.toString(16).padStart(2, '0')).join('');
};

/** Maps a Browserless failure to the visible sandbox status. */
export function failureOf(e: unknown): { status: SandboxStatus; reason: string } {
  if (e instanceof ApiError && e.code === 'SANDBOX_BUSY') return { status: 'busy', reason: BUSY_MESSAGE };
  if (e instanceof ApiError && e.code === 'NOT_CONFIGURED') return { status: 'skipped', reason: NOT_CONFIGURED };
  return { status: 'failed', reason: e instanceof ApiError ? e.message : 'The sandbox failed unexpectedly.' };
}

/** Best-effort close used on every exit path that leaves a browser behind. */
export async function closeQuietly(env: Env, ws: string | null | undefined): Promise<boolean> {
  if (!ws) return false;
  try {
    return await closeBrowser(env, ws);
  } catch {
    return false;
  }
}
