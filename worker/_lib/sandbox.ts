/**
 * Shared plumbing for the URL sandbox endpoints (worker/api/url/sandbox/*): target validation before anything reaches
 * Browserless, the per-client limits, and the page binding of sealed browser handles.
 */
import { ApiError, badInput } from './errors';
import type { Env } from './env';
import { assertPublicTarget } from './safeFetch';
import { traceUrl, type TraceResult } from './trace';
import { rateLimit } from './ratelimit';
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
 * whole request.
 */
export async function preTrace(p: ParsedUrl, providers: ProviderStatus[]): Promise<TraceResult> {
  const t0 = Date.now();
  const trace = await traceUrl(p.lookupUrl);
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
 * capture: 6 per 10 minutes. live: one fresh live browser per client at a time, approximated with two staggered 4-minute
 * fixed windows (two starts less than 2 minutes apart always share a window, and a Free browser lives 2 minutes).
 * Counters are shared through KV when bound (approximate: KV is eventually consistent).
 */
export async function clientAllowance(env: Env, client: string, kind: 'capture' | 'live', now: number): Promise<{ ok: boolean; why?: string; retryAfter?: number }> {
  if (kind === 'capture') {
    const r = await rateLimit(env, `sbx:capture:${client}`, 1, now, { limit: 6, windowSeconds: 600, store: 'shared' });
    return r.allowed ? { ok: true } : { ok: false, why: `Sandbox capture limit for this client reached (6 per 10 minutes); retry in ${r.resetSeconds}s`, retryAfter: r.resetSeconds };
  }
  const a = await rateLimit(env, `sbx:live:a:${client}`, 1, now, { limit: 1, windowSeconds: 240, store: 'shared' });
  if (!a.allowed) return { ok: false, why: `One live sandbox per client at a time; retry in ${a.resetSeconds}s`, retryAfter: a.resetSeconds };
  const b = await rateLimit(env, `sbx:live:b:${client}`, 1, now + 120_000, { limit: 1, windowSeconds: 240, store: 'shared' });
  if (!b.allowed) return { ok: false, why: `One live sandbox per client at a time; retry in ${Math.max(1, b.resetSeconds - 120)}s`, retryAfter: Math.max(1, b.resetSeconds - 120) };
  return { ok: true };
}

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
