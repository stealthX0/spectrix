import { ok, route } from '../../../_lib/respond';
import { badInput } from '../../../_lib/errors';
import { bodyParams, param } from '../../../_lib/input';
import { skipped } from '../../../_lib/providers';
import { claimSlot, holdSlot, releaseSlot, takeProviderBudget } from '../../../_lib/ratelimit';
import { hasBrowserlessKey, runBql, runBqlNewBrowser, sealHandle, type SandboxHandle } from '../../../_lib/browserless';
import { NOT_CONFIGURED, STEP, clientOf, closeQuietly, failureOf, keyRefusedStep, keySkippedStep, liveSlotName, liveSlotRefusal, liveSlotState, newBrowserId, openRequestHandle, pageBinding, preTrace, validateTarget } from '../../../_lib/sandbox';
import type { Env } from '../../../_lib/env';
import { MAX_URL_LENGTH, parseTargetUrl } from '../../../../shared/url';
import { DEADLINE_SAFETY_MS, FREE_SESSION_MS, LIVE_MIN_MS, LIVE_RECONNECT_MS, LIVE_TIMEOUT_MS, UNIT_COST, isBrowserlessLiveUrl } from '../../../../shared/sandbox';
import type { SandboxLiveResult } from '../../../../shared/pageCapture';
import type { ProviderStatus } from '../../../../shared/types';

/**
 * The Live URL: interactive, its own viewer connection (detached, so it survives this request), the browser's tabs and
 * address bar shown so the analyst can browse, uploads from the analyst's machine switched off. Options and the
 * free-plan values (90 s link, 115 s reconnect) are from the Browserless docs (live-url, embedding-live-url).
 */
export function liveMutation(opts: { navigate: boolean; reconnectMs: number }): string {
  return `mutation SpectrixLive(${opts.navigate ? '$url: String!, ' : ''}$timeout: Float!) {${opts.navigate ? '\n  goto(url: $url, waitUntil: domContentLoaded, timeout: 15000) { status }' : ''}
  liveURL(timeout: $timeout, interactable: true, detached: true, resizable: true, showBrowserInterface: true, fileUpload: false, type: jpeg, quality: 60) { liveURL liveURLId timeout browserExpiresAt }
  reconnect(timeout: ${Math.round(opts.reconnectMs)}) { browserQLEndpoint browserWSEndpoint }
}`;
}

interface LiveData {
  liveURL?: { liveURL?: unknown; liveURLId?: unknown; timeout?: unknown; browserExpiresAt?: unknown } | null;
  reconnect?: { browserQLEndpoint?: unknown; browserWSEndpoint?: unknown } | null;
}

/**
 * POST /api/url/sandbox/live with { handle } (take over the browser kept by the capture) or { q } (a fresh browser).
 * Returns only the Live URL, when it and the browser expire, and a new sealed handle; never the API key or the
 * reconnect endpoints. The Live URL is a bearer link: it is minted per request, bound to nothing else, never logged
 * or stored by Spectrix, and expires with the Free session (2 minutes at most).
 */
export const onRequestPost = route(async (ctx) => {
  const env: Env = ctx.env;
  const body = await bodyParams(ctx.request);
  const sealed = param(body, 'handle', 4096);
  const raw = param(body, 'q', MAX_URL_LENGTH + 64);
  const providers: ProviderStatus[] = [];
  const now = Date.now();
  const result = (extra: Partial<SandboxLiveResult>): SandboxLiveResult => ({ status: 'skipped', reason: null, liveUrl: null, linkExpiresAt: null, expiresAt: null, linkExpiresInMs: null, expiresInMs: null, handle: null, providers, quota: null, retryAfter: null, ...extra });

  if (!sealed) {
    const parsed = parseTargetUrl(raw);
    if (!parsed.ok) throw badInput(parsed.error);
  }
  if (!hasBrowserlessKey(env)) {
    skipped(providers, STEP.live, NOT_CONFIGURED);
    return ok(result({ reason: NOT_CONFIGURED }));
  }
  const binding = pageBinding(ctx.request, env);
  if (!binding) {
    skipped(providers, STEP.live, 'The live view needs a page session; reload Spectrix.');
    return ok(result({ reason: 'The live view needs a page session; reload Spectrix.' }));
  }

  let kept: SandboxHandle | null = null;
  if (sealed) {
    kept = await openRequestHandle(ctx.request, env, sealed, now);
    if (!kept) return ok(result({ status: 'failed', reason: 'That sandbox browser has already ended. Start a new session.' }));
    if (kept.started + FREE_SESSION_MS - now < LIVE_MIN_MS) {
      await closeQuietly(env, kept.ws, kept.k);
      return ok(result({ status: 'failed', reason: 'Too little time was left on that browser, so it was closed. Start a new session.' }));
    }
  }

  // The browser kept by the capture already passed the capture's per-client limits: handing it over is not limited by
  // the per-client live slot (and does not take it). For a fresh
  // browser the slot is only READ here (a client with a running live browser is told how long to wait, and the link is
  // not visited); it is taken after validation and the pre-trace, and given back if the budget refuses.
  const client = clientOf(ctx.request);
  const p = kept ? null : await validateTarget(raw);
  if (p) {
    const slot = await liveSlotState(env, client, now);
    if (!slot.ok) {
      skipped(providers, STEP.live, slot.why);
      return ok(result({ reason: slot.why, retryAfter: slot.retryAfter }));
    }
    await preTrace(p, providers);
  }

  const id = kept?.id ?? newBrowserId();
  const slotName = kept ? null : liveSlotName(client);
  const freeSlot = async () => { if (slotName) await releaseSlot(env, slotName, id); };
  // Taken atomically (per isolate) before the budget so two concurrent starts from one client cannot both get a browser;
  // released again if the budget refuses or the browser does not start, moved to the real deadline once it runs.
  if (slotName) {
    const other = await claimSlot(env, slotName, id, now + FREE_SESSION_MS, now);
    if (other) {
      const refused = liveSlotRefusal(other, now);
      skipped(providers, STEP.live, refused.why);
      return ok(result({ reason: refused.why, retryAfter: refused.retryAfter }));
    }
  }

  const budget = await takeProviderBudget(env, 'browserless', now, kept ? UNIT_COST.liveOnKept : UNIT_COST.live);
  const quota = { remaining: budget.remaining ?? null, limit: budget.limit ?? null, unit: 'units' as const };
  if (!budget.ok) {
    if (kept) await closeQuietly(env, kept.ws, kept.k);
    await freeSlot();
    skipped(providers, STEP.live, budget.why ?? 'Browserless unit budget reached');
    return ok(result({ reason: budget.why ?? 'Browserless unit budget reached', quota }));
  }

  const started = kept?.started ?? now;
  const remaining = started + FREE_SESSION_MS - now;
  const t0 = Date.now();
  let data: LiveData | null = null;
  let stepError: string | undefined;
  // A kept browser stays on the account that started it; a fresh one starts on the first key that is not refused.
  let keySlot = kept?.k ?? 0;
  try {
    const mutation = liveMutation({ navigate: !kept, reconnectMs: Math.min(LIVE_RECONNECT_MS, remaining - 2_000) });
    const vars = { ...(p ? { url: p.lookupUrl } : {}), timeout: Math.min(LIVE_TIMEOUT_MS, remaining - 5_000) };
    const r = kept
      ? { ...(await runBql<LiveData>(env, kept.bql, mutation, vars, { timeoutMs: 30_000, key: keySlot })), key: keySlot }
      : await runBqlNewBrowser<LiveData>(env, mutation, vars, { timeoutMs: 30_000, onRefused: (k) => providers.push(keyRefusedStep(k)), onSkipped: (k) => providers.push(keySkippedStep(k, Date.now())) });
    data = r.data;
    stepError = r.errors[0]?.message;
    keySlot = r.key;
  } catch (e) {
    if (kept) await closeQuietly(env, kept.ws, kept.k);
    await freeSlot();
    const f = failureOf(e);
    providers.push({ name: STEP.live, ok: false, ms: Date.now() - t0, error: f.reason });
    return ok(result({ status: f.status, reason: f.reason, quota }));
  }

  const ws = typeof data?.reconnect?.browserWSEndpoint === 'string' ? data.reconnect.browserWSEndpoint : kept?.ws ?? null;
  const bql = typeof data?.reconnect?.browserQLEndpoint === 'string' ? data.reconnect.browserQLEndpoint : null;
  const liveUrl = data?.liveURL?.liveURL;
  const liveId = typeof data?.liveURL?.liveURLId === 'string' ? data.liveURL.liveURLId.slice(0, 200) : null;
  if (!isBrowserlessLiveUrl(liveUrl) || !bql || !ws) {
    // Every exit that leaves a browser behind closes it.
    await closeQuietly(env, ws, keySlot);
    await freeSlot();
    const reason = stepError ?? 'Browserless did not return a usable Live URL.';
    providers.push({ name: STEP.live, ok: false, ms: Date.now() - t0, error: reason });
    return ok(result({ status: 'failed', reason, quota }));
  }
  const linkMs = typeof data?.liveURL?.timeout === 'number' && data.liveURL.timeout > 0 ? Math.min(data.liveURL.timeout, LIVE_TIMEOUT_MS) : Math.min(LIVE_TIMEOUT_MS, remaining - 5_000);
  const browserEnd = typeof data?.liveURL?.browserExpiresAt === 'number' && data.liveURL.browserExpiresAt > now ? Math.min(data.liveURL.browserExpiresAt, started + FREE_SESSION_MS) : started + FREE_SESSION_MS;
  const deadline = browserEnd - DEADLINE_SAFETY_MS;
  const handle = await sealHandle(binding.secret, binding.nonce, { v: 1, bql, ws, deadline, started, live: true, liveId, id, slot: slotName, k: keySlot });
  if (slotName) await holdSlot(env, slotName, id, deadline);
  providers.push({ name: STEP.live, ok: true, ms: Date.now() - t0 });
  // The link's lifetime counts from when Browserless minted it (the BQL answer); relative times from right now.
  const linkEnd = Math.min(t0 + linkMs, deadline);
  const sentAt = Date.now();
  return ok(result({ status: 'captured', liveUrl, linkExpiresAt: linkEnd, expiresAt: deadline, linkExpiresInMs: Math.max(0, linkEnd - sentAt), expiresInMs: Math.max(0, deadline - sentAt), handle, quota }));
});
