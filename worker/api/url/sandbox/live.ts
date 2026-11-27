import { ok, route } from '../../../_lib/respond';
import { badInput } from '../../../_lib/errors';
import { bodyParams, param } from '../../../_lib/input';
import { skipped } from '../../../_lib/providers';
import { claimSlot, holdSlot, releaseSlot, takeProviderBudget } from '../../../_lib/ratelimit';
import { hasBrowserlessKey, runBqlNewBrowser, sealHandle } from '../../../_lib/browserless';
import { EXTRACT_SCRIPT } from '../../../_lib/pageExtract';
import { analyseCapture, captureFields, type CaptureData } from '../../../_lib/captureRun';
import { serverTranslators } from '../../../_lib/translate';
import { NOT_CONFIGURED, STEP, clientAllowance, clientOf, closeQuietly, failureOf, keyRefusedStep, keySkippedStep, liveSlotName, liveSlotRefusal, liveSlotState, newBrowserId, pageBinding, preTrace, validateTarget } from '../../../_lib/sandbox';
import type { Env } from '../../../_lib/env';
import { MAX_URL_LENGTH, parseTargetUrl } from '../../../../shared/url';
import { DEADLINE_SAFETY_MS, FREE_SESSION_MS, LIVE_MIN_MS, LIVE_RECONNECT_MS, LIVE_TIMEOUT_MS, UNIT_COST, isBrowserlessLiveUrl } from '../../../../shared/sandbox';
import type { SandboxCaptureResult, SandboxLiveResult } from '../../../../shared/pageCapture';
import type { ProviderStatus } from '../../../../shared/types';

/**
 * One URL Sandbox session in ONE mutation on ONE new browser: navigate once, run the capture steps (network log,
 * extraction, screenshot), then mint the Live URL and the keep-alive on that same browser. The analysis and the live
 * view therefore show the same page from the same visit, and no second browser is ever started for the analysis.
 * The Live URL: interactive, its own viewer connection (detached), the browser's tabs and address bar shown, uploads
 * from the analyst's machine off. Free-plan values (90 s link, 115 s reconnect) are from the Browserless live-url docs;
 * Browserless caps both to what is left of the 2-minute session.
 */
export function liveMutation(opts: { rawHtml: boolean }): string {
  return `mutation SpectrixLive($url: String!, $script: String!, $timeout: Float!) {
${captureFields({ navigate: true, rawHtml: opts.rawHtml })}
  liveURL(timeout: $timeout, interactable: true, detached: true, resizable: true, showBrowserInterface: true, fileUpload: false, type: jpeg, quality: 60) { liveURL liveURLId timeout browserExpiresAt }
  reconnect(timeout: ${LIVE_RECONNECT_MS}) { browserQLEndpoint browserWSEndpoint }
}`;
}

interface LiveData extends CaptureData {
  liveURL?: { liveURL?: unknown; liveURLId?: unknown; timeout?: unknown; browserExpiresAt?: unknown } | null;
}

/**
 * POST /api/url/sandbox/live with { q, raw?: '1' }: the URL Sandbox. Validates and pre-traces the URL (SSRF), takes the
 * client's capture allowance and its one running live browser slot, draws one session (4 units) from the budget, and
 * starts one browser that is analysed and then handed to the live view. Returns the analysis of the first load, the
 * Live URL, its expiry and a sealed page-bound handle (for snapshot, final re-analysis and end); never the API key or
 * the reconnect endpoints. Every exit that leaves a browser behind closes it.
 */
export const onRequestPost = route(async (ctx) => {
  const env: Env = ctx.env;
  const body = await bodyParams(ctx.request);
  const raw = param(body, 'q', MAX_URL_LENGTH + 64);
  const wantRaw = param(body, 'raw', 4) === '1';
  const providers: ProviderStatus[] = [];
  const now = Date.now();
  const result = (extra: Partial<SandboxLiveResult>): SandboxLiveResult => ({ status: 'skipped', reason: null, liveUrl: null, linkExpiresAt: null, expiresAt: null, linkExpiresInMs: null, expiresInMs: null, handle: null, providers, quota: null, retryAfter: null, analysis: null, ...extra });

  const parsed = parseTargetUrl(raw);
  if (!parsed.ok) throw badInput(parsed.error);
  if (!hasBrowserlessKey(env)) {
    skipped(providers, STEP.live, NOT_CONFIGURED);
    return ok(result({ reason: NOT_CONFIGURED }));
  }
  const binding = pageBinding(ctx.request, env);
  if (!binding) {
    skipped(providers, STEP.live, 'The sandbox needs a page session; reload Spectrix.');
    return ok(result({ reason: 'The sandbox needs a page session; reload Spectrix.' }));
  }

  // Validation first; the live slot is only READ before the pre-trace (a client with a running browser is told how long
  // to wait and the link is not visited), and taken atomically after it.
  const p = await validateTarget(raw);
  const client = clientOf(ctx.request);
  const slot = await liveSlotState(env, client, now);
  if (!slot.ok) {
    skipped(providers, STEP.live, slot.why);
    return ok(result({ reason: slot.why, retryAfter: slot.retryAfter }));
  }
  const allowance = await clientAllowance(env, client, now);
  if (!allowance.ok) {
    skipped(providers, STEP.live, allowance.why!);
    return ok(result({ reason: allowance.why!, retryAfter: allowance.retryAfter ?? null }));
  }
  const trace = await preTrace(p, providers);
  const traceOut = { hops: trace.hops, finalUrl: trace.finalUrl, ...(trace.error ? { error: trace.error } : {}) };

  const id = newBrowserId();
  const slotName = liveSlotName(client);
  const freeSlot = () => releaseSlot(env, slotName, id);
  // Taken before the budget so two concurrent starts from one client cannot both get a browser; released again if the
  // budget refuses or the browser does not start, moved to the real deadline once it runs.
  const other = await claimSlot(env, slotName, id, now + FREE_SESSION_MS, now);
  if (other) {
    const refused = liveSlotRefusal(other, now);
    skipped(providers, STEP.live, refused.why);
    return ok(result({ reason: refused.why, retryAfter: refused.retryAfter }));
  }

  const budget = await takeProviderBudget(env, 'browserless', now, UNIT_COST.live);
  const quota = { remaining: budget.remaining ?? null, limit: budget.limit ?? null, unit: 'units' as const };
  if (!budget.ok) {
    await freeSlot();
    skipped(providers, STEP.live, budget.why ?? 'Browserless unit budget reached');
    return ok(result({ reason: budget.why ?? 'Browserless unit budget reached', quota }));
  }

  // t0 is taken just before the browser is requested, so every deadline below is never later than the real one.
  const t0 = Date.now();
  let data: LiveData | null = null;
  let stepErrors: { message: string; path: string | null }[] = [];
  let keySlot = 0;
  try {
    const r = await runBqlNewBrowser<LiveData>(env, liveMutation({ rawHtml: wantRaw }), { url: p.lookupUrl, script: EXTRACT_SCRIPT, timeout: LIVE_TIMEOUT_MS }, {
      timeoutMs: 55_000,
      // The Free session length as the browser's session timeout: it cannot outlive what was budgeted.
      sessionTimeoutMs: FREE_SESSION_MS,
      onRefused: (k) => providers.push(keyRefusedStep(k)), onSkipped: (k) => providers.push(keySkippedStep(k, Date.now())),
    });
    data = r.data;
    stepErrors = r.errors;
    keySlot = r.key;
  } catch (e) {
    await freeSlot();
    const f = failureOf(e);
    providers.push({ name: STEP.live, ok: false, ms: Date.now() - t0, error: f.reason });
    return ok(result({ status: f.status, reason: f.reason, quota }));
  }

  const ws = typeof data?.reconnect?.browserWSEndpoint === 'string' ? data.reconnect.browserWSEndpoint : null;
  const bql = typeof data?.reconnect?.browserQLEndpoint === 'string' ? data.reconnect.browserQLEndpoint : null;
  let handedOver = false;
  let closed: boolean | null = null;
  // Closes a browser that is not handed to the app, as a visible step, and gives the client's live slot back.
  const closeNow = async (): Promise<boolean> => {
    if (closed !== null) return closed;
    const t = Date.now();
    const c = await closeQuietly(env, ws, keySlot);
    closed = c;
    providers.push(c ? { name: STEP.closed, ok: true, ms: Date.now() - t } : { name: STEP.closed, ok: false, ms: Date.now() - t, error: 'Not confirmed; Browserless ends the browser at its keep-alive or the 2-minute session limit.' });
    await freeSlot();
    return c;
  };
  try {
    const errorOf = (path: string) => stepErrors.find((e) => e.path === path)?.message;
    providers.push({ name: STEP.capture, ok: !!data?.goto || !!data?.extract, ms: Date.now() - t0, ...(errorOf('goto') ? { error: errorOf('goto') } : {}) });
    let analysis: SandboxCaptureResult | null = null;
    if (data) {
      const a = await analyseCapture(p.lookupUrl, data, stepErrors, providers, { wantRaw, serverFinalUrl: trace.finalUrl, translators: serverTranslators(env) });
      analysis = { status: 'captured', reason: null, url: p.lookupUrl, capturedAt: new Date(t0).toISOString(), capture: a.capture, signals: a.signals, screenshot: a.screenshot, providers, trace: traceOut, closed: null, quota, rawHtml: a.rawHtml, translation: a.translation };
    }

    const liveUrl = data?.liveURL?.liveURL;
    const liveId = typeof data?.liveURL?.liveURLId === 'string' ? data.liveURL.liveURLId.slice(0, 200) : null;
    const browserEnd = typeof data?.liveURL?.browserExpiresAt === 'number' && data.liveURL.browserExpiresAt > now ? Math.min(data.liveURL.browserExpiresAt, t0 + FREE_SESSION_MS) : t0 + FREE_SESSION_MS;
    const deadline = browserEnd - DEADLINE_SAFETY_MS;
    const tooLate = deadline - Date.now() < LIVE_MIN_MS;
    if (!isBrowserlessLiveUrl(liveUrl) || !bql || !ws || tooLate) {
      const reason = tooLate ? 'The page took so long to load and analyse that too little of the 2-minute session was left for the live view; the browser was closed.' : errorOf('liveURL') ?? errorOf('reconnect') ?? 'Browserless did not return a usable Live URL.';
      providers.push({ name: STEP.live, ok: false, ms: Date.now() - t0, error: reason });
      // The analysis of the first load is still shown; the browser is closed first.
      const c = await closeNow();
      if (analysis) analysis.closed = c;
      return ok(result({ status: analysis ? 'captured' : 'failed', reason, quota, analysis }));
    }

    const linkMs = typeof data?.liveURL?.timeout === 'number' && data.liveURL.timeout > 0 ? Math.min(data.liveURL.timeout, LIVE_TIMEOUT_MS) : LIVE_TIMEOUT_MS;
    const handle = await sealHandle(binding.secret, binding.nonce, { v: 1, bql, ws, deadline, started: t0, live: true, liveId, id, slot: slotName, k: keySlot });
    await holdSlot(env, slotName, id, deadline);
    providers.push({ name: STEP.live, ok: true, ms: Date.now() - t0 });
    handedOver = true;
    // The link's lifetime counts from when the mutation answered at the latest; relative times from right now.
    const answeredAt = Date.now();
    const linkEnd = Math.min(answeredAt + linkMs, deadline);
    const sentAt = Date.now();
    return ok(result({ status: 'captured', liveUrl, linkExpiresAt: linkEnd, expiresAt: deadline, linkExpiresInMs: Math.max(0, linkEnd - sentAt), expiresInMs: Math.max(0, deadline - sentAt), handle, quota, analysis }));
  } finally {
    // Any exit that does not hand the browser to the app (an exception above included) closes it.
    if (!handedOver) await closeNow();
  }
});
