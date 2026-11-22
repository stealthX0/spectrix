import { ok, route } from '../../../_lib/respond';
import { badInput } from '../../../_lib/errors';
import { bodyParams, param } from '../../../_lib/input';
import { skipped } from '../../../_lib/providers';
import { hasBrowserlessKey, runBqlNewBrowser, sealHandle } from '../../../_lib/browserless';
import { EXTRACT_SCRIPT } from '../../../_lib/pageExtract';
import { NOT_CONFIGURED, STEP, clientAllowance, clientOf, closeQuietly, failureOf, keyRefusedStep, keySkippedStep, newBrowserId, pageBinding, preTrace, validateTarget } from '../../../_lib/sandbox';
import { takeProviderBudget } from '../../../_lib/ratelimit';
import type { Env } from '../../../_lib/env';
import { MAX_URL_LENGTH, parseTargetUrl } from '../../../../shared/url';
import { checkScreenshot } from '../../../../shared/imageCheck';
import { sanitizeCapture, type CaptureBqlData, type SandboxCaptureResult } from '../../../../shared/pageCapture';
import { analyzePage } from '../../../../shared/pageAnalysis';
import { CAPTURE_KEEP_MS, DEADLINE_SAFETY_MS, FREE_SESSION_MS, UNIT_COST } from '../../../../shared/sandbox';
import type { ProviderStatus } from '../../../../shared/types';

/**
 * The capture mutation. Step timeouts bound the browser time (and so the units): goto 15 s, network idle 4 s,
 * extraction 8 s, screenshot 6 s. A failed step does not stop the later ones (BrowserQL runs every top-level field and
 * reports per-step errors), so a page that never finishes loading is still extracted and screenshotted.
 */
export function captureMutation(opts: { keep: boolean; rawHtml: boolean }): string {
  return `mutation SpectrixCapture($url: String!, $script: String!) {
  goto(url: $url, waitUntil: load, timeout: 15000) { status url }
  idle: waitForNetworkIdle(idleTime: 500, timeout: 4000) { time }
  responses: response(wait: false) { url status type method headers { name value } }
  extract: evaluate(content: $script, timeout: 8000) { value }
  screenshot(type: jpeg, quality: 55, timeout: 6000) { base64 format }${opts.rawHtml ? '\n  rawhtml: html(timeout: 4000) { html }' : ''}${opts.keep ? `\n  reconnect(timeout: ${CAPTURE_KEEP_MS}) { browserQLEndpoint browserWSEndpoint }` : ''}
}`;
}

interface CaptureData extends CaptureBqlData {
  screenshot?: { base64?: unknown } | null;
  reconnect?: { browserQLEndpoint?: unknown; browserWSEndpoint?: unknown } | null;
}

/**
 * POST /api/url/sandbox/capture with a JSON body { q: <url>, keep?: '1', raw?: '1' }.
 * Renders the page in a Browserless browser, extracts its structure in memory, analyses it and returns derived results
 * plus a size-checked screenshot. Nothing is stored or cached. keep=1 keeps the same browser open for CAPTURE_KEEP_MS so
 * the live view can take over without visiting the link a second time; raw=1 also returns the raw HTML (the analyst's
 * "keep raw HTML on this device" setting).
 */
export const onRequestPost = route(async (ctx) => {
  const env: Env = ctx.env;
  const body = await bodyParams(ctx.request);
  const raw = param(body, 'q', MAX_URL_LENGTH + 64);
  const keepAsked = param(body, 'keep', 4) === '1';
  const wantRaw = param(body, 'raw', 4) === '1';
  const providers: ProviderStatus[] = [];
  const now = Date.now();
  const result = (url: string, extra: Partial<SandboxCaptureResult>): SandboxCaptureResult => ({
    status: 'skipped', reason: null, url, capturedAt: new Date(now).toISOString(), capture: null, signals: [], screenshot: null,
    providers, trace: null, kept: null, quota: null, rawHtml: null, ...extra,
  });

  const parsed = parseTargetUrl(raw);
  if (!parsed.ok) throw badInput(parsed.error);
  // Unconfigured: a visible skipped step, and the link is never visited (not even by the pre-trace).
  if (!hasBrowserlessKey(env)) {
    skipped(providers, STEP.capture, NOT_CONFIGURED);
    return ok(result(parsed.value.lookupUrl, { reason: NOT_CONFIGURED }));
  }

  const p = await validateTarget(raw);
  const client = clientOf(ctx.request);
  const allowance = await clientAllowance(env, client, now);
  if (!allowance.ok) {
    skipped(providers, STEP.capture, allowance.why!);
    return ok(result(p.lookupUrl, { reason: allowance.why! }));
  }
  const trace = await preTrace(p, providers);
  const binding = pageBinding(ctx.request, env);
  const keep = keepAsked && !!binding;
  const budget = await takeProviderBudget(env, 'browserless', now, keep ? UNIT_COST.captureKept : UNIT_COST.capture);
  const quota = { remaining: budget.remaining ?? null, limit: budget.limit ?? null, unit: 'units' as const };
  const traceOut = { hops: trace.hops, finalUrl: trace.finalUrl, ...(trace.error ? { error: trace.error } : {}) };
  if (!budget.ok) {
    skipped(providers, STEP.capture, budget.why ?? 'Browserless unit budget reached');
    return ok(result(p.lookupUrl, { reason: budget.why ?? 'Browserless unit budget reached', quota, trace: traceOut }));
  }

  const t0 = Date.now();
  let data: CaptureData | null = null;
  let stepErrors: { message: string; path: string | null }[] = [];
  let keySlot = 0;
  try {
    const r = await runBqlNewBrowser<CaptureData>(env, captureMutation({ keep, rawHtml: wantRaw }), { url: p.lookupUrl, script: EXTRACT_SCRIPT }, {
      timeoutMs: 55_000,
      onRefused: (k) => providers.push(keyRefusedStep(k)), onSkipped: (k) => providers.push(keySkippedStep(k, Date.now())),
      // Without keep-alive the browser may not outlive this request. With it, `reconnect` keeps it for the live view, but
      // the session timeout still caps it at the Free session length, so an aborted request cannot leave it running
      // beyond the time its units were budgeted for.
      sessionTimeoutMs: keep ? FREE_SESSION_MS : 60_000,
    });
    data = r.data;
    stepErrors = r.errors;
    keySlot = r.key;
  } catch (e) {
    const f = failureOf(e);
    providers.push({ name: STEP.capture, ok: false, ms: Date.now() - t0, error: f.reason });
    return ok(result(p.lookupUrl, { status: f.status, reason: f.reason, quota, trace: traceOut }));
  }

  const wsEndpoint = typeof data?.reconnect?.browserWSEndpoint === 'string' ? data.reconnect.browserWSEndpoint : null;
  const bqlEndpoint = typeof data?.reconnect?.browserQLEndpoint === 'string' ? data.reconnect.browserQLEndpoint : null;
  let handedOver = false;
  try {
    const errorOf = (path: string) => stepErrors.find((e) => e.path === path)?.message;
    providers.push({ name: STEP.capture, ok: !!data?.goto || !!data?.extract, ms: Date.now() - t0, ...(errorOf('goto') ? { error: errorOf('goto') } : {}) });
    if (!data) {
      return ok(result(p.lookupUrl, { status: 'failed', reason: stepErrors[0]?.message ?? 'Browserless returned no data.', quota, trace: traceOut }));
    }

    const { capture: sanitized, scriptSources, rawHtml } = await sanitizeCapture(p.lookupUrl, data, { keepRawHtml: wantRaw });
    providers.push({ name: STEP.extract, ok: !!data.extract?.value, ms: 0, ...(errorOf('extract') ? { error: errorOf('extract') } : !data.extract?.value ? { error: 'The page did not return its structure.' } : {}) });
    providers.push({ name: STEP.network, ok: Array.isArray(data.responses), ms: 0, ...(Array.isArray(data.responses) ? {} : { error: errorOf('responses') ?? 'The network log was not available; hosts come from the page’s resource timing only.' }) });

    // Script sources are analysed here and dropped: only hashes, sizes and feature flags leave the Worker.
    const { signals, capture } = analyzePage(sanitized, scriptSources, { serverFinalUrl: trace.finalUrl });
    scriptSources.clear();

    const shot = checkScreenshot(data.screenshot?.base64);
    providers.push({ name: STEP.screenshot, ok: shot.ok, ms: 0, ...(shot.ok ? {} : { error: errorOf('screenshot') ?? `Screenshot refused: ${shot.reason}` }) });
    skipped(providers, STEP.tls, 'BrowserQL does not expose the page’s certificate; use Domain → SSL for certificate details.');
    if (capture.downloads.length) skipped(providers, STEP.downloads, 'Downloads are recorded by name, type and size only: the file is never fetched, opened or hashed.');
    if (wantRaw) providers.push({ name: STEP.rawHtml, ok: rawHtml !== null, ms: 0, ...(rawHtml !== null ? {} : { error: errorOf('rawhtml') ?? 'Not returned.' }) });

    let kept: SandboxCaptureResult['kept'] = null;
    if (keep && binding && bqlEndpoint && wsEndpoint) {
      // t0 is taken just before the browser was requested, so these deadlines are never later than the real ones.
      const keptAt = Date.now();
      const deadline = Math.min(t0 + FREE_SESSION_MS, keptAt + CAPTURE_KEEP_MS) - DEADLINE_SAFETY_MS;
      const sessionEnd = t0 + FREE_SESSION_MS - DEADLINE_SAFETY_MS;
      const handle = await sealHandle(binding.secret, binding.nonce, { v: 1, bql: bqlEndpoint, ws: wsEndpoint, deadline, started: t0, live: false, liveId: null, id: newBrowserId(), slot: null, k: keySlot });
      // Relative times are taken as late as possible, right before answering, so the app's countdown starts in step.
      const sentAt = Date.now();
      kept = { handle, expiresAt: deadline, expiresInMs: Math.max(0, deadline - sentAt), sessionEndsInMs: Math.max(0, sessionEnd - sentAt), elapsedMs: sentAt - t0 };
      handedOver = true;
    }

    return ok(result(p.lookupUrl, {
      status: 'captured', capture, signals, quota, trace: traceOut, kept, rawHtml,
      screenshot: shot.ok ? { dataUri: shot.dataUri, mime: shot.mime, width: shot.width, height: shot.height, bytes: shot.bytes, takenAt: new Date().toISOString(), pageUrl: capture.finalUrl } : null,
    }));
  } finally {
    // A kept browser that is not handed to the app (an error above, or no page binding) is closed right away.
    if (!handedOver && wsEndpoint) await closeQuietly(env, wsEndpoint, keySlot);
  }
});
