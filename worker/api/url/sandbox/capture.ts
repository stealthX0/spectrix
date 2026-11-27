import { ok, route } from '../../../_lib/respond';
import { badInput } from '../../../_lib/errors';
import { bodyParams, param } from '../../../_lib/input';
import { skipped } from '../../../_lib/providers';
import { BrowserlessRefusal, hasBrowserlessKey, runBqlNewBrowser } from '../../../_lib/browserless';
import { EXTRACT_SCRIPT } from '../../../_lib/pageExtract';
import { analyseCapture, captureFields, type CaptureData } from '../../../_lib/captureRun';
import { NOT_CONFIGURED, STEP, clientAllowance, clientOf, closeQuietly, failureOf, keyRefusedStep, keySkippedStep, preTrace, validateTarget } from '../../../_lib/sandbox';
import { takeProviderBudget } from '../../../_lib/ratelimit';
import { serverTranslators } from '../../../_lib/translate';
import { ApiError } from '../../../_lib/errors';
import type { Env } from '../../../_lib/env';
import { MAX_URL_LENGTH, parseTargetUrl } from '../../../../shared/url';
import type { SandboxCaptureResult } from '../../../../shared/pageCapture';
import { CAPTURE_CLOSE_KEEP_MS, CAPTURE_SESSION_MS, UNIT_COST } from '../../../../shared/sandbox';
import type { ProviderStatus } from '../../../../shared/types';

/**
 * The automatic capture: goto, network idle, responses, extraction, screenshot, then a short `reconnect` whose only
 * purpose is the browser's CDP endpoint, so the Worker can end the browser with Browser.close right away. (The docs do
 * not say a BrowserQL session ends when its query returns: "Sessions that are not explicitly closed continue to occupy
 * a concurrency slot until the timeout expires".) Step timeouts: goto 15 s, idle 4 s, extraction 8 s, screenshot 6 s.
 */
export function captureMutation(opts: { rawHtml: boolean }): string {
  return `mutation SpectrixCapture($url: String!, $script: String!) {
${captureFields({ navigate: true, rawHtml: opts.rawHtml })}
  reconnect(timeout: ${CAPTURE_CLOSE_KEEP_MS}) { browserQLEndpoint browserWSEndpoint }
}`;
}

/**
 * POST /api/url/sandbox/capture with a JSON body { q: <url>, raw?: '1' }: started automatically by URL Intelligence once
 * the lookup succeeded. Renders the page in one Browserless browser, extracts and analyses it in memory, closes the
 * browser (a visible "Browser closed" step) and returns derived results plus a size-checked screenshot. Nothing is
 * stored or cached; raw=1 also returns the raw HTML (the analyst's "keep raw HTML on this device" setting).
 */
export const onRequestPost = route(async (ctx) => {
  const env: Env = ctx.env;
  const body = await bodyParams(ctx.request);
  const raw = param(body, 'q', MAX_URL_LENGTH + 64);
  const wantRaw = param(body, 'raw', 4) === '1';
  const providers: ProviderStatus[] = [];
  const now = Date.now();
  const result = (url: string, extra: Partial<SandboxCaptureResult>): SandboxCaptureResult => ({
    status: 'skipped', reason: null, url, capturedAt: new Date(now).toISOString(), capture: null, signals: [], screenshot: null,
    providers, trace: null, closed: null, quota: null, rawHtml: null, ...extra,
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
  const budget = await takeProviderBudget(env, 'browserless', now, UNIT_COST.capture);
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
    const r = await runBqlNewBrowser<CaptureData>(env, captureMutation({ rawHtml: wantRaw }), { url: p.lookupUrl, script: EXTRACT_SCRIPT }, {
      timeoutMs: 55_000,
      onRefused: (k) => providers.push(keyRefusedStep(k)), onSkipped: (k) => providers.push(keySkippedStep(k, Date.now())),
      // The session timeout caps the browser even if this request is aborted and the close below never runs.
      sessionTimeoutMs: CAPTURE_SESSION_MS,
    });
    data = r.data;
    stepErrors = r.errors;
    keySlot = r.key;
  } catch (e) {
    const f = failureOf(e);
    providers.push({ name: STEP.capture, ok: false, ms: Date.now() - t0, error: f.reason });
    // Refused before anything ran (429/401/403, no key): no browser exists. Anything else (timeout, 5xx) may have left
    // one behind that this Worker cannot reach: say so, with when it ends at the latest.
    const started = !(e instanceof BrowserlessRefusal) && !(e instanceof ApiError && e.code === 'NOT_CONFIGURED');
    if (started) providers.push({ name: STEP.closed, ok: false, ms: 0, error: `Not confirmed: the request failed before the browser could be closed; Browserless ends it at its ${CAPTURE_SESSION_MS / 1000} s session timeout at the latest.` });
    return ok(result(p.lookupUrl, { status: f.status, reason: f.reason, quota, trace: traceOut, closed: started ? false : null }));
  }

  const wsEndpoint = typeof data?.reconnect?.browserWSEndpoint === 'string' ? data.reconnect.browserWSEndpoint : null;
  let closed: boolean | null = null;
  // The browser is ended as soon as the data is back, before the analysis runs; every exit below sees it closed.
  const close = async () => {
    if (closed !== null) return closed;
    const t = Date.now();
    closed = await closeQuietly(env, wsEndpoint, keySlot);
    providers.push(closed
      ? { name: STEP.closed, ok: true, ms: Date.now() - t }
      : { name: STEP.closed, ok: false, ms: Date.now() - t, error: wsEndpoint ? `Browserless did not confirm Browser.close; the browser ends at its ${CAPTURE_CLOSE_KEEP_MS / 1000} s keep-alive.` : `Browserless returned no endpoint to close the browser; it ends at its keep-alive or the ${CAPTURE_SESSION_MS / 1000} s session timeout.` });
    return closed;
  };
  try {
    providers.push({ name: STEP.capture, ok: !!data?.goto || !!data?.extract, ms: Date.now() - t0, ...(stepErrors.find((e) => e.path === 'goto') ? { error: stepErrors.find((e) => e.path === 'goto')!.message } : {}) });
    await close();
    if (!data) return ok(result(p.lookupUrl, { status: 'failed', reason: stepErrors[0]?.message ?? 'Browserless returned no data.', quota, trace: traceOut, closed }));
    const a = await analyseCapture(p.lookupUrl, data, stepErrors, providers, { wantRaw, serverFinalUrl: trace.finalUrl, translators: serverTranslators(env) });
    return ok(result(p.lookupUrl, { status: 'captured', capture: a.capture, signals: a.signals, screenshot: a.screenshot, rawHtml: a.rawHtml, translation: a.translation, quota, trace: traceOut, closed }));
  } finally {
    await close();
  }
});
