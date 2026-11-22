import { ok, route } from '../../../_lib/respond';
import { bodyParams, param } from '../../../_lib/input';
import { hasBrowserlessKey, runBql, sealHandle } from '../../../_lib/browserless';
import { STEP, closeQuietly, failureOf, openRequestHandle, pageBinding, releaseLiveSlot } from '../../../_lib/sandbox';
import { EXTRACT_SCRIPT } from '../../../_lib/pageExtract';
import { analyseCapture, captureFields, type CaptureData } from '../../../_lib/captureRun';
import type { ProviderStatus } from '../../../../shared/types';
import type { Env } from '../../../_lib/env';
import { checkScreenshot } from '../../../../shared/imageCheck';
import { liveSessionUrl, type SandboxCaptureResult, type SandboxSnapshotResult } from '../../../../shared/pageCapture';

/**
 * Screenshot of what the live browser shows now, the address it is on, and a fresh keep-alive up to the deadline. With
 * `analyse`, also the network log and the extraction of the page as it is now (the URL Sandbox's final re-analysis), on
 * the same browser through its reconnect endpoint: no new browser and no new visit. Shorter step timeouts so it fits in
 * the time before the session ends (shared/sandbox.ts LIVE_FINISH_EARLY_MS).
 */
export function snapshotMutation(reconnectMs: number, analyse = false): string {
  if (analyse) {
    return `mutation SpectrixSnapshot($script: String!) {
${captureFields({ navigate: false, extractMs: 6000, screenshotMs: 5000 })}
  here: evaluate(content: "return location.href", timeout: 2000) { value }
  reconnect(timeout: ${Math.round(reconnectMs)}) { browserQLEndpoint browserWSEndpoint }
}`;
  }
  return `mutation SpectrixSnapshot {
  screenshot(type: jpeg, quality: 55, timeout: 6000) { base64 }
  here: evaluate(content: "return location.href", timeout: 2000) { value }
  reconnect(timeout: ${Math.round(reconnectMs)}) { browserQLEndpoint browserWSEndpoint }
}`;
}

interface SnapshotData extends CaptureData {
  here?: { value?: unknown } | null;
}

/**
 * POST /api/url/sandbox/snapshot with { handle, analyse?: '1' }: a screenshot of the running sandbox browser (size and type checked) and
 * the URL it is on (scheme, host and path only: never the query or fragment, which can carry what the analyst typed),
 * for the analyst's activity log. Costs no extra units: the browser's time is already budgeted.
 */
export const onRequestPost = route(async (ctx) => {
  const env: Env = ctx.env;
  const body = await bodyParams(ctx.request);
  const now = Date.now();
  const empty: SandboxSnapshotResult = { screenshot: null, pageUrl: null, handle: null, expiresAt: null, reason: null };
  const h = await openRequestHandle(ctx.request, env, param(body, 'handle', 4096), now);
  const binding = pageBinding(ctx.request, env);
  if (!hasBrowserlessKey(env) || !h || !binding) return ok({ ...empty, reason: 'That sandbox browser has already ended.' });
  const analyse = param(body, 'analyse', 4) === '1';
  const remaining = h.deadline - now;
  if (remaining < 3_000) return ok({ ...empty, reason: 'That sandbox browser is about to end.' });

  let data: SnapshotData | null = null;
  let stepErrors: { message: string; path: string | null }[] = [];
  const t0 = Date.now();
  try {
    const r = await runBql<SnapshotData>(env, h.bql, snapshotMutation(Math.max(1_000, remaining), analyse), analyse ? { script: EXTRACT_SCRIPT } : {}, { timeoutMs: analyse ? Math.min(20_000, Math.max(3_000, remaining)) : 15_000, key: h.k });
    data = r.data;
    stepErrors = r.errors;
  } catch (e) {
    return ok({ ...empty, handle: null, reason: failureOf(e).reason });
  }
  const bql = typeof data?.reconnect?.browserQLEndpoint === 'string' ? data.reconnect.browserQLEndpoint : null;
  const ws = typeof data?.reconnect?.browserWSEndpoint === 'string' ? data.reconnect.browserWSEndpoint : null;
  if (!bql || !ws) {
    // Without a fresh reconnect endpoint the app can no longer reach this browser: close it rather than orphan it.
    await closeQuietly(env, ws ?? h.ws, h.k);
    await releaseLiveSlot(env, h, now);
    return ok({ ...empty, reason: 'The sandbox browser could not be kept open, so it was closed.' });
  }
  const handle = await sealHandle(binding.secret, binding.nonce, { ...h, bql, ws });
  const shot = checkScreenshot(data?.screenshot?.base64);
  // Reduced to scheme + host + path: after a GET form submit the query string holds what the analyst typed.
  const pageUrl = liveSessionUrl(data?.here?.value);
  let analysis: SandboxCaptureResult | null = null;
  if (analyse && data) {
    // The page as the analyst left it: every URL reduced and the text dropped (analyseCapture live), stored nowhere.
    const providers: ProviderStatus[] = [{ name: STEP.reanalysis, ok: !!data.extract?.value, ms: Date.now() - t0, ...(data.extract?.value ? {} : { error: stepErrors[0]?.message ?? 'The page did not return its structure.' }) }];
    const a = await analyseCapture(pageUrl ?? '', data, stepErrors, providers, { live: true });
    analysis = { status: 'captured', reason: null, url: pageUrl ?? '', capturedAt: new Date().toISOString(), capture: a.capture, signals: a.signals, screenshot: a.screenshot, providers, trace: null, closed: null, quota: null, rawHtml: null };
  }
  return ok({
    screenshot: shot.ok ? { dataUri: shot.dataUri, mime: shot.mime, width: shot.width, height: shot.height, bytes: shot.bytes, takenAt: new Date().toISOString(), pageUrl } : null,
    pageUrl, handle, expiresAt: h.deadline, reason: shot.ok ? null : `Screenshot refused: ${shot.reason}`, ...(analyse ? { analysis } : {}),
  } satisfies SandboxSnapshotResult);
});
