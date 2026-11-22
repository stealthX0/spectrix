import { ok, route } from '../../../_lib/respond';
import { bodyParams, param } from '../../../_lib/input';
import { hasBrowserlessKey, runBql, sealHandle } from '../../../_lib/browserless';
import { closeQuietly, failureOf, openRequestHandle, pageBinding, releaseLiveSlot } from '../../../_lib/sandbox';
import type { Env } from '../../../_lib/env';
import { checkScreenshot } from '../../../../shared/imageCheck';
import { liveSessionUrl, type SandboxSnapshotResult } from '../../../../shared/pageCapture';

/** Screenshot of what the live browser shows now, the address it is on, and a fresh keep-alive up to the deadline. */
export function snapshotMutation(reconnectMs: number): string {
  return `mutation SpectrixSnapshot {
  screenshot(type: jpeg, quality: 55, timeout: 6000) { base64 }
  here: evaluate(content: "return location.href", timeout: 2000) { value }
  reconnect(timeout: ${Math.round(reconnectMs)}) { browserQLEndpoint browserWSEndpoint }
}`;
}

interface SnapshotData {
  screenshot?: { base64?: unknown } | null;
  here?: { value?: unknown } | null;
  reconnect?: { browserQLEndpoint?: unknown; browserWSEndpoint?: unknown } | null;
}

/**
 * POST /api/url/sandbox/snapshot with { handle }: a screenshot of the running sandbox browser (size and type checked) and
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
  const remaining = h.deadline - now;
  if (remaining < 3_000) return ok({ ...empty, reason: 'That sandbox browser is about to end.' });

  let data: SnapshotData | null = null;
  try {
    data = (await runBql<SnapshotData>(env, h.bql, snapshotMutation(Math.max(1_000, remaining)), {}, { timeoutMs: 15_000, key: h.k })).data;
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
  return ok({
    screenshot: shot.ok ? { dataUri: shot.dataUri, mime: shot.mime, width: shot.width, height: shot.height, bytes: shot.bytes, takenAt: new Date().toISOString(), pageUrl } : null,
    pageUrl, handle, expiresAt: h.deadline, reason: shot.ok ? null : `Screenshot refused: ${shot.reason}`,
  } satisfies SandboxSnapshotResult);
});
