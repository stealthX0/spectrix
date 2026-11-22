import { ok, route } from '../../../_lib/respond';
import { bodyParams, param } from '../../../_lib/input';
import { closeQuietly, openRequestHandle, releaseLiveSlot } from '../../../_lib/sandbox';
import type { Env } from '../../../_lib/env';
import type { SandboxEndResult } from '../../../../shared/pageCapture';

/**
 * POST /api/url/sandbox/end with { handle }: closes the sandbox browser (CDP Browser.close), which also ends its Live URL
 * and frees the concurrency slot. Called on "End session", when the countdown runs out, and with fetch keepalive when
 * the tab is closed. If it never arrives, Browserless ends the browser at its keep-alive timeout (at most the 2-minute
 * Free session). It also releases the client's live slot held by this browser (worker/_lib/sandbox.ts liveSlotState).
 */
export const onRequestPost = route(async (ctx) => {
  const env: Env = ctx.env;
  const body = await bodyParams(ctx.request);
  const now = Date.now();
  const h = await openRequestHandle(ctx.request, env, param(body, 'handle', 4096), now);
  if (!h) return ok({ closed: false, reason: 'Already ended.' } satisfies SandboxEndResult);
  const closed = await closeQuietly(env, h.ws, h.k);
  // The analyst ended it: free this client's live slot (only the handle of the browser holding it can).
  await releaseLiveSlot(env, h, now);
  return ok({ closed, reason: closed ? null : 'Browserless did not confirm the close (unreachable or no answer in time); the browser ends by itself within its time limit.' } satisfies SandboxEndResult);
});
