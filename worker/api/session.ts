import { ok, route } from '../_lib/respond';
import { ApiError } from '../_lib/errors';
import { issueSession, sessionSecret, sessionTtlMs } from '../_lib/session';

/**
 * POST /api/session -> { token, expiresAt, ttlSeconds }
 * Issues the short-lived token the app sends with every API call (see worker/_lib/session.ts). Only answered for a
 * browser page on this site (or an origin in ALLOWED_ORIGINS): the request must carry a matching Origin header, which
 * browsers always send on a POST from fetch().
 */
export const onRequestPost = route(async (ctx) => {
  const secret = sessionSecret(ctx.env);
  if (!secret) throw new ApiError(503, 'SESSION_NOT_CONFIGURED', 'The API is not configured: the SESSION_SECRET Worker secret is missing or shorter than 32 characters.');
  const origin = ctx.request.headers.get('origin');
  const allowed = (ctx.env.ALLOWED_ORIGINS ?? '').split(',').map((s) => s.trim()).filter(Boolean);
  if (!origin || (origin !== new URL(ctx.request.url).origin && !allowed.includes(origin))) {
    throw new ApiError(403, 'SESSION_REQUIRED', 'Open Spectrix in a browser to use it.');
  }
  const ttl = sessionTtlMs(ctx.env);
  return ok({ ...(await issueSession(secret, Date.now(), ttl)), ttlSeconds: ttl / 1000 });
});
