import type { Ctx, Env } from './_lib/env';
import { ApiError } from './_lib/errors';
import { fail } from './_lib/respond';
import { costFor, rateLimit } from './_lib/ratelimit';
import { SESSION_EXEMPT, SESSION_HEADER, sessionSecret, verifySession } from './_lib/session';

const SECURITY_HEADERS: Record<string, string> = {
  'x-content-type-options': 'nosniff',
  'referrer-policy': 'no-referrer',
  'x-frame-options': 'DENY',
  'cross-origin-resource-policy': 'same-site',
  'cross-origin-opener-policy': 'same-origin',
  'strict-transport-security': 'max-age=63072000; includeSubDomains',
  'permissions-policy': 'camera=(), microphone=(), geolocation=(), payment=()',
  // API responses are JSON, never documents: forbid everything if one is ever rendered.
  'content-security-policy': "default-src 'none'; frame-ancestors 'none'",
};

function corsHeaders(request: Request, env: Env): Record<string, string> {
  const origin = request.headers.get('origin');
  if (!origin) return {};
  const allowed = (env.ALLOWED_ORIGINS ?? '').split(',').map((s) => s.trim()).filter(Boolean);
  const sameOrigin = origin === new URL(request.url).origin;
  if (!sameOrigin && !allowed.includes(origin)) return {};
  return {
    'access-control-allow-origin': origin,
    'access-control-allow-methods': 'GET, POST, OPTIONS',
    'access-control-allow-headers': `content-type, ${SESSION_HEADER}`,
    'access-control-max-age': '86400',
    vary: 'Origin',
  };
}

/**
 * Every API call except the token issuer and the health probe must carry a valid page token (worker/_lib/session.ts),
 * so a pasted API link or a bare script gets a 401 instead of a lookup. Without SESSION_SECRET nothing is served:
 * failing open would silently drop the protection.
 */
async function requireSession(request: Request, env: Env, pathname: string): Promise<void> {
  const path = pathname.length > 1 ? pathname.replace(/\/+$/, '') : pathname;
  if (SESSION_EXEMPT.has(path)) return;
  const secret = sessionSecret(env);
  if (!secret) throw new ApiError(503, 'SESSION_NOT_CONFIGURED', 'The API is not configured: the SESSION_SECRET Worker secret is missing or shorter than 32 characters.');
  const check = await verifySession(secret, request.headers.get(SESSION_HEADER), Date.now());
  if (check === 'ok') return;
  throw new ApiError(401, 'SESSION_REQUIRED', check === 'expired' ? 'Your session expired. Reload the page.' : 'Open Spectrix in a browser and run the lookup from its form.');
}

/** Wraps every API request; only /api/* is gated (anything else just calls next()). */
export const onRequest = async (ctx: Ctx): Promise<Response> => {
  const { request, env } = ctx;
  const url = new URL(request.url);
  if (!url.pathname.startsWith('/api/')) return ctx.next();

  const cors = corsHeaders(request, env);
  if (request.method === 'OPTIONS') return new Response(null, { status: 204, headers: { ...SECURITY_HEADERS, ...cors } });

  let response: Response;
  let rl: Awaited<ReturnType<typeof rateLimit>> | null = null;
  try {
    if (!['GET', 'HEAD', 'POST'].includes(request.method)) {
      throw new ApiError(405, 'METHOD_NOT_ALLOWED', `${request.method} is not supported.`, { allow: 'GET, POST, OPTIONS' });
    }
    await requireSession(request, env, url.pathname);
    const cost = costFor(url.pathname);
    if (cost > 0) {
      const client = request.headers.get('cf-connecting-ip') ?? request.headers.get('x-forwarded-for')?.split(',')[0]?.trim() ?? 'unknown';
      // Per-client limiter: per-isolate memory on purpose (it runs on every API call; KV is kept for provider budgets).
      rl = await rateLimit(env, client, cost, Date.now(), { store: 'local' });
      if (!rl.allowed) {
        throw new ApiError(429, 'RATE_LIMITED', `Rate limit exceeded. Try again in ${rl.resetSeconds}s.`, { 'retry-after': String(rl.resetSeconds) });
      }
    }
    response = await ctx.next();
  } catch (e) {
    response = fail(e);
  }

  const out = new Response(response.body, response);
  for (const [k, v] of Object.entries({ ...SECURITY_HEADERS, ...cors })) out.headers.set(k, v);
  if (rl) {
    out.headers.set('x-ratelimit-limit', String(rl.limit));
    out.headers.set('x-ratelimit-remaining', String(rl.remaining));
  }
  return out;
};
