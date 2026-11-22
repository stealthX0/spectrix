/**
 * The page token every API call carries (see worker/_lib/session.ts). Fetched from POST /api/session on first use, held
 * in memory only (never stored), renewed shortly before it expires, and renewed once more if the API still says it is
 * missing or expired.
 */

export const SESSION_HEADER = 'x-spectrix-session';
/** Renew this long before the expiry the server gave, so a slow lookup never starts with a token about to lapse. */
const RENEW_MARGIN_MS = 60_000;

let current: { token: string; expiresAt: number } | null = null;
let pending: Promise<string> | null = null;

async function fetchToken(): Promise<string> {
  const res = await fetch('/api/session', { method: 'POST' });
  let body: { ok?: boolean; data?: { token?: unknown; ttlSeconds?: unknown } } | null = null;
  try { body = await res.json(); } catch { /* handled below */ }
  const token = body?.ok ? body.data?.token : undefined;
  const ttl = body?.ok ? body.data?.ttlSeconds : undefined;
  if (typeof token !== 'string' || typeof ttl !== 'number') return ''; // the API call then reports the real error
  // Measure the lifetime on our own clock, so a skewed device clock does not make every token look expired.
  current = { token, expiresAt: Date.now() + ttl * 1000 };
  return token;
}

export function sessionToken(force = false): Promise<string> {
  if (!force && current && current.expiresAt - Date.now() > RENEW_MARGIN_MS) return Promise.resolve(current.token);
  pending ??= fetchToken().catch(() => '').finally(() => { pending = null; });
  return pending;
}

/** The current token without waiting, for requests that must leave synchronously (fetch keepalive on page hide). */
export function cachedSessionToken(): string | null {
  return current && current.expiresAt > Date.now() ? current.token : null;
}

/** True when the API refused the call for want of a valid page token. */
async function refusedForSession(res: Response): Promise<boolean> {
  if (res.status !== 401) return false;
  try {
    const body = (await res.clone().json()) as { error?: { code?: string } };
    return body.error?.code === 'SESSION_REQUIRED';
  } catch {
    return false;
  }
}

/** fetch() for /api/*: adds the page token, and renews it and retries once if the API refused it. */
export async function sessionFetch(url: string | URL, init: RequestInit = {}): Promise<Response> {
  const send = async (force: boolean) => {
    const headers = new Headers(init.headers);
    const token = await sessionToken(force);
    if (token) headers.set(SESSION_HEADER, token);
    return fetch(url, { ...init, headers });
  };
  const res = await send(false);
  if (!(await refusedForSession(res))) return res;
  current = null;
  return send(true);
}
