/**
 * Short-lived page sessions. The app asks POST /api/session for a token when it loads and sends it with every API call
 * in the `x-spectrix-session` header; the middleware refuses /api/* requests without a valid, unexpired token. A pasted
 * API link (or a bare curl) therefore gets a 401 instead of a lookup.
 *
 * Token: `<expiry ms>.<random nonce>.<HMAC-SHA256(expiry.nonce)>`, all base64url / decimal. Stateless: nothing is stored,
 * so it costs no KV writes, and any isolate can verify it. The signing key is the SESSION_SECRET Worker secret.
 *
 * This keeps out casual and drive-by use; it is not authentication. Anyone who loads the site can obtain a token.
 */
import type { Env } from './env';

export const SESSION_HEADER = 'x-spectrix-session';
/** Paths reachable without a session: the token issuer itself and the health probe. */
export const SESSION_EXEMPT = new Set(['/api/session', '/api/health']);
export const SESSION_TTL_DEFAULT_MIN = 15;
const SECRET_MIN_LENGTH = 32;

const enc = new TextEncoder();

function b64url(bytes: Uint8Array): string {
  let s = '';
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function fromB64url(s: string): Uint8Array | null {
  if (!/^[A-Za-z0-9_-]+$/.test(s)) return null;
  try {
    const bin = atob(s.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (s.length % 4)) % 4));
    return Uint8Array.from(bin, (c) => c.charCodeAt(0));
  } catch {
    return null;
  }
}

/** The signing secret, or null when it is missing or too short to be safe (the API then refuses to run lookups). */
export function sessionSecret(env: Pick<Env, 'SESSION_SECRET'>): string | null {
  const s = env.SESSION_SECRET?.trim() ?? '';
  return s.length >= SECRET_MIN_LENGTH ? s : null;
}

/** Token lifetime: SESSION_TTL_MIN minutes (1 to 1440), 15 by default. */
export function sessionTtlMs(env: Pick<Env, 'SESSION_TTL_MIN'>): number {
  const n = Number(env.SESSION_TTL_MIN);
  const min = Number.isInteger(n) && n >= 1 && n <= 1440 ? n : SESSION_TTL_DEFAULT_MIN;
  return min * 60_000;
}

const key = (secret: string, usage: 'sign' | 'verify') =>
  crypto.subtle.importKey('raw', enc.encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, [usage]);

export async function issueSession(secret: string, now: number, ttlMs: number): Promise<{ token: string; expiresAt: number }> {
  const expiresAt = now + ttlMs;
  const nonce = b64url(crypto.getRandomValues(new Uint8Array(16)));
  const payload = `${expiresAt}.${nonce}`;
  const sig = new Uint8Array(await crypto.subtle.sign('HMAC', await key(secret, 'sign'), enc.encode(payload)));
  return { token: `${payload}.${b64url(sig)}`, expiresAt };
}

/**
 * The nonce of a page token: a per-page-load identifier. The sandbox binds its sealed browser handles to it, so a handle
 * copied into another page (another analyst, another tab) cannot drive or end that browser. Call only on a token the
 * middleware has already verified.
 */
export function sessionNonce(token: string | null): string | null {
  const parts = token?.split('.') ?? [];
  return parts.length === 3 && parts[1] ? parts[1] : null;
}

export type SessionCheck = 'ok' | 'missing' | 'invalid' | 'expired';

export async function verifySession(secret: string, token: string | null, now: number): Promise<SessionCheck> {
  if (!token) return 'missing';
  if (token.length > 256) return 'invalid';
  const parts = token.split('.');
  if (parts.length !== 3 || !/^\d{1,16}$/.test(parts[0]) || !parts[1]) return 'invalid';
  const sig = fromB64url(parts[2]);
  if (!sig) return 'invalid';
  // crypto.subtle.verify compares in constant time.
  const valid = await crypto.subtle.verify('HMAC', await key(secret, 'verify'), sig as BufferSource, enc.encode(`${parts[0]}.${parts[1]}`));
  if (!valid) return 'invalid';
  return Number(parts[0]) > now ? 'ok' : 'expired';
}
