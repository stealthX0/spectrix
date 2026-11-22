/**
 * Browserless.io client for the URL sandbox: BrowserQL over HTTPS, and the CDP Browser.close needed to end a browser.
 *
 * Verified against docs.browserless.io (2026-11-22):
 *  - BQL is POST {query, variables} to https://<region>/chromium/bql?token=…; the token can only go in the query string.
 *  - A mutation that runs returns HTTP 200 even when steps failed (per-step `errors`); 400/401/404/429 are refused before
 *    running (429: the concurrency limit is reached; what Browserless answers once a plan's units are spent is not documented), 408 means the whole session timed out.
 *  - `reconnect` returns browserQLEndpoint / browserWSEndpoint WITHOUT the token; it is appended for later calls.
 *  - `closeLiveURL` only closes the viewer link. The browser is ended by sending CDP `Browser.close` over a WebSocket to
 *    browserWSEndpoint?token=…, otherwise it keeps a concurrency slot (and keeps billing) until its keep-alive runs out.
 *
 * The token never leaves this module in readable form: every message that could carry a URL is scrubbed, endpoints are
 * only used when they point at the configured region host, and the reconnect endpoints are handed to the browser app
 * only inside a sealed, page-bound handle (sealHandle / openHandle) it cannot read.
 */
import { ApiError } from './errors';
import type { Env } from './env';
import { regionHost } from '../../shared/sandbox';

export const BQL_MAX_BYTES = 6_000_000;

export interface BqlResult<T> { data: T | null; errors: { message: string; path: string | null }[] }

/** Removes the API key and any token query parameter from text that may be shown, logged or returned. */
export function scrub(text: string, key: string | undefined): string {
  let s = String(text ?? '');
  if (key && key.length >= 4) s = s.split(key).join('[redacted]');
  return s.replace(/([?&]token=)[^&\s"']+/gi, '$1[redacted]').slice(0, 300);
}

/** The endpoint to call, with the token appended, or a refusal when it is not https on the configured region host. */
function authorised(env: Env, endpoint: string, scheme: 'https:' | 'wss:', extra: Record<string, string> = {}): URL {
  let u: URL;
  try {
    u = new URL(endpoint);
  } catch {
    throw new ApiError(502, 'UPSTREAM_ERROR', 'Browserless returned an unusable endpoint.');
  }
  if (u.protocol !== scheme || u.hostname !== regionHost(env.BROWSERLESS_REGION) || u.port || u.username || u.password) {
    throw new ApiError(502, 'UPSTREAM_ERROR', 'Browserless returned an endpoint on an unexpected host; it was not used.');
  }
  u.search = '';
  u.hash = '';
  u.searchParams.set('token', env.BROWSERLESS_API_KEY ?? '');
  for (const [k, v] of Object.entries(extra)) u.searchParams.set(k, v);
  return u;
}

/** The region's BrowserQL endpoint for a new browser (no token). */
export const newSessionEndpoint = (env: Env): string => `https://${regionHost(env.BROWSERLESS_REGION)}/chromium/bql`;

/** Reads at most `max` bytes of a response body as text; the stream is cancelled at the cap. */
export async function readCapped(res: Response, max: number): Promise<{ text: string; truncated: boolean }> {
  if (!res.body) return { text: '', truncated: false };
  const reader = res.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  let truncated = false;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > max) {
      truncated = true;
      await reader.cancel().catch(() => {});
      break;
    }
    chunks.push(value);
  }
  const all = new Uint8Array(chunks.reduce((n, c) => n + c.byteLength, 0));
  let o = 0;
  for (const c of chunks) { all.set(c, o); o += c.byteLength; }
  return { text: new TextDecoder().decode(all), truncated };
}

export const BUSY_MESSAGE = 'The sandbox is busy: Browserless refused a new browser (HTTP 429), because its browser slots are in use or the plan is not accepting new sessions right now. Try again in a minute.';

/**
 * Runs one BrowserQL mutation. `endpoint` is newSessionEndpoint(env) or a browserQLEndpoint from `reconnect`.
 * `sessionTimeoutMs` sets the `timeout` launch parameter of a new browser (how long the BQL session may run).
 */
export async function runBql<T>(env: Env, endpoint: string, query: string, variables: Record<string, unknown>, opts: { timeoutMs: number; sessionTimeoutMs?: number; maxBytes?: number }): Promise<BqlResult<T>> {
  const key = env.BROWSERLESS_API_KEY;
  if (!key) throw new ApiError(503, 'NOT_CONFIGURED', 'No BROWSERLESS_API_KEY configured');
  const url = authorised(env, endpoint, 'https:', opts.sessionTimeoutMs ? { timeout: String(opts.sessionTimeoutMs) } : {});
  let res: Response;
  try {
    res = await fetch(url.toString(), {
      method: 'POST',
      headers: { 'content-type': 'application/json', accept: 'application/json' },
      body: JSON.stringify({ query, variables }),
      signal: AbortSignal.timeout(opts.timeoutMs),
    });
  } catch (e) {
    const timeout = e instanceof Error && (e.name === 'TimeoutError' || e.name === 'AbortError');
    throw new ApiError(timeout ? 504 : 502, timeout ? 'UPSTREAM_TIMEOUT' : 'UPSTREAM_ERROR', timeout ? 'Browserless did not answer in time.' : 'Browserless is unreachable.');
  }
  if (res.status === 429) {
    await res.body?.cancel().catch(() => {});
    throw new ApiError(429, 'SANDBOX_BUSY', BUSY_MESSAGE, { 'retry-after': '60' });
  }
  if (res.status === 401 || res.status === 403) {
    await res.body?.cancel().catch(() => {});
    throw new ApiError(502, 'UPSTREAM_ERROR', `Browserless rejected the API key (HTTP ${res.status}).`);
  }
  if (res.status === 408) {
    await res.body?.cancel().catch(() => {});
    throw new ApiError(504, 'UPSTREAM_TIMEOUT', 'The Browserless session reached its time limit.');
  }
  if (res.status === 404) {
    await res.body?.cancel().catch(() => {});
    throw new ApiError(502, 'UPSTREAM_ERROR', 'The Browserless browser no longer exists (it timed out or was closed).');
  }
  const { text, truncated } = await readCapped(res, opts.maxBytes ?? BQL_MAX_BYTES);
  if (truncated) throw new ApiError(502, 'UPSTREAM_ERROR', 'Browserless returned more data than the capture allows.');
  let body: { data?: T | null; errors?: { message?: unknown; path?: unknown }[] };
  try {
    body = JSON.parse(text);
  } catch {
    throw new ApiError(502, 'UPSTREAM_ERROR', `Browserless returned HTTP ${res.status} with a malformed body.`);
  }
  const errors = (Array.isArray(body?.errors) ? body.errors : []).slice(0, 20).map((e) => ({
    message: scrub(typeof e?.message === 'string' ? e.message : 'step failed', key),
    path: Array.isArray(e?.path) && typeof e.path[0] === 'string' ? e.path[0].slice(0, 40) : null,
  }));
  if (!res.ok) throw new ApiError(502, 'UPSTREAM_ERROR', `Browserless returned HTTP ${res.status}${errors[0] ? `: ${errors[0].message}` : ''}.`);
  return { data: body?.data && typeof body.data === 'object' ? body.data : null, errors };
}

/** Workers' outbound WebSocket (fetch with Upgrade), typed loosely so tests can stand in for it. */
interface SocketLike {
  accept(): void;
  send(data: string): void;
  close(code?: number, reason?: string): void;
  addEventListener(type: 'message' | 'close' | 'error', fn: (ev: unknown) => void): void;
}

/**
 * Ends a Browserless browser: CDP Browser.close over its browserWSEndpoint. Resolves true once Browserless acknowledged
 * or closed the socket, false when it could not be reached or did not answer within `timeoutMs` (unconfirmed: the
 * browser then ends at its keep-alive timeout at the latest).
 */
export async function closeBrowser(env: Env, wsEndpoint: string, timeoutMs = 4000): Promise<boolean> {
  if (!env.BROWSERLESS_API_KEY) return false;
  let url: URL;
  try {
    url = authorised(env, wsEndpoint, 'wss:');
  } catch {
    return false;
  }
  let res: Response;
  try {
    res = await fetch(url.toString().replace(/^wss:/, 'https:'), { headers: { upgrade: 'websocket' }, signal: AbortSignal.timeout(timeoutMs) });
  } catch {
    return false;
  }
  const ws = (res as Response & { webSocket?: SocketLike | null }).webSocket;
  if (!ws) {
    await res.body?.cancel().catch(() => {});
    return false;
  }
  return new Promise<boolean>((resolve) => {
    let settled = false;
    const done = (v: boolean) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      try { ws.close(1000, 'done'); } catch { /* already closed */ }
      resolve(v);
    };
    // No acknowledgement in time: the close was sent but is unconfirmed, so do not report it as done.
    const timer = setTimeout(() => done(false), timeoutMs);
    try {
      ws.accept();
      ws.addEventListener('message', () => done(true));
      ws.addEventListener('close', () => done(true));
      ws.addEventListener('error', () => done(false));
      ws.send(JSON.stringify({ id: 1, method: 'Browser.close' }));
    } catch {
      done(false);
    }
  });
}

/* ------------------------------------------------------------------ sealed handles */

/** What the browser app holds for a running sandbox browser: opaque to it, readable only by this Worker. */
export interface SandboxHandle {
  v: 1;
  /** browserQLEndpoint from `reconnect` (no token). */
  bql: string;
  /** browserWSEndpoint from `reconnect` (no token). */
  ws: string;
  /** Epoch ms when the browser ends at the latest (Free plan: 2 minutes after it started). */
  deadline: number;
  /** Epoch ms when the browser started. */
  started: number;
  /** True once a live view was minted on this browser (its cost is then paid). */
  live: boolean;
  /** liveURLId, to close the viewer link. Not a bearer secret on its own. */
  liveId: string | null;
  /** Random id of this browser; binds the per-client live slot to it (worker/_lib/sandbox.ts). */
  id?: string;
  /** The per-client live slot this browser holds, released by /end; null for a browser kept by the capture. */
  slot?: string | null;
}

const enc = new TextEncoder();

async function handleKey(secret: string): Promise<CryptoKey> {
  const base = await crypto.subtle.importKey('raw', enc.encode(secret), 'HKDF', false, ['deriveKey']);
  return crypto.subtle.deriveKey(
    { name: 'HKDF', hash: 'SHA-256', salt: enc.encode('spectrix-sandbox'), info: enc.encode('browser-handle-v1') },
    base, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt'],
  );
}

const b64url = (bytes: Uint8Array): string => {
  let s = '';
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
};
const fromB64url = (s: string): Uint8Array | null => {
  if (!/^[A-Za-z0-9_-]{16,4096}$/.test(s)) return null;
  try {
    const bin = atob(s.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (s.length % 4)) % 4));
    return Uint8Array.from(bin, (c) => c.charCodeAt(0));
  } catch {
    return null;
  }
};

/** AES-GCM, key derived from SESSION_SECRET, the page token's nonce as associated data. */
export async function sealHandle(secret: string, pageNonce: string, h: SandboxHandle): Promise<string> {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: enc.encode(pageNonce) }, await handleKey(secret), enc.encode(JSON.stringify(h))));
  const out = new Uint8Array(iv.length + ct.length);
  out.set(iv);
  out.set(ct, iv.length);
  return b64url(out);
}

/** The handle, or null when it is damaged, was sealed for another page, or its browser has already ended. */
export async function openHandle(secret: string, pageNonce: string, sealed: string, now: number): Promise<SandboxHandle | null> {
  const raw = fromB64url(sealed);
  if (!raw || raw.length < 29) return null;
  try {
    const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: raw.slice(0, 12), additionalData: enc.encode(pageNonce) }, await handleKey(secret), raw.slice(12));
    const h = JSON.parse(new TextDecoder().decode(pt)) as SandboxHandle;
    if (h?.v !== 1 || typeof h.bql !== 'string' || typeof h.ws !== 'string' || typeof h.deadline !== 'number') return null;
    return h.deadline > now ? h : null;
  } catch {
    return null;
  }
}
