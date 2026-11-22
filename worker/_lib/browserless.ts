/**
 * Browserless.io client for the URL sandbox: BrowserQL over HTTPS, and the CDP Browser.close needed to end a browser.
 *
 * Verified against docs.browserless.io (2026-11-22):
 *  - BQL is POST {query, variables} to https://<region>/chromium/bql?token=…; the token can only go in the query string.
 *  - A mutation that runs returns HTTP 200 even when steps failed (per-step `errors`); 400/401/404/429 are refused before
 *    running and cost no units, 408 means the whole session timed out.
 *  - 429 means the account is over its concurrency limit OR a Free plan has used up its monthly units (llms.txt: "A 429
 *    from Browserless itself means the account is out of units or over its concurrency limit"; dashboard: "Free plans have
 *    no overages, so requests are rejected once your units run out"). No other status or body tells the two apart.
 *  - Up to three keys (BROWSERLESS_API_KEY, _2, _3), each its own account: a new browser is started with the first key
 *    that is not refused (429, 401 or 403, all answered before anything runs, so the link is not visited and no unit is
 *    spent). A browser belongs to the account that started it, so every later call on it uses that key; the sealed
 *    handle records the key's slot number (never the key).
 *  - A refused key is remembered for KEY_REFUSED_MS (KV when bound, per-isolate memory otherwise): new browsers start on
 *    the next key without asking the refused one first. Remembered keys are still tried, last, when no other key is
 *    left, so a key is never given up on without Browserless being asked. A remembered key that works is forgotten.
 *  - `reconnect` returns browserQLEndpoint / browserWSEndpoint WITHOUT the token; it is appended for later calls.
 *  - `closeLiveURL` only closes the viewer link. The browser is ended by sending CDP `Browser.close` over a WebSocket to
 *    browserWSEndpoint?token=…, otherwise it keeps a concurrency slot (and keeps billing) until its keep-alive runs out.
 *
 * The token never leaves this module in readable form: every message that could carry a URL is scrubbed, endpoints are
 * only used when they point at the configured region host, and the reconnect endpoints are handed to the browser app
 * only inside a sealed, page-bound handle (sealHandle / openHandle) it cannot read.
 */
import { ApiError } from './errors';
import { holdSlot, readSlot, releaseSlot } from './ratelimit';
import type { Env } from './env';
import { regionHost } from '../../shared/sandbox';

export const BQL_MAX_BYTES = 6_000_000;

export interface BqlResult<T> { data: T | null; errors: { message: string; path: string | null }[] }

/** The configured keys by fixed slot (0 = BROWSERLESS_API_KEY, 1 = _2, 2 = _3); a handle stores the slot number. */
export const browserlessKeys = (env: Env): (string | undefined)[] =>
  [env.BROWSERLESS_API_KEY, env.BROWSERLESS_API_KEY_2, env.BROWSERLESS_API_KEY_3].map((k) => k?.trim() || undefined);

/** True when at least one Browserless key is configured. */
export const hasBrowserlessKey = (env: Env): boolean => browserlessKeys(env).some(Boolean);

const keyAt = (env: Env, slot: number): string | undefined => browserlessKeys(env)[slot];

/** A refusal answered before anything ran (429, 401, 403): the next configured key may be tried. */
export class BrowserlessRefusal extends ApiError {
  constructor(status: number, code: 'SANDBOX_BUSY' | 'UPSTREAM_ERROR', message: string, public readonly upstreamStatus: number, headers: Record<string, string> = {}) {
    super(status, code, message, headers);
  }
}

/** Removes the API key and any token query parameter from text that may be shown, logged or returned. */
export function scrub(text: string, key: string | undefined): string {
  let s = String(text ?? '');
  if (key && key.length >= 4) s = s.split(key).join('[redacted]');
  return s.replace(/([?&]token=)[^&\s"']+/gi, '$1[redacted]').slice(0, 300);
}

/** The endpoint to call, with the token appended, or a refusal when it is not https on the configured region host. */
function authorised(env: Env, key: string, endpoint: string, scheme: 'https:' | 'wss:', extra: Record<string, string> = {}): URL {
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
  u.searchParams.set('token', key);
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

export const BUSY_MESSAGE = 'The sandbox is busy: Browserless refused a new browser (HTTP 429), because its browser slots are in use or the account has used up its monthly units. Try again in a minute.';
export const BUSY_ALL_MESSAGE = 'The sandbox is busy: Browserless refused a new browser on every configured key (HTTP 429: browser slots in use or monthly units used up, or the key was rejected). Try again in a minute.';

/**
 * Runs one BrowserQL mutation. `endpoint` is newSessionEndpoint(env) or a browserQLEndpoint from `reconnect`.
 * `sessionTimeoutMs` sets the `timeout` launch parameter of a new browser (how long the BQL session may run).
 * `key` is the key slot to use (default 0): for a reconnect endpoint, the slot of the key that started that browser.
 */
export async function runBql<T>(env: Env, endpoint: string, query: string, variables: Record<string, unknown>, opts: { timeoutMs: number; sessionTimeoutMs?: number; maxBytes?: number; key?: number }): Promise<BqlResult<T>> {
  const key = keyAt(env, opts.key ?? 0);
  if (!key) throw new ApiError(503, 'NOT_CONFIGURED', 'No BROWSERLESS_API_KEY configured');
  const url = authorised(env, key, endpoint, 'https:', opts.sessionTimeoutMs ? { timeout: String(opts.sessionTimeoutMs) } : {});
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
    throw new BrowserlessRefusal(429, 'SANDBOX_BUSY', BUSY_MESSAGE, 429, { 'retry-after': '60' });
  }
  if (res.status === 401 || res.status === 403) {
    await res.body?.cancel().catch(() => {});
    throw new BrowserlessRefusal(502, 'UPSTREAM_ERROR', `Browserless rejected the API key (HTTP ${res.status}).`, res.status);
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

/** A key that refused to start a browser, as shown to the analyst (slot number and status only, never the key). */
export interface KeyRefused { key: number; status: number; ms: number }
/** A key skipped because it was refused recently: its slot, the status it refused with and when. */
export interface KeySkipped { key: number; status: number; refusedAt: number; retryAt: number }

/**
 * How long a refused key is skipped: 24 hours. A 429 cannot tell spent monthly units from busy slots, so after a busy
 * moment the next account's units are used for a day; the skipped key is still asked, last, if every other key refuses.
 */
export const KEY_REFUSED_MS = 24 * 60 * 60_000;
const refusedSlot = (slot: number) => `browserless-key-refused:${slot}`;
const refusedOwner = (status: number, at: number) => `${status}@${at}`;

async function recentRefusal(env: Env, slot: number, now: number): Promise<KeySkipped | null> {
  const held = await readSlot(env, refusedSlot(slot), now);
  const m = held?.owner.match(/^(\d{3})@(\d+)$/);
  return held && m ? { key: slot, status: Number(m[1]), refusedAt: Number(m[2]), retryAt: held.until } : null;
}

/**
 * Starts a new browser: runs the mutation on the region's new-session endpoint with the first configured key that is
 * not refused. Only refusals answered before anything ran (429, 401, 403) move on to the next key, so the link is visited
 * at most once; any other failure is thrown as is. Each refusal is reported through `onRefused`, each key skipped
 * because it refused recently through `onSkipped`. When every key refused, the last refusal is thrown (a 429 then says
 * so for all keys). The result carries the key slot that started the browser.
 */
export async function runBqlNewBrowser<T>(env: Env, query: string, variables: Record<string, unknown>, opts: { timeoutMs: number; sessionTimeoutMs?: number; maxBytes?: number; onRefused?: (r: KeyRefused) => void; onSkipped?: (s: KeySkipped) => void }): Promise<BqlResult<T> & { key: number }> {
  const seen = new Set<string>();
  const now = Date.now();
  const fresh: number[] = [];
  const remembered: KeySkipped[] = [];
  for (const [slot, key] of browserlessKeys(env).entries()) {
    if (!key || seen.has(key)) continue;
    seen.add(key);
    const r = await recentRefusal(env, slot, now);
    if (r) remembered.push(r);
    else fresh.push(slot);
  }
  // Recently refused keys go last: they are only asked once every fresh key refused too.
  const order = [...fresh, ...remembered.map((r) => r.key)];
  let last: BrowserlessRefusal | null = null;
  for (const slot of order) {
    const wasRemembered = remembered.some((r) => r.key === slot);
    const t0 = Date.now();
    try {
      const r = await runBql<T>(env, newSessionEndpoint(env), query, variables, { ...opts, key: slot });
      if (wasRemembered) {
        const held = await readSlot(env, refusedSlot(slot));
        if (held) await releaseSlot(env, refusedSlot(slot), held.owner);
      } else {
        for (const k of remembered) opts.onSkipped?.(k);
      }
      return { ...r, key: slot };
    } catch (e) {
      if (!(e instanceof BrowserlessRefusal)) throw e;
      const at = Date.now();
      opts.onRefused?.({ key: slot, status: e.upstreamStatus, ms: at - t0 });
      await holdSlot(env, refusedSlot(slot), refusedOwner(e.upstreamStatus, at), at + KEY_REFUSED_MS, at);
      last = e;
    }
  }
  const tried = order.length;
  if (!last) throw new ApiError(503, 'NOT_CONFIGURED', 'No BROWSERLESS_API_KEY configured');
  if (tried > 1 && last.code === 'SANDBOX_BUSY') throw new BrowserlessRefusal(429, 'SANDBOX_BUSY', BUSY_ALL_MESSAGE, 429, { 'retry-after': '60' });
  throw last;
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
export async function closeBrowser(env: Env, wsEndpoint: string, timeoutMs = 4000, keySlot = 0): Promise<boolean> {
  const key = keyAt(env, keySlot);
  if (!key) return false;
  let url: URL;
  try {
    url = authorised(env, key, wsEndpoint, 'wss:');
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
  /** Slot of the Browserless key that started this browser (0 = BROWSERLESS_API_KEY, 1 = _2, 2 = _3); every call on it uses that key. */
  k?: number;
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
    if (h.k !== undefined && !(h.k === 0 || h.k === 1 || h.k === 2)) return null;
    return h.deadline > now ? h : null;
  } catch {
    return null;
  }
}
