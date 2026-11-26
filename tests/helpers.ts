import { mock } from 'node:test';
import realWorker from '../worker/index';
import { issueSession, SESSION_HEADER } from '../worker/_lib/session';

export type Handler = (url: URL, init?: RequestInit) => Response | undefined | Promise<Response | undefined>;

/** Replaces global fetch for the duration of a test; unmatched requests throw so nothing hits the network. */
export function mockFetch(handlers: Handler[]) {
  const calls: string[] = [];
  const m = mock.method(globalThis, 'fetch', async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = new URL(typeof input === 'string' || input instanceof URL ? input : input.url);
    calls.push(url.toString());
    for (const h of handlers) {
      const r = await h(url, init);
      if (r) return r;
    }
    throw new Error(`unexpected fetch in test: ${url}`);
  });
  return { calls, restore: () => m.mock.restore() };
}

export const jsonRes = (body: unknown, status = 200, headers: Record<string, string> = {}) =>
  new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json', ...headers } });

/** DoH JSON response builder for tests. */
export function doh(table: Record<string, Record<string, string[]>>, opts: { ad?: boolean } = {}): Handler {
  const TYPE: Record<string, number> = { A: 1, NS: 2, CNAME: 5, SOA: 6, PTR: 12, MX: 15, TXT: 16, AAAA: 28, CAA: 257 };
  return (url) => {
    if (!/cloudflare-dns\.com|dns\.google/.test(url.hostname)) return undefined;
    const name = url.searchParams.get('name')!.toLowerCase();
    const type = url.searchParams.get('type')!;
    const rows = table[name]?.[type];
    if (!rows) return jsonRes({ Status: table[name] ? 0 : 3 });
    return jsonRes({
      Status: 0,
      AD: opts.ad ?? false,
      Answer: rows.map((data) => ({ name: `${name}.`, type: TYPE[type], TTL: 300, data })),
    });
  };
}

/**
 * For the endpoints that take their parameters as a JSON POST body (URL, e-mail and pivot lookups): the query string of
 * `pathWithQuery` becomes the body, and the request URL keeps only the path.
 */
export function postCtx(pathWithQuery: string, init: { env?: Record<string, unknown>; headers?: Record<string, string> } = {}) {
  const u = new URL(pathWithQuery, 'https://app.test');
  return ctxFor(u.pathname, { ...init, method: 'POST', headers: { ...init.headers, 'content-type': 'application/json' }, body: JSON.stringify(Object.fromEntries(u.searchParams)) });
}

export function ctxFor(path: string, init: RequestInit & { env?: Record<string, unknown> } = {}) {
  const { env, ...rest } = init;
  const request = new Request(`https://app.test${path}`, rest);
  const waits: Promise<unknown>[] = [];
  return {
    request,
    env: env ?? {},
    params: {},
    data: {},
    waitUntil: (p: Promise<unknown>) => void waits.push(p),
    next: async () => new Response('next'),
  } as never;
}

/** Signing secret the tests give the Worker (never a real one). */
export const TEST_SESSION_SECRET = 'test-session-secret-0123456789abcdef';

/** Request headers carrying a valid page token, as the app sends them. */
export async function sessionHeaders(secret = TEST_SESSION_SECRET): Promise<Record<string, string>> {
  return { [SESSION_HEADER]: (await issueSession(secret, Date.now(), 60_000)).token };
}

/**
 * The Worker as the app reaches it: every request carries a valid page token and the env has SESSION_SECRET. Tests
 * about something else use this; tests about the token itself (session.test.ts) call the real Worker.
 */
export const worker = {
  async fetch(request: Request, env: unknown, exec: unknown): Promise<Response> {
    const headers = new Headers(request.headers);
    if (!headers.has(SESSION_HEADER)) for (const [k, v] of Object.entries(await sessionHeaders())) headers.set(k, v);
    const body = request.body ? await request.arrayBuffer() : undefined;
    const signed = new Request(request.url, { method: request.method, headers, body });
    return realWorker.fetch(signed, { SESSION_SECRET: TEST_SESSION_SECRET, ...(env as object) } as never, exec as never);
  },
};
