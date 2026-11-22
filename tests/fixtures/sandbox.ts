/** Fixtures for the URL sandbox tests: small Browserless answers and images built byte by byte. */
import { jsonRes, type Handler } from '../helpers';

const b64 = (bytes: number[]): string => Buffer.from(bytes).toString('base64');

/** A minimal JPEG header (SOI + SOF0) claiming width × height. */
export const jpeg = (width = 32, height = 16): string =>
  b64([0xff, 0xd8, 0xff, 0xc0, 0x00, 0x11, 0x08, height >> 8, height & 255, width >> 8, width & 255, 0x03, 1, 0x22, 0, 2, 0x11, 1, 3, 0x11, 1, 0xff, 0xd9]);
/** A minimal PNG header (signature + IHDR). */
export const png = (width = 4, height = 4): string =>
  b64([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0, 0, 0, 13, 0x49, 0x48, 0x44, 0x52, 0, 0, width >> 8, width & 255, 0, 0, height >> 8, height & 255, 8, 6, 0, 0, 0]);
/** SVG with script, as an attacker would pass it off as an image. */
export const svgAsImage = Buffer.from('<svg xmlns="http://www.w3.org/2000/svg" onload="alert(1)"><script>alert(2)</script></svg>').toString('base64');

export interface ExtractFixture {
  url?: string; title?: string; text?: string; meta?: { name: string; content: string }[];
  forms?: { action: string; method: string; inputs: { tag?: string; type: string; name: string; autocomplete?: string; placeholder?: string }[] }[];
  orphanInputs?: { type: string; name: string }[];
  scripts?: { inline: boolean; src?: string; text?: string | null; bytes?: number }[];
  iframes?: { src: string; w: number | null; h: number | null; hidden: boolean; sandbox?: boolean }[];
  links?: { total: number; hosts: string[] }; resources?: { u: string; t: string }[];
  favicon?: { url: string; sha256?: string; bytes?: number; type?: string }; domSha256?: string; domBytes?: number; truncated?: boolean;
}

export const extract = (x: ExtractFixture = {}): string => JSON.stringify({
  url: 'https://phish.example.net/login', title: 'Sign in', text: 'Welcome', meta: [], forms: [], orphanInputs: [], scripts: [], iframes: [],
  links: { total: 0, hosts: [] }, resources: [], domSha256: 'a'.repeat(64), domBytes: 1234, ...x,
});

export interface BqlFixture {
  goto?: unknown; extract?: string | null; responses?: unknown; screenshot?: string | null; rawhtml?: string; reconnect?: boolean;
  errors?: { message: string; path: string[] }[];
}

export const bqlData = (f: BqlFixture = {}) => ({
  data: {
    goto: f.goto === undefined ? { status: 200, url: 'https://phish.example.net/login' } : f.goto,
    idle: { time: 500 },
    responses: f.responses === undefined ? [
      { url: 'https://phish.example.net/login', status: 200, type: 'document', method: 'GET', headers: [{ name: 'content-type', value: 'text/html' }, { name: 'set-cookie', value: 'sid=SECRETVALUE; Secure; HttpOnly' }] },
      { url: 'https://cdn.example.org/app.js', status: 200, type: 'script', method: 'GET', headers: [] },
    ] : f.responses,
    extract: f.extract === null ? null : { value: f.extract ?? extract() },
    screenshot: f.screenshot === null ? null : { base64: f.screenshot ?? jpeg(), format: 'jpeg' },
    ...(f.rawhtml !== undefined ? { rawhtml: { html: f.rawhtml } } : {}),
    ...(f.reconnect ? { reconnect: { browserQLEndpoint: 'https://production-sfo.browserless.io/e/1/chromium/bql/abc', browserWSEndpoint: 'wss://production-sfo.browserless.io/e/1/chromium/reconnect/abc' } } : {}),
  },
  ...(f.errors ? { errors: f.errors } : {}),
});

/** Browserless mock: answers BQL posts with `answer`, records the queries, and accepts Browser.close sockets. */
export function browserless(answer: (body: { query: string; variables: Record<string, unknown> }, url: URL) => Response | Promise<Response>, log: { queries: string[]; closes: number; urls: string[] } = { queries: [], closes: 0, urls: [] }): Handler {
  return async (u, init) => {
    if (!u.hostname.endsWith('.browserless.io')) return undefined;
    log.urls.push(u.toString());
    if (new Headers(init?.headers).get('upgrade') === 'websocket') {
      log.closes++;
      const listeners: Record<string, ((e: unknown) => void)[]> = {};
      return Object.assign(new Response(null, { status: 200 }), {
        webSocket: { accept() {}, close() {}, send() { setTimeout(() => listeners.message?.forEach((f) => f({})), 1); }, addEventListener(t: string, f: (e: unknown) => void) { (listeners[t] ??= []).push(f); } },
      });
    }
    const body = JSON.parse(String(init?.body ?? '{}'));
    log.queries.push(body.query);
    return answer(body, u);
  };
}

export const ok = (f: BqlFixture = {}) => () => jsonRes(bqlData(f));

/** The target site as the Worker's redirect pre-check sees it. */
export function site(routes: Record<string, { status: number; location?: string }>): Handler {
  return (u) => {
    const r = routes[u.toString()];
    if (!r) return undefined;
    return new Response('', { status: r.status, headers: r.location ? { location: r.location, 'content-type': 'text/html' } : { 'content-type': 'text/html' } });
  };
}
