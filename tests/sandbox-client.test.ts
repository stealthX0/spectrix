import { afterEach, beforeEach, describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { jsonRes, mockFetch } from './helpers';
import { KEY_REFUSED_MS, closeBrowser, hasBrowserlessKey, newSessionEndpoint, openHandle, runBql, runBqlNewBrowser, scrub, sealHandle, type KeyRefused, type KeySkipped, type SandboxHandle } from '../worker/_lib/browserless';
import { keySkippedStep } from '../worker/_lib/sandbox';
import { ApiError } from '../worker/_lib/errors';
import { costFor, readSlot, resetRateLimitMemory, takeProviderBudget } from '../worker/_lib/ratelimit';
import { sessionNonce } from '../worker/_lib/session';
import { BROWSERLESS_HOSTS, isBrowserlessLiveUrl, regionHost } from '../shared/sandbox';

const KEY = 'bl-test-key-not-real-0001';
const env = { BROWSERLESS_API_KEY: KEY } as never;
let mf: ReturnType<typeof mockFetch> | undefined;
beforeEach(() => resetRateLimitMemory());
afterEach(() => mf?.restore());

const reject = async (p: Promise<unknown>): Promise<ApiError> => {
  try {
    await p;
  } catch (e) {
    assert.ok(e instanceof ApiError);
    assert.ok(!e.message.includes(KEY), 'the key never appears in an error');
    return e;
  }
  throw new Error('expected a rejection');
};

describe('Browserless client: configuration and endpoints', () => {
  it('uses the configured region host, sfo by default, and only shared-fleet hosts', () => {
    assert.equal(newSessionEndpoint({} as never), 'https://production-sfo.browserless.io/chromium/bql');
    assert.equal(newSessionEndpoint({ BROWSERLESS_REGION: 'lon' } as never), 'https://production-lon.browserless.io/chromium/bql');
    assert.equal(regionHost('evil.example'), 'production-sfo.browserless.io');
    assert.deepEqual([...BROWSERLESS_HOSTS].sort(), ['production-ams.browserless.io', 'production-lon.browserless.io', 'production-sfo.browserless.io']);
  });

  it('refuses to run without a key and never calls out', async () => {
    mf = mockFetch([]);
    const e = await reject(runBql({} as never, newSessionEndpoint({} as never), 'mutation { title { title } }', {}, { timeoutMs: 1000 }));
    assert.equal(e.code, 'NOT_CONFIGURED');
    assert.equal(mf.calls.length, 0);
  });

  it('sends the token only to the region host and never to an endpoint on another host', async () => {
    mf = mockFetch([(u) => (u.hostname === 'production-sfo.browserless.io' ? jsonRes({ data: { title: { title: 'x' } } }) : undefined)]);
    const r = await runBql<{ title: { title: string } }>(env, newSessionEndpoint(env), 'mutation { title { title } }', {}, { timeoutMs: 1000, sessionTimeoutMs: 60000 });
    assert.equal(r.data?.title.title, 'x');
    const sent = new URL(mf.calls[0]);
    assert.equal(sent.searchParams.get('token'), KEY);
    assert.equal(sent.searchParams.get('timeout'), '60000');
    for (const bad of ['https://attacker.example/chromium/bql/1', 'http://production-sfo.browserless.io/x', 'https://production-sfo.browserless.io.evil.example/x', 'https://u:p@production-sfo.browserless.io/x']) {
      const e = await reject(runBql(env, bad, 'mutation { title { title } }', {}, { timeoutMs: 1000 }));
      assert.equal(e.code, 'UPSTREAM_ERROR', bad);
    }
    assert.equal(mf.calls.length, 1, 'no request went to a foreign endpoint');
  });
});

describe('Browserless client: error mapping', () => {
  const answer = (status: number, body: unknown = {}) => { mf = mockFetch([() => jsonRes(body, status)]); };
  const run = () => runBql(env, newSessionEndpoint(env), 'mutation { title { title } }', {}, { timeoutMs: 1000 });

  it('429 is a visible "sandbox busy" (slots busy, or the plan refused new sessions) with Retry-After', async () => {
    answer(429);
    const e = await reject(run());
    assert.equal(e.status, 429);
    assert.equal(e.code, 'SANDBOX_BUSY');
    assert.match(e.message, /busy/);
    assert.match(e.message, /slots are in use or the account has used up its monthly units/, 'per the docs a 429 covers both');
    assert.equal(e.headers['retry-after'], '60');
  });

  it('401/403, 404, 408 and 5xx are upstream errors that do not echo the token', async () => {
    for (const [status, code] of [[401, 'UPSTREAM_ERROR'], [403, 'UPSTREAM_ERROR'], [404, 'UPSTREAM_ERROR'], [408, 'UPSTREAM_TIMEOUT'], [500, 'UPSTREAM_ERROR']] as const) {
      answer(status, { errors: [{ message: `bad thing at https://production-sfo.browserless.io/chromium/bql?token=${KEY}` }] });
      const e = await reject(run());
      assert.equal(e.code, code, String(status));
      mf!.restore();
    }
  });

  it('a timeout or network failure is reported without the URL', async () => {
    mf = mockFetch([() => { throw Object.assign(new Error(`timed out ${KEY}`), { name: 'TimeoutError' }); }]);
    assert.equal((await reject(run())).code, 'UPSTREAM_TIMEOUT');
    mf.restore();
    mf = mockFetch([() => { throw new Error(`connect failed https://x/?token=${KEY}`); }]);
    assert.equal((await reject(run())).code, 'UPSTREAM_ERROR');
  });

  it('per-step errors in a 200 are returned, scrubbed, next to the data that succeeded', async () => {
    answer(200, { data: { title: null, html: { html: '<p>' } }, errors: [{ message: `Timed out token=${KEY} (requestId: 1)`, path: ['title'] }] });
    const r = await run();
    assert.equal(r.errors.length, 1);
    assert.equal(r.errors[0].path, 'title');
    assert.ok(!r.errors[0].message.includes(KEY));
  });

  it('an oversized or malformed body is refused', async () => {
    mf = mockFetch([() => new Response('x'.repeat(2000), { status: 200 })]);
    assert.equal((await reject(runBql(env, newSessionEndpoint(env), 'q', {}, { timeoutMs: 1000, maxBytes: 1000 }))).code, 'UPSTREAM_ERROR');
    mf.restore();
    mf = mockFetch([() => new Response('not json', { status: 200 })]);
    assert.equal((await reject(run())).code, 'UPSTREAM_ERROR');
  });

  it('scrub removes the key and any token parameter', () => {
    assert.equal(scrub(`a ${KEY} b ?token=abc&x=1`, KEY), 'a [redacted] b ?token=[redacted]&x=1');
  });
});

describe('Browserless client: closing a browser', () => {
  const fakeSocket = () => {
    const sent: string[] = [];
    const listeners: Record<string, ((e: unknown) => void)[]> = {};
    return {
      sent,
      ws: {
        accept() {},
        send(d: string) { sent.push(d); setTimeout(() => listeners.message?.forEach((f) => f({ data: '{"id":1,"result":{}}' })), 1); },
        close() {},
        addEventListener(t: string, f: (e: unknown) => void) { (listeners[t] ??= []).push(f); },
      },
    };
  };

  it('sends CDP Browser.close over the reconnect WebSocket with the token appended', async () => {
    const s = fakeSocket();
    mf = mockFetch([(u, init) => {
      assert.equal(new Headers(init?.headers).get('upgrade'), 'websocket');
      return Object.assign(new Response(null, { status: 200 }), { webSocket: s.ws });
    }]);
    assert.equal(await closeBrowser(env, 'wss://production-sfo.browserless.io/e/1/chromium/stealth/reconnect/abc'), true);
    assert.deepEqual(JSON.parse(s.sent[0]), { id: 1, method: 'Browser.close' });
    const u = new URL(mf.calls[0]);
    assert.equal(u.protocol, 'https:');
    assert.equal(u.searchParams.get('token'), KEY);
  });

  it('does nothing for a foreign host and reports false when Browserless cannot be reached', async () => {
    mf = mockFetch([() => { throw new Error('down'); }]);
    assert.equal(await closeBrowser(env, 'wss://attacker.example/e/1'), false);
    assert.equal(mf.calls.length, 0);
    assert.equal(await closeBrowser(env, 'wss://production-sfo.browserless.io/e/1'), false);
  });
});

describe('Browserless client: sealed browser handles', () => {
  const secret = 'test-session-secret-0123456789abcdef';
  const h: SandboxHandle = { v: 1, bql: 'https://production-sfo.browserless.io/e/1/chromium/bql/2', ws: 'wss://production-sfo.browserless.io/e/1/r/2', deadline: 10_000, started: 0, live: false, liveId: null };

  it('opens only for the page that sealed it, before the browser deadline, and untampered', async () => {
    const sealed = await sealHandle(secret, 'nonceA', h);
    assert.ok(!sealed.includes('browserless'), 'the endpoints are not readable by the browser app');
    assert.deepEqual(await openHandle(secret, 'nonceA', sealed, 5_000), h);
    assert.equal(await openHandle(secret, 'nonceB', sealed, 5_000), null);
    assert.equal(await openHandle(secret, 'nonceA', sealed, 10_000), null);
    assert.equal(await openHandle('another-secret-0123456789abcdef!!', 'nonceA', sealed, 5_000), null);
    const flipped = sealed.slice(0, -2) + (sealed.endsWith('A') ? 'BB' : 'AA');
    assert.equal(await openHandle(secret, 'nonceA', flipped, 5_000), null);
    assert.equal(await openHandle(secret, 'nonceA', 'garbage', 5_000), null);
  });

  it('sessionNonce reads the middle part of a page token', () => {
    assert.equal(sessionNonce('123.abc.sig'), 'abc');
    assert.equal(sessionNonce('bad'), null);
    assert.equal(sessionNonce(null), null);
  });
});

describe('Browserless budget and limits', () => {
  it('has no daily unit cap by default; BROWSERLESS_DAILY adds one and reports what is left', async () => {
    for (let i = 0; i < 50; i++) {
      const a = await takeProviderBudget({} as never, 'browserless', Date.UTC(2026, 0, 1), 4);
      assert.deepEqual([a.ok, a.limit], [true, undefined]);
    }
    const env = { BROWSERLESS_DAILY: '30' } as never;
    const c = await takeProviderBudget(env, 'browserless', Date.UTC(2026, 0, 2), 4);
    assert.deepEqual([c.ok, c.remaining, c.limit], [true, 26, 30]);
    for (let i = 0; i < 6; i++) await takeProviderBudget(env, 'browserless', Date.UTC(2026, 0, 2), 4);
    const d = await takeProviderBudget(env, 'browserless', Date.UTC(2026, 0, 2), 4);
    assert.equal(d.ok, false);
    assert.match(d.why ?? '', /units budget reached/);
  });

  it('budget cost: an automatic capture draws 2 units, a URL Sandbox session 4 (one 2-minute browser), nothing else exists', async () => {
    const { UNIT_COST, FREE_SESSION_MS, CAPTURE_SESSION_MS } = await import('../shared/sandbox');
    assert.deepEqual(UNIT_COST, { capture: 2, live: 4 });
    // 1 unit per started 30 s of browser time.
    assert.equal(UNIT_COST.live, Math.ceil(FREE_SESSION_MS / 30_000));
    assert.equal(UNIT_COST.capture, Math.ceil(CAPTURE_SESSION_MS / 30_000));
  });

  it('weights the sandbox endpoints in the per-client limiter, keeping "end" cheap', () => {
    assert.equal(costFor('/api/url/sandbox/capture'), 5, 'automatic with every URL lookup: lookup (3) + capture (5) stay well inside 60 a minute');
    assert.equal(costFor('/api/url/sandbox/live'), 10);
    assert.equal(costFor('/api/url/sandbox/snapshot'), 3);
    assert.equal(costFor('/api/url/sandbox/end'), 1);
  });

  it('isBrowserlessLiveUrl accepts only https Live URLs on the shared-fleet hosts without a token', () => {
    assert.ok(isBrowserlessLiveUrl('https://production-sfo.browserless.io/e/53b1/live/index.html?i=abc&t=90000'));
    for (const bad of ['http://production-sfo.browserless.io/e/1/live/index.html', 'https://evil.example/e/1/live/index.html', 'https://production-sfo.browserless.io/e/1/live/index.html?token=x',
      'javascript:alert(1)', 'https://production-sfo.browserless.io:444/live/x', 'https://production-sfo.browserless.io/other', 42]) assert.equal(isBrowserlessLiveUrl(bad), false, String(bad));
  });
});

describe('Browserless client: fallback keys', () => {
  const K2 = 'bl-test-key-not-real-0001-b';
  const K3 = 'bl-test-key-not-real-0001-c';
  const three = { BROWSERLESS_API_KEY: KEY, BROWSERLESS_API_KEY_2: K2, BROWSERLESS_API_KEY_3: K3 } as never;
  const tokenOf = (u: string) => new URL(u).searchParams.get('token');
  const byToken = (answers: Record<string, number>) => mockFetch([(u) => {
    const status = answers[tokenOf(u.toString())!] ?? 200;
    return status === 200 ? jsonRes({ data: { title: { title: 'x' } } }) : jsonRes({}, status);
  }]);
  const start = (e: never, refused: KeyRefused[] = []) => runBqlNewBrowser(e, 'mutation { title { title } }', {}, { timeoutMs: 1000, onRefused: (r) => refused.push(r) });

  it('the main key is used alone when it is not refused', async () => {
    mf = byToken({});
    const r = await start(three);
    assert.equal(r.key, 0);
    assert.deepEqual(mf.calls.map(tokenOf), [KEY]);
  });

  it('a 429 (units used up or slots busy) or a 401/403 moves on to the next key and is reported', async () => {
    for (const status of [429, 401, 403]) {
      mf = byToken({ [KEY]: status });
      const refused: KeyRefused[] = [];
      const r = await start(three, refused);
      assert.equal(r.key, 1, `HTTP ${status}`);
      assert.deepEqual(mf.calls.map(tokenOf), [KEY, K2]);
      assert.deepEqual(refused.map((x) => [x.key, x.status]), [[0, status]]);
      mf.restore();
      resetRateLimitMemory();
    }
    mf = byToken({ [KEY]: 429, [K2]: 429 });
    assert.equal((await start(three)).key, 2, 'the third key after two refusals');
  });

  it('every key refused: busy for all keys, with Retry-After', async () => {
    mf = byToken({ [KEY]: 429, [K2]: 429, [K3]: 429 });
    const refused: KeyRefused[] = [];
    const e = await reject(start(three, refused));
    assert.equal(e.code, 'SANDBOX_BUSY');
    assert.match(e.message, /every configured key/);
    assert.equal(e.headers['retry-after'], '60');
    assert.equal(refused.length, 3);
    for (const k of [K2, K3]) assert.ok(!e.message.includes(k));
  });

  it('a failure after the browser may have started (5xx, timeout) is not retried on another key: no second visit', async () => {
    mf = byToken({ [KEY]: 500 });
    assert.equal((await reject(start(three))).code, 'UPSTREAM_ERROR');
    assert.deepEqual(mf.calls.map(tokenOf), [KEY]);
    mf.restore();
    mf = mockFetch([() => { throw Object.assign(new Error('t'), { name: 'TimeoutError' }); }]);
    assert.equal((await reject(start(three))).code, 'UPSTREAM_TIMEOUT');
    assert.equal(mf.calls.length, 1);
  });

  it('works with only a fallback key, skips empty and repeated keys', async () => {
    assert.equal(hasBrowserlessKey({ BROWSERLESS_API_KEY_3: K3 } as never), true);
    assert.equal(hasBrowserlessKey({ BROWSERLESS_API_KEY: ' ' } as never), false);
    mf = byToken({});
    assert.equal((await start({ BROWSERLESS_API_KEY_3: K3 } as never)).key, 2);
    mf.restore();
    resetRateLimitMemory();
    mf = byToken({ [KEY]: 429 });
    await reject(start({ BROWSERLESS_API_KEY: KEY, BROWSERLESS_API_KEY_2: KEY } as never));
    assert.equal(mf.calls.length, 1, 'the same key is not tried twice');
  });

  it('a refused key is skipped for 24 hours (a visible step), then asked first again', async () => {
    const t = Date.now();
    mf = byToken({ [KEY]: 429 });
    await start(three);
    mf.restore();
    mf = byToken({});
    const skipped: KeySkipped[] = [];
    const r = await runBqlNewBrowser(three, 'q', {}, { timeoutMs: 1000, onSkipped: (k) => skipped.push(k) });
    assert.equal(r.key, 1, 'starts straight on key 2');
    assert.deepEqual(mf.calls.map(tokenOf), [K2], 'the refused key is not asked again');
    assert.deepEqual(skipped.map((k) => [k.key, k.status]), [[0, 429]]);
    assert.ok(skipped[0].retryAt >= t + KEY_REFUSED_MS && skipped[0].retryAt <= Date.now() + KEY_REFUSED_MS);
    const step = keySkippedStep(skipped[0], Date.now());
    assert.equal(step.skipped, true);
    assert.match(step.error ?? '', /^Skipped: refused 1 min ago \(HTTP 429\); asked again in 24 h/);
    assert.match(keySkippedStep({ ...skipped[0], refusedAt: Date.now() - 30 * 60_000, retryAt: Date.now() + 90_000 }, Date.now()).error ?? '', /refused 30 min ago .*asked again in 2 min/);
    mf.restore();
    mf = byToken({});
    assert.equal((await start(three)).key, 1);
    // After the pause the main key is asked first again (memory read at a later "now").
    assert.equal(await readSlot(three, 'browserless-key-refused:0', Date.now() + KEY_REFUSED_MS + 1), null);
  });

  it('remembered keys are still asked, last, when every other key refuses; one that works is forgotten', async () => {
    mf = byToken({ [KEY]: 429 });
    await start(three);
    mf.restore();
    mf = byToken({ [K2]: 429, [K3]: 429 });
    const skipped: KeySkipped[] = [];
    const r = await runBqlNewBrowser(three, 'q', {}, { timeoutMs: 1000, onSkipped: (k) => skipped.push(k) });
    assert.equal(r.key, 0, 'the main key is asked again as the last resort, and works');
    assert.deepEqual(mf.calls.map(tokenOf), [K2, K3, KEY]);
    assert.equal(skipped.length, 0, 'it was asked, so it is not reported as skipped');
    assert.equal(await readSlot(three, 'browserless-key-refused:0'), null, 'forgotten once it works');
  });

  it('calls on a running browser use the key that started it', async () => {
    mf = byToken({});
    await runBql(three, 'https://production-sfo.browserless.io/e/1/chromium/bql/abc', 'q', {}, { timeoutMs: 1000, key: 2 });
    assert.deepEqual(mf.calls.map(tokenOf), [K3]);
    mf.restore();
    mf = mockFetch([() => { throw new Error('down'); }]);
    await closeBrowser(three, 'wss://production-sfo.browserless.io/e/1', 50, 1);
    assert.equal(tokenOf(mf.calls[0]), K2);
  });

  it('a handle naming an unknown key slot is refused', async () => {
    const h: SandboxHandle = { v: 1, bql: 'https://production-sfo.browserless.io/e/1/chromium/bql/x', ws: 'wss://production-sfo.browserless.io/e/1/x', deadline: Date.now() + 60_000, started: Date.now(), live: false, liveId: null };
    assert.equal((await openHandle('s'.repeat(32), 'n'.repeat(16), await sealHandle('s'.repeat(32), 'n'.repeat(16), { ...h, k: 1 }), Date.now()))?.k, 1);
    assert.equal(await openHandle('s'.repeat(32), 'n'.repeat(16), await sealHandle('s'.repeat(32), 'n'.repeat(16), { ...h, k: 7 }), Date.now()), null);
  });
});
