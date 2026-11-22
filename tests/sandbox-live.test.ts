import { afterEach, beforeEach, describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { TEST_SESSION_SECRET, doh, jsonRes, mockFetch, postCtx, sessionHeaders, worker } from './helpers';
import { onRequestPost as live } from '../worker/api/url/sandbox/live';
import { onRequestPost as snapshot } from '../worker/api/url/sandbox/snapshot';
import { onRequestPost as end } from '../worker/api/url/sandbox/end';
import { sealHandle } from '../worker/_lib/browserless';
import { holdSlot, resetRateLimitMemory, takeProviderBudget } from '../worker/_lib/ratelimit';
import { resolve } from '../worker/routes';
import { bqlData, browserless, extract, jpeg, site } from './fixtures/sandbox';
import { liveSlotName } from '../worker/_lib/sandbox';
import type { SandboxEndResult, SandboxLiveResult, SandboxSnapshotResult } from '../shared/pageCapture';

const KEY = 'bl-test-key-not-real-0003';
const ENV = { BROWSERLESS_API_KEY: KEY, SESSION_SECRET: TEST_SESSION_SECRET };
const TARGET = 'https://phish.example.net/login';
const DNS = doh({ 'phish.example.net': { A: ['93.184.216.34'], AAAA: [] }, 'bounce.example.net': { A: ['93.184.216.35'], AAAA: [] } });
const LIVE = 'https://production-sfo.browserless.io/e/53b1/live/index.html?i=viewer123&t=90000&showBrowserInterface=true';
const RECONNECT = { browserQLEndpoint: 'https://production-sfo.browserless.io/e/1/chromium/bql/n2', browserWSEndpoint: 'wss://production-sfo.browserless.io/e/1/chromium/reconnect/n2' };
/** One session's answer: the capture steps and, from the same browser, the Live URL and the keep-alive. */
const liveAnswer = (x: Record<string, unknown> = {}) => () => jsonRes({ data: { ...bqlData().data, liveURL: { liveURL: LIVE, liveURLId: 'viewer123', timeout: 90000, browserExpiresAt: Date.now() + 115_000 }, reconnect: RECONNECT, ...x } });

type Fn = (c: never) => Promise<Response>;
async function post<T>(fn: unknown, path: string, body: Record<string, string>, headers: Record<string, string>, env: Record<string, unknown> = ENV) {
  const res = await (fn as Fn)(postCtx(`${path}?${new URLSearchParams(body)}`, { env, headers }));
  const text = await res.text();
  assert.ok(!text.includes(KEY), 'the API key never appears in a response');
  assert.ok(!text.includes('chromium/reconnect') && !text.includes('chromium/bql/'), 'reconnect endpoints stay sealed');
  return { status: res.status, body: JSON.parse(text) as { ok: boolean; data: T; error?: { code: string } } };
}
const freshHandle = async (headers: Record<string, string>, over: Record<string, unknown> = {}) => {
  const nonce = headers['x-spectrix-session'].split('.')[1];
  return sealHandle(TEST_SESSION_SECRET, nonce, { v: 1, bql: 'https://production-sfo.browserless.io/e/1/chromium/bql/n1', ws: 'wss://production-sfo.browserless.io/e/1/chromium/reconnect/n1', deadline: Date.now() + 60_000, started: Date.now() - 20_000, live: false, liveId: null, ...over });
};

let mf: ReturnType<typeof mockFetch> | undefined;
beforeEach(() => resetRateLimitMemory());
afterEach(() => mf?.restore());

describe('sandbox live view: routes and gating', () => {
  it('every sandbox route is a POST behind the page token and the per-client limiter', async () => {
    for (const p of ['/api/url/sandbox/live', '/api/url/sandbox/snapshot', '/api/url/sandbox/end']) assert.ok(resolve('POST', p).handler, p);
    mf = mockFetch([]);
    const res = await (await import('../worker/index')).default.fetch(new Request('https://app.test/api/url/sandbox/live', { method: 'POST', body: JSON.stringify({ q: TARGET }), headers: { 'content-type': 'application/json' } }), { SESSION_SECRET: TEST_SESSION_SECRET } as never, {} as never);
    assert.equal(res.status, 401, 'no page token, no sandbox');
    const viaApp = await worker.fetch(new Request('https://app.test/api/url/sandbox/live', { method: 'POST', body: JSON.stringify({ q: TARGET }), headers: { 'content-type': 'application/json' } }), {}, {});
    assert.equal((await viaApp.json() as { data: SandboxLiveResult }).data.status, 'skipped', 'with a token but no key: a visible skipped state');
    assert.equal(mf.calls.length, 0);
  });

  it('a fresh live view validates and pre-traces the URL, then returns only the Live URL and a sealed handle', async () => {
    const log = { queries: [] as string[], closes: 0, urls: [] as string[] };
    mf = mockFetch([DNS, site({ [TARGET]: { status: 200 } }), browserless(liveAnswer(), log)]);
    const r = await post<SandboxLiveResult>(live, '/api/url/sandbox/live', { q: TARGET }, await sessionHeaders(), { ...ENV, BROWSERLESS_DAILY: '30' });
    const d = r.body.data;
    assert.equal(d.status, 'captured');
    assert.equal(d.liveUrl, LIVE);
    assert.ok(d.handle && d.expiresAt! > Date.now() && d.linkExpiresAt! <= Date.now() + 90_000 + 50);
    assert.match(log.queries[0], /liveURL\(timeout: \$timeout, interactable: true, detached: true/);
    assert.match(log.queries[0], /fileUpload: false/);
    assert.match(log.queries[0], /reconnect\(timeout: \d+\)/);
    assert.equal(d.quota?.remaining, 26, 'a sandbox session draws 4 units (one 2-minute session)');
    assert.equal(new URL(log.urls[0]).searchParams.get('timeout'), '120000', 'the browser is capped at the Free session length');
  });

  it('starts exactly one browser that returns the analysis AND the Live URL; no second Browserless call for the analysis', async () => {
    const log = { queries: [] as string[], closes: 0, urls: [] as string[] };
    mf = mockFetch([DNS, site({ [TARGET]: { status: 200 } }), browserless(liveAnswer({ extract: { value: extract({ forms: [{ action: 'https://collect.evil.example.com/p.php', method: 'post', inputs: [{ type: 'password', name: 'p' }] }] }) } }), log)]);
    const d = (await post<SandboxLiveResult>(live, '/api/url/sandbox/live', { q: TARGET }, await sessionHeaders())).body.data;
    assert.equal(d.status, 'captured');
    assert.equal(d.liveUrl, LIVE);
    assert.equal(d.analysis?.status, 'captured');
    assert.equal(d.analysis?.capture?.finalUrl, TARGET);
    assert.ok(d.analysis?.signals.some((x) => x.id === 'sandbox-form-cross-site'));
    assert.match(d.analysis?.screenshot?.dataUri ?? '', /^data:image\/jpeg;base64,/);
    assert.equal(log.queries.length, 1, 'one BrowserQL call');
    assert.equal(log.urls.length, 1, 'one request to Browserless in total: no second browser, no second visit, nothing closed');
    const q = log.queries[0];
    assert.equal(q.match(/goto\(/g)?.length, 1, 'the link is visited once');
    for (const [a, b] of [['goto(', 'extract: evaluate'], ['extract: evaluate', 'screenshot('], ['screenshot(', 'liveURL('], ['liveURL(', 'reconnect(']]) assert.ok(q.indexOf(a) < q.indexOf(b), `${a} before ${b}`);
    assert.ok(d.providers.some((p) => p.name === 'Page extraction' && p.ok));
    assert.ok(d.providers.some((p) => p.name === 'Browserless live view' && p.ok));
  });

  it('without a key, or without a page session, it is a visible skipped step and nothing is visited', async () => {
    mf = mockFetch([]);
    const a = (await post<SandboxLiveResult>(live, '/api/url/sandbox/live', { q: TARGET }, await sessionHeaders(), { ...ENV, BROWSERLESS_API_KEY: '' })).body.data;
    assert.equal(a.status, 'skipped');
    assert.match(a.reason ?? '', /BROWSERLESS_API_KEY/);
    assert.deepEqual(a.providers.map((p) => [p.name, p.skipped]), [['Browserless live view', true]]);
    const b = (await post<SandboxLiveResult>(live, '/api/url/sandbox/live', { q: TARGET }, {}, ENV)).body.data;
    assert.equal(b.status, 'skipped');
    assert.match(b.reason ?? '', /page session/);
    assert.equal(mf.calls.length, 0);
  });

  it('refuses private targets before Browserless', async () => {
    const log = { queries: [] as string[], closes: 0, urls: [] as string[] };
    mf = mockFetch([DNS, browserless(liveAnswer(), log)]);
    const r = await post<SandboxLiveResult>(live, '/api/url/sandbox/live', { q: 'http://169.254.169.254/' }, await sessionHeaders());
    assert.equal(r.status, 403);
    assert.equal(log.urls.length, 0);
  });

  it('one client cannot hold two live browsers at once', async () => {
    mf = mockFetch([DNS, site({ [TARGET]: { status: 200 } }), browserless(liveAnswer())]);
    const h = { ...(await sessionHeaders()), 'cf-connecting-ip': '203.0.113.9' };
    assert.equal((await post<SandboxLiveResult>(live, '/api/url/sandbox/live', { q: TARGET }, h)).body.data.status, 'captured');
    const second = (await post<SandboxLiveResult>(live, '/api/url/sandbox/live', { q: TARGET }, h)).body.data;
    assert.equal(second.status, 'skipped');
    assert.match(second.reason ?? '', /still running/);
    assert.ok(second.retryAfter! > 0 && second.retryAfter! <= 120, 'tells the analyst how long to wait');
    const other = (await post<SandboxLiveResult>(live, '/api/url/sandbox/live', { q: TARGET }, { ...(await sessionHeaders()), 'cf-connecting-ip': '203.0.113.10' })).body.data;
    assert.equal(other.status, 'captured');
  });

  it('a 429 is "busy"; an unusable Live URL closes the browser it created', async () => {
    mf = mockFetch([DNS, site({ [TARGET]: { status: 200 } }), browserless(() => jsonRes({}, 429))]);
    assert.equal((await post<SandboxLiveResult>(live, '/api/url/sandbox/live', { q: TARGET }, await sessionHeaders())).body.data.status, 'busy');
    mf.restore();
    resetRateLimitMemory();
    const log = { queries: [] as string[], closes: 0, urls: [] as string[] };
    mf = mockFetch([DNS, site({ [TARGET]: { status: 200 } }), browserless(liveAnswer({ liveURL: { liveURL: 'https://evil.example/live/x' } }), log)]);
    const d = (await post<SandboxLiveResult>(live, '/api/url/sandbox/live', { q: TARGET }, await sessionHeaders())).body.data;
    assert.equal(d.status, 'captured', 'the first-load analysis is still returned');
    assert.equal(d.liveUrl, null, 'a Live URL on a foreign host is never returned');
    assert.equal(d.handle, null);
    assert.equal(log.closes, 1, 'closed in the failure path');
  });

  it('a spent budget is a skipped state: Browserless is not called and the live slot is given back', async () => {
    const log = { queries: [] as string[], closes: 0, urls: [] as string[] };
    mf = mockFetch([DNS, site({ [TARGET]: { status: 200 } }), browserless(liveAnswer(), log)]);
    const headers = { ...(await sessionHeaders()), 'cf-connecting-ip': '203.0.113.200' };
    await takeProviderBudget({ BROWSERLESS_DAILY: '5' } as never, 'browserless', Date.now(), 2);
    const d = (await post<SandboxLiveResult>(live, '/api/url/sandbox/live', { q: TARGET }, headers, { ...ENV, BROWSERLESS_DAILY: '5' })).body.data;
    assert.equal(d.status, 'skipped');
    assert.match(d.reason ?? '', /budget/);
    assert.equal(log.urls.length, 0);
    const again = (await post<SandboxLiveResult>(live, '/api/url/sandbox/live', { q: TARGET }, headers, ENV)).body.data;
    assert.equal(again.status, 'captured', 'the slot was not kept by the refused start');
  });

  it('counts against the per-client capture allowance (6 per 10 minutes, shared with the automatic capture)', async () => {
    mf = mockFetch([DNS, site({ [TARGET]: { status: 200 } }), browserless(liveAnswer())]);
    const h = { ...(await sessionHeaders()), 'cf-connecting-ip': '203.0.113.201' };
    for (let i = 0; i < 6; i++) {
      const d = (await post<SandboxLiveResult>(live, '/api/url/sandbox/live', { q: TARGET }, h)).body.data;
      assert.equal(d.status, 'captured', d.reason ?? '');
      await post<SandboxEndResult>(end, '/api/url/sandbox/end', { handle: d.handle! }, h);
    }
    const r = (await post<SandboxLiveResult>(live, '/api/url/sandbox/live', { q: TARGET }, h)).body.data;
    assert.equal(r.status, 'skipped');
    assert.match(r.reason ?? '', /6 per 10 minutes/);
  });
});

describe('sandbox live view: capture hand-off, snapshot, end', () => {
  it('a session without a usable Live URL still shows its analysis and closes its browser (visible step, slot freed)', async () => {
    const log = { queries: [] as string[], closes: 0, urls: [] as string[] };
    mf = mockFetch([DNS, site({ [TARGET]: { status: 200 } }), browserless(liveAnswer({ liveURL: null, errors: [{ message: 'live failed', path: ['liveURL'] }] }), log)]);
    const h = { ...(await sessionHeaders()), 'cf-connecting-ip': '203.0.113.202' };
    const d = (await post<SandboxLiveResult>(live, '/api/url/sandbox/live', { q: TARGET }, h)).body.data;
    assert.equal(d.liveUrl, null);
    assert.equal(d.handle, null);
    assert.equal(d.analysis?.status, 'captured');
    assert.equal(d.analysis?.closed, true);
    assert.equal(log.closes, 1);
    assert.ok(d.providers.some((p) => p.name === 'Browserless live view' && !p.ok));
    assert.ok(d.providers.some((p) => p.name === 'Browser closed' && p.ok));
    mf.restore();
    mf = mockFetch([DNS, site({ [TARGET]: { status: 200 } }), browserless(liveAnswer())]);
    assert.equal((await post<SandboxLiveResult>(live, '/api/url/sandbox/live', { q: TARGET }, h)).body.data.status, 'captured', 'the slot was released');
  });

  it('too little session left after a slow first load: the browser is closed instead of shown', async () => {
    const log = { queries: [] as string[], closes: 0, urls: [] as string[] };
    mf = mockFetch([DNS, site({ [TARGET]: { status: 200 } }), browserless(liveAnswer({ liveURL: { liveURL: LIVE, liveURLId: 'v', timeout: 90000, browserExpiresAt: Date.now() + 10_000 } }), log)]);
    const d = (await post<SandboxLiveResult>(live, '/api/url/sandbox/live', { q: TARGET }, await sessionHeaders())).body.data;
    assert.equal(d.liveUrl, null);
    assert.match(d.reason ?? '', /too little/);
    assert.equal(log.closes, 1);
  });

  it('unreadable extraction output from the page is reported as truncated, never trusted', async () => {
    const log = { queries: [] as string[], closes: 0, urls: [] as string[] };
    mf = mockFetch([DNS, site({ [TARGET]: { status: 200 } }), browserless(liveAnswer({ extract: { value: 'not json' } }), log)]);
    const d = (await post<SandboxLiveResult>(live, '/api/url/sandbox/live', { q: TARGET }, await sessionHeaders(), { ...ENV, SESSION_SECRET: TEST_SESSION_SECRET })).body.data;
    assert.equal(d.status, 'captured');
    assert.ok(d.analysis?.capture?.truncated.some((t) => /unreadable/.test(t)), 'hostile output is reported, not trusted');
  });

  it('snapshot with analyse re-analyses the page on the SAME browser (its reconnect endpoint), with typed values dropped', async () => {
    const log = { queries: [] as string[], closes: 0, urls: [] as string[] };
    mf = mockFetch([browserless((b) => {
      assert.ok(b.variables.script, 'the extraction script is sent');
      return jsonRes({ data: { ...bqlData({ extract: extract({ url: 'https://phish.example.net/step2?user=alice&pw=hunter2', text: 'Hello alice hunter2' }) }).data, goto: undefined, here: { value: 'https://phish.example.net/step2?user=alice&pw=hunter2' }, reconnect: RECONNECT } });
    }, log)]);
    const headers = await sessionHeaders();
    const res = await (snapshot as unknown as Fn)(postCtx(`/api/url/sandbox/snapshot?${new URLSearchParams({ handle: await freshHandle(headers), analyse: '1' })}`, { env: ENV, headers }));
    const text = await res.text();
    const d = (JSON.parse(text) as { data: SandboxSnapshotResult }).data;
    assert.equal(new URL(log.urls[0]).pathname, '/e/1/chromium/bql/n1', 'sent to the running browser, not a new one');
    assert.equal(log.urls.length, 1);
    assert.doesNotMatch(log.queries[0], /goto|liveURL/, 'no navigation: the page is analysed as the analyst left it');
    assert.match(log.queries[0], /extract: evaluate/);
    assert.equal(d.analysis?.status, 'captured');
    assert.equal(d.analysis?.capture?.finalUrl, 'https://phish.example.net/step2');
    assert.equal(d.analysis?.capture?.text, '');
    assert.doesNotMatch(text, /hunter2|alice/, 'what was typed never leaves the Worker');
    assert.ok(!text.includes(KEY) && !text.includes('chromium/reconnect') && !text.includes('chromium/bql/'), 'no key or endpoint in the response');
    assert.ok(d.analysis?.providers.some((p) => p.name === 'Re-analysis of the current page' && p.ok));
  });

  it('a handle is useless from another page and after its browser ended', async () => {
    const log = { queries: [] as string[], closes: 0, urls: [] as string[] };
    mf = mockFetch([browserless(liveAnswer(), log)]);
    const mine = await sessionHeaders();
    const handle = await freshHandle(mine);
    const other = await sessionHeaders();
    assert.equal((await post<SandboxSnapshotResult>(snapshot, '/api/url/sandbox/snapshot', { handle }, other)).body.data.screenshot, null);
    assert.equal((await post<SandboxEndResult>(end, '/api/url/sandbox/end', { handle }, other)).body.data.closed, false);
    const expired = await freshHandle(mine, { deadline: Date.now() - 1 });
    assert.equal((await post<SandboxSnapshotResult>(snapshot, '/api/url/sandbox/snapshot', { handle: expired }, mine)).body.data.screenshot, null);
    assert.equal(log.urls.length, 0, 'nothing reached Browserless');
  });

  it('snapshot returns a checked screenshot, the current URL and a refreshed handle', async () => {
    const log = { queries: [] as string[], closes: 0, urls: [] as string[] };
    mf = mockFetch([browserless(() => jsonRes({ data: { screenshot: { base64: jpeg() }, here: { value: 'https://phish.example.net/step2' }, reconnect: RECONNECT } }), log)]);
    const headers = await sessionHeaders();
    const d = (await post<SandboxSnapshotResult>(snapshot, '/api/url/sandbox/snapshot', { handle: await freshHandle(headers) }, headers)).body.data;
    assert.match(d.screenshot?.dataUri ?? '', /^data:image\/jpeg;base64,/);
    assert.equal(d.pageUrl, 'https://phish.example.net/step2');
    assert.ok(d.handle);
    assert.match(log.queries[0], /reconnect\(timeout: \d+\)/);
  });

  it('snapshot that cannot renew the keep-alive closes the browser instead of orphaning it', async () => {
    const log = { queries: [] as string[], closes: 0, urls: [] as string[] };
    mf = mockFetch([browserless(() => jsonRes({ data: { screenshot: { base64: jpeg() }, here: { value: 'javascript:alert(1)' }, reconnect: null } }), log)]);
    const headers = await sessionHeaders();
    const d = (await post<SandboxSnapshotResult>(snapshot, '/api/url/sandbox/snapshot', { handle: await freshHandle(headers) }, headers)).body.data;
    assert.equal(d.handle, null);
    assert.equal(log.closes, 1);
  });

  it('end sends Browser.close and reports whether it got through', async () => {
    const log = { queries: [] as string[], closes: 0, urls: [] as string[] };
    mf = mockFetch([browserless(liveAnswer(), log)]);
    const headers = await sessionHeaders();
    const d = (await post<SandboxEndResult>(end, '/api/url/sandbox/end', { handle: await freshHandle(headers) }, headers)).body.data;
    assert.equal(d.closed, true);
    assert.equal(log.closes, 1);
    assert.equal(new URL(log.urls[0]).searchParams.get('token'), KEY, 'the token goes to Browserless only');
  });
});

describe('sandbox live view: fallback keys', () => {
  const K2 = 'bl-test-key-not-real-0003-b';
  const env2 = { ...ENV, BROWSERLESS_API_KEY_2: K2 };
  const tokenOf = (u: string) => new URL(u).searchParams.get('token');

  it('a session refused on the main key runs on key 2 once; snapshot and end stay on key 2', async () => {
    const log = { queries: [] as string[], closes: 0, urls: [] as string[] };
    mf = mockFetch([DNS, site({ [TARGET]: { status: 200 } }), browserless((_b, u) => (tokenOf(u.toString()) === KEY ? jsonRes({}, 429) : (/SpectrixSnapshot/.test(_b.query) ? jsonRes({ data: { screenshot: { base64: jpeg() }, here: { value: TARGET }, reconnect: RECONNECT } }) : liveAnswer()())), log)]);
    const headers = await sessionHeaders();
    const res = await post<SandboxLiveResult>(live, '/api/url/sandbox/live', { q: TARGET }, headers, env2);
    const r = res.body.data;
    assert.ok(!JSON.stringify(res.body).includes(K2), 'no key in the response');
    assert.equal(r.status, 'captured');
    const step = r.providers.find((p) => p.name === 'Browserless key 1');
    assert.equal(step?.ok, false);
    assert.match(step?.error ?? '', /HTTP 429: monthly units used up or all its browser slots in use/);
    assert.deepEqual(log.urls.map(tokenOf), [KEY, K2], 'the refused request ran nothing, so the link is visited once');
    const s2 = (await post<SandboxSnapshotResult>(snapshot, '/api/url/sandbox/snapshot', { handle: r.handle! }, headers, env2)).body.data;
    assert.equal(tokenOf(log.urls[2]), K2, 'the running browser is reached with the key that started it');
    await post<SandboxEndResult>(end, '/api/url/sandbox/end', { handle: s2.handle! }, headers, env2);
    assert.equal(tokenOf(log.urls[3]), K2, 'and closed with it');
  });

  it('a fresh live view falls back too, and is "busy" only when every key refused', async () => {
    mf = mockFetch([DNS, site({ [TARGET]: { status: 200 } }), browserless((_b, u) => (tokenOf(u.toString()) === KEY ? jsonRes({}, 429) : liveAnswer()()))]);
    const headers = await sessionHeaders();
    const r = (await post<SandboxLiveResult>(live, '/api/url/sandbox/live', { q: TARGET }, headers, env2)).body.data;
    assert.equal(r.status, 'captured');
    assert.ok(r.providers.some((p) => p.name === 'Browserless key 1' && !p.ok));
    mf.restore();
    resetRateLimitMemory();
    mf = mockFetch([DNS, site({ [TARGET]: { status: 200 } }), browserless(() => jsonRes({}, 429))]);
    const busy = (await post<SandboxLiveResult>(live, '/api/url/sandbox/live', { q: TARGET }, await sessionHeaders(), env2)).body.data;
    assert.equal(busy.status, 'busy');
    assert.match(busy.reason ?? '', /every configured key/);
  });
});

describe('sandbox live view: redirect hop limit (M1)', () => {
  it('a fresh live view refuses 9 redirects ending at the metadata IP with 403 and no Browserless call', async () => {
    const log = { queries: [] as string[], closes: 0, urls: [] as string[] };
    const routes: Record<string, { status: number; location?: string }> = {};
    for (let i = 0; i < 9; i++) routes[`https://bounce.example.net/h${i}`] = { status: 302, location: i < 8 ? `https://bounce.example.net/h${i + 1}` : 'http://169.254.169.254/' };
    mf = mockFetch([DNS, site(routes), browserless(liveAnswer(), log)]);
    const r = await post<SandboxLiveResult>(live, '/api/url/sandbox/live', { q: 'https://bounce.example.net/h0' }, await sessionHeaders());
    assert.equal(r.status, 403);
    assert.equal(r.body.error?.code, 'TARGET_NOT_ALLOWED');
    assert.equal(log.urls.length, 0);
  });
});

describe('sandbox live view: one RUNNING live browser per client (M8)', () => {
  const ip = (n: number) => ({ 'cf-connecting-ip': `203.0.113.${n}` });

  it('start → end → start again succeeds immediately', async () => {
    const log = { queries: [] as string[], closes: 0, urls: [] as string[] };
    mf = mockFetch([DNS, site({ [TARGET]: { status: 200 } }), browserless(liveAnswer(), log)]);
    const h = { ...(await sessionHeaders()), ...ip(40) };
    const first = (await post<SandboxLiveResult>(live, '/api/url/sandbox/live', { q: TARGET }, h)).body.data;
    assert.equal(first.status, 'captured');
    const ended = (await post<SandboxEndResult>(end, '/api/url/sandbox/end', { handle: first.handle! }, h)).body.data;
    assert.equal(ended.closed, true);
    const again = (await post<SandboxLiveResult>(live, '/api/url/sandbox/live', { q: TARGET }, h)).body.data;
    assert.equal(again.status, 'captured', again.reason ?? '');
  });

  it('a failed start does not hold the slot', async () => {
    mf = mockFetch([DNS, site({ [TARGET]: { status: 200 } }), browserless(() => jsonRes({}, 429))]);
    const h = { ...(await sessionHeaders()), ...ip(41) };
    assert.equal((await post<SandboxLiveResult>(live, '/api/url/sandbox/live', { q: TARGET }, h)).body.data.status, 'busy');
    mf.restore();
    mf = mockFetch([DNS, site({ [TARGET]: { status: 200 } }), browserless(liveAnswer())]);
    assert.equal((await post<SandboxLiveResult>(live, '/api/url/sandbox/live', { q: TARGET }, h)).body.data.status, 'captured');
  });

  it('two concurrent live starts from one client: the second is refused with retryAfter', async () => {
    const log = { queries: [] as string[], closes: 0, urls: [] as string[] };
    mf = mockFetch([DNS, site({ [TARGET]: { status: 200 } }), browserless(liveAnswer(), log)]);
    const h = { ...(await sessionHeaders()), ...ip(42) };
    const both = await Promise.all([1, 2].map(() => post<SandboxLiveResult>(live, '/api/url/sandbox/live', { q: TARGET }, h)));
    const statuses = both.map((r) => r.body.data.status).sort();
    assert.deepEqual(statuses, ['captured', 'skipped']);
    assert.ok(both.find((r) => r.body.data.status === 'skipped')!.body.data.retryAfter! > 0);
    assert.equal(log.queries.length, 1, 'only one browser was started');
  });

  it('one client cannot release another client\'s slot', async () => {
    mf = mockFetch([DNS, site({ [TARGET]: { status: 200 } }), browserless(liveAnswer())]);
    const a = { ...(await sessionHeaders()), ...ip(43) };
    assert.equal((await post<SandboxLiveResult>(live, '/api/url/sandbox/live', { q: TARGET }, a)).body.data.status, 'captured');
    // Client B ends its own browser (a handle holding no slot of A's): A stays limited.
    const b = { ...(await sessionHeaders()), ...ip(44) };
    const bFirst = (await post<SandboxLiveResult>(live, '/api/url/sandbox/live', { q: TARGET }, b)).body.data;
    await post<SandboxEndResult>(end, '/api/url/sandbox/end', { handle: bFirst.handle! }, b);
    assert.equal((await post<SandboxLiveResult>(live, '/api/url/sandbox/live', { q: TARGET }, a)).body.data.status, 'skipped');
  });

  it('a refused fresh start does not send Browser.close and does not visit the link', async () => {
    const log = { queries: [] as string[], closes: 0, urls: [] as string[] };
    mf = mockFetch([DNS, site({ [TARGET]: { status: 200 } }), browserless(liveAnswer(), log)]);
    const h = { ...(await sessionHeaders()), ...ip(47) };
    await holdSlot(ENV as never, liveSlotName('203.0.113.47'), 'running', Date.now() + 50_000);
    const d = (await post<SandboxLiveResult>(live, '/api/url/sandbox/live', { q: TARGET }, h)).body.data;
    assert.equal(d.status, 'skipped');
    assert.ok(d.retryAfter! >= 49 && d.retryAfter! <= 50);
    assert.equal(log.urls.length, 0);
    assert.ok(!mf.calls.includes(TARGET), 'the pre-trace did not visit the link');
  });

  it('end reports an unconfirmed close (no answer in time) as not closed (L2)', async () => {
    mf = mockFetch([(u, init) => {
      if (!u.hostname.endsWith('.browserless.io') || new Headers(init?.headers).get('upgrade') !== 'websocket') return undefined;
      return Object.assign(new Response(null, { status: 200 }), { webSocket: { accept() {}, close() {}, send() {}, addEventListener() {} } });
    }]);
    const { closeBrowser } = await import('../worker/_lib/browserless');
    assert.equal(await closeBrowser(ENV as never, 'wss://production-sfo.browserless.io/e/1/chromium/reconnect/n1', 30), false);
  });
});

describe('sandbox live view: typed values never leave the Worker in live URLs (M6)', () => {
  it('snapshot returns the page URL without query or fragment', async () => {
    mf = mockFetch([browserless(() => jsonRes({ data: { screenshot: { base64: jpeg() }, here: { value: 'https://x.example/search?q=secret&pw=hunter2#frag' }, reconnect: RECONNECT } }))]);
    const headers = await sessionHeaders();
    const res = await (snapshot as unknown as Fn)(postCtx(`/api/url/sandbox/snapshot?${new URLSearchParams({ handle: await freshHandle(headers) })}`, { env: ENV, headers }));
    const text = await res.text();
    const d = (JSON.parse(text) as { data: SandboxSnapshotResult }).data;
    assert.equal(d.pageUrl, 'https://x.example/search');
    assert.equal(d.screenshot?.pageUrl, 'https://x.example/search');
    assert.ok(!/secret|hunter2/.test(text));
  });
});

describe('relative times for the app countdowns', () => {
  it('the session deadline counts from the browser start, relative to the answer, so a slow first load shortens it', async () => {
    mf = mockFetch([DNS, site({ [TARGET]: { status: 200 } }), browserless(async () => { await new Promise((r) => setTimeout(r, 300)); return liveAnswer({ liveURL: { liveURL: LIVE, liveURLId: 'v', timeout: 90000 } })(); })]);
    const d = (await post<SandboxLiveResult>(live, '/api/url/sandbox/live', { q: TARGET }, await sessionHeaders())).body.data;
    assert.ok(d.expiresInMs! <= 118_000 - 300 && d.expiresInMs! >= 117_000, String(d.expiresInMs));
    assert.ok(d.linkExpiresInMs! <= d.expiresInMs!);
  });
});
