import { afterEach, beforeEach, describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { TEST_SESSION_SECRET, doh, jsonRes, mockFetch, postCtx, sessionHeaders } from './helpers';
import { onRequestPost as capture } from '../worker/api/url/sandbox/capture';
import { resolve } from '../worker/routes';
import { resetRateLimitMemory } from '../worker/_lib/ratelimit';
import { browserless, extract, ok, site, svgAsImage } from './fixtures/sandbox';
import type { SandboxCaptureResult } from '../shared/pageCapture';

const KEY = 'bl-test-key-not-real-0002';
const ENV = { BROWSERLESS_API_KEY: KEY };
const TARGET = 'https://phish.example.net/login';
const DNS = doh({ 'phish.example.net': { A: ['93.184.216.34'], AAAA: [] }, 'bounce.example.net': { A: ['93.184.216.35'], AAAA: [] }, 'inner.example.net': { A: ['10.0.0.5'], AAAA: [] } });

type Fn = (c: never) => Promise<Response>;
async function call(q: string, opts: { env?: Record<string, unknown>; extra?: Record<string, string>; headers?: Record<string, string> } = {}) {
  const params = new URLSearchParams({ q, ...opts.extra });
  const res = await (capture as unknown as Fn)(postCtx(`/api/url/sandbox/capture?${params}`, { env: { ...ENV, ...opts.env }, headers: opts.headers }));
  const text = await res.text();
  assert.ok(!text.includes(KEY), 'the API key never appears in a response');
  return { status: res.status, text, body: JSON.parse(text) as { ok: boolean; data: SandboxCaptureResult; error?: { code: string } } };
}

let mf: ReturnType<typeof mockFetch> | undefined;
beforeEach(() => resetRateLimitMemory());
afterEach(() => mf?.restore());

describe('/api/url/sandbox/capture: gating before Browserless', () => {
  it('is routed for POST only', () => {
    assert.ok(resolve('POST', '/api/url/sandbox/capture').handler);
    assert.equal(resolve('GET', '/api/url/sandbox/capture').handler, null);
  });

  it('rejects bad input with 400 and calls nothing', async () => {
    mf = mockFetch([]);
    for (const bad of ['', 'javascript:alert(1)', 'file:///etc/passwd', 'ftp://example.org/x', 'data:text/html,<b>x</b>']) {
      const r = await call(bad);
      assert.equal(r.status, 400, bad);
    }
    assert.equal(mf.calls.length, 0);
  });

  it('without a key it is a visible skipped step and the link is never visited', async () => {
    mf = mockFetch([]);
    const r = await call(TARGET, { env: { BROWSERLESS_API_KEY: '' } });
    assert.equal(r.status, 200);
    assert.equal(r.body.data.status, 'skipped');
    assert.match(r.body.data.reason ?? '', /BROWSERLESS_API_KEY/);
    assert.deepEqual(r.body.data.providers.map((p) => [p.name, p.skipped]), [['Browserless capture', true]]);
    assert.equal(r.body.data.capture, null);
    assert.equal(mf.calls.length, 0);
  });

  it('refuses private, loopback, link-local and metadata targets before any Browserless call', async () => {
    const log = { queries: [] as string[], closes: 0, urls: [] as string[] };
    mf = mockFetch([DNS, browserless(ok(), log)]);
    for (const bad of ['http://127.0.0.1/', 'http://10.1.2.3/x', 'http://169.254.169.254/latest/meta-data/', 'http://[::1]/', 'http://localhost/', 'http://inner.example.net/', 'http://192.168.0.1:8080/']) {
      const r = await call(bad);
      assert.ok(r.status === 403 || r.status === 400, `${bad} → ${r.status}`);
    }
    assert.equal(log.urls.length, 0);
  });

  it('refuses a public URL that redirects to a private address (checked at every hop)', async () => {
    const log = { queries: [] as string[], closes: 0, urls: [] as string[] };
    mf = mockFetch([DNS, site({ 'https://bounce.example.net/go': { status: 302, location: 'http://169.254.169.254/latest/' } }), browserless(ok(), log)]);
    const r = await call('https://bounce.example.net/go');
    assert.equal(r.status, 403);
    assert.equal(r.body.error?.code, 'TARGET_NOT_ALLOWED');
    assert.equal(log.urls.length, 0);
  });

  it('refuses a redirect chain longer than the hop limit (9 hops ending at the metadata IP) before any Browserless call', async () => {
    const log = { queries: [] as string[], closes: 0, urls: [] as string[] };
    const routes: Record<string, { status: number; location?: string }> = {};
    for (let i = 0; i < 9; i++) routes[`https://bounce.example.net/h${i}`] = { status: 302, location: i < 8 ? `https://bounce.example.net/h${i + 1}` : 'http://169.254.169.254/' };
    mf = mockFetch([DNS, site(routes), browserless(ok(), log)]);
    const r = await call('https://bounce.example.net/h0');
    assert.equal(r.status, 403);
    assert.equal(r.body.error?.code, 'TARGET_NOT_ALLOWED');
    assert.equal(log.urls.length, 0, 'Browserless was never called');
    assert.ok(!mf.calls.some((u) => u.includes('169.254.169.254')), 'the unchecked hop was never requested');
  });

  it('per-client daily unit cap: a client over its units gets a visible skipped step, another client is unaffected', async () => {
    const log = { queries: [] as string[], closes: 0, urls: [] as string[] };
    mf = mockFetch([DNS, site({ [TARGET]: { status: 200 } }), browserless(ok(), log)]);
    const env = { BROWSERLESS_DAILY: '1000', BROWSERLESS_CLIENT_DAILY: '4' };
    const a = { 'cf-connecting-ip': '198.51.100.20' };
    for (let i = 0; i < 2; i++) assert.equal((await call(TARGET, { env, headers: a })).body.data.status, 'captured');
    const over = (await call(TARGET, { env, headers: a })).body.data;
    assert.equal(over.status, 'skipped');
    assert.match(over.reason ?? '', /daily sandbox allowance/);
    assert.ok(over.providers.some((p) => p.name === 'Browserless capture' && p.skipped && /daily sandbox allowance/.test(p.error ?? '')));
    assert.equal(log.queries.length, 2, 'the refused capture never reached Browserless');
    assert.equal((await call(TARGET, { env, headers: { 'cf-connecting-ip': '198.51.100.21' } })).body.data.status, 'captured');
  });

  it('the default per-client cap is 8 units a day', async () => {
    mf = mockFetch([DNS, site({ [TARGET]: { status: 200 } }), browserless(ok())]);
    const env = { BROWSERLESS_DAILY: '1000' };
    const h = { 'cf-connecting-ip': '198.51.100.22' };
    for (let i = 0; i < 4; i++) assert.equal((await call(TARGET, { env, headers: h })).body.data.status, 'captured');
    assert.equal((await call(TARGET, { env, headers: h })).body.data.status, 'skipped');
  });

  it('a spent unit budget is a visible skipped step and Browserless is not called', async () => {
    const log = { queries: [] as string[], closes: 0, urls: [] as string[] };
    mf = mockFetch([DNS, site({ [TARGET]: { status: 200 } }), browserless(ok(), log)]);
    const r = await call(TARGET, { env: { BROWSERLESS_DAILY: '1' } });
    assert.equal(r.body.data.status, 'skipped');
    assert.match(r.body.data.reason ?? '', /budget reached/);
    assert.equal(r.body.data.quota?.limit, 1);
    assert.equal(log.urls.length, 0);
  });

  it('limits one client to 6 captures per 10 minutes', async () => {
    mf = mockFetch([DNS, site({ [TARGET]: { status: 200 } }), browserless(ok())]);
    const env = { BROWSERLESS_DAILY: '1000', BROWSERLESS_CLIENT_DAILY: '1000' };
    for (let i = 0; i < 6; i++) assert.equal((await call(TARGET, { env, headers: { 'cf-connecting-ip': '198.51.100.7' } })).body.data.status, 'captured');
    const r = await call(TARGET, { env, headers: { 'cf-connecting-ip': '198.51.100.7' } });
    assert.equal(r.body.data.status, 'skipped');
    assert.match(r.body.data.reason ?? '', /6 per 10 minutes/);
  });
});

describe('/api/url/sandbox/capture: Browserless outcomes', () => {
  it('captures, sanitises and returns derived data and a checked screenshot, never cookie values', async () => {
    const log = { queries: [] as string[], closes: 0, urls: [] as string[] };
    mf = mockFetch([DNS, site({ [TARGET]: { status: 200 } }), browserless((b) => {
      assert.equal(b.variables.url, TARGET, 'the validated URL travels as a GraphQL variable');
      assert.match(String(b.variables.script), /JSON\.stringify\(out\)/);
      return ok({ extract: extract({
        forms: [{ action: 'https://collect.evil.example.com/p.php', method: 'post', inputs: [{ type: 'email', name: 'u' }, { type: 'password', name: 'p' }, { type: 'hidden', name: 'victim' }] }],
        scripts: [{ inline: true, text: 'var SECRET_SCRIPT_SOURCE = eval(atob("YQ==")) + eval(atob("Yg==")) + eval(x);', bytes: 80 }],
      }) })();
    }, log)]);
    const r = await call(TARGET);
    const d = r.body.data;
    assert.equal(d.status, 'captured');
    assert.equal(d.capture?.finalUrl, TARGET);
    assert.deepEqual(d.capture?.hosts.sort(), ['cdn.example.org', 'phish.example.net']);
    assert.equal(d.capture?.forms[0].hasPassword, true);
    assert.equal(d.capture?.forms[0].crossSite, true);
    assert.deepEqual(d.capture?.forms[0].hiddenNames, ['victim']);
    assert.deepEqual(d.capture?.cookies, [{ name: 'sid', secure: true, httpOnly: true, sameSite: null }]);
    assert.ok(!r.text.includes('SECRETVALUE'), 'cookie values are dropped');
    assert.ok(!r.text.includes('SECRET_SCRIPT_SOURCE'), 'script sources never leave the Worker');
    assert.match(d.capture?.scripts[0].sha256 ?? '', /^[a-f0-9]{64}$/);
    assert.ok(d.capture?.scripts[0].flags.some((f) => f.startsWith('eval')));
    assert.ok(d.signals.some((x) => x.id === 'sandbox-form-cross-site' && x.severity === 'high'));
    assert.match(d.screenshot?.dataUri ?? '', /^data:image\/jpeg;base64,/);
    assert.equal(d.kept, null);
    assert.equal(d.rawHtml, null);
    assert.ok(d.providers.some((p) => p.name === 'TLS certificate' && p.skipped));
    assert.ok(d.providers.some((p) => p.name === 'Redirect pre-check' && p.ok));
    assert.equal(log.queries.length, 1);
    assert.doesNotMatch(log.queries[0], /reconnect|rawhtml/, 'no keep-alive or raw HTML unless asked');
    assert.equal(new URL(log.urls[0]).searchParams.get('timeout'), '60000');
  });

  it('a 429 from Browserless is a visible "busy" result, not an error page or a clean capture', async () => {
    mf = mockFetch([DNS, site({ [TARGET]: { status: 200 } }), browserless(() => jsonRes({}, 429))]);
    const r = await call(TARGET);
    assert.equal(r.status, 200);
    assert.equal(r.body.data.status, 'busy');
    assert.match(r.body.data.reason ?? '', /busy/);
    assert.equal(r.body.data.capture, null);
    assert.ok(r.body.data.providers.some((p) => p.name === 'Browserless capture' && !p.ok));
  });

  it('a Browserless timeout or outage is a visible failure', async () => {
    mf = mockFetch([DNS, site({ [TARGET]: { status: 200 } }), (u) => { if (u.hostname.endsWith('browserless.io')) throw Object.assign(new Error('t'), { name: 'TimeoutError' }); return undefined; }]);
    const r = await call(TARGET);
    assert.equal(r.body.data.status, 'failed');
    assert.match(r.body.data.reason ?? '', /did not answer in time/);
  });

  it('refuses an SVG disguised as the screenshot and says so', async () => {
    mf = mockFetch([DNS, site({ [TARGET]: { status: 200 } }), browserless(ok({ screenshot: svgAsImage }))]);
    const d = (await call(TARGET)).body.data;
    assert.equal(d.status, 'captured');
    assert.equal(d.screenshot, null);
    assert.match(d.providers.find((p) => p.name === 'Screenshot')?.error ?? '', /not a PNG, JPEG or WebP/);
  });

  it('failed steps are listed while the rest of the capture is kept', async () => {
    mf = mockFetch([DNS, site({ [TARGET]: { status: 200 } }), browserless(ok({ goto: null, responses: null, errors: [{ message: 'Navigation timeout (requestId: 9)', path: ['goto'] }] }))]);
    const d = (await call(TARGET)).body.data;
    assert.equal(d.status, 'captured');
    assert.match(d.providers.find((p) => p.name === 'Browserless capture')?.error ?? '', /Navigation timeout/);
    assert.equal(d.providers.find((p) => p.name === 'Network log')?.ok, false);
  });

  it('keep=1 keeps the browser for the live view behind a sealed handle; raw=1 returns capped raw HTML', async () => {
    const log = { queries: [] as string[], closes: 0, urls: [] as string[] };
    mf = mockFetch([DNS, site({ [TARGET]: { status: 200 } }), browserless(ok({ reconnect: true, rawhtml: '<html><script>alert(1)</script></html>' }), log)]);
    const r = await call(TARGET, { extra: { keep: '1', raw: '1' }, env: { SESSION_SECRET: TEST_SESSION_SECRET }, headers: await sessionHeaders() });
    const d = r.body.data;
    assert.ok(d.kept?.handle);
    assert.ok(!r.text.includes('chromium/reconnect'), 'the reconnect endpoints are not readable in the response');
    assert.ok(d.kept!.expiresAt > Date.now());
    assert.equal(d.rawHtml, '<html><script>alert(1)</script></html>');
    assert.match(log.queries[0], /reconnect\(timeout: 45000\)/);
    assert.equal(new URL(log.urls[0]).searchParams.get('timeout'), '120000', 'a kept browser is still capped at the Free session length');
    assert.equal(log.closes, 0);
    assert.equal(d.quota?.remaining, 27, 'a kept capture draws 3 units');
  });

  it('keep=1 without a page binding does not keep the browser alive', async () => {
    const log = { queries: [] as string[], closes: 0, urls: [] as string[] };
    mf = mockFetch([DNS, site({ [TARGET]: { status: 200 } }), browserless(ok(), log)]);
    const d = (await call(TARGET, { extra: { keep: '1' } })).body.data;
    assert.equal(d.kept, null);
    assert.doesNotMatch(log.queries[0], /reconnect/);
  });
});
