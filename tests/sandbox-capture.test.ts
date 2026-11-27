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

  it('no daily unit cap by default and no per-client unit cap: one client is limited only by 6 captures per 10 minutes', async () => {
    const log = { queries: [] as string[], closes: 0, urls: [] as string[] };
    mf = mockFetch([DNS, site({ [TARGET]: { status: 200 } }), browserless(ok(), log)]);
    for (let i = 0; i < 6; i++) {
      const d = (await call(TARGET, { headers: { 'cf-connecting-ip': '198.51.100.22' } })).body.data;
      assert.equal(d.status, 'captured', d.reason ?? '');
      assert.equal(d.quota?.limit, null, 'no daily budget unless BROWSERLESS_DAILY is set');
    }
    for (let i = 0; i < 10; i++) assert.equal((await call(TARGET, { headers: { 'cf-connecting-ip': `198.51.100.${30 + i}` } })).body.data.status, 'captured', 'well past the old 30-unit day');
    assert.equal(log.queries.length, 16);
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
    const env = {};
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
    assert.equal('kept' in d, false, 'no kept browser: the capture never hands its browser on');
    assert.deepEqual(d.capture?.hosts.sort(), ['cdn.example.org', 'phish.example.net']);
    assert.equal(d.capture?.forms[0].hasPassword, true);
    assert.equal(d.capture?.forms[0].crossSite, true);
    assert.deepEqual(d.capture?.forms[0].hiddenNames, ['victim']);
    assert.deepEqual(d.capture?.cookies, [{ name: 'sid', secure: true, httpOnly: true, sameSite: null }]);
    assert.ok(!r.text.includes('SECRETVALUE'), 'cookie values are dropped');
    assert.ok(!r.text.includes('SECRET_SCRIPT_SOURCE'), 'script sources never leave the Worker');
    // Script analysis still runs, but no script inventory, hash, security-header grade or DOM hash leaves the Worker.
    for (const gone of ['scripts', 'securityHeaders', 'domSha256', 'domBytes']) assert.equal(gone in (d.capture ?? {}), false, gone);
    assert.ok(d.signals.some((x) => x.id === 'sandbox-obfuscated-js' && !/[a-f0-9]{64}/.test(JSON.stringify(x))), 'the obfuscation finding still fires, without hashes');
    assert.ok(d.signals.some((x) => x.id === 'sandbox-form-cross-site' && x.severity === 'high'));
    assert.match(d.screenshot?.dataUri ?? '', /^data:image\/jpeg;base64,/);
    assert.equal(d.rawHtml, null);
    assert.ok(d.providers.some((p) => p.name === 'TLS certificate' && p.skipped));
    assert.ok(d.providers.some((p) => p.name === 'Redirect pre-check' && p.ok));
    assert.equal(log.queries.length, 1);
    assert.doesNotMatch(log.queries[0], /rawhtml/, 'no raw HTML unless asked');
    assert.doesNotMatch(log.queries[0], /liveURL/);
    assert.match(log.queries[0], /reconnect\(timeout: 10000\)/, 'only a short keep-alive, used to close the browser');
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

  it('without keep the browser is always closed right after the capture (CDP Browser.close), as a visible step', async () => {
    const log = { queries: [] as string[], closes: 0, urls: [] as string[] };
    mf = mockFetch([DNS, site({ [TARGET]: { status: 200 } }), browserless(ok({ reconnect: true }), log)]);
    const r = await call(TARGET, { extra: { keep: '1' }, env: { SESSION_SECRET: TEST_SESSION_SECRET, BROWSERLESS_DAILY: '30' }, headers: await sessionHeaders() });
    const d = r.body.data;
    assert.equal(d.status, 'captured');
    assert.equal(d.closed, true);
    assert.equal(log.closes, 1, 'Browser.close was sent once');
    assert.equal(log.queries.length, 1, 'one browser, one visit');
    assert.equal(new URL(log.urls[1]).pathname, '/e/1/chromium/reconnect/abc', 'closed over its own CDP endpoint');
    const step = d.providers.find((p) => p.name === 'Browser closed');
    assert.equal(step?.ok, true);
    assert.equal('kept' in d, false, 'a keep request is ignored: no handle, no kept browser');
    assert.ok(!r.text.includes('chromium/reconnect') && !r.text.includes('chromium/bql/'), 'no endpoint in the response');
    assert.equal(d.quota?.remaining, 28, 'with BROWSERLESS_DAILY=30, a capture draws 2 units');
  });

  it('an unconfirmed close is a visible failed "Browser closed" step, never a clean one', async () => {
    const log = { queries: [] as string[], closes: 0, urls: [] as string[] };
    mf = mockFetch([DNS, site({ [TARGET]: { status: 200 } }), browserless(ok(), log)]); // no reconnect endpoint returned
    const d = (await call(TARGET)).body.data;
    assert.equal(d.status, 'captured');
    assert.equal(d.closed, false);
    assert.equal(log.closes, 0);
    assert.match(d.providers.find((p) => p.name === 'Browser closed')?.error ?? '', /no endpoint to close/);
  });

  it('a timeout reports the browser as not confirmed closed; a refused key starts none', async () => {
    mf = mockFetch([DNS, site({ [TARGET]: { status: 200 } }), (u) => { if (u.hostname.endsWith('browserless.io')) throw Object.assign(new Error('t'), { name: 'TimeoutError' }); return undefined; }]);
    const t = (await call(TARGET)).body.data;
    assert.equal(t.closed, false);
    assert.match(t.providers.find((p) => p.name === 'Browser closed')?.error ?? '', /60 s session timeout/);
    mf.restore();
    mf = mockFetch([DNS, site({ [TARGET]: { status: 200 } }), browserless(() => jsonRes({}, 429))]);
    const b = (await call(TARGET)).body.data;
    assert.equal(b.status, 'busy');
    assert.equal(b.closed, null, 'no browser was started');
    assert.equal(b.providers.some((p) => p.name === 'Browser closed'), false);
  });

  it('a failure while analysing still closes the browser (closed before the analysis runs)', async () => {
    const log = { queries: [] as string[], closes: 0, urls: [] as string[] };
    mf = mockFetch([DNS, site({ [TARGET]: { status: 200 } }), browserless(() => jsonRes({ data: null, errors: [{ message: 'boom', path: ['goto'] }] }), log)]);
    const d = (await call(TARGET)).body.data;
    assert.equal(d.status, 'failed');
    assert.ok(d.providers.some((p) => p.name === 'Browser closed'));
  });

  it('raw=1 returns capped raw HTML', async () => {
    mf = mockFetch([DNS, site({ [TARGET]: { status: 200 } }), browserless(ok({ reconnect: true, rawhtml: '<html><script>alert(1)</script></html>' }))]);
    const d = (await call(TARGET, { extra: { raw: '1' } })).body.data;
    assert.equal(d.rawHtml, '<html><script>alert(1)</script></html>');
  });
});

describe('/api/url/sandbox/capture: machine translation of a non-English page', () => {
  const GERMAN = 'Ihr Konto wurde vorübergehend gesperrt. Bitte bestätigen Sie Ihre Identität innerhalb von 24 Stunden, sonst wird Ihr Zugang gelöscht.';
  const german = extract({ title: 'Anmelden', text: GERMAN, forms: [{ action: '/login', method: 'POST', inputs: [{ type: 'password', name: 'pw' }] }] });
  const quiet = async <T,>(fn: () => Promise<T>): Promise<T> => { const orig = console.log; console.log = () => {}; try { return await fn(); } finally { console.log = orig; } };

  it('sends the page text through Azure Translator; the wording rules read the translation and the step is shown', async () => {
    const sent: string[] = [];
    const azure = (url: URL, init?: RequestInit) => {
      if (!url.hostname.endsWith('cognitive.microsofttranslator.com')) return undefined;
      const b = JSON.parse(String(init?.body)) as { Text: string }[];
      sent.push(...b.map((x) => x.Text));
      return jsonRes(b.map((x) => ({ translations: [{ text: x.Text.startsWith('Ihr Konto') ? 'Your account has been temporarily locked. Please verify your identity within 24 hours.' : 'Sign in', to: 'en' }] })));
    };
    mf = mockFetch([DNS, azure, browserless(ok({ extract: german }))]);
    const r = await quiet(() => call(TARGET, { env: { AZURE_TRANSLATOR_KEY: 'test-azure-key-not-real' } }));
    assert.equal(r.body.data.status, 'captured');
    assert.ok(sent.some((t) => t.includes('gesperrt')));
    assert.ok(!sent.some((t) => t.includes('pw')), 'form field names are never sent');
    assert.equal(r.body.data.translation?.status, 'translated');
    assert.equal(r.body.data.translation?.language.name, 'German');
    assert.deepEqual(r.body.data.providers.find((p) => p.name === 'Page translation')?.ok, true);
    const lure = r.body.data.signals.find((s) => s.id === 'sandbox-account-lure');
    assert.ok(lure, r.body.data.signals.map((s) => s.id).join());
    assert.ok(!r.text.includes('test-azure-key-not-real'));
  });

  it('without a translator key the step is visible (skipped) and the page carries a “not analysed” note', async () => {
    mf = mockFetch([DNS, browserless(ok({ extract: german }))]);
    const r = await call(TARGET);
    const step = r.body.data.providers.find((p) => p.name === 'Page translation');
    assert.equal(step?.ok, false);
    assert.equal(step?.skipped, true);
    assert.match(step?.error ?? '', /not configured/);
    assert.ok(r.body.data.signals.some((s) => s.id === 'sandbox-language-not-analysed'));
    assert.ok(!mf.calls.some((u) => String(u).includes('microsofttranslator')));
  });

  it('an English page makes no translation call and shows no translation step', async () => {
    mf = mockFetch([DNS, browserless(ok({ extract: extract({ text: 'Please sign in to your account to see your recent orders and invoices.' }) }))]);
    const r = await call(TARGET, { env: { AZURE_TRANSLATOR_KEY: 'test-azure-key-not-real' } });
    assert.equal(r.body.data.translation?.status, 'not_needed');
    assert.ok(!r.body.data.providers.some((p) => p.name === 'Page translation'));
  });
});
