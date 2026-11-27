import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { EXTRACT_SCRIPT } from '../worker/_lib/pageExtract';

/** Runs the in-page extraction script against a tiny fake page, recording the URLs it fetches. */
async function run(page: { scripts: string[]; icon?: string | null; resources?: string[] }) {
  const fetched: string[] = [];
  const el = (attrs: Record<string, string>, extra: Record<string, unknown> = {}) => ({
    getAttribute: (n: string) => attrs[n] ?? null, hasAttribute: (n: string) => n in attrs, tagName: 'X', textContent: '', ...extra,
  });
  const scripts = page.scripts.map((src) => el({ src }));
  const icon = page.icon ? el({ rel: 'icon', href: page.icon }) : null;
  const document = {
    baseURI: 'https://page.example.net/', title: 't', forms: [], scripts,
    documentElement: { ...el({}), outerHTML: '<html></html>' }, body: { innerText: 'hello' },
    querySelectorAll: () => [], querySelector: (q: string) => (q.includes('icon') ? icon : null),
  };
  const fetch = async (u: string) => { fetched.push(u); return new Response('x', { status: 200, headers: { 'content-type': 'text/plain' } }); };
  const performance = { getEntriesByType: () => (page.resources ?? []).map((name) => ({ name, initiatorType: 'other' })) };
  const AsyncFunction = Object.getPrototypeOf(async () => {}).constructor as new (...a: string[]) => (...v: unknown[]) => Promise<string>;
  const fn = new AsyncFunction('location', 'document', 'fetch', 'performance', 'getComputedStyle', EXTRACT_SCRIPT);
  const out = JSON.parse(await fn({ href: 'https://page.example.net/' }, document, fetch, performance, () => ({})));
  return { fetched, out };
}

describe('extraction script: extra requests from the remote browser (L4)', () => {
  it('never fetches script URLs on IP literals or local names; public ones are fetched', async () => {
    const { fetched } = await run({ scripts: ['https://cdn.example.org/a.js', 'http://169.254.169.254/latest/meta-data', 'http://10.0.0.5/x.js', 'http://[::1]/x.js', 'http://localhost/x.js', 'http://router.local/x.js', 'http://0x7f000001/x.js', 'http://intranet/x.js'] });
    assert.deepEqual(fetched, ['https://cdn.example.org/a.js']);
  });

  it('fetches the favicon only when the page loaded it (resource timing), never /favicon.ico by guess', async () => {
    const none = await run({ scripts: [] });
    assert.deepEqual(none.fetched, [], 'no icon link and nothing loaded: no request');
    assert.equal(none.out.favicon.url, 'https://page.example.net/favicon.ico', 'the URL is still reported');
    const notLoaded = await run({ scripts: [], icon: '/i.png' });
    assert.deepEqual(notLoaded.fetched, []);
    const loaded = await run({ scripts: [], icon: '/i.png', resources: ['https://page.example.net/i.png'] });
    assert.deepEqual(loaded.fetched, ['https://page.example.net/i.png']);
    assert.match(loaded.out.favicon.sha256, /^[a-f0-9]{64}$/);
    const local = await run({ scripts: [], icon: 'http://192.168.1.1/i.png', resources: ['http://192.168.1.1/i.png'] });
    assert.deepEqual(local.fetched, []);
  });
});

/** A DOM stand-in rich enough for the behaviour block: a floating "window" with a drawn address bar and a pre-filled e-mail. */
async function runBehaviour(opts: { hash: string; prefilled: string; shown: string }) {
  type El = Record<string, unknown>;
  const mk = (tag: string, x: El = {}): El => ({ tagName: tag.toUpperCase(), children: [], textContent: '', parentElement: null, getAttribute: () => null, hasAttribute: () => false, getBoundingClientRect: () => ({ width: 100, height: 20, right: 100, bottom: 20 }), querySelector: () => null, ...x });
  const win = mk('div', { position: 'fixed', querySelector: (q: string) => (q.includes('password') ? {} : null) });
  const bar = mk('span', { textContent: 'https://accounts.google.com/signin/v2', parentElement: win });
  const overlay = mk('div', { position: 'fixed', zIndex: '9999', getBoundingClientRect: () => ({ width: 1280, height: 800, right: 1280, bottom: 800 }) });
  const input = { value: opts.prefilled };
  const document = {
    baseURI: 'https://page.example.net/', title: 't', forms: [], scripts: [], fullscreenElement: null, oncontextmenu: null,
    documentElement: { getAttribute: () => null, outerHTML: '<html>' + 'x'.repeat(50) + '</html>' },
    body: { innerText: opts.shown, getAttribute: () => null },
    querySelectorAll: (q: string) => (q === 'body *' ? [win, bar, overlay] : q === 'input' ? [input] : []),
    querySelector: (q: string) => (q === '.cf-turnstile' ? {} : null),
  };
  const getComputedStyle = (el: El) => ({ position: el.position ?? 'static', zIndex: el.zIndex ?? 'auto', visibility: 'visible', display: 'block', opacity: '1' });
  const AsyncFunction = Object.getPrototypeOf(async () => {}).constructor as new (...a: string[]) => (...v: unknown[]) => Promise<string>;
  const fn = new AsyncFunction('location', 'document', 'fetch', 'performance', 'getComputedStyle', EXTRACT_SCRIPT);
  const out = JSON.parse(await fn({ href: 'https://page.example.net/', hash: opts.hash, search: '' }, document, async () => new Response(''), { getEntriesByType: () => [] }, getComputedStyle));
  return out.behaviour as Record<string, unknown>;
}

describe('extraction script: behaviour block', () => {
  it('returns only booleans, counts and drawn address-bar text; the e-mail is compared in the page, never returned', async () => {
    const email = 'victim@example.com';
    const b = await runBehaviour({ hash: `#${Buffer.from(email).toString('base64')}`, prefilled: email, shown: `Welcome ${email}` });
    assert.equal(b.overlays, 1);
    assert.deepEqual(b.urlBars, [{ text: 'https://accounts.google.com/signin/v2', windowLike: true }]);
    assert.deepEqual(b.captcha, ['.cf-turnstile']);
    assert.equal(b.emailInUrl, true);
    assert.equal(b.emailPrefilled, true);
    assert.equal(b.emailShown, true);
    assert.equal(typeof b.htmlChars, 'number');
    assert.ok(!JSON.stringify(b).includes('victim'), 'the address never leaves the page');
    for (const [k, v] of Object.entries(b)) assert.ok(['boolean', 'number', 'object'].includes(typeof v) || v === null, k);
  });

  it('no e-mail in the URL: every e-mail flag is false', async () => {
    const b = await runBehaviour({ hash: '', prefilled: '', shown: 'hello' });
    assert.deepEqual([b.emailInUrl, b.emailPrefilled, b.emailShown], [false, false, false]);
  });
});
