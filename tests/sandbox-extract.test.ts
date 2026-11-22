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
