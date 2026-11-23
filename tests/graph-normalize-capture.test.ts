import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { normalize } from '../shared/graph/normalize';
import { CAPTURE_GRAPH_LIMITS, normalizeCapture, type CaptureGraphInput } from '../shared/graph/normalize/capture';
import { mergeDelta } from '../shared/graph/merge';
import { emptyGraph, RELATIONS } from '../shared/graph/types';
import { SRC, reliabilityOf } from '../shared/graph/sources';
import { parseStoredGraph } from '../shared/graph/export';
import { emptyPage, type PageCapture } from '../shared/pageCapture';

const at = '2026-11-22T10:00:00.000Z';
const H = (c: string) => c.repeat(64);
const capture = (x: Partial<PageCapture> = {}): PageCapture => ({
  requestedUrl: 'https://short.example.com/a', finalUrl: 'https://login.example.net/signin', finalHost: 'login.example.net', status: 200,
  documents: [{ url: 'https://short.example.com/a', status: 302 }, { url: 'https://login.example.net/signin', status: 200 }],
  title: 't', lang: null, meta: [], metaRefresh: null, canonical: null, headers: [], cookies: [], text: '',
  favicon: { url: 'https://login.example.net/favicon.ico', sha256: H('b'), bytes: 300, contentType: 'image/x-icon' },
  forms: [{ actionUrl: 'https://collect.attacker.example.org/p.php', actionHost: 'collect.attacker.example.org', actionPath: '/p.php', method: 'post', crossSite: true, scriptedAction: false, inputs: [], hiddenNames: [], hasPassword: true, hasCard: false, hasOtp: false, hasEmail: true, real: true }],
  page: emptyPage(),
  iframes: [{ src: 'https://ek.attacker.example.org/', host: 'ek.attacker.example.org', hidden: true, width: 0, height: 0, sandboxed: false }],
  links: { total: 0, externalHosts: [] }, requests: [{ url: 'https://cdn.example.org/a.js', host: 'cdn.example.org', type: 'script', method: 'GET', status: 200 }],
  hosts: ['login.example.net', 'cdn.example.org', '93.184.216.34'], downloads: [], tls: null, truncated: [], ...x,
});
const input = (x: Partial<CaptureGraphInput> = {}): CaptureGraphInput => ({ url: 'https://short.example.com/a', capture: capture(), signals: [{ id: 'sandbox-form-cross-site', severity: 'high', source: 'sandbox', title: 'x' }], providers: [{ name: 'Browserless capture', ok: true, ms: 1 }, { name: 'TLS certificate', ok: false, ms: 0, skipped: true, error: 'n/a' }], captureId: 'cap-1', ...x });
const edge = (d: ReturnType<typeof normalizeCapture>, from: string, rel: string, to: string) => d.edges.find((e) => e.from === from && e.relation === rel && e.to === to);

describe('graph: rendered-page capture normaliser', () => {
  it('is registered, rated, and adds the three capture relations', () => {
    assert.ok(['loads_from', 'references', 'has_hash'].every((r) => (RELATIONS as readonly string[]).includes(r)));
    assert.equal(reliabilityOf(SRC.sandbox), 'medium');
    assert.equal(normalize('capture', input(), { collectedAt: at }).entities.length, normalizeCapture(input(), { collectedAt: at }).entities.length);
  });

  it('records what the browser saw as observed and what the page names as references', () => {
    const d = normalizeCapture(input(), { collectedAt: at });
    const root = 'url:https://short.example.com/a', fin = 'url:https://login.example.net/signin';
    assert.equal(edge(d, root, 'redirects_to', fin)?.evidence[0].basis, 'observed');
    assert.equal(edge(d, fin, 'loads_from', 'domain:cdn.example.org')?.evidence[0].source, SRC.sandbox);
    assert.equal(edge(d, fin, 'loads_from', 'ip:93.184.216.34')?.evidence[0].basis, 'observed');
    const form = edge(d, fin, 'references', 'url:https://collect.attacker.example.org/p.php');
    assert.equal(form?.evidence[0].basis, 'observed');
    assert.match(form?.evidence[0].detail ?? '', /^page references it: form action \(POST, asks for password/);
    assert.ok(edge(d, fin, 'references', 'url:https://ek.attacker.example.org/'));
    assert.ok(edge(d, fin, 'has_hash', `hash:${H('b')}`), 'favicon');
    assert.equal(d.entities.find((e) => e.id === `hash:${H('b')}`)?.attrs.kind, 'favicon');
    // The rendered-DOM hash and script hashes are no longer collected, so they never reach the graph.
    assert.deepEqual(d.edges.filter((e) => e.relation === 'has_hash').length, 1);
    assert.ok(!d.entities.some((e) => e.tags?.includes('sandbox:page-dom') || e.tags?.includes('sandbox:script')));
    assert.ok(!d.edges.some((e) => e.evidence.some((ev) => ev.basis === 'inferred' && e.relation !== 'hosted_on')), 'only the structural host link is inferred');
    assert.ok(!d.edges.some((e) => e.relation === 'attributed_to'));
    assert.equal(d.entities.find((e) => e.id === root)?.attrs.captureId, 'cap-1');
    assert.ok(d.steps.some((s) => s.label === 'TLS certificate' && s.status === 'skipped'));
  });

  it('without a capture it keeps the steps (skipped, busy, failed) and adds nothing else', () => {
    const d = normalizeCapture(input({ capture: null, providers: [{ name: 'Browserless capture', ok: false, ms: 0, skipped: true, error: 'No BROWSERLESS_API_KEY configured' }] }), { collectedAt: at });
    assert.equal(d.edges.length, 0);
    assert.equal(d.steps[0].status, 'skipped');
  });

  it('caps a hostile page: thousands of hosts and references give a bounded delta', () => {
    const hosts = Array.from({ length: 3000 }, (_, i) => `h${i}.flood${i}.example.com`);
    const forms = Array.from({ length: 500 }, (_, i) => ({ ...capture().forms[0], actionUrl: `https://f${i}.example.org/x` }));
    // Legacy fields a hostile or old payload might still carry are ignored.
    const legacy = { scripts: Array.from({ length: 200 }, (_, i) => ({ sha256: i.toString(16).padStart(64, '0') })), domSha256: H('a') } as unknown as Partial<PageCapture>;
    const d = normalizeCapture(input({ capture: capture({ hosts, forms, ...legacy }) }), { collectedAt: at });
    assert.equal(d.edges.filter((e) => e.relation === 'loads_from').length, CAPTURE_GRAPH_LIMITS.contactedHosts);
    assert.ok(d.edges.filter((e) => e.relation === 'references').length <= CAPTURE_GRAPH_LIMITS.references);
    assert.equal(d.edges.filter((e) => e.relation === 'has_hash').length, 1, 'only the favicon hash');
    assert.ok(d.entities.length < 400, String(d.entities.length));
    assert.ok(d.steps.some((s) => s.label === 'Sandbox capture limits'));
  });

  it('drops values that are not valid indicators instead of creating junk entities', () => {
    const d = normalizeCapture(input({ capture: capture({ hosts: ['<script>', 'javascript:alert(1)', 'a b', 'login.example.net'], favicon: { url: null, sha256: 'zz', bytes: null, contentType: null }, forms: [], iframes: [] }) }), { collectedAt: at });
    assert.ok(d.entities.every((e) => /^(url|domain|ip|hash):/.test(e.id)));
    assert.ok(!d.entities.some((e) => e.value.includes('<') || e.value.includes(' ')));
    assert.equal(d.edges.filter((e) => e.relation === 'has_hash').length, 0);
  });

  it('merges into a graph and survives an export round trip', () => {
    const merged = mergeDelta(emptyGraph(), normalizeCapture(input(), { collectedAt: at }), Date.parse(at));
    const inv = { schemaVersion: 1 as const, id: 'g-1', title: 't', seed: { kind: 'url' as const, value: 'https://short.example.com/a' }, createdAt: at, updatedAt: at, graph: merged.graph, steps: merged.steps, notes: '' };
    const back = parseStoredGraph(JSON.parse(JSON.stringify(inv)));
    assert.equal(Object.keys(back!.graph.edges).length, Object.keys(merged.graph.edges).length);
  });
});

describe('M3: frame documents are not the redirect chain', () => {
  const hdr = (name: string, value: string) => ({ name, value });
  const responses = [
    { url: 'https://short.example.com/a', status: 302, type: 'document', method: 'GET', headers: [hdr('location', 'https://login.example.net/signin'), hdr('set-cookie', 'track=1')] },
    { url: 'https://login.example.net/signin', status: 200, type: 'document', method: 'GET', headers: [hdr('content-type', 'text/html'), hdr('strict-transport-security', 'max-age=63072000'), hdr('set-cookie', 'sid=SECRET; Secure; HttpOnly')] },
    { url: 'https://cdn.example.org/a.js', status: 200, type: 'script', method: 'GET', headers: [] },
    // A video/ad iframe, reported by Chromium as a document too, arriving after the main page.
    { url: 'https://ads.example-adnet.com/frame.html', status: 404, type: 'document', method: 'GET', headers: [hdr('content-type', 'text/html'), hdr('set-cookie', 'adid=1')] },
  ];

  it('documents are only the chain; status, headers and cookies come from the final main document; no redirects_to the frame', async () => {
    const { sanitizeCapture } = await import('../shared/pageCapture');
    const { capture: c } = await sanitizeCapture('https://short.example.com/a', {
      goto: { status: 200, url: 'https://login.example.net/signin' }, responses,
      extract: { value: JSON.stringify({ url: 'https://login.example.net/signin', title: 't', iframes: [{ src: 'https://ads.example-adnet.com/frame.html', w: 300, h: 250, hidden: false }] }) },
    });
    assert.deepEqual(c.documents, [{ url: 'https://short.example.com/a', status: 302 }, { url: 'https://login.example.net/signin', status: 200 }]);
    assert.equal(c.status, 200);
    assert.ok(c.headers.some((h) => h.name === 'strict-transport-security'));
    assert.deepEqual(c.cookies.map((k) => k.name), ['sid']);
    assert.ok(c.requests.some((r) => r.url === 'https://ads.example-adnet.com/frame.html'), 'the frame stays a request');
    const d = normalizeCapture({ url: 'https://short.example.com/a', capture: c, signals: [], providers: [], captureId: null }, { collectedAt: at });
    assert.ok(!d.edges.some((e) => e.relation === 'redirects_to' && e.to.includes('ads.example-adnet.com')), 'no redirect edge to the frame');
    assert.ok(edge(d, 'url:https://short.example.com/a', 'redirects_to', 'url:https://login.example.net/signin'));
    assert.ok(!d.edges.some((e) => e.relation === 'redirects_to' && /in-page/.test(e.evidence[0].detail ?? '')), 'no bogus in-page redirect');
    assert.ok(edge(d, 'url:https://login.example.net/signin', 'loads_from', 'domain:ads.example-adnet.com'));
  });

  it('a client-side navigation after the chain takes its status and headers from the new page, shown as in-page redirect', async () => {
    const { sanitizeCapture } = await import('../shared/pageCapture');
    const nav = [...responses.slice(0, 2), { url: 'https://final.example.net/', status: 200, type: 'document', method: 'GET', headers: [hdr('set-cookie', 'fin=1')] }];
    const { capture: c } = await sanitizeCapture('https://short.example.com/a', { goto: { status: 200, url: 'https://login.example.net/signin' }, responses: nav, extract: { value: JSON.stringify({ url: 'https://final.example.net/' }) } });
    assert.equal(c.documents.length, 2);
    assert.deepEqual(c.cookies.map((k) => k.name), ['fin']);
    const d = normalizeCapture({ url: 'https://short.example.com/a', capture: c, signals: [], providers: [], captureId: null }, { collectedAt: at });
    assert.match(edge(d, 'url:https://login.example.net/signin', 'redirects_to', 'url:https://final.example.net/')?.evidence[0].detail ?? '', /in-page/);
  });
});

describe('capture limits step: one condition for "hosts were capped"', () => {
  it('says the graph kept fewer hosts whenever it did, also when the final host is not in the host list', () => {
    const hosts = Array.from({ length: CAPTURE_GRAPH_LIMITS.contactedHosts + 1 }, (_, i) => `h${i}.example${i}.com`);
    const d = normalizeCapture(input({ capture: capture({ hosts }) }), { collectedAt: at });
    const step = d.steps.find((s) => s.label === 'Sandbox capture limits');
    assert.match(step?.detail ?? '', new RegExp(`graph keeps ${CAPTURE_GRAPH_LIMITS.contactedHosts} contacted hosts`));
  });
});
