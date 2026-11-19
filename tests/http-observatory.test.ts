import { afterEach, describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { doh, postCtx, jsonRes, mockFetch, type Handler } from './helpers';
import { onRequestPost as httpCheck } from '../worker/api/domain/http';
import { parseObservatory } from '../worker/_lib/observatory';
import { resetRateLimitMemory } from '../worker/_lib/ratelimit';

let mf: ReturnType<typeof mockFetch> | undefined;
afterEach(() => {
  mf?.restore();
  resetRateLimitMemory();
});

const call = async (path: string) => {
  const res = await (httpCheck as (c: never) => Promise<Response>)(postCtx(path));
  return { status: res.status, body: (await res.json()) as any };
};

const dns = doh({ 'example.com': { A: ['93.184.216.34'] } });

const analyze = (headers: Record<string, string>, extra: Record<string, unknown> = {}) => ({
  history: [],
  scan: {
    error: null, grade: 'A+', score: 135, status_code: 200, scanned_at: '2026-11-15T13:57:04.663Z',
    tests_passed: 11, tests_quantity: 12, response_headers: headers, ...extra,
  },
  tests: {
    'content-security-policy': { name: 'content-security-policy', title: 'Content Security Policy (CSP)', pass: true, result: 'csp-implemented-with-no-unsafe' },
    'subresource-integrity': { name: 'subresource-integrity', title: 'Subresource Integrity', pass: false, result: 'sri-not-implemented-but-external-scripts-loaded-securely' },
  },
});

const GOOD_HEADERS = {
  'strict-transport-security': 'max-age=63072000; includeSubDomains',
  'content-security-policy': "default-src 'self'",
  'x-content-type-options': 'nosniff',
  'x-frame-options': 'DENY',
  'referrer-policy': 'strict-origin-when-cross-origin',
  'content-type': 'text/html',
};

const observatory = (r: () => Response): Handler => (u) => (u.hostname === 'observatory-api.mdn.mozilla.net' ? r() : undefined);

/** The site itself: `status` for the HTTPS GET, plain HTTP redirects to HTTPS. */
const site = (status: number, headers: Record<string, string>): Handler => (u) => {
  if (u.hostname !== 'example.com') return undefined;
  if (u.protocol === 'http:') return new Response(null, { status: 301, headers: { location: 'https://example.com/' } });
  return new Response('body', { status, headers });
};

/** What Cloudflare answers when a Worker fetches its own zone. */
const CF_ERROR = { server: 'cloudflare', 'x-frame-options': 'SAMEORIGIN', 'referrer-policy': 'same-origin', 'content-type': 'text/plain; charset=UTF-8' };

describe('/api/domain/http with Mozilla Observatory', () => {
  it('audits the headers Observatory saw and reports its grade', async () => {
    mf = mockFetch([dns, observatory(() => jsonRes(analyze(GOOD_HEADERS))), site(200, { 'content-type': 'text/html' })]);
    const r = await call('/api/domain/http?target=example.com');
    assert.equal(r.status, 200);
    const d = r.body.data;
    assert.equal(d.headersSource, 'observatory');
    assert.equal(d.audit.checks.find((c: any) => c.header === 'strict-transport-security').status, 'good');
    assert.equal(d.audit.checks.find((c: any) => c.header === 'x-frame-options').value, 'DENY');
    assert.equal(d.observatory.grade, 'A+');
    assert.equal(d.observatory.score, 135);
    assert.deepEqual(d.observatory.failedTests.map((t: any) => t.name), ['subresource-integrity']);
    assert.equal(d.observatory.detailsUrl, 'https://developer.mozilla.org/en-US/observatory/analyze?host=example.com');
    assert.ok(mf.calls.some((c) => c === 'https://observatory-api.mdn.mozilla.net/api/v2/analyze?host=example.com'));
    assert.deepEqual(d.providers.map((p: any) => [p.name, p.ok]).sort(), [['Direct fetch', true], ['Mozilla Observatory', true]]);
  });

  it('falls back to the direct fetch when Observatory fails, and shows the failed step', async () => {
    mf = mockFetch([dns, observatory(() => new Response('oops', { status: 500 })), site(200, { 'strict-transport-security': 'max-age=31536000', 'content-type': 'text/html' })]);
    const d = (await call('/api/domain/http?target=example.com')).body.data;
    assert.equal(d.headersSource, 'direct');
    assert.equal(d.observatory, null);
    assert.equal(d.audit.checks.find((c: any) => c.header === 'strict-transport-security').status, 'good');
    const obs = d.providers.find((p: any) => p.name === 'Mozilla Observatory');
    assert.equal(obs.ok, false);
    assert.match(obs.error, /HTTP 500/);
  });

  it('never audits a Cloudflare 522 error page; uses Observatory instead (self-lookup case)', async () => {
    mf = mockFetch([dns, observatory(() => jsonRes(analyze(GOOD_HEADERS))), site(522, CF_ERROR)]);
    const d = (await call('/api/domain/http?target=example.com')).body.data;
    assert.equal(d.status, 522);
    assert.equal(d.headersSource, 'observatory');
    assert.equal(d.audit.checks.find((c: any) => c.header === 'x-frame-options').value, 'DENY');
    assert.equal(d.audit.checks.find((c: any) => c.header === 'content-security-policy').status, 'good');
    assert.ok(d.issues.some((i: any) => /HTTP 522/.test(i.message) && /Mozilla Observatory/.test(i.message)));
    const direct = d.providers.find((p: any) => p.name === 'Direct fetch');
    assert.equal(direct.ok, false);
    assert.match(direct.error, /HTTP 522/);
  });

  it('reports a visible failure, not a header table, when the only response is an error page', async () => {
    mf = mockFetch([dns, observatory(() => new Response('down', { status: 503 })), site(522, CF_ERROR)]);
    const r = await call('/api/domain/http?target=example.com');
    assert.equal(r.status, 200);
    const d = r.body.data;
    assert.equal(d.audit, null);
    assert.equal(d.headersSource, null);
    assert.deepEqual(d.server, []);
    assert.deepEqual(d.cookies, []);
    assert.ok(d.issues.some((i: any) => i.level === 'error' && /could not be audited/.test(i.message) && /HTTP 522/.test(i.message)));
    assert.ok(d.providers.every((p: any) => p.ok === false));
  });

  it('uses Observatory alone when the site cannot be reached from Cloudflare', async () => {
    mf = mockFetch([dns, observatory(() => jsonRes(analyze(GOOD_HEADERS))), (u) => (u.hostname === 'example.com' ? Promise.reject(new TypeError('connect failed')) : undefined)]);
    const d = (await call('/api/domain/http?target=example.com')).body.data;
    assert.equal(d.headersSource, 'observatory');
    assert.equal(d.status, 200);
    assert.deepEqual(d.chain, []);
    assert.ok(d.issues.some((i: any) => /results are from Mozilla Observatory only/.test(i.message)));
  });

  it('never sends a name that resolves internally to Observatory', async () => {
    mf = mockFetch([doh({ 'sneaky.example.com': { A: ['10.0.0.9'] } })]);
    const r = await call('/api/domain/http?target=sneaky.example.com');
    assert.equal(r.status, 403);
    assert.ok(!mf.calls.some((c) => c.includes('observatory')));
  });
});

describe('parseObservatory', () => {
  it('throws when Mozilla reports a scan error', () => {
    assert.throws(() => parseObservatory('example.com', { scan: { error: 'site-down' } }), /site-down/);
  });
  it('reads headers case-insensitively and tolerates missing fields', () => {
    const p = parseObservatory('example.com', { scan: { response_headers: { 'X-Frame-Options': 'DENY', bad: 1 as unknown as string } } });
    assert.equal(p.headers?.get('x-frame-options'), 'DENY');
    assert.equal(p.result.grade, null);
    assert.deepEqual(p.result.failedTests, []);
  });
});
