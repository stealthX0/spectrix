/**
 * Regression tests for the Phase 1 review fixes (docs/soc-m365-detection-plan.md, "Review of Phase 1").
 */
import { afterEach, beforeEach, describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { jsonRes, mockFetch } from './helpers';
import { feedWorld } from './fixtures/feeds';
import { FAILURE_BACKOFF_MS, FEEDS, loadFeed, resetFeedMemory } from '../worker/_lib/feeds';
import { resetRateLimitMemory } from '../worker/_lib/ratelimit';
import { THREATFOX_MAX_AGE_DAYS, threatfoxSummary, threatfoxTime } from '../worker/_lib/intel/threatfox';
import { aitmUrlSignals, fragmentCarriesEmail } from '../shared/aitmUrl';
import { aitmCredentialPost, aitmGate, aitmProxy } from '../shared/pageRules/aitm';
import { extractLinks } from '../shared/phishing/links';
import { triageLinks, validateUrlRequest } from '../shared/phishing/urlTriage';
import { qrLinks } from '../shared/phishing/qr';
import { decodeMicrosoftHeaders } from '../shared/m365/headerCodes';
import { withTimeout, qrFromImages, QR_LIMITS } from '../src/lib/qr';
import { parseTargetUrl, type ParsedUrl } from '../shared/url';
import { behaviour, pageCapture as capture, pageCtx as ctx, pageForm as form } from './fixtures/sandbox';

const b64 = (s: string) => Buffer.from(s).toString('base64');
const parse = (u: string): ParsedUrl => { const r = parseTargetUrl(u); assert.ok(r.ok, u); return r.value; };
const def = (id: string) => FEEDS.find((f) => f.id === id)!;
const fctx = () => ({ env: {} as never, waitUntil: () => undefined });

let mf: ReturnType<typeof mockFetch> | undefined;
beforeEach(() => { resetRateLimitMemory(); resetFeedMemory(); });
afterEach(() => mf?.restore());

describe('W6 review: a failing feed is not retried by every lookup', () => {
  it('waits FAILURE_BACKOFF_MS after a failed refresh before contacting the feed host again', async () => {
    mf = mockFetch([feedWorld({ down: ['check.torproject.org'] })]);
    await assert.rejects(loadFeed(fctx(), def('torexit'), 1_000));
    await assert.rejects(loadFeed(fctx(), def('torexit'), 2_000));
    assert.equal(mf.calls.filter((c) => c.includes('torproject')).length, 1, 'the second lookup inside the back-off made no request');
    mf.restore();
    mf = mockFetch([feedWorld()]);
    const r = await loadFeed(fctx(), def('torexit'), 1_000 + FAILURE_BACKOFF_MS + 1);
    assert.equal(r.stale, false);
    assert.ok(r.index.set.has('45.33.32.201'));
  });

  it('with a previous copy, a lookup inside the back-off gets the stale copy without a request', async () => {
    mf = mockFetch([feedWorld()]);
    await loadFeed(fctx(), def('feodo'), 0);
    mf.restore();
    mf = mockFetch([feedWorld({ down: ['feodotracker.abuse.ch'] })]);
    const t = 31 * 60_000;
    assert.equal((await loadFeed(fctx(), def('feodo'), t)).stale, true);
    assert.equal((await loadFeed(fctx(), def('feodo'), t + 1_000)).stale, true);
    assert.equal(mf.calls.filter((c) => c.includes('feodotracker')).length, 1);
  });

  it('a list longer than the index can hold is an error, never a silently truncated list', async () => {
    const many = Array.from({ length: 500_001 }, (_, i) => `h${i}.example`);
    mf = mockFetch([(u) => (u.hostname === 'feeds.invalid' ? new Response(many.join('\n')) : undefined)]);
    const big = { id: 'testdomains', label: 'Test domains', kind: 'domain' as const, weight: 'weak' as const, freshMs: 60_000, maxBytes: 50_000_000, means: 'm', url: () => 'https://feeds.invalid/list.txt', parse: (t: string) => t.split('\n') };
    await assert.rejects(loadFeed(fctx(), big, 0), /more entries than expected/);
  });
});

describe('ThreatFox review: old listings are history, not confirmation', () => {
  it('parses ThreatFox timestamps and reports the newest activity', () => {
    assert.equal(threatfoxTime('2026-01-02 03:04:05 UTC'), Date.parse('2026-01-02T03:04:05Z'));
    assert.equal(threatfoxTime('nonsense'), null);
    const now = Date.parse('2026-11-29T00:00:00Z');
    const s = threatfoxSummary([{ first_seen: '2026-01-01 00:00:00 UTC', last_seen: null }, { first_seen: '2025-01-01 00:00:00 UTC', last_seen: '2026-11-19 00:00:00 UTC' }], now);
    assert.equal(s.lastSeen, '2026-11-19T00:00:00.000Z');
    assert.equal(s.ageDays, 10);
  });

  it('URL lookup: a high-confidence IOC last active over THREATFOX_MAX_AGE_DAYS ago is high, not confirmed', async () => {
    const { onRequestPost: urlLookup } = await import('../worker/api/url/lookup');
    const { doh, postCtx } = await import('./helpers');
    const old = new Date(Date.now() - (THREATFOX_MAX_AGE_DAYS + 30) * 86_400_000).toISOString().replace('T', ' ').slice(0, 19) + ' UTC';
    mf = mockFetch([
      feedWorld({ threatfox: () => jsonRes({ query_status: 'ok', data: [{ id: 9, ioc: 'old-c2.example.net', malware_printable: 'Emotet', confidence_level: 100, first_seen: old }] }) }),
      doh({ 'old-c2.example.net': { A: ['203.0.113.50'] } }),
      (u) => (['urlscan.io', 'rdap.org', 'urlhaus-api.abuse.ch'].includes(u.hostname) ? jsonRes({ results: [], query_status: 'no_results' }) : undefined),
    ]);
    const res = await (urlLookup as (c: never) => Promise<Response>)(postCtx(`/api/url/lookup?q=${encodeURIComponent('https://old-c2.example.net/')}&active=0`, { env: { ABUSECH_AUTH_KEY: 'k' } }) as never);
    const d = ((await res.json()) as { data: { signals: { id: string; severity: string; confirmed?: boolean; detail?: string }[]; verdict: string } }).data;
    const s = d.signals.find((x) => x.id === 'threatfox-listed-low');
    assert.equal(s?.severity, 'high');
    assert.ok(!s?.confirmed);
    assert.match(s!.detail!, /history, not confirmation/);
    assert.notEqual(d.verdict, 'malicious');
  });
});

describe('W5 review: the fragment signal reaches the phishing link stage', () => {
  const link = `https://docs-view.example.net/auth/#${b64('jane.doe@contoso.com')}`;

  it('link extraction flags a fragment carrying an address, while the lookup URL keeps no fragment', () => {
    const ext = extractLinks({ html: `<a href="${link}">Open</a>` });
    assert.equal(ext.links[0].fragmentEmail, true);
    assert.ok(!ext.links[0].normalized.includes('#'));
    assert.ok(!JSON.stringify(ext.links[0]).includes('jane.doe'), 'the address is never kept');
    assert.ok(!extractLinks({ html: '<a href="https://x.example.net/#section-2">x</a>' }).links[0].fragmentEmail);
  });

  it('the request validator keeps the flag and triage turns it into the medium signal', () => {
    const v = validateUrlRequest({ links: [{ url: 'https://docs-view.example.net/auth/', sources: ['anchor'], fragmentEmail: true }] });
    assert.ok(v.ok);
    const { items } = triageLinks(v.value.links, v.value.context);
    assert.equal(items[0].signals.find((s) => s.id === 'victim-email-in-url')?.severity, 'medium');
    assert.ok(aitmUrlSignals(parse('https://docs-view.example.net/auth/'), { fragmentEmail: true }).some((s) => s.id === 'victim-email-in-url'));
    assert.ok(!aitmUrlSignals(parse('https://login.microsoftonline.com/common/'), { fragmentEmail: true }).some((s) => s.id === 'victim-email-in-url'), 'Microsoft’s own links stay exempt');
  });

  it('QR links carry the flag for a code whose link pre-fills the victim address', () => {
    assert.ok(fragmentCarriesEmail(b64('jane@contoso.com')));
    const l = qrLinks([{ text: link, source: 'scan.png' }, { text: 'https://plain.example.net/x', source: 'scan.png' }]);
    assert.deepEqual(l.map((x) => x.fragmentEmail), [true, false]);
    assert.ok(!l[0].url.includes('#'));
  });
});

describe('W5 review: AiTM page rules stay quiet on legitimate sign-ins', () => {
  it('Azure AD B2C / External ID hosts and B2C user-flow paths are not a relay', () => {
    const b2c = capture({ finalUrl: 'https://contoso.b2clogin.com/contoso.onmicrosoft.com/oauth2/v2.0/authorize?p=B2C_1_signin', hosts: ['contoso.b2clogin.com', 'aadcdn.msftauth.net'] });
    assert.deepEqual(aitmProxy(ctx(b2c)), []);
    const custom = capture({ finalUrl: 'https://login.contoso.example/contoso.onmicrosoft.com/oauth2/v2.0/authorize?p=B2C_1_signupsignin&client_id=x' });
    assert.deepEqual(aitmProxy(ctx(custom)), [], 'a B2C custom domain with a user-flow policy');
    assert.deepEqual(aitmProxy(ctx(capture({ finalUrl: 'https://contoso.ciamlogin.com/contoso.onmicrosoft.com/oauth2/v2.0/authorize' }))), []);
  });

  it('a Turnstile page with only generic names (displayName, lightbox) is not a Microsoft clone', () => {
    const c = capture({ finalUrl: 'https://forum.example/register', hosts: ['forum.example', 'challenges.cloudflare.com'] },
      { kit: ['displayName', 'lightbox'], behaviour: behaviour({ captcha: ['.cf-turnstile'] }) });
    assert.deepEqual(aitmGate(ctx(c)), []);
  });

  it('a site whose own password field is named "passwd" is not "Microsoft fields posted to the clone"', () => {
    const f = form({ actionUrl: 'https://shop.example/login', actionHost: 'shop.example', actionPath: '/login', inputs: [{ tag: 'input', type: 'text', name: 'user', autocomplete: null }, { tag: 'input', type: 'password', name: 'passwd', autocomplete: null }] });
    assert.deepEqual(aitmCredentialPost(ctx(capture({ finalUrl: 'https://shop.example/login', forms: [f] }))), []);
  });
});

describe('W7 review: copies a sender can forge are marked untrusted', () => {
  it('marks -Untrusted headers and lower copies of once-at-top headers; the topmost copy stays trusted', () => {
    const f = decodeMicrosoftHeaders([
      'Authentication-Results: spf=fail smtp.mailfrom=x.example; dmarc=fail action=none header.from=contoso.com;compauth=fail reason=001',
      'X-Forefront-Antispam-Report: SFV:SPM;CAT:PHSH;SCL:5',
      'X-Forefront-Antispam-Report: SFV:NSPM;CAT:NONE;SCL:1',
      'Authentication-Results: compauth=pass reason=100',
      'X-Forefront-Antispam-Report-Untrusted: SFV:SKN;SCL:-1',
    ].join('\r\n'));
    const sfv = f.filter((x) => x.key === 'SFV');
    assert.equal(sfv[0].untrusted, undefined);
    assert.match(sfv[1].untrusted!, /lower copy/);
    assert.match(sfv[2].untrusted!, /another organisation/);
    const comp = f.filter((x) => x.key === 'compauth');
    assert.equal(comp[0].untrusted, undefined);
    assert.match(comp[1].untrusted!, /forged/);
  });
});

describe('W4 review: QR decoding cannot stall the investigation', () => {
  it('withTimeout rejects a promise that never settles', async () => {
    await assert.rejects(withTimeout(new Promise(() => undefined), 20, 'decoding'), /longer than/);
    assert.equal(await withTimeout(Promise.resolve(7), 1_000, 'x'), 7);
  });

  it('an image whose decoding hangs becomes an error line and the scan still finishes', async () => {
    assert.ok(QR_LIMITS.imageMs > 0 && QR_LIMITS.pdfMs > 0);
    const hang = () => new Promise<never>(() => undefined);
    const t0 = Date.now();
    const r = await qrFromImages([{ name: 'a.png', blob: new Blob(['x']) }], hang, async () => ({ data: new Uint8ClampedArray(4), width: 1, height: 1 }) as ImageData, 30);
    assert.ok(Date.now() - t0 < 2_000);
    assert.equal(r.scanned, 0);
    assert.match(r.errors[0], /a\.png: decoding took longer/);
  });
});

describe('Second review', () => {
  it('an OAuth id_token / access_token JWT in the fragment is not a "victim address", but a look-alike parameter is', () => {
    const jwt = `eyJhbGciOiJub25lIn0.${Buffer.from(JSON.stringify({ upn: 'jane@contoso.com' })).toString('base64url')}.`;
    assert.equal(fragmentCarriesEmail(`id_token=${jwt}&token_type=Bearer`), false);
    assert.equal(fragmentCarriesEmail(`access_token=${jwt}`), false);
    assert.equal(fragmentCarriesEmail(`id_token=${b64('jane@contoso.com')}`), true, 'naming a parameter id_token does not dodge the rule');
    assert.equal(fragmentCarriesEmail(`id_token=${jwt}&u=${b64('jane@contoso.com')}`), true);
  });
});

describe('Live feed formats (checked 29 Nov 2026)', () => {
  it('Feodo with no current C2 is a valid empty answer, not a failed download', async () => {
    mf = mockFetch([(u) => (u.hostname === 'feodotracker.abuse.ch' ? jsonRes([{ ip_address: '162.243.103.246', status: 'offline', last_online: '2026-03-07' }]) : undefined)]);
    const r = await loadFeed(fctx(), def('feodo'), Date.parse('2026-11-29T00:00:00Z'));
    assert.equal(r.index.size, 0);
    assert.equal(r.stale, false);
  });

  it('Spamhaus DROP downloads the IPv4 and IPv6 lists as one refresh; a missing half fails the refresh', async () => {
    const v6 = (u: URL) => (u.pathname.endsWith('drop_v6.json') ? new Response('{"cidr":"2001:678:254::/48","sblid":"SBL697648","rir":"ripencc"}\n{"type":"metadata","timestamp":1}') : undefined);
    mf = mockFetch([v6, feedWorld()]);
    const r = await loadFeed(fctx(), def('spamhausdrop'), 0);
    assert.ok(r.index.cidrs.some((c) => c.version === 6) && r.index.cidrs.some((c) => c.version === 4));
    assert.equal(mf.calls.filter((c) => c.includes('spamhaus')).length, 2);
    resetFeedMemory();
    mf.restore();
    mf = mockFetch([(u) => (u.pathname.endsWith('drop_v6.json') ? new Response('', { status: 503 }) : undefined), feedWorld()]);
    await assert.rejects(loadFeed(fctx(), def('spamhausdrop'), 0), /HTTP 503/);
  });
});

describe('Third review', () => {
  it('a ThreatFox hash match on an attachment becomes a finding and a check row', async () => {
    const { convertFileReputation } = await import('../shared/phishing/attachments');
    const base = { hash: 'a'.repeat(64), algo: 'sha256', sha256: 'a'.repeat(64), virustotal: null, malwarebazaar: null, circl: null, hybrid: null, flags: [], providers: [{ name: 'ThreatFox (IOCs)', ok: true, ms: 3 }] } as never;
    const strong = convertFileReputation({ ...(base as object), threatfox: { listed: true, families: ['AgentTesla'], types: [], confidence: 100, reference: 'https://threatfox.abuse.ch/ioc/7/' } } as never, { index: 0, filename: 'inv.exe' });
    assert.equal(strong.findings[0].id, 'attachment_hash_malicious');
    assert.equal(strong.findings[0].severity, 'critical');
    assert.match(strong.findings[0].title, /AgentTesla/);
    assert.equal(strong.checks[0].id, 'attach.0.hash.threatfox');
    assert.match(strong.checks[0].result ?? '', /AgentTesla/);
    const weak = convertFileReputation({ ...(base as object), threatfox: { listed: true, families: [], types: [], confidence: 50, reference: null } } as never, { index: 0 });
    assert.equal(weak.findings[0].id, 'attachment_hash_suspicious');
  });

  it('pricing the feeds never picks the Microsoft 365 client ID before the deployment’s stored one is read', async () => {
    const { FEEDS, feedLoadCost, loadFeed, M365_CLIENT_ID_KV_KEY } = await import('../worker/_lib/feeds');
    const m365 = FEEDS.find((f) => f.id === 'm365endpoints')!;
    const stored = '0f0f0f0f-1111-4222-8333-444444444444';
    const kv = new Map([[M365_CLIENT_ID_KV_KEY, stored]]);
    const RATE_LIMIT = { get: async (k: string) => kv.get(k) ?? null, put: async (k: string, v: string) => void kv.set(k, v) };
    assert.ok(feedLoadCost(m365, { RATE_LIMIT } as never, 0) > 0); // what a URL lookup on a raw-IP link does first
    mf = mockFetch([feedWorld()]);
    await loadFeed({ env: { RATE_LIMIT } as never, waitUntil: () => undefined }, m365, 0);
    assert.equal(new URL(mf.calls.find((c) => c.includes('endpoints.office.com'))!).searchParams.get('ClientRequestId'), stored);
  });

  it('every feed declares as many parts as URLs it downloads, and a feed in its failure back-off costs nothing', async () => {
    const { FEEDS, feedLoadCost, loadFeed } = await import('../worker/_lib/feeds');
    for (const d of FEEDS) assert.equal(([] as string[]).concat(d.url({ M365_CLIENT_REQUEST_ID: '11111111-2222-4333-8444-555555555555' } as never)).length, d.parts ?? 1, d.id);
    mf = mockFetch([feedWorld({ down: ['check.torproject.org'] })]);
    await assert.rejects(loadFeed(fctx(), def('torexit'), 1_000));
    assert.equal(feedLoadCost(def('torexit'), {} as never, 2_000), 0);
    assert.ok(feedLoadCost(def('torexit'), {} as never, 1_000 + FAILURE_BACKOFF_MS + 1) > 0);
  });
});
