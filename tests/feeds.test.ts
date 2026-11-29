import { afterEach, beforeEach, describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { doh, jsonRes, mockFetch, postCtx } from './helpers';
import { feedWorld } from './fixtures/feeds';
import { FEEDS, buildFeedIndex, domainOnly, type FeedDef, checkFeeds, feedSignals, loadFeed, matchFeed, parseFeodo, parseM365Endpoints, parseSpamhausDrop, resetFeedMemory } from '../worker/_lib/feeds';
import { resetRateLimitMemory } from '../worker/_lib/ratelimit';
import { onRequestPost as ipLookup } from '../worker/api/ip/lookup';
import { onRequestPost as urlLookup } from '../worker/api/url/lookup';
import { onRequestPost as fileHash } from '../worker/api/file/hash';
import type { IpLookup, ProviderStatus, UrlLookup, FileReputation } from '../shared/types';

type Fn = (c: never) => Promise<Response>;
const call = async <T>(h: unknown, path: string, env: Record<string, unknown> = {}) => ((await (await (h as Fn)(postCtx(path, { env }))).json()) as { data: T }).data;
const def = (id: string) => FEEDS.find((f) => f.id === id)!;
/** No domain list is configured today; the hub's `domain` kind is tested with a synthetic one. */
const DOMAIN_FEED: FeedDef = { id: 'testdomains', label: 'Test domains', kind: 'domain', weight: 'weak', freshMs: 60_000, maxBytes: 1_000_000, means: 'm', url: () => 'https://feeds.invalid/list.txt', parse: (t) => t.split('\n').map(domainOnly).filter((x): x is string => !!x) };
const ctx = (env: Record<string, unknown> = {}) => ({ env: env as never, waitUntil: () => undefined });

let mf: ReturnType<typeof mockFetch> | undefined;
beforeEach(() => { resetRateLimitMemory(); resetFeedMemory(); });
afterEach(() => mf?.restore());

describe('W6 feed parsers', () => {
  it('Feodo JSON, Spamhaus DROP NDJSON (metadata line skipped) and the Microsoft 365 endpoint list', () => {
    assert.deepEqual(parseFeodo(JSON.stringify([{ ip_address: '198.51.100.7', port: 443, status: 'online' }, { ip_address: 'not-an-ip', status: 'online' }, null])), ['198.51.100.7']);
    // Shaped like the live list (29 Nov 2026): long-offline cloud addresses are not current C2s.
    const now = Date.parse('2026-11-29T12:00:00Z');
    const live = JSON.stringify([
      { ip_address: '162.243.103.246', status: 'offline', last_online: '2026-03-07', malware: 'Emotet' },
      { ip_address: '50.16.16.211', status: 'online', last_online: '2026-03-12', malware: 'QakBot' },
      { ip_address: '203.0.113.7', status: 'offline', last_online: '2026-11-20', malware: 'QakBot' },
      { ip_address: '203.0.113.8', status: 'online' },
      { ip_address: '203.0.113.9', status: 'offline' },
    ]);
    assert.deepEqual(parseFeodo(live, now), ['203.0.113.7', '203.0.113.8']);
    assert.throws(() => parseFeodo('<html>'), /not valid JSON/);
    assert.deepEqual(parseSpamhausDrop('{"cidr":"192.0.2.0/24","sblid":"SBL1"}\n{"type":"metadata","timestamp":1}\nnot json'), ['192.0.2.0/24']);
    assert.deepEqual(parseM365Endpoints(JSON.stringify([{ ips: ['40.92.0.0/15', 'junk'] }, { urls: ['x'] }, { ips: ['40.92.0.0/15'] }])), ['40.92.0.0/15']);
  });

  it('plain lists drop comments, blanks and malformed entries', () => {
    assert.deepEqual(def('torexit').parse('# comment\n\n198.51.100.1\nfoo\n2001:db8::1\n', 0), ['198.51.100.1', '2001:db8::1']);
    assert.deepEqual(['Evil.Example.', 'not a domain', 'x.y', '; c'].map(domainOnly), ['evil.example', null, null, null]);
  });

  it('matching: exact IPs, CIDR ranges, and a host or its parents down to the registrable domain only', () => {
    const ip = buildFeedIndex(def('torexit'), ['198.51.100.1'], 0);
    assert.ok(matchFeed(def('torexit'), ip, { ip: '198.51.100.1' }));
    assert.ok(!matchFeed(def('torexit'), ip, { ip: '198.51.100.10' }));
    const cidr = buildFeedIndex(def('spamhausdrop'), ['192.0.2.128/25', '2001:db8::/32'], 0);
    assert.ok(matchFeed(def('spamhausdrop'), cidr, { ip: '192.0.2.200' }));
    assert.ok(!matchFeed(def('spamhausdrop'), cidr, { ip: '192.0.2.1' }));
    assert.ok(matchFeed(def('spamhausdrop'), cidr, { ip: '2001:db8:1::5' }));
    const dom = buildFeedIndex(DOMAIN_FEED, ['evil.example', 'github.io'], 0);
    assert.ok(matchFeed(DOMAIN_FEED, dom, { domain: 'login.evil.example', registrable: 'evil.example' }));
    assert.ok(!matchFeed(DOMAIN_FEED, dom, { domain: 'someone.github.io', registrable: 'someone.github.io' }), 'a shared suffix never matches every site on it');
  });
});

describe('W6 loading, budgets and visible steps', () => {
  it('downloads once and reuses the index; a refused budget makes no request and is a failed step', async () => {
    mf = mockFetch([feedWorld()]);
    await loadFeed(ctx(), def('torexit'), 1_000);
    await loadFeed(ctx(), def('torexit'), 2_000);
    assert.equal(mf.calls.filter((c) => c.includes('torproject')).length, 1);

    resetFeedMemory();
    const providers: ProviderStatus[] = [];
    await checkFeeds(ctx({ TOREXIT_DAILY: '1' }), providers, { ip: '45.33.32.201' }, { now: 10_000 });
    resetFeedMemory();
    const before = mf.calls.length;
    const p2: ProviderStatus[] = [];
    await checkFeeds(ctx({ TOREXIT_DAILY: '1' }), p2, { ip: '45.33.32.201' }, { now: 10_000 + 31 * 60_000 });
    const tor = p2.find((p) => p.name === 'Tor exit nodes')!;
    assert.equal(tor.ok, false);
    assert.match(tor.error!, /budget/i);
    assert.ok(!mf.calls.slice(before).some((c) => c.includes('torproject')), 'no request once the budget is spent');
  });

  it('a failed refresh falls back to the previous copy, still matches, and reports the step as stale', async () => {
    mf = mockFetch([feedWorld()]);
    await loadFeed(ctx(), def('feodo'), 0);
    mf.restore();
    mf = mockFetch([feedWorld({ down: ['feodotracker.abuse.ch'] })]);
    const providers: ProviderStatus[] = [];
    const hits = await checkFeeds(ctx(), providers, { ip: '45.33.32.200' }, { now: 31 * 60_000, kinds: ['ip'] });
    assert.ok(hits.some((h) => h.id === 'feodo' && h.stale));
    const step = providers.find((p) => p.name.startsWith('Feodo'))!;
    assert.equal(step.ok, false);
    assert.match(step.error!, /copy from/);
  });

  it('an unreachable feed with no copy is a failed step, never a clean answer; FEEDS_DISABLED is a skipped step', async () => {
    mf = mockFetch([feedWorld({ down: ['check.torproject.org'] })]);
    const providers: ProviderStatus[] = [];
    await checkFeeds(ctx({ FEEDS_DISABLED: 'feodo, spamhausdrop' }), providers, { ip: '203.0.113.5' });
    assert.equal(providers.find((p) => p.name === 'Tor exit nodes')?.ok, false);
    assert.equal(providers.find((p) => p.name.startsWith('Feodo'))?.skipped, true);
    assert.ok(!mf.calls.some((c) => c.includes('feodotracker')));
  });

  it('weights: only a direct confirmed hit is confirmation; resolved-address hits are one level weaker; context is info', () => {
    const s = feedSignals([
      { id: 'feodo', label: 'Feodo', weight: 'confirmed', means: 'm', stale: false, via: 'direct' },
      { id: 'feodo', label: 'Feodo', weight: 'confirmed', means: 'm', stale: false, via: 'resolved' },
      { id: 'torexit', label: 'Tor', weight: 'weak', means: 'm', stale: false, via: 'direct' },
      { id: 'm365endpoints', label: 'M365', weight: 'context', means: 'm', stale: false, via: 'direct' },
    ]);
    assert.deepEqual(s.map((x) => [x.severity, !!x.confirmed]), [['critical', true], ['high', false], ['medium', false], ['info', false]]);
  });
});

describe('W6 in the lookups', () => {
  const ipBase = () => [
    doh({}),
    (u: URL) => (['api.ipapi.is', 'stat.ripe.net', 'internetdb.shodan.io'].includes(u.hostname) ? jsonRes({}) : undefined),
  ];

  it('IP lookup: a Feodo-listed address is flagged first; a Tor exit alone only adds its flag; Microsoft 365 ranges are context', async () => {
    mf = mockFetch([feedWorld(), ...ipBase()]);
    const d = await call<IpLookup>(ipLookup, '/api/ip/lookup?q=45.33.32.200');
    assert.equal(d.flags[0], 'Listed by Feodo Tracker (botnet C2)');
    assert.deepEqual(d.feeds?.map((f) => f.id), ['feodo']);
    for (const n of ['Feodo Tracker (botnet C2)', 'Spamhaus DROP', 'Tor exit nodes', 'Microsoft 365 IP ranges']) assert.ok(d.providers.some((p) => p.name === n && p.ok), n);
    assert.equal(d.providers.find((p) => p.name === 'ThreatFox (IOCs)')?.skipped, true, 'no abuse.ch key: a visible skipped step');

    const ms = await call<IpLookup>(ipLookup, '/api/ip/lookup?q=40.93.1.1');
    assert.ok(ms.flags.includes('In Microsoft 365 IP ranges'));
  });

  it('URL lookup: a raw-IP URL on Feodo is Malicious; a Tor exit alone is a medium signal, not Malicious', async () => {
    mf = mockFetch([feedWorld(), doh({}), (u) => (['urlscan.io', 'rdap.org'].includes(u.hostname) ? jsonRes({ results: [] }) : undefined)]);
    const bad = await call<UrlLookup>(urlLookup, `/api/url/lookup?q=${encodeURIComponent('http://45.33.32.200/payload')}&active=0`);
    assert.equal(bad.verdict, 'malicious');
    assert.ok(bad.signals.some((s) => s.id === 'feed-feodo' && s.confirmed));
    const tor = await call<UrlLookup>(urlLookup, `/api/url/lookup?q=${encodeURIComponent('http://45.33.32.201/')}&active=0`);
    assert.equal(tor.signals.find((s) => s.id === 'feed-torexit')?.severity, 'medium');
    assert.notEqual(tor.verdict, 'malicious');
  });

  it('URL lookup: ThreatFox at 75% confidence or more is confirmation, below it only high', async () => {
    let conf = 90;
    mf = mockFetch([feedWorld({ threatfox: () => jsonRes({ query_status: 'ok', data: [{ id: 42, ioc: 'c2.bad-host.net', malware_printable: 'Cobalt Strike', threat_type_desc: 'Botnet C2', confidence_level: conf }] }) }), doh({ 'c2.bad-host.net': { A: ['203.0.113.9'] } }), (u) => (['urlscan.io', 'rdap.org', 'urlhaus-api.abuse.ch'].includes(u.hostname) ? jsonRes({ results: [], query_status: 'no_results' }) : undefined)]);
    const hi = await call<UrlLookup>(urlLookup, `/api/url/lookup?q=${encodeURIComponent('https://c2.bad-host.net/x')}&active=0`, { ABUSECH_AUTH_KEY: 'k' });
    const s = hi.signals.find((x) => x.id === 'threatfox-listed')!;
    assert.deepEqual([s.severity, s.confirmed, s.link], ['critical', true, 'https://threatfox.abuse.ch/ioc/42/']);
    assert.equal(hi.verdict, 'malicious');
    conf = 50;
    const lo = await call<UrlLookup>(urlLookup, `/api/url/lookup?q=${encodeURIComponent('https://c2.bad-host.net/y')}&active=0`, { ABUSECH_AUTH_KEY: 'k' });
    assert.equal(lo.signals.find((x) => x.id === 'threatfox-listed-low')?.severity, 'high');
  });

  it('hash lookup: ThreatFox searches MD5 / SHA-256 and is a visible step; SHA-1 is skipped', async () => {
    mf = mockFetch([feedWorld({ threatfox: (b) => (b.query === 'search_hash' ? jsonRes({ query_status: 'ok', data: [{ id: 7, malware_printable: 'AgentTesla', confidence_level: 100 }] }) : jsonRes({ query_status: 'no_result' })) }), () => jsonRes({ query_status: 'hash_not_found' })]);
    const d = await call<FileReputation>(fileHash, `/api/file/hash?hash=${'b'.repeat(64)}`, { ABUSECH_AUTH_KEY: 'k' });
    assert.equal(d.threatfox?.listed, true);
    assert.ok(d.flags.some((f) => f.includes('AgentTesla')));
    const sha1 = await call<FileReputation>(fileHash, `/api/file/hash?hash=${'c'.repeat(40)}`, { ABUSECH_AUTH_KEY: 'k' });
    assert.equal(sha1.providers.find((p) => p.name === 'ThreatFox (IOCs)')?.skipped, true);
  });
});
