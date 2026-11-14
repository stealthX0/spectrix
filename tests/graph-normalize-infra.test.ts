/** T3: normalizers for the IP, DNS, WHOIS and certificate lookups (shared/graph/normalize/{ip,dns,whois,ssl}.ts). */
import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { entityId, certValue, edgeId } from '../shared/graph/ids';
import { normalizeIpLookup } from '../shared/graph/normalize/ip';
import { normalizeDnsLookup } from '../shared/graph/normalize/dns';
import { normalizeWhois } from '../shared/graph/normalize/whois';
import { normalizeCerts } from '../shared/graph/normalize/ssl';

const AT = '2026-06-01T00:00:00.000Z';
const ctx = { collectedAt: AT };
type Delta = ReturnType<typeof normalizeIpLookup>;
const ids = (d: Delta) => d.entities.map((e) => e.id).sort();
const entity = (d: Delta, id: string) => d.entities.find((e) => e.id === id);
/** Every evidence item on the edge with this id (a delta may list the same edge more than once). */
const evidenceOf = (d: Delta, id: string) => d.edges.filter((e) => e.id === id).flatMap((e) => e.evidence);
const hasEdge = (d: Delta, from: string, rel: Parameters<typeof edgeId>[1], to: string) => evidenceOf(d, edgeId(from, rel, to)).length > 0;

const IP = 'ip:8.8.8.8';
const ipLookup = (over: Record<string, unknown> = {}) => ({
  ip: '8.8.8.8', version: 4, scope: 'public', scopeLabel: 'Public', isPublic: true, ptrName: '8.8.8.8.in-addr.arpa',
  geo: { country: 'United States', countryCode: 'US', region: null, city: null, postal: null, latitude: null, longitude: null, timezone: null },
  network: { asn: 'AS15169', org: 'Google LLC', isp: 'Google', domain: 'google.com', prefix: '8.8.8.0/24' },
  netType: null, geoSource: 'ipapi.is',
  reverseDns: ['dns.google.'],
  exposure: { ports: [53, 443], hostnames: ['dns.google', 'resolver.example.net'], vulns: [], tags: [], cpes: [] },
  reputation: null,
  pulsedive: { risk: 'low', riskRecommended: null, observed: true, lastSeen: null, lastUpdated: null, link: 'https://pulsedive.com/x', threats: [{ name: 'Emotet', category: 'malware', risk: 'high' }], feeds: [], riskFactors: [] },
  virustotal: null,
  flags: ['Datacenter'],
  providers: [
    { name: 'ipapi.is (geo/network)', ok: true, ms: 40 },
    { name: 'AbuseIPDB (reputation)', ok: false, ms: 0, skipped: true, error: 'No ABUSEIPDB_API_KEY configured' },
  ],
  ...over,
}) as never;

describe('normalizeIpLookup', () => {
  it('builds the ASN, PTR and hostname edges', () => {
    const d = normalizeIpLookup(ipLookup(), ctx);
    assert.deepEqual(ids(d), ['asn:AS15169', 'domain:dns.google', 'domain:resolver.example.net', IP].sort());

    const asn = evidenceOf(d, edgeId(IP, 'announced_by', 'asn:AS15169'));
    assert.equal(asn.length, 1);
    assert.equal(asn[0].basis, 'reported');
    assert.equal(asn[0].source, 'ipapi.is');
    assert.equal(asn[0].reliability, 'medium');
    assert.equal(asn[0].collectedAt, AT);

    const ptr = evidenceOf(d, edgeId(IP, 'ptr', 'domain:dns.google'));
    assert.equal(ptr.length, 1);
    assert.equal(ptr[0].basis, 'observed');
    assert.equal(ptr[0].source, 'DNS');
    assert.equal(ptr[0].reliability, 'high');

    for (const host of ['domain:dns.google', 'domain:resolver.example.net']) {
      const ev = evidenceOf(d, edgeId(host, 'resolves_to', IP));
      assert.equal(ev.length, 1, host);
      assert.equal(ev[0].basis, 'reported');
      assert.equal(ev[0].source, 'Shodan InternetDB');
    }
    assert.equal(d.edges.length, 4);
  });

  it('records attributes and tags on the IP, and no threat entity', () => {
    const d = normalizeIpLookup(ipLookup(), ctx);
    const e = entity(d, IP)!;
    assert.equal(e.attrs.prefix, '8.8.8.0/24');
    assert.equal(e.attrs.asn, 'AS15169');
    assert.equal(e.attrs.org, 'Google LLC');
    assert.equal(e.attrs.country, 'US');
    assert.equal(e.attrs.scope, 'public');
    assert.ok(e.tags.includes('threat:Emotet'));
    assert.ok(e.tags.includes('Datacenter'));
    assert.ok(!d.entities.some((x) => x.type === 'malware'));
    assert.equal(entity(d, 'asn:AS15169')!.attrs.org, 'Google LLC');
  });

  it('turns provider statuses into steps', () => {
    const d = normalizeIpLookup(ipLookup(), ctx);
    assert.deepEqual(d.steps.map((s) => [s.label, s.status]), [['ipapi.is (geo/network)', 'complete'], ['AbuseIPDB (reputation)', 'skipped']]);
    assert.equal(d.steps[1].detail, 'No ABUSEIPDB_API_KEY configured');
    assert.ok(d.steps.every((s) => s.entityId === IP && s.at === AT));
  });

  it('attributes the ASN to RIPEstat when no geo provider answered', () => {
    const d = normalizeIpLookup(ipLookup({ geoSource: null }), ctx);
    assert.equal(evidenceOf(d, edgeId(IP, 'announced_by', 'asn:AS15169'))[0].source, 'RIPEstat');
  });

  it('a skipped provider gives a skipped step and no edges', () => {
    const d = normalizeIpLookup(ipLookup({
      network: null, reverseDns: [], exposure: null, pulsedive: null,
      providers: [{ name: 'Shodan InternetDB (exposure)', ok: false, ms: 0, skipped: true, error: 'Request budget reached' }],
    }), ctx);
    assert.deepEqual(d.edges, []);
    assert.deepEqual(ids(d), [IP]);
    assert.equal(d.steps.length, 1);
    assert.equal(d.steps[0].status, 'skipped');
    assert.equal(d.steps[0].detail, 'Request budget reached');
  });

  it('a private IP gives the entity and nothing else', () => {
    const d = normalizeIpLookup(ipLookup({ ip: '10.0.0.5', isPublic: false, scope: 'private', providers: [] }), ctx);
    assert.deepEqual(ids(d), ['ip:10.0.0.5']);
    assert.deepEqual(d.edges, []);
    assert.deepEqual(d.steps, []);
  });

  it('skips names that are not valid domains', () => {
    const d = normalizeIpLookup(ipLookup({ reverseDns: ['localhost', 'not a name'], exposure: null }), ctx);
    assert.deepEqual(ids(d), ['asn:AS15169', IP].sort());
  });
});

const rec = (name: string, type: string, data: string) => ({ name, type, ttl: 300, data });
const dnsLookup = (name: string, results: unknown[]) => ({ name, resolver: 'cloudflare', results, providers: [{ name: 'Cloudflare DoH', ok: true, ms: 9 }] }) as never;
const WWW = 'domain:www.example.com';

describe('normalizeDnsLookup', () => {
  const d = normalizeDnsLookup(dnsLookup('www.example.com', [
    { type: 'A', status: 'NOERROR', authenticated: false, records: [rec('www.example.com', 'CNAME', 'edge.cdn-example.net.'), rec('edge.cdn-example.net.', 'A', '93.184.216.34')] },
    { type: 'AAAA', status: 'NOERROR', authenticated: false, records: [rec('www.example.com', 'AAAA', '2606:2800:220:1:248:1893:25c8:1946')] },
    { type: 'MX', status: 'NOERROR', authenticated: false, records: [rec('www.example.com', 'MX', '10 mx.example.com.')] },
    { type: 'NS', status: 'NOERROR', authenticated: false, records: [rec('www.example.com', 'NS', 'ns1.example.net.')] },
    { type: 'TXT', status: 'NOERROR', authenticated: false, records: [rec('www.example.com', 'TXT', '"v=spf1 include:spf.example.org -all"')] },
  ]), ctx);

  it('maps record types to relations', () => {
    assert.ok(hasEdge(d, WWW, 'alias_of', 'domain:edge.cdn-example.net'));
    assert.ok(hasEdge(d, 'domain:edge.cdn-example.net', 'resolves_to', 'ip:93.184.216.34'));
    assert.ok(hasEdge(d, WWW, 'resolves_to', entityId('ip', '2606:2800:220:1:248:1893:25c8:1946')!));
    assert.ok(hasEdge(d, WWW, 'mail_server', 'domain:mx.example.com'));
    assert.ok(hasEdge(d, WWW, 'nameserver', 'domain:ns1.example.net'));
    assert.ok(!hasEdge(d, WWW, 'resolves_to', 'ip:93.184.216.34'));
  });

  it('marks record edges observed from DNS', () => {
    for (const e of d.edges.filter((x) => x.relation !== 'subdomain_of')) {
      for (const ev of e.evidence) {
        assert.equal(ev.basis, 'observed', e.id);
        assert.equal(ev.source, 'DNS', e.id);
        assert.equal(ev.reliability, 'high', e.id);
      }
    }
  });

  it('links a subdomain to its registrable domain as an inference', () => {
    const ev = evidenceOf(d, edgeId(WWW, 'subdomain_of', 'domain:example.com'));
    assert.equal(ev.length, 1);
    assert.equal(ev[0].basis, 'inferred');
    assert.equal(ev[0].source, 'Spectrix');
  });

  it('ignores TXT and creates nothing from it', () => {
    assert.ok(!ids(d).includes('domain:spf.example.org'));
    assert.equal(d.edges.length, 6);
  });

  it('reports the resolver as a step', () => {
    assert.deepEqual(d.steps.map((s) => [s.label, s.status, s.entityId]), [['Cloudflare DoH', 'complete', WWW]]);
  });

  it('adds no subdomain edge for a registrable domain', () => {
    const r = normalizeDnsLookup(dnsLookup('example.com', [{ type: 'A', status: 'NOERROR', authenticated: false, records: [rec('example.com', 'A', '93.184.216.34')] }]), ctx);
    assert.equal(r.edges.length, 1);
    assert.ok(hasEdge(r, 'domain:example.com', 'resolves_to', 'ip:93.184.216.34'));
  });

  it('returns only steps when the name is not a domain', () => {
    const r = normalizeDnsLookup(dnsLookup('localhost', [{ type: 'A', status: 'NOERROR', authenticated: false, records: [rec('localhost', 'A', '127.0.0.1')] }]), ctx);
    assert.deepEqual(r.entities, []);
    assert.deepEqual(r.edges, []);
    assert.equal(r.steps.length, 1);
  });

  it('a failed resolver gives a failed step and no edges', () => {
    const r = normalizeDnsLookup({ name: 'example.com', resolver: 'cloudflare', results: [], providers: [{ name: 'Cloudflare DoH', ok: false, ms: 5000, error: 'timeout' }] } as never, ctx);
    assert.deepEqual(r.edges, []);
    assert.equal(r.steps[0].status, 'failed');
    assert.equal(r.steps[0].detail, 'timeout');
  });
});

const whois = (over: Record<string, unknown> = {}) => ({
  domain: 'example.com', registered: true, source: 'rdap',
  registrar: { name: 'Example Registrar, Inc.', ianaId: '1', url: null, abuseEmail: null, abusePhone: null },
  dates: { registered: '2020-01-01T00:00:00.000Z', updated: null, expires: '2027-01-01T00:00:00.000Z' },
  ageDays: 2343, daysToExpiry: 214, status: ['clientTransferProhibited'], nameservers: ['NS1.example.net', 'ns2.example.net.'],
  dnssecSigned: false, rdapUrl: null, issues: [],
  ...over,
}) as never;

describe('normalizeWhois', () => {
  it('records registration facts as attributes', () => {
    const d = normalizeWhois(whois(), ctx);
    const e = entity(d, 'domain:example.com')!;
    assert.equal(e.attrs.registrar, 'Example Registrar, Inc.');
    assert.equal(e.attrs.registered, '2020-01-01T00:00:00.000Z');
    assert.equal(e.attrs.expires, '2027-01-01T00:00:00.000Z');
    assert.equal(e.attrs.ageDays, 2343);
    assert.equal(e.attrs.whoisRegistered, true);
  });

  it('links nameservers as reported by RDAP', () => {
    const d = normalizeWhois(whois(), ctx);
    for (const ns of ['domain:ns1.example.net', 'domain:ns2.example.net']) {
      const ev = evidenceOf(d, edgeId('domain:example.com', 'nameserver', ns));
      assert.equal(ev.length, 1, ns);
      assert.equal(ev[0].basis, 'reported');
      assert.equal(ev[0].source, 'RDAP');
    }
    assert.equal(d.edges.length, 2);
  });

  it('emits exactly one synthetic step', () => {
    const d = normalizeWhois(whois(), ctx);
    assert.equal(d.steps.length, 1);
    const s = d.steps[0];
    assert.deepEqual([s.label, s.source, s.status, s.result, s.entityId, s.at], ['WHOIS / RDAP', 'RDAP', 'complete', 'registered', 'domain:example.com', AT]);
  });

  it('names the fallback source and an unregistered domain', () => {
    const d = normalizeWhois(whois({ source: 'apilayer', registered: false, registrar: null, nameservers: ['ns1.example.net'] }), ctx);
    assert.equal(d.steps[0].source, 'APILayer WHOIS');
    assert.equal(d.steps[0].result, 'not registered');
    assert.equal(evidenceOf(d, edgeId('domain:example.com', 'nameserver', 'domain:ns1.example.net'))[0].source, 'APILayer WHOIS');
    assert.equal(entity(d, 'domain:example.com')!.attrs.whoisRegistered, false);
  });
});

const cert = (serial: string, names: string[], over: Record<string, unknown> = {}) => ({
  id: serial, commonName: names[0], names, issuer: "C=US, O=Let's Encrypt, CN=R3", notBefore: '2026-01-01T00:00:00.000Z', notAfter: '2026-04-01T00:00:00.000Z',
  serial, loggedAt: null, validNow: false, daysRemaining: 0, ...over,
});
const certs = (certificates: unknown[], over: Record<string, unknown> = {}) => ({
  domain: 'example.com', source: 'crt.sh', total: certificates.length, active: 0, certificates, issuers: [], subdomains: null, wildcard: false, note: '', issues: [],
  ...over,
}) as never;
const certId = (serial: string) => entityId('cert', certValue("C=US, O=Let's Encrypt, CN=R3", serial))!;

describe('normalizeCerts', () => {
  const d = normalizeCerts(certs([cert('03AB', ['example.com', '*.example.com', 'www.example.com']), cert('04CD', ['api.example.com'])], { subdomains: ['api.example.com', 'dev.example.com'] }), ctx);

  it('creates one cert entity per certificate with its validity window', () => {
    const c = entity(d, certId('03AB'))!;
    assert.equal(c.type, 'cert');
    assert.equal(c.label, 'example.com');
    assert.equal(c.attrs.serial, '03AB');
    assert.equal(c.attrs.issuer, "C=US, O=Let's Encrypt, CN=R3");
    assert.equal(c.firstSeen, '2026-01-01T00:00:00.000Z');
    assert.equal(c.lastSeen, '2026-04-01T00:00:00.000Z');
    assert.ok(entity(d, certId('04CD')));
  });

  it('links each certificate to the names it covers', () => {
    const ev = evidenceOf(d, edgeId(certId('03AB'), 'cert_covers', 'domain:example.com'));
    assert.ok(ev.length >= 1);
    assert.equal(ev[0].basis, 'reported');
    assert.equal(ev[0].source, 'crt.sh');
    assert.equal(ev[0].firstSeen, '2026-01-01T00:00:00.000Z');
    assert.equal(ev[0].lastSeen, '2026-04-01T00:00:00.000Z');
    assert.ok(hasEdge(d, certId('03AB'), 'cert_covers', 'domain:www.example.com'));
    assert.ok(hasEdge(d, certId('04CD'), 'cert_covers', 'domain:api.example.com'));
    assert.ok(!hasEdge(d, certId('04CD'), 'cert_covers', 'domain:example.com'));
  });

  it('adds listed subdomains as inferred subdomain_of edges', () => {
    for (const sub of ['domain:api.example.com', 'domain:dev.example.com']) {
      const ev = evidenceOf(d, edgeId(sub, 'subdomain_of', 'domain:example.com'));
      assert.equal(ev.length, 1, sub);
      assert.equal(ev[0].basis, 'inferred');
      assert.equal(ev[0].source, 'Spectrix');
    }
  });

  it('emits exactly one synthetic step', () => {
    assert.equal(d.steps.length, 1);
    assert.deepEqual([d.steps[0].label, d.steps[0].source, d.steps[0].status, d.steps[0].result], ['Certificate Transparency', 'crt.sh', 'complete', '2 certificates']);
  });

  it('names ctlogs.dev when it answered', () => {
    const r = normalizeCerts(certs([cert('01', ['example.com'])], { source: 'ctlogs.dev' }), ctx);
    assert.equal(r.steps[0].source, 'ctlogs.dev');
    assert.equal(evidenceOf(r, edgeId(certId('01'), 'cert_covers', 'domain:example.com'))[0].source, 'ctlogs.dev');
  });

  it('keeps at most 30 certificates', () => {
    const many = Array.from({ length: 35 }, (_, i) => cert(`0${i.toString(16)}ff`, ['example.com']));
    const r = normalizeCerts(certs(many), ctx);
    assert.equal(r.entities.filter((e) => e.type === 'cert').length, 30);
    assert.ok(entity(r, certId('00ff')));
    assert.ok(!entity(r, certId('022ff')));
  });
});
