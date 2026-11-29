/** T4: normalizers for URL, file, e-mail address and phishing parse results (shared/graph/normalize/{url,file,email,phishing}.ts). */
import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { entityId, edgeId } from '../shared/graph/ids';
import { normalizeUrlLookup } from '../shared/graph/normalize/url';
import { normalizeFileReputation } from '../shared/graph/normalize/file';
import { normalizeEmailAddress } from '../shared/graph/normalize/email';
import { normalizePhishingParse, messageDigest } from '../shared/graph/normalize/phishing';

const AT = '2026-06-01T00:00:00.000Z';
const ctx = { collectedAt: AT };
type Delta = ReturnType<typeof normalizeUrlLookup>;
const ids = (d: Delta) => d.entities.map((e) => e.id).sort();
const entity = (d: Delta, id: string) => d.entities.find((e) => e.id === id);
const evidenceOf = (d: Delta, id: string) => d.edges.filter((e) => e.id === id).flatMap((e) => e.evidence);
const hasEdge = (d: Delta, from: string, rel: Parameters<typeof edgeId>[1], to: string) => evidenceOf(d, edgeId(from, rel, to)).length > 0;

const U0 = 'url:https://short.example/abc';
const U1 = 'url:https://mid.example/x';
const U2 = 'url:http://198.51.100.7/payload.exe';
const hop = (url: string, status: number, ip: string | null) => ({ url, status, location: null, ip, ms: 20, contentType: null, download: false });
const urlLookup = (over: Record<string, unknown> = {}) => ({
  input: 'https://short.example/abc', url: 'https://short.example/abc', lookupUrl: 'https://short.example/abc',
  parts: { scheme: 'https', host: 'short.example', hostUnicode: 'short.example', isIp: false, ipObfuscated: false, port: null, path: '/abc', query: '', hasUserinfo: false, registrableDomain: 'short.example', tld: 'example', platform: null },
  verdict: 'malicious', score: 90, confidence: 'high', summary: '', checked: 1, attempted: 2, signals: [],
  intel: {
    urlhaus: { listed: true, status: 'online', threat: 'malware_download', tags: ['exe', 'Emotet'], dateAdded: null, reference: null, host: { listed: false, urlCount: 0, online: 0, blacklists: {} } },
    safeBrowsing: null, cloudflareDns: null, virustotal: null, pulsedive: null, urlscan: null,
  },
  domain: { name: 'short.example', ageDays: 3, registered: null, registrar: null, resolves: true, addresses: ['203.0.113.5'] },
  trace: { performed: true, finalUrl: 'http://198.51.100.7/payload.exe', hops: [hop('https://short.example/abc', 301, '203.0.113.5'), hop('https://mid.example/x', 302, null), hop('http://198.51.100.7/payload.exe', 200, '198.51.100.7')] },
  providers: [
    { name: 'URLhaus (malware URLs)', ok: true, ms: 80 },
    { name: 'VirusTotal (URL verdicts)', ok: false, ms: 0, skipped: true, error: 'No VIRUSTOTAL_API_KEY configured' },
  ],
  ...over,
}) as never;

describe('normalizeUrlLookup', () => {
  const d = normalizeUrlLookup(urlLookup(), ctx);

  it('keeps the redirect chain in order', () => {
    assert.ok(hasEdge(d, U0, 'redirects_to', U1));
    assert.ok(hasEdge(d, U1, 'redirects_to', U2));
    assert.ok(!hasEdge(d, U0, 'redirects_to', U2));
    assert.ok(!hasEdge(d, U1, 'redirects_to', U0));
    assert.equal(d.edges.filter((e) => e.relation === 'redirects_to').length, 2);
    const ev = evidenceOf(d, edgeId(U0, 'redirects_to', U1))[0];
    assert.equal(ev.basis, 'observed');
    assert.equal(ev.source, 'Redirect trace');
    assert.equal(ev.detail, 'HTTP 301');
  });

  it('links every URL to its host as an inference', () => {
    assert.ok(hasEdge(d, U0, 'hosted_on', 'domain:short.example'));
    assert.ok(hasEdge(d, U1, 'hosted_on', 'domain:mid.example'));
    assert.ok(hasEdge(d, U2, 'hosted_on', 'ip:198.51.100.7'));
    for (const e of d.edges.filter((x) => x.relation === 'hosted_on')) {
      for (const ev of e.evidence) {
        assert.equal(ev.basis, 'inferred');
        assert.equal(ev.source, 'Spectrix');
      }
    }
  });

  it('records the addresses seen for the host', () => {
    const ev = evidenceOf(d, edgeId('domain:short.example', 'resolves_to', 'ip:203.0.113.5'));
    const sources = ev.map((e) => e.source).sort();
    assert.deepEqual([...new Set(sources)], ['DNS', 'Redirect trace']);
    assert.ok(ev.every((e) => e.basis === 'observed'));
    assert.ok(!d.edges.some((e) => e.relation === 'resolves_to' && e.from.startsWith('ip:')));
  });

  it('tags the URL from URLhaus and records the verdict', () => {
    const e = entity(d, U0)!;
    for (const t of ['threat:malware_download', 'exe', 'Emotet']) assert.ok(e.tags.includes(t), t);
    assert.equal(e.attrs.verdict, 'malicious');
    assert.equal(e.attrs.score, 90);
  });

  it('turns provider statuses into steps', () => {
    assert.deepEqual(d.steps.map((s) => [s.label, s.status, s.entityId]), [['URLhaus (malware URLs)', 'complete', U0], ['VirusTotal (URL verdicts)', 'skipped', U0]]);
  });

  it('works without a trace or domain block', () => {
    const r = normalizeUrlLookup(urlLookup({ trace: null, domain: null, intel: { urlhaus: null, safeBrowsing: null, cloudflareDns: null, virustotal: null, pulsedive: null, urlscan: null } }), ctx);
    assert.deepEqual(ids(r), ['domain:short.example', U0].sort());
    assert.equal(r.edges.length, 1);
  });
});

const SHA = 'a'.repeat(64);
const MD5 = 'd41d8cd98f00b204e9800998ecf8427e';
const fileRep = (over: Record<string, unknown> = {}) => ({
  hash: MD5, algo: 'md5', sha256: SHA,
  virustotal: null,
  malwarebazaar: { observed: true, fileName: 'invoice.exe', fileType: 'exe', signature: 'AgentTesla', tags: ['stealer'], firstSeen: '2026-05-01T10:00:00.000Z', reporter: null, deliveryMethod: null, originCountry: null, clamav: [], link: 'https://bazaar.abuse.ch/sample/x/' },
  circl: null,
  hybrid: { observed: true, verdict: 'malicious', threatScore: 100, avDetect: 80, family: 'AgentTesla', fileType: null, link: 'https://www.hybrid-analysis.com/sample/x' },
  flags: [],
  providers: [{ name: 'MalwareBazaar', ok: true, ms: 30 }],
  ...over,
}) as never;

describe('normalizeFileReputation', () => {
  it('keys the file on its SHA-256 and keeps other hashes as attributes', () => {
    const d = normalizeFileReputation(fileRep(), ctx);
    const e = entity(d, `hash:${SHA}`)!;
    assert.ok(e);
    assert.equal(e.attrs.sha256, SHA);
    assert.equal(e.attrs.md5, MD5);
    assert.equal(e.attrs.name, 'invoice.exe');
    assert.ok(e.tags.includes('stealer'));
    assert.ok(!entity(d, `hash:${MD5}`));
  });

  it('creates one family node with evidence from both sources', () => {
    const d = normalizeFileReputation(fileRep(), ctx);
    assert.deepEqual(d.entities.filter((e) => e.type === 'malware').map((e) => e.id), ['malware:agenttesla']);
    const ev = evidenceOf(d, edgeId(`hash:${SHA}`, 'member_of_family', 'malware:agenttesla'));
    assert.deepEqual(ev.map((e) => e.source).sort(), ['Hybrid Analysis', 'MalwareBazaar']);
    assert.ok(ev.every((e) => e.basis === 'reported'));
    const mb = ev.find((e) => e.source === 'MalwareBazaar')!;
    assert.equal(mb.firstSeen, '2026-05-01T10:00:00.000Z');
    assert.equal(mb.link, 'https://bazaar.abuse.ch/sample/x/');
    assert.equal(mb.reliability, 'high');
    assert.equal(ev.find((e) => e.source === 'Hybrid Analysis')!.link, 'https://www.hybrid-analysis.com/sample/x');
  });

  it('falls back to the given hash and creates no family without one', () => {
    const d = normalizeFileReputation(fileRep({ sha256: null, malwarebazaar: null, hybrid: null }), ctx);
    assert.deepEqual(ids(d), [`hash:${MD5}`]);
    assert.deepEqual(d.edges, []);
    assert.equal(d.steps.length, 1);
  });
});

const emailRep = {
  email: 'Billing@Evil.example', domain: 'evil.example', valid: true, timedOut: false, suspect: false, recentAbuse: true, leaked: false,
  disposable: false, honeypot: false, spamTrapScore: null, frequentComplainer: false, catchAll: false, generic: true, freeProvider: false, dnsValid: true,
  deliverability: 'high', smtpScore: 3, overallScore: 4, riskyTld: false, suggestedDomain: null, firstSeen: null, firstSeenHuman: null, domainRegistered: null, domainAgeHuman: null,
  providers: [{ name: 'IPQualityScore', ok: true, ms: 200 }],
} as never;
const emailCheck = {
  email: 'billing@evil.example', domain: 'evil.example', domainAgeDays: 4, mx: true, disposable: true, spam: true, publicDomain: false, relayDomain: false,
  freeSubdomain: false, roleAccount: true, didYouMean: null, spf: null, dmarc: null,
  providers: [{ name: 'UserCheck', ok: true, ms: 90 }],
} as never;

describe('normalizeEmailAddress', () => {
  it('links the address to its domain as an inference', () => {
    const d = normalizeEmailAddress(emailRep, ctx);
    assert.deepEqual(ids(d), ['domain:evil.example', 'email:billing@evil.example']);
    const ev = evidenceOf(d, edgeId('email:billing@evil.example', 'address_at', 'domain:evil.example'));
    assert.equal(ev.length, 1);
    assert.equal(ev[0].basis, 'inferred');
    assert.equal(ev[0].source, 'Spectrix');
    assert.equal(d.edges.length, 1);
  });

  it('keeps IPQualityScore flags as attributes', () => {
    const a = entity(normalizeEmailAddress(emailRep, ctx), 'email:billing@evil.example')!.attrs;
    assert.equal(a.recentAbuse, true);
    assert.equal('fraudScore' in a, false, 'the IPQS fraud score is not kept');
    assert.equal(a.valid, true);
    assert.equal(a.recentAbuse, true);
    assert.equal(a.disposable, false);
    assert.equal(a.leaked, false);
    assert.equal(a.honeypot, false);
    assert.equal(a.freeProvider, false);
  });

  it('keeps UserCheck flags as attributes', () => {
    const d = normalizeEmailAddress(emailCheck, ctx);
    const a = entity(d, 'email:billing@evil.example')!.attrs;
    assert.equal(a.spam, true);
    assert.equal(a.disposable, true);
    assert.equal(a.roleAccount, true);
    assert.equal(a.publicDomain, false);
    assert.equal(a.mx, true);
    assert.equal(a.domainAgeDays, 4);
    assert.equal('fraudScore' in a, false);
    assert.deepEqual(d.steps.map((s) => [s.label, s.status]), [['UserCheck', 'complete']]);
  });
});

const MARKER = 'ZZ-SECRET-BODY-MARKER-ZZ';
const SUBJECT = 'Invoice overdue';
const DATE = 'Mon, 1 Jun 2026 09:00:00 +0000';
const ATT_SHA = 'c'.repeat(64);
const parseResult = (over: Record<string, unknown> = {}) => ({
  received: { headerBytes: 900, bodyChars: 400 },
  forensics: {
    summary: { from: `"${MARKER}" <billing@evil.example>`, to: `${MARKER}@victim.example`, subject: SUBJECT, date: DATE, messageId: `<${MARKER}@evil.example>`, returnPath: null, replyTo: null, sender: null, xMailer: MARKER },
    hops: [{ raw: `Received: from ${MARKER}`, from: MARKER, by: MARKER }],
    rawHeaders: `Received: from ${MARKER}\nFrom: ${MARKER}`,
  },
  content: { subject: SUBJECT, text: `Dear customer ${MARKER} please pay`, hasHtml: true, bodyKind: 'html', partCount: 2, truncated: false, warnings: [MARKER], analysis: { note: MARKER } },
  links: [{ url: 'https://evil.example/pay', normalized: 'https://evil.example/pay', text: MARKER, source: 'html' }],
  skippedLinks: [{ url: `mailto:${MARKER}`, reason: MARKER }],
  truncation: { links: false, text: false, mime: false },
  attachments: [{ filename: 'invoice.pdf', hash: ATT_SHA, hashType: 'sha256', size: 1234, inline: false, extension: 'pdf', declaredType: 'application/pdf', origin: 'embedded' }],
  attachmentStatic: [{ note: MARKER }],
  indicators: {
    emails: [{ address: 'Billing@Evil.example', roles: ['from', 'reply_to'] }],
    domains: [{ domain: 'evil.example', roles: ['from', 'dkim'] }],
    ips: [{ ip: '203.0.113.9', role: 'connecting', trust: 'receiver_reported', hop: 1, note: MARKER }],
    urls: ['https://evil.example/pay'],
    attachments: [
      { filename: 'invoice.pdf', hash: ATT_SHA, hashType: 'sha256', size: 1234, origin: 'embedded', declaredType: 'application/pdf' },
      { filename: 'logo.png', hash: null, hashType: null, size: 10, origin: 'embedded', declaredType: 'image/png' },
    ],
  },
  findings: [{ id: 'x', title: MARKER, detail: MARKER, evidence: [MARKER] }],
  checks: [{ id: 'parse', stage: 'parse', label: MARKER, status: 'complete', result: MARKER }],
  limits: [MARKER],
  ...over,
}) as never;

describe('messageDigest', () => {
  it('is a stable 32-hex digest of subject and date', () => {
    const a = messageDigest(SUBJECT, DATE);
    assert.match(a, /^[a-f0-9]{32}$/);
    assert.equal(messageDigest(SUBJECT, DATE), a);
    assert.notEqual(messageDigest(SUBJECT, null), a);
    assert.notEqual(messageDigest('Other', DATE), a);
    assert.match(messageDigest(null, null), /^[a-f0-9]{32}$/);
    assert.equal(messageDigest('', ''), messageDigest(null, null));
  });
});

describe('normalizePhishingParse', () => {
  const d = normalizePhishingParse(parseResult(), ctx);
  const MSG = entityId('message', messageDigest(SUBJECT, DATE))!;

  it('roots the delta in one message entity with only the date: never the subject (26 Nov review, F-06)', () => {
    const msgs = d.entities.filter((e) => e.type === 'message');
    assert.equal(msgs.length, 1);
    assert.equal(msgs[0].id, MSG);
    assert.equal(msgs[0].label, `Message of ${DATE}`);
    assert.deepEqual(msgs[0].attrs, { date: DATE });
    assert.ok(!JSON.stringify(d).includes(SUBJECT));
    assert.deepEqual(msgs[0].tags, []);
  });

  it('carries roles and trust into sent_from evidence', () => {
    const email = evidenceOf(d, edgeId(MSG, 'sent_from', 'email:billing@evil.example'));
    assert.equal(email.length, 1);
    assert.equal(email[0].detail, 'from, reply_to');
    assert.equal(email[0].trust, 'unverified');

    const dom = evidenceOf(d, edgeId(MSG, 'sent_from', 'domain:evil.example'));
    assert.equal(dom.length, 1);
    assert.equal(dom[0].detail, 'from, dkim');
    assert.equal(dom[0].trust, 'unverified');

    const ip = evidenceOf(d, edgeId(MSG, 'sent_from', 'ip:203.0.113.9'));
    assert.equal(ip.length, 1);
    assert.equal(ip[0].detail, 'connecting');
    assert.equal(ip[0].trust, 'receiver_reported');
  });

  it('links URLs and hashed attachments', () => {
    assert.equal(evidenceOf(d, edgeId(MSG, 'contains_link', 'url:https://evil.example/pay'))[0].trust, 'unverified');
    assert.ok(hasEdge(d, MSG, 'has_attachment', `hash:${ATT_SHA}`));
    assert.equal(d.edges.filter((e) => e.relation === 'has_attachment').length, 1);
    const att = entity(d, `hash:${ATT_SHA}`)!;
    assert.equal(att.attrs.name, undefined, 'the file name is not kept');
    assert.equal(att.attrs.extension, '.pdf');
    assert.equal(att.attrs.size, 1234);
  });

  it('marks every edge observed, exact and from the submitted message', () => {
    assert.equal(d.edges.length, 5);
    for (const e of d.edges) {
      assert.equal(e.from, MSG);
      for (const ev of e.evidence) {
        assert.equal(ev.basis, 'observed');
        assert.equal(ev.source, 'Submitted message');
        assert.equal(ev.exactness, 'exact');
        assert.equal(ev.collectedAt, AT);
      }
    }
  });

  it('emits exactly one synthetic step', () => {
    assert.deepEqual(d.steps.map((s) => [s.label, s.source, s.status, s.entityId]), [['Message parse', 'Submitted message', 'complete', MSG]]);
  });

  it('stores no body or header text', () => {
    const json = JSON.stringify(d);
    assert.ok(!json.includes(MARKER));
    assert.ok(!json.includes('Dear customer'));
    assert.ok(!json.includes('Received:'));
  });

  it('keeps no subject at all, and copes with missing headers', () => {
    const long = 'S'.repeat(500);
    const r = normalizePhishingParse(parseResult({ forensics: null, content: { subject: long, text: MARKER } }), ctx);
    const msg = r.entities.find((e) => e.type === 'message')!;
    assert.equal(msg.id, entityId('message', messageDigest(long, null)));
    assert.equal(msg.attrs.subject, undefined);
    assert.equal(msg.attrs.date, null);
    assert.equal(msg.label, 'Message');
    assert.ok(!JSON.stringify(r).includes(MARKER));
    assert.ok(!JSON.stringify(r).includes('SSSS'));
  });

  it('labels a message without a subject', () => {
    const r = normalizePhishingParse(parseResult({ forensics: null, content: { subject: null, text: '' } }), ctx);
    const msg = r.entities.find((e) => e.type === 'message')!;
    assert.equal(msg.label, 'Message');
    assert.equal(msg.attrs.subject, undefined);
  });
});
