/** T17: phishing hand-off: phishingToDeltas (shared/graph/normalize/phishing.ts) and the investigation the dashboard saves. */
import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { edgeId } from '../shared/graph/ids';
import { mergeDelta } from '../shared/graph/merge';
import { normalizePhishingParse, phishingToDeltas } from '../shared/graph/normalize/phishing';
import { parseStoredGraph } from '../shared/graph/export';
import { emptyGraph } from '../shared/graph/types';
import { handoffInvestigation } from '../src/pages/phishing/InvestigationDashboard';

const AT = '2026-06-01T00:00:00.000Z';
const NOW = Date.parse(AT);
const ctx = { collectedAt: AT };
const MARKER = 'ZZ-SECRET-BODY-MARKER-ZZ';
const SUBJECT = 'Invoice overdue';
const DATE = 'Mon, 1 Jun 2026 09:00:00 +0000';
const SHA = 'c'.repeat(64);
const IP = '203.0.113.9';

const parse = (over: Record<string, unknown> = {}) => ({
  received: { headerBytes: 900, bodyChars: 400 },
  forensics: {
    summary: { from: `"${MARKER}" <billing@evil.example>`, to: `${MARKER}@victim.example`, subject: SUBJECT, date: DATE, messageId: `<${MARKER}@evil.example>` },
    hops: [{ raw: `Received: from ${MARKER}`, from: MARKER, by: MARKER }],
    rawHeaders: `Received: from ${MARKER}\nFrom: ${MARKER}`,
  },
  content: { subject: SUBJECT, text: `Dear customer ${MARKER} please pay`, hasHtml: true, analysis: { note: MARKER } },
  links: [{ url: 'https://evil.example/pay', normalized: 'https://evil.example/pay', text: MARKER, source: 'html' }],
  attachments: [{ filename: 'invoice.pdf', hash: SHA, hashType: 'sha256', size: 1234, inline: false }],
  indicators: {
    emails: [{ address: 'billing@evil.example', roles: ['from'] }],
    domains: [{ domain: 'evil.example', roles: ['from'] }],
    ips: [{ ip: IP, role: 'connecting', trust: 'receiver_reported', hop: 1, note: MARKER }],
    urls: ['https://evil.example/pay'],
    attachments: [{ filename: 'invoice.pdf', hash: SHA, hashType: 'sha256', size: 1234, origin: 'embedded', declaredType: 'application/pdf' }],
  },
  findings: [{ id: 'x', title: MARKER, detail: MARKER, evidence: [MARKER] }],
  checks: [{ id: 'parse', stage: 'parse', label: MARKER, status: 'complete', result: MARKER }],
  limits: [MARKER],
  ...over,
}) as never;

const ipLookup = {
  ip: IP, version: 4, scope: 'public', scopeLabel: 'Public', isPublic: true, ptrName: '',
  geo: null, network: { asn: 'AS64500', org: 'Example Hosting', isp: null, domain: null, prefix: '203.0.113.0/24' },
  netType: null, geoSource: 'ipapi.is', reverseDns: ['mail.evil.example.'], exposure: null, reputation: null, pulsedive: null, virustotal: null,
  flags: [],
  providers: [{ name: 'ipapi.is (geo/network)', ok: true, ms: 40 }, { name: 'AbuseIPDB (reputation)', ok: false, ms: 0, skipped: true, error: 'No ABUSEIPDB_API_KEY configured' }],
} as never;
const fileRep = {
  hash: SHA, algo: 'sha256', sha256: SHA, virustotal: null,
  malwarebazaar: { observed: true, fileName: 'invoice.exe', fileType: 'exe', signature: 'AgentTesla', tags: [], firstSeen: '2026-05-01T10:00:00.000Z', reporter: null, deliveryMethod: null, originCountry: null, clamav: [], link: 'https://bazaar.abuse.ch/sample/x/' },
  circl: null, hybrid: null, flags: [], providers: [{ name: 'MalwareBazaar', ok: true, ms: 30 }],
} as never;
const emailCheck = {
  email: 'billing@evil.example', domain: 'evil.example', domainAgeDays: 3, mx: true, disposable: false, spam: true, publicDomain: false, relayDomain: false,
  freeSubdomain: false, roleAccount: true, didYouMean: null, spf: null, dmarc: null, providers: [{ name: 'UserCheck', ok: true, ms: 20 }],
} as never;

const MSG = normalizePhishingParse(parse(), ctx).entities.find((e) => e.type === 'message')!.id;

describe('phishingToDeltas', () => {
  it('puts the message first, then one delta per lookup payload', () => {
    const deltas = phishingToDeltas(parse(), { ip: [ipLookup], file: [fileRep], email: [emailCheck] }, ctx);
    assert.equal(deltas.length, 4);
    assert.deepEqual(deltas[0], normalizePhishingParse(parse(), ctx));
    assert.ok(deltas[1].entities.some((e) => e.id === 'asn:AS64500'));
  });

  it('is the parse delta alone when no lookup is given', () => {
    assert.equal(phishingToDeltas(parse(), {}, ctx).length, 1);
  });
});

const slot = (req: object, rest: object) => ({ req, state: 'done', ...rest });
const sender = (slots: object[]) => ({ slots }) as never;
const att = (results: object[]) => ({ results }) as never;
const ipReq = { check: 'ip', ip: IP, role: 'connecting', trust: 'receiver_reported' };
const mailReq = { check: 'usercheck', email: 'billing@evil.example', roles: ['from'] };
const fullSender = sender([
  slot(ipReq, { res: { request: ipReq, findings: [{ title: MARKER }], checks: [], data: { check: 'ip', value: ipLookup } } }),
  slot(mailReq, { res: { request: mailReq, findings: [], checks: [], data: { check: 'usercheck', value: emailCheck } } }),
  slot({ check: 'domain', domain: 'evil.example', roles: ['from'] }, { res: { findings: [], checks: [], data: { check: 'domain', value: { note: MARKER } } } }),
]);
const fullAtt = att([{ request: { hash: SHA, hashType: 'sha256', index: 0 }, findings: [], checks: [], data: fileRep }]);

describe('handoffInvestigation', () => {
  const inv = handoffInvestigation({ r: parse(), sender: fullSender, att: fullAtt }, NOW, 'g-test')!;
  const has = (id: string) => Object.hasOwn(inv.graph.entities, id);
  const edge = (from: string, rel: Parameters<typeof edgeId>[1], to: string) => inv.graph.edges[edgeId(from, rel, to)];

  it('is rooted at the message and seeded with its digest', () => {
    assert.equal(inv.id, 'g-test');
    assert.equal(inv.schemaVersion, 1);
    assert.deepEqual(inv.seed, { kind: 'message', value: MSG.slice('message:'.length) });
    assert.equal(inv.title, SUBJECT);
    assert.equal(inv.createdAt, AT);
  });

  it('has sender, link, IP and hash nodes joined to the message', () => {
    for (const id of [MSG, 'email:billing@evil.example', 'domain:evil.example', `ip:${IP}`, 'url:https://evil.example/pay', `hash:${SHA}`]) assert.ok(has(id), id);
    assert.ok(edge(MSG, 'sent_from', 'email:billing@evil.example'));
    assert.ok(edge(MSG, 'sent_from', `ip:${IP}`));
    assert.ok(edge(MSG, 'contains_link', 'url:https://evil.example/pay'));
    assert.ok(edge(MSG, 'has_attachment', `hash:${SHA}`));
  });

  it('applies attribution, as the graph runner does', () => {
    // "AgentTesla" is not an ATT&CK name, so the family stays unlinked rather than being matched loosely.
    assert.ok(has('malware:agenttesla'));
    assert.ok(!Object.values(inv.graph.entities).some((e) => e.type === 'actor'));

    const known = handoffInvestigation({
      r: parse(), sender: fullSender,
      att: att([{ request: { hash: SHA, hashType: 'sha256', index: 0 }, findings: [], checks: [], data: { ...(fileRep as object), malwarebazaar: { ...(fileRep as { malwarebazaar: object }).malwarebazaar, signature: 'Emotet' } } }]),
    }, NOW, 'g-attack')!;
    const link = known.graph.edges[edgeId('malware:emotet', 'attributed_to', 'actor:wizard spider')];
    assert.ok(link, 'the family is linked to the ATT&CK group that uses it');
    assert.ok(link.evidence.every((ev) => ev.basis === 'inferred' && ev.source === 'MITRE ATT&CK'));
    assert.ok(link.confidence > 0 && link.confidence <= 0.75);
    assert.ok(!Object.values(known.graph.edges).some((e) => e.relation === 'attributed_to' && e.from !== 'malware:emotet'), 'the attachment itself is not attributed');
  });

  it('carries what the lookups found', () => {
    assert.ok(edge(`ip:${IP}`, 'announced_by', 'asn:AS64500'));
    assert.ok(edge(`ip:${IP}`, 'ptr', 'domain:mail.evil.example'));
    assert.ok(edge('email:billing@evil.example', 'address_at', 'domain:evil.example'));
    assert.equal(inv.graph.entities['email:billing@evil.example'].attrs.spam, true);
    assert.ok(Object.values(inv.graph.entities).some((e) => e.type === 'malware'));
    assert.ok(Object.values(inv.graph.edges).every((e) => e.confidence > 0));
  });

  it('lists every source, including the skipped provider and the links that were not copied', () => {
    const by = (label: string) => inv.steps.find((s) => s.label === label);
    assert.equal(by('Message parse')?.status, 'complete');
    assert.equal(by('ipapi.is (geo/network)')?.status, 'complete');
    assert.equal(by('AbuseIPDB (reputation)')?.status, 'skipped');
    assert.equal(by('MalwareBazaar')?.status, 'complete');
    assert.equal(by('Link lookups')?.status, 'skipped');
    assert.equal(by('Link lookups')?.entityId, MSG);
  });

  it('stores no body text, header value or finding text', () => {
    const text = JSON.stringify(inv);
    assert.ok(!text.includes(MARKER));
    assert.ok(!text.includes('Dear customer'));
    assert.ok(!text.includes('Received:'));
  });

  it('survives the validation applied to stored investigations', () => {
    const back = parseStoredGraph(JSON.parse(JSON.stringify(inv)))!;
    assert.ok(back);
    assert.deepEqual(Object.keys(back.graph.entities).sort(), Object.keys(inv.graph.entities).sort());
    assert.deepEqual(Object.keys(back.graph.edges).sort(), Object.keys(inv.graph.edges).sort());
  });

  it('shows a lookup that failed, returned nothing or was still running as a step', () => {
    const partial = handoffInvestigation({
      r: parse(),
      sender: sender([
        slot(ipReq, { error: 'Upstream timed out' }),
        { req: mailReq, state: 'running' },
        slot({ check: 'ipqs', email: 'billing@evil.example', roles: ['from'] }, { res: { findings: [], checks: [], data: null } }),
      ]),
      att: att([{ request: { hash: SHA, hashType: 'sha256', index: 0 }, findings: [], checks: [], data: null }]),
    }, NOW, 'g-partial')!;
    const by = (label: string) => partial.steps.find((s) => s.label === label);
    assert.equal(by(`IP intelligence: ${IP}`)?.status, 'failed');
    assert.equal(by(`IP intelligence: ${IP}`)?.detail, 'Upstream timed out');
    assert.equal(by('Address check: billing@evil.example')?.status, 'skipped');
    assert.equal(by('Mailbox reputation (IPQS): billing@evil.example')?.status, 'failed');
    assert.equal(by(`File reputation: ${SHA}`)?.status, 'failed');
    assert.ok(Object.hasOwn(partial.graph.entities, `ip:${IP}`), 'the indicators from the message are still there');
    assert.ok(!Object.hasOwn(partial.graph.entities, 'asn:AS64500'));
  });

  it('gives the same graph as merging the deltas by hand', () => {
    let g = emptyGraph();
    for (const d of phishingToDeltas(parse(), { ip: [ipLookup], file: [fileRep], email: [emailCheck] }, ctx)) g = mergeDelta(g, d, NOW).graph;
    assert.deepEqual(inv.graph, g);
  });
});
