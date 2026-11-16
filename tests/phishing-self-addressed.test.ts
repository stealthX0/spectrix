import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { analyzeEmailHeaders } from '../shared/phishing/forensics';
import { parseSubmission } from '../shared/phishing/parse';
import { computeVerdict } from '../shared/phishing/verdict';
import { planSenderChecks } from '../shared/phishing/sender';

const hdr = (from: string, to: string, ar: string | null, extra: string[] = []) => [
  'Received: from relay.sender.example (relay.sender.example [198.51.100.7]) by mx.receiver.example with ESMTPS id abc; Fri, 13 Nov 2026 09:36:01 +0000',
  ...(ar ? [`Authentication-Results: ${ar}`] : []),
  `From: ${from}`,
  `To: ${to}`,
  ...extra,
  'Subject: Quarterly update',
  'Date: Fri, 13 Nov 2026 09:35:57 +0000',
  'Message-ID: <1@sender.example>',
].join('\n');

const ids = (raw: string) => analyzeEmailHeaders(raw).findings.filter((f) => f.id === 'self_addressed_unauthenticated');

describe('self-addressed spoofing', () => {
  it('flags a message sent "from" the recipient with no aligned authentication pass', () => {
    const f = ids(hdr('contacto@victim.example', 'contacto@victim.example', 'mx.microsoft.com; dkim=none (message not signed); dmarc=none action=none header.from=victim.example'));
    assert.equal(f.length, 1);
    assert.equal(f[0].severity, 'high');
    assert.equal(f[0].indicator?.value, 'contacto@victim.example');
  });

  it('matches case-insensitively and finds the recipient in Delivered-To when To is hidden', () => {
    const f = ids(hdr('"Me" <Contacto@Victim.example>', 'undisclosed-recipients:;', 'mx.receiver.example; spf=softfail smtp.mailfrom=victim.example; dmarc=fail header.from=victim.example', ['Delivered-To: contacto@victim.example']));
    assert.equal(f.length, 1);
    assert.match(f[0].detail, /Delivered-To/);
  });

  it('is medium when the headers carry no authentication results', () => {
    assert.equal(ids(hdr('a@victim.example', 'a@victim.example', null))[0]?.severity, 'medium');
  });

  it('does not flag an authenticated note to self or mail between different people', () => {
    assert.equal(ids(hdr('a@victim.example', 'a@victim.example', 'mx.receiver.example; spf=pass smtp.mailfrom=victim.example; dkim=pass header.d=victim.example; dmarc=pass header.from=victim.example')).length, 0);
    assert.equal(ids(hdr('a@victim.example', 'b@victim.example', 'mx.microsoft.com; dkim=none; dmarc=none header.from=victim.example')).length, 0);
  });

  it('is Suspicious on its own, with harmless wording and no other evidence', async () => {
    const headers = hdr('contacto@victim.example', 'contacto@victim.example', 'mx.microsoft.com; dkim=none (message not signed); dmarc=none action=none header.from=victim.example');
    const r = await parseSubmission({ headers, body: 'Hello, here are the notes from our meeting. See you next week.' });
    assert.ok(!r.findings.some((f) => f.dimension === 'content' && f.severity !== 'info'), 'no content rule should fire');
    const v = computeVerdict({ parse: r, findings: r.findings, checks: r.checks, now: Date.parse('2026-11-16') });
    assert.equal(v.label, 'suspicious', `risk ${v.risk}; reasons: ${v.reasons.map((x) => x.title).join('; ')}`);
    assert.equal(v.reasons[0].title, 'Sent "from" the recipient\'s own address, without authentication');
  });
});

/* ---------------------------------------------------- Microsoft 365 receiver (real-world shape, anonymised) */

const CIP = '2a01:4f8:c0c:1::1';
const ms = (opts: { from?: string; to?: string; ar?: string; forefront?: string; extra?: string[] } = {}) => [
  'Received: from AMDPR07MB11114.eurprd07.prod.outlook.com (::1) by',
  ' ZR6PR07MB997950.eurprd07.prod.outlook.com with HTTPS; Fri, 13 Nov 2026',
  ' 11:35:39 +0000',
  `Authentication-Results: ${opts.ar ?? 'mx.microsoft.com 1; dkim=none (message not signed) header.d=none;dmarc=none action=none header.from=victim.example;'}`,
  'Received: from VI5PEPF0000091A.AUTP296.PROD.OUTLOOK.COM (2603:10a6:808:1::928)',
  ' by AMDPR07MB11114.eurprd07.prod.outlook.com (2603:10a6:20b:71d::14) with',
  ' Microsoft SMTP Server (version=TLS1_2) id 15.21.615.10; Fri, 13 Nov 2026 09:35:59 +0000',
  'Received: from MI3PEPF00008489.eurprd02.prod.outlook.com (2603:10a6:298:1::48)',
  ' by VI5PEPF0000091A.outlook.office365.com (2603:10a6:808:1::928) with',
  ' Microsoft SMTP Server (version=TLS1_3) id 15.21.615.10 via Frontend Transport; Fri, 13 Nov 2026 09:35:59 +0000',
  'Received: from mail.relay.example',
  ` (${CIP}) by`,
  ' MI3PEPF00008489.mail.protection.outlook.com (2603:10a6:298:1::48) with',
  ' Microsoft SMTP Server (version=TLS1_3) id 15.21.615.4 via Frontend Transport; Fri, 13 Nov 2026 09:35:59 +0000',
  'Received: by mail.relay.example for <contacto@victim.example>; Fri, 13 Nov 2026 10:35:57 +0100 (envelope-from <contacto@victim.example>)',
  `From: ${opts.from ?? 'contacto@victim.example'}`,
  `To: <${opts.to ?? 'contacto@victim.example'}>`,
  'Subject: Esperando su pago',
  'Date: Fri, 13 Nov 2026 03:35:57 -0600',
  'Return-Path: contacto@victim.example',
  'X-MS-Exchange-Organization-AuthAs: Anonymous',
  'X-MS-Exchange-Organization-SCL: 5',
  `X-Forefront-Antispam-Report: ${opts.forefront ?? `CIP:${CIP};CTRY:;LANG:es;SCL:5;SRV:;IPV:NLI;SFV:SPM;H:mail.relay.example;PTR:;CAT:SPM;DIR:INB;`}`,
  'X-MS-Exchange-CrossTenant-FromEntityHeader: Internet',
  'X-Microsoft-Antispam-Mailbox-Delivery:',
  '\tucf:0;jmr:0;auth:0;dest:J;OFR:SpamFilterAuthJ;RF:JunkEmail;',
  ...(opts.extra ?? []),
  'MIME-Version: 1.0',
].join('\n');
const fids = (raw: string) => analyzeEmailHeaders(raw).findings.map((f) => `${f.id}:${f.severity}`);

describe('Microsoft 365 as the receiver', () => {
  it('treats Microsoft\'s own relays as one receiver and finds the IPv6 connecting IP', () => {
    const h = analyzeEmailHeaders(ms());
    assert.equal(h.trust.basis, 'authserv_id');
    assert.equal(h.trust.connectingIp, CIP);
    assert.equal(h.trust.connectingIpSource, 'trusted_received');
    assert.equal(h.trust.untrustedHops, 1);
    assert.equal(h.authentication.dkim[0].trust, 'receiver_reported');
    assert.ok(!fids(ms()).some((x) => x.startsWith('auth_results_unverified')), 'mx.microsoft.com is Microsoft\'s own authserv-id');
    assert.ok(h.ips.some((i) => i.ip === CIP && i.role === 'connecting' && i.trust === 'receiver_reported'));
  });

  it('reads the spam verdict and the external arrival, and the forged own address is high', () => {
    const f = analyzeEmailHeaders(ms()).findings;
    assert.equal(f.find((x) => x.id === 'receiver_verdict_spam')?.severity, 'low');
    const self = f.find((x) => x.id === 'self_addressed_unauthenticated');
    assert.equal(self?.severity, 'high');
    assert.ok(self?.evidence?.includes('X-MS-Exchange-Organization-AuthAs: Anonymous'));
    assert.equal(analyzeEmailHeaders(ms()).checks.find((c) => c.id === 'headers.receiver_verdict')?.status, 'complete');
  });

  it('reads phishing, spoof and compauth verdicts', () => {
    assert.ok(fids(ms({ forefront: `CIP:${CIP};SFV:SPM;CAT:PHSH;SCL:9;` })).includes('receiver_verdict_phish:high'));
    assert.ok(!fids(ms({ forefront: `CIP:${CIP};SFV:SPM;CAT:PHSH;SCL:9;` })).some((x) => x.startsWith('receiver_verdict_spam')), 'phish replaces the spam finding');
    assert.ok(fids(ms({ forefront: `CIP:${CIP};SFV:NSPM;CAT:SPOOF;SCL:1;` })).includes('receiver_verdict_spoof:medium'));
    assert.ok(fids(ms({ ar: 'mx.microsoft.com 1; spf=fail smtp.mailfrom=victim.example; dkim=none; dmarc=none header.from=victim.example; compauth=fail reason=001' })).includes('receiver_verdict_spoof:medium'));
    assert.ok(fids(ms({ ar: 'mx.microsoft.com 1; dkim=none; dmarc=none header.from=victim.example; compauth=softfail reason=601' })).includes('receiver_verdict_spoof:low'));
  });

  it('ignores Microsoft filter headers when Microsoft is not the trusted receiver', () => {
    const raw = hdr('a@victim.example', 'b@other.example', 'mx.receiver.example; spf=pass smtp.mailfrom=victim.example; dmarc=pass header.from=victim.example', ['X-Forefront-Antispam-Report: CIP:203.0.113.9;SFV:SPM;CAT:PHSH;', 'X-MS-Exchange-Organization-SCL: 9']);
    assert.ok(!fids(raw).some((x) => x.startsWith('receiver_verdict')));
    assert.equal(analyzeEmailHeaders(raw).checks.find((c) => c.id === 'headers.receiver_verdict')?.status, 'not_applicable');
  });

  it('falls back to the Forefront CIP when the trusted hop records no client IP', () => {
    const raw = ['Received: from unknown by MI3PEPF00008489.mail.protection.outlook.com with Microsoft SMTP Server; Fri, 13 Nov 2026 09:35:59 +0000', 'Authentication-Results: mx.microsoft.com 1; dmarc=none header.from=victim.example', 'From: a@victim.example', 'To: b@other.example', `X-Forefront-Antispam-Report: CIP:${CIP};SFV:NSPM;CAT:NONE;`].join('\n');
    const h = analyzeEmailHeaders(raw);
    assert.equal(h.trust.connectingIp, CIP);
    assert.equal(h.trust.connectingIpSource, 'receiver_header');
  });
});

describe('own-domain spoofing', () => {
  it('flags a colleague address at the recipient\'s domain with no aligned pass, high when Microsoft confirms it came from outside', () => {
    assert.ok(fids(hdr('ceo@corp.example', 'you@corp.example', 'mx.receiver.example; spf=softfail smtp.mailfrom=corp.example; dmarc=none header.from=corp.example')).includes('own_domain_unauthenticated:medium'));
    assert.ok(fids(ms({ from: 'ceo@victim.example', to: 'contacto@victim.example' })).includes('own_domain_unauthenticated:high'));
  });

  it('does not flag authenticated colleagues, consumer domains, list mail or headers without authentication results', () => {
    assert.ok(!fids(hdr('ceo@corp.example', 'you@corp.example', 'mx.receiver.example; spf=pass smtp.mailfrom=corp.example; dkim=pass header.d=corp.example; dmarc=pass header.from=corp.example')).some((x) => x.startsWith('own_domain')));
    assert.ok(!fids(hdr('alice@gmail.com', 'bob@gmail.com', 'mx.receiver.example; dkim=none; dmarc=none header.from=gmail.com')).some((x) => x.startsWith('own_domain')));
    assert.ok(!fids(hdr('news@corp.example', 'you@corp.example', 'mx.receiver.example; dmarc=none header.from=corp.example', ['List-Id: <all.corp.example>'])).some((x) => x.startsWith('own_domain')));
    assert.ok(!fids(hdr('ceo@corp.example', 'you@corp.example', null)).some((x) => x.startsWith('own_domain')));
  });
});

describe('sender address reputation for a forged own address', () => {
  it('is not looked up, and shows as a visible not-applicable step', async () => {
    const r = await parseSubmission({ headers: ms() });
    const plan = planSenderChecks(r);
    assert.ok(!plan.requests.some((q) => q.check === 'ipqs' && q.email === 'contacto@victim.example'));
    const step = plan.skipped.find((c) => c.id === 'sender.ipqs.contacto@victim.example');
    assert.equal(step?.status, 'not_applicable');
    assert.match(step?.detail ?? '', /recipient's own address/);
    assert.ok(plan.requests.some((q) => q.check === 'spf' && q.ip === CIP), 'the independent SPF re-check now runs against the connecting IP');
  });

  it('is still looked up for an ordinary sender', async () => {
    const r = await parseSubmission({ headers: ms({ from: 'billing@vendor.example', to: 'contacto@victim.example' }) });
    assert.ok(planSenderChecks(r).requests.some((q) => q.check === 'ipqs' && q.email === 'billing@vendor.example'));
  });
});
