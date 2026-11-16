import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { analyzeEmailHeaders } from '../shared/phishing/forensics';
import { parseSubmission } from '../shared/phishing/parse';
import { computeVerdict } from '../shared/phishing/verdict';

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
