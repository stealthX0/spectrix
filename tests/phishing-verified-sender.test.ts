import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { parseSubmission } from '../shared/phishing/parse';
import { computeVerdict, verifiedSender } from '../shared/phishing/verdict';
import { isEstablished } from '../shared/phishing/urlTriage';
import { planSenderChecks } from '../shared/phishing/sender';
import { makeFinding } from '../shared/phishing/findings';
import type { Finding } from '../shared/phishing/types';

/** A message received by Microsoft 365 from `from`, with the receiver reporting SPF / DKIM / DMARC for its domain. */
const headers = (from: string, auth = 'pass', extra = '') => {
  const d = from.split('@')[1];
  return [
    'Received: from AM8PR07MB8105.eurprd07.prod.outlook.com (2603:10a6:20b:36c::13) by DB8PR07MB6345.eurprd07.prod.outlook.com with HTTPS; Wed, 25 Nov 2026 17:42:00 +0000',
    `Authentication-Results: mx.microsoft.com 1; spf=${auth} (sender IP is 200.198.192.10) smtp.mailfrom=${d}; dkim=${auth} header.d=${d}; dmarc=${auth} action=none header.from=${d}; compauth=pass reason=100`,
    `Received: from mail.${d} (200.198.192.10) by MAD0EPF000008C2.mail.protection.outlook.com (10.167.242.5) with Microsoft SMTP Server; Wed, 25 Nov 2026 17:41:40 +0000`,
    `From: Senatran <${from}>`, 'To: <frota@busch.example>', 'Subject: Notificação de passagem em pedágio', 'Date: Wed, 25 Nov 2026 17:41:33 +0000', 'Content-Type: text/plain; charset=utf-8', extra,
  ].filter(Boolean).join('\n');
};
const soft = (id: string, severity: Finding['severity'], dimension: Finding['dimension'] = 'content') => makeFinding({ id, dimension, severity, title: `${id} (${severity})`, detail: 'd', source: 'test', exactness: 'exact', reliability: 'medium' });
const verdictOf = (r: Awaited<ReturnType<typeof parseSubmission>>, extra: Finding[]) => {
  const findings = [...r.findings, ...extra];
  return computeVerdict({ parse: r, findings, checks: r.checks.map((c) => ({ id: c.id, label: c.label, status: c.status, result: c.result ?? null })) });
};

describe('established domains (Tranco)', () => {
  const lk = { verdict: 'no_detections', domainAgeDays: 4000, domainRank: 5000, signals: [] as never[] };
  it('needs a top-100k rank, a year of age and a clean lookup', () => {
    assert.equal(isEstablished(lk), true);
    assert.equal(isEstablished({ ...lk, domainRank: 250_000 }), false);
    assert.equal(isEstablished({ ...lk, domainRank: null }), false);
    assert.equal(isEstablished({ ...lk, domainAgeDays: 200 }), false);
    assert.equal(isEstablished({ ...lk, verdict: 'suspicious' }), false);
    assert.equal(isEstablished({ ...lk, signals: [{ id: 'urlscan-host-malicious', severity: 'medium', source: 'urlscan', title: 't' }] as never }), false, 'a warning from a source vetoes it');
    assert.equal(isEstablished({ ...lk, signals: [{ id: 'long-url', severity: 'low', source: 'heuristic', title: 't' }] as never }), true);
  });
});

describe('the verified-sender rule', () => {
  it('a government sender authenticated for its domain: weak signals are not counted, and the reader is told', async () => {
    const r = await parseSubmission({ headers: headers('naoresponda@senatran.gov.br'), body: 'Pagamento pendente. Evite a multa.' });
    const extra = [soft('content_payment_demand', 'medium'), soft('content_urgency', 'low'), soft('url_rendered_page_signal', 'low', 'url'), soft('url_redirect_chain', 'low', 'url')];
    const v = verifiedSender(r, [...r.findings, ...extra]);
    assert.ok(v, 'the rule applies');
    assert.match(v!.basis, /senatran\.gov\.br is a government domain/);
    assert.ok(v!.discounted.length >= 4);
    const verdict = verdictOf(r, extra);
    assert.ok(verdict.risk < 15, `risk ${verdict.risk}`);
    assert.ok(verdict.mitigating.some((m) => /^Verified sender: senatran\.gov\.br/.test(m) && /weak signals? (?:was|were) therefore not counted/.test(m)));
  });

  it('anything stronger vetoes it: a Reply-To elsewhere, a young link domain, a payroll ask, a high page trait', async () => {
    const r = await parseSubmission({ headers: headers('naoresponda@senatran.gov.br'), body: 'Pagamento pendente.' });
    for (const veto of [soft('reply_to_mismatch', 'medium', 'authentication'), soft('url_domain_young', 'medium', 'url'), soft('content_payroll_diversion', 'medium'), soft('url_rendered_page_signal', 'high', 'url'), soft('url_domain_dead', 'medium', 'url')]) {
      assert.equal(verifiedSender(r, [...r.findings, soft('content_payment_demand', 'medium'), veto]), null, veto.id);
    }
  });

  it('needs DMARC pass with alignment, a single From, and never applies to a mailbox provider', async () => {
    assert.equal(verifiedSender(await parseSubmission({ headers: headers('naoresponda@senatran.gov.br', 'fail'), body: 'x' }), []), null);
    assert.equal(verifiedSender(await parseSubmission({ headers: headers('someone@gmail.com'), body: 'x' }), []), null);
  });

  it('an ordinary company domain qualifies only when its own lookup shows it is established', async () => {
    const r = await parseSubmission({ headers: headers('billing@acme-supplies.example'), body: 'Invoice attached.' });
    assert.equal(verifiedSender(r, r.findings), null, 'not a government domain and nothing shows it is established');
    const sender = r.links.find((l) => l.sources.includes('sender'))!;
    const est = makeFinding({ id: 'url_domain_established', dimension: 'url', severity: 'info', title: 'acme-supplies.example is an established domain: #900 in Tranco, 12 years old, no detections', detail: 'd', source: 'Tranco + RDAP', exactness: 'related', reliability: 'medium', indicator: { type: 'url', value: sender.normalized } });
    assert.match(verifiedSender(r, [...r.findings, est])!.basis, /an established domain/);
  });
});

describe('checks that cannot apply do not count as missing', () => {
  it('the SPF re-check for a consumer-mailbox envelope domain is not applicable, not skipped', async () => {
    const r = await parseSubmission({ headers: headers('someone@gmail.com'), body: 'x' });
    const c = planSenderChecks(r).skipped.find((x) => x.id === 'sender.spf_recheck');
    assert.equal(c?.status, 'not_applicable');
    assert.match(c?.detail ?? '', /consumer mailbox provider/);
  });
});
