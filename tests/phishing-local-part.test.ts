import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { analyzeIdentity } from '../shared/phishing/brand';
import { nearTwin, triageLinks, offlineLinkFindings } from '../shared/phishing/urlTriage';
import { analyzeContent } from '../shared/phishing/content';
import { ACCEPTED, ANALYST_LABELS } from '../shared/phishing/calibrationRecord';

const id = (local: string, domain: string, extra: { subject?: string; display?: string; to?: string[] } = {}) =>
  analyzeIdentity({ fromDomain: domain, local, display: extra.display ?? null, claimedDomain: null, subject: extra.subject ?? null, recipientDomains: extra.to ?? [] })
    .filter((f) => f.id === 'sender_address_names_other_org');

describe('sender address that wears another organisation name', () => {
  it('a name repeated in the address and echoed in the subject is high', () => {
    const [f] = id('Acme-vacuum.Acme-vacuum.Acme-vacuum.Acme-vacuum.sYtTE', 'dgid-digitale.example', { subject: 'Interest in Investing in Acme-vacuum' });
    assert.equal(f?.severity, 'high');
    assert.match(f.title, /"Acme-vacuum".*dgid-digitale\.example/);
    assert.match(f.detail, /repeated 4 times/);
  });
  it('repetition alone is medium', () => {
    assert.equal(id('globex.globex.globex.k2', 'mailer.example')[0]?.severity, 'medium');
  });
  it("the recipient's own organisation in the address is high, even once", () => {
    assert.equal(id('initech-payroll', 'other.example', { to: ['ann@initech.example'] }).length, 0); // not a whole segment
    assert.equal(id('initech.payroll', 'other.example', { to: ['ann@initech.example'] })[0]?.severity, 'high');
  });
  it('ordinary addresses are not flagged', () => {
    assert.deepEqual(id('john.smith', 'partner.example', { subject: 'John Smith: notes' }), []);
    assert.deepEqual(id('news', 'brand.example', { subject: 'news' }), []);
    assert.deepEqual(id('brand.brand.brand', 'brand.example'), []); // its own name
    assert.deepEqual(id('ann', 'corp.example', { to: ['bob@corp.example'] }), []);
    assert.deepEqual(id('a.b.c.d', 'x.example'), []);
  });
});

describe('near-twin link domains in one message', () => {
  it('recognises hyphen, digit and one-letter twins, not country sites or numbered hosts', () => {
    assert.ok(nearTwin('ww-a-g.com', 'ww-ag.com'));
    assert.ok(nearTwin('acme-corp.com', 'acmecorp.net'));
    assert.ok(nearTwin('micros0ft.com', 'microsoft.com'));
    assert.ok(nearTwin('contoso.com', 'contosso.com'));
    assert.ok(!nearTwin('brand.de', 'brand.com'));
    assert.ok(!nearTwin('mailer1.com', 'mailer2.com'));
    assert.ok(!nearTwin('github.com', 'gitlab.com'));
  });
  it('flags the likelier imitation, ranks it and turns it into a look-alike finding', () => {
    const links = [{ url: 'http://ww-a-g.example/' }, { url: 'http://www.ww-ag.example/de' }];
    const ctx = { senderDomains: ['dgid-digitale.example'], claimedBrands: [], claimedDomains: [] };
    const { items } = triageLinks(links, ctx);
    assert.equal(items[0].registrableDomain, 'ww-a-g.example');
    assert.ok(items[0].signals.some((s) => s.id === 'squat-sibling'));
    assert.ok(!items[1].signals.some((s) => s.id === 'squat-sibling'));
    const f = offlineLinkFindings(links, ctx).findings.find((x) => x.id === 'url_lookalike_domain');
    assert.equal(f?.indicator?.value, 'http://ww-a-g.example/');
  });
  it('never flags the sender domain itself', () => {
    const { items } = triageLinks([{ url: 'https://acme-corp.example/', sources: ['sender'] }, { url: 'https://acmecorp.example/' }], { senderDomains: ['acme-corp.example'], claimedBrands: [], claimedDomains: [] });
    assert.ok(!items.find((i) => i.registrableDomain === 'acme-corp.example')!.signals.some((s) => s.id === 'squat-sibling'));
    assert.ok(items.find((i) => i.registrableDomain === 'acmecorp.example')!.signals.some((s) => s.id === 'squat-sibling'));
  });
  it('unrelated links are left alone', () => {
    const { items } = triageLinks([{ url: 'https://shop.example/' }, { url: 'https://help.example/' }], { senderDomains: [], claimedBrands: [], claimedDomains: [] });
    assert.ok(items.every((i) => !i.signals.some((s) => s.id === 'squat-sibling')));
  });
});

describe('investment-offer wording', () => {
  it('is reported as an unsolicited investment approach', () => {
    const { findings } = analyzeContent({ subject: 'Interest in Investing in Acme-vacuum', text: 'We would like to discuss this with your board.', html: null, linkCount: 0, attachments: [], fromDomain: 'x.example', fromIsFreeMail: false, displayName: null });
    const f = findings.find((x) => x.id === 'content_advance_fee');
    assert.equal(f?.title, 'Unsolicited offer to invest in or buy your organisation');
  });
});

describe('"Your verdict" options', () => {
  it('offers Suspicious, which agrees only with a Suspicious engine verdict', () => {
    assert.ok(ANALYST_LABELS.some((l) => l.id === 'suspicious' && l.text === 'Suspicious'));
    assert.deepEqual(ACCEPTED.suspicious, ['suspicious']);
  });
});
