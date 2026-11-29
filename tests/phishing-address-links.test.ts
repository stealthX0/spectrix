import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { ADDRESS_LINK_MAX, addressDomainLinks, addressDomainsInText, isMessageSource, senderDomainLink, withAddressLinks, withSenderLink } from '../shared/phishing/links';
import { parseSubmission } from '../shared/phishing/parse';
import { deepCandidatesOf, signalFinding, triageLinks, type TriageContext } from '../shared/phishing/urlTriage';
import { pickRenderTargets, RENDER_MAX } from '../shared/phishing/renderedPage';
import { pointsFor } from '../shared/phishing/verdictRules';

const ctx: TriageContext = { senderDomains: ['wide-groupe.example'], claimedBrands: [], claimedDomains: [] };
const HEADERS = [
  'From: Antoine G <antoine@wide-groupe.example>',
  'To: <buyer@recipient.example>',
  'Reply-To: Sales <sales@heb-contractors.example>',
  'Subject: Request for Official Company Website',
  'Content-Type: text/html; charset=utf-8',
].join('\n');
const BODY = '<p>Please email the link to <a href="mailto:sales@heb-contractors.example">sales@heb-contractors.example</a></p>';

describe('Reply-To and contact-address domains are investigated like links', () => {
  it('a Reply-To at another organisation becomes a link after the sender domain, and the mailto adds no duplicate', async () => {
    const r = await parseSubmission({ headers: HEADERS, body: BODY });
    assert.deepEqual(r.links.map((l) => [l.normalized, l.sources]), [
      ['https://wide-groupe.example/', ['sender']],
      ['https://heb-contractors.example/', ['reply_to']],
    ]);
    const c = r.checks.find((x) => x.id === 'parse.links')!;
    assert.match(c.result ?? '', /^0 unique link/, 'an address domain is not counted as a link found in the message');
    assert.match(c.detail ?? '', /Reply-To address \(heb-contractors\.example\)/);
  });

  it('a contact address in the body at another organisation is used when there is no Reply-To', async () => {
    const r = await parseSubmission({ headers: HEADERS.replace(/^Reply-To:.*\n/m, ''), body: BODY });
    assert.deepEqual(r.links.find((l) => l.host === 'heb-contractors.example')?.sources, ['mailto']);
  });

  it('leaves out the From organisation, the recipients, consumer mailboxes and anything beyond the cap', () => {
    const links = addressDomainLinks({
      fromDomain: 'mail.wide-groupe.example',
      replyTo: ['wide-groupe.example', 'gmail.com'],
      inBody: ['recipient.example', 'a.example', 'sub.a.example', 'b.example', 'c.example'],
      recipients: ['recipient.example'],
    });
    assert.deepEqual(links.map((l) => [l.host, l.sources[0]]), [['a.example', 'mailto'], ['b.example', 'mailto']]);
    assert.equal(links.length, ADDRESS_LINK_MAX);
  });

  it('finds bare and mailto: addresses in text, once each', () => {
    assert.deepEqual(addressDomainsInText('write to Sales@Other.example or mailto:x@other.example; cc y@third.example.'), ['other.example', 'third.example']);
  });

  it('merges into an identical body link instead of listing it twice', () => {
    const body = { ...senderDomainLink('other.example')!, sources: ['anchor' as const] };
    const merged = withAddressLinks(withSenderLink([body], senderDomainLink('wide-groupe.example')), addressDomainLinks({ fromDomain: 'wide-groupe.example', replyTo: ['other.example'], inBody: [], recipients: [] }));
    assert.equal(merged.length, 2);
    assert.deepEqual(merged[1].sources, ['anchor', 'reply_to']);
    assert.ok(!isMessageSource('reply_to') && !isMessageSource('mailto') && !isMessageSource('sender') && isMessageSource('anchor'));
  });

  it('ranks right after the sender domain, is always a full-lookup candidate and is rendered as its own page', () => {
    const t = triageLinks([
      { url: 'https://wide-groupe.example/', sources: ['sender'] },
      { url: 'https://cdn.example/promo', sources: ['anchor'] },
      { url: 'https://heb-contractors.example/', sources: ['reply_to'] },
    ], ctx);
    assert.deepEqual(t.items.map((x) => x.url), ['https://wide-groupe.example/', 'https://heb-contractors.example/', 'https://cdn.example/promo']);
    assert.match(t.items[1].reasons.join(' '), /Reply-To domain/);
    assert.ok(deepCandidatesOf(t.items).includes('https://heb-contractors.example/'));
    const targets = pickRenderTargets(t.items, null);
    assert.deepEqual(targets.map((x) => [x.role, x.url]), [['sender', 'https://wide-groupe.example/'], ['address', 'https://heb-contractors.example/'], ['body', 'https://cdn.example/promo']]);
    assert.equal(RENDER_MAX, 4);
  });
});

describe('a domain that does not resolve is a suspicious trait', () => {
  it('NXDOMAIN maps to a medium url_domain_dead finding worth more than a low one', () => {
    const f = signalFinding({ id: 'nxdomain', severity: 'medium', source: 'dns', title: 'The domain does not resolve (NXDOMAIN)' }, 'https://heb-contractors.example/')!;
    assert.equal(f.id, 'url_domain_dead');
    assert.equal(f.severity, 'medium');
    assert.ok(pointsFor(f).points > pointsFor({ ...f, severity: 'low' }).points);
  });
});
