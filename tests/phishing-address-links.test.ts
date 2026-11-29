import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { ADDRESS_LINK_MAX, addressDomainLinks, addressDomainsInText, isMessageSource, senderDomainLink, withAddressLinks, withSenderLink } from '../shared/phishing/links';
import { parseSubmission } from '../shared/phishing/parse';
import { deepCandidatesOf, detectClaimedBrands, signalFinding, triageLinks, withoutStoreReferences, type TriageContext } from '../shared/phishing/urlTriage';
import { pickRenderTargets, RENDER_MAX, renderVerdict } from '../shared/phishing/renderedPage';
import { firstPartyPage } from '../shared/pageAnalysis';
import type { UrlSignal } from '../shared/types';
import { pointsFor } from '../shared/phishing/verdictRules';
import { computeVerdict } from '../shared/phishing/verdict';
import { analyzeEmailHeaders } from '../shared/phishing/forensics';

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

/** A spoof relayed through a Microsoft 365 tenant: the first hop failed DMARC, the final header says pass. */
const relayed = (arcSealer = 'microsoft.com', firstHop = 'spf=softfail (sender ip is 203.0.113.9) smtp.mailfrom=wide-groupe.example; dmarc=fail (p=reject sp=reject pct=100) action=oreject header.from=wide-groupe.example; dkim=none (message not signed)') => [
  'Received: from AM8PR07MB8105.eurprd07.prod.outlook.com (2603:10a6:20b:36c::13) by DB8PR07MB6345.eurprd07.prod.outlook.com with HTTPS; Tue, 24 Nov 2026 12:44:36 +0000',
  'ARC-Seal: i=2; a=rsa-sha256; s=arcselector10001; d=microsoft.com; cv=pass; b=AAAA',
  'ARC-Authentication-Results: i=2; mx.microsoft.com 1; spf=pass (sender ip is 2a01:111:f403:c20a::1) smtp.mailfrom=wide-groupe.example; dmarc=pass (p=reject sp=reject pct=100) action=none header.from=wide-groupe.example; dkim=none (message not signed); arc=pass',
  'Authentication-Results: mx.microsoft.com 1; spf=pass (sender IP is 2a01:111:f403:c20a::1) smtp.mailfrom=wide-groupe.example; dkim=none (message not signed) header.d=none;dmarc=pass action=none header.from=wide-groupe.example;compauth=pass reason=100',
  'Received: from PA5P264CU001.outbound.protection.outlook.com (2a01:111:f403:c20a::1) by MAD0EPF000008C2.mail.protection.outlook.com (2603:10b6:140::1c6) with Microsoft SMTP Server; Tue, 24 Nov 2026 12:44:28 +0000',
  `ARC-Seal: i=1; a=rsa-sha256; s=arcselector10001; d=${arcSealer}; cv=none; b=BBBB`,
  `ARC-Authentication-Results: i=1; mx.microsoft.com 1; ${firstHop}`,
  'Received: from [127.0.0.1] (203.0.113.9) by PA1PEPF000CC3FA.mail.protection.outlook.com (10.167.242.5) with Microsoft SMTP Server; Tue, 24 Nov 2026 12:44:26 +0000',
  'From: Antoine G <antoine@wide-groupe.example>',
  'To: <buyer@recipient.example>',
  'Subject: Request',
  'Date: Tue, 24 Nov 2026 12:44:25 +0000',
].join('\n');

describe('authentication that failed at an earlier hop and passed only after relaying', () => {
  it('ARC hop 1 sealed by the receiver with DMARC fail: a high finding, and the final pass is no longer a mitigation', async () => {
    const fx = analyzeEmailHeaders(relayed(), {});
    const ef = fx.authentication.earlierFailure!;
    assert.deepEqual([ef.where, ef.trust, ef.spf, ef.ip, ef.dmarc, ef.policy, ef.action], ['ARC hop 1 (sealed by microsoft.com)', 'receiver_reported', 'softfail', '203.0.113.9', 'fail', 'reject', 'oreject']);
    const f = fx.findings.find((x) => x.id === 'auth_failed_before_relay')!;
    assert.equal(f.severity, 'high');
    assert.match(f.detail, /policy was overridden/);
    assert.match(fx.checks.find((c) => c.id === 'auth.dmarc')!.result ?? '', /failed at an earlier hop/);

    const r = await parseSubmission({ headers: relayed(), body: 'Please reply.' });
    const v = computeVerdict({ parse: r, findings: r.findings, checks: r.checks.map((c) => ({ id: c.id, label: c.label, status: c.status, result: c.result ?? null })) });
    assert.ok(!v.mitigating.some((m) => /DMARC pass|SPF passed/.test(m)));
  });

  it('a sealer outside the receiving organisation is unverified and medium', () => {
    const fx = analyzeEmailHeaders(relayed('relay.example'), {});
    assert.equal(fx.authentication.earlierFailure?.trust, 'unverified');
    assert.equal(fx.findings.find((x) => x.id === 'auth_failed_before_relay')?.severity, 'medium');
  });

  it('ordinary forwarding (the first hop passed) and a final failure raise nothing', () => {
    const fx = analyzeEmailHeaders(relayed('microsoft.com', 'spf=pass smtp.mailfrom=wide-groupe.example; dmarc=pass action=none header.from=wide-groupe.example; dkim=pass header.d=wide-groupe.example'), {});
    assert.equal(fx.authentication.earlierFailure, null);
    const failing = analyzeEmailHeaders(relayed().replace(/^Authentication-Results:.*$/m, 'Authentication-Results: mx.microsoft.com 1; spf=softfail smtp.mailfrom=wide-groupe.example; dmarc=fail action=oreject header.from=wide-groupe.example'), {});
    assert.equal(failing.authentication.earlierFailure, null, 'a final failure is reported by the ordinary DMARC findings');
  });
});

describe('mailbox providers and their own pages', () => {
  it('a Reply-To or contact address at a mailbox provider is not investigated as a link', () => {
    assert.deepEqual(addressDomainLinks({ fromDomain: 'wide-groupe.example', replyTo: ['yahoo.com', 'outlook.com'], inBody: ['hotmail.com', 'google.com'], recipients: [] }), []);
  });

  it("on a provider's own sign-in page the ordinary traits are information only; elsewhere they count", () => {
    const traits: UrlSignal[] = [
      { id: 'sandbox-obfuscated-js', severity: 'medium', source: 'sandbox', title: '1 script heavily obfuscated or eval-driven', detail: 'x', confidence: 'medium' },
      { id: 'sandbox-orphan-inputs', severity: 'low', source: 'sandbox', title: 'password field outside any form', detail: 'y', confidence: 'medium' },
    ];
    const google = firstPartyPage({ final: { host: 'accounts.google.com' } as never, requested: { host: 'gmail.com' } as never }, traits);
    assert.equal(google[0].id, 'sandbox-first-party-page');
    assert.ok(google.every((s) => s.severity === 'info'));
    assert.equal(renderVerdict(google).label, 'no findings');
    for (const host of ['sites.google.com', 'docs.google.com', 'evil.example']) {
      assert.deepEqual(firstPartyPage({ final: { host } as never, requested: null }, traits), traits, `${host} serves user content or is not a provider`);
    }
  });
});

describe("what a provider's own page is used for still counts", () => {
  it('an OAuth consent finding on login.microsoftonline.com keeps its severity, with no first-party note', () => {
    const consent: UrlSignal = { id: 'sandbox-oauth-consent', severity: 'high', source: 'sandbox', title: 'OAuth consent for an unverified app with mail permissions', detail: 'z', confidence: 'high' };
    assert.deepEqual(firstPartyPage({ final: { host: 'login.microsoftonline.com' } as never, requested: null }, [consent]), [consent]);
  });
});

describe('app-store mentions are not a brand claim', () => {
  const ctxOf = (text: string): TriageContext => ({ senderDomains: ['serpro.gov.br'], claimedBrands: [], claimedDomains: [], text });
  it('"download our app on Google Play / the App Store" and store links do not make the message about Google or Apple', () => {
    const text = 'Baixe o app CNH do Brasil, disponível nas lojas:\nGoogle Play\nCarteira Digital de Trânsito - Apps on Google Play (https://play.google.com/store/apps/details?id=br.gov.serpro.cnhe)\nApp Store\nCNH do Brasil na App Store (https://itunes.apple.com/br/app/cnh-digital/id1275057217?mt=8)';
    assert.deepEqual(detectClaimedBrands(ctxOf(text)), []);
    assert.equal(withoutStoreReferences('Get it on Google Play or Download on the App Store').trim(), 'or');
  });
  it('real repeated mentions of the brand still count', () => {
    assert.deepEqual(detectClaimedBrands(ctxOf('Your Google account will be closed. Google security has detected a sign-in. Verify your Google account now.')).map((c) => c.brand), ['google']);
  });
});
