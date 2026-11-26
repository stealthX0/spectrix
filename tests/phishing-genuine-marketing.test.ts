/**
 * Genuine bulk marketing must not trip the evasion rules. End to end on a real SAP webinar e-mail sent through Marketo
 * (anonymised: tests/fixtures/eml/sap-marketing-genuine.eml), plus the narrow rules behind it and the real hiding they must
 * still catch.
 */
import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { parseEmailFile } from '../src/lib/emailFile';
import { parseSubmission } from '../shared/phishing/parse';
import { computeVerdict, type CheckRow } from '../shared/phishing/verdict';
import { convertIpqs, convertUserCheck, planSenderChecks } from '../shared/phishing/sender';
import { analyzeContent, hiddenText } from '../shared/phishing/content';
import type { EmailCheck, EmailReputation } from '../shared/types';

const ok = (id: string): CheckRow => ({ id, label: id, status: 'complete', result: 'ok' });
const rep = (email: string, over: Partial<EmailReputation>) => ({ email, domain: email.split('@')[1], fraudScore: 0, valid: true, dnsValid: true, recentAbuse: false, disposable: false, honeypot: false, leaked: false, riskyTld: false, ...over }) as EmailReputation;

describe('genuine SAP marketing e-mail (Marketo, DMARC aligned)', () => {
  it('is Likely legitimate, even with IPQS calling sap.com a misspelling of mac.com', async () => {
    const raw = readFileSync('tests/fixtures/eml/sap-marketing-genuine.eml', 'utf8');
    const file = await parseEmailFile(new File([raw], 'message.eml'));
    const r = await parseSubmission({ headers: file.headers, body: file.body });
    const replyReq = planSenderChecks(r).requests.find((q) => q.check === 'ipqs' && q.email === 'no-reply@sap.com') as Extract<ReturnType<typeof planSenderChecks>['requests'][number], { check: 'ipqs' }>;
    assert.equal(replyReq?.authenticated, true, 'a Reply-To of the authenticated From organisation counts as authenticated');
    const ipqs = convertIpqs(replyReq, rep('no-reply@sap.com', { fraudScore: 82, honeypot: true, suggestedDomain: 'mac.com' }));
    const findings = [...r.findings, ...ipqs.findings];
    const v = computeVerdict({ parse: r, findings, checks: [...r.checks, ipqs.check, ok('sender.ip.x'), ok('sender.domain.x'), ok('urls.openphish'), ok('urls.provider.virustotal')], now: Date.parse('2026-11-20') });
    assert.equal(v.label, 'likely_legitimate', `got ${v.label} (risk ${v.risk}): ${v.reasons.map((x) => x.title).join('; ')}`);
    const ids = new Set(r.findings.map((f) => f.id));
    assert.ok(!ids.has('content_hidden_text'), 'responsive layout and plain-text alternates are not hidden text');
    assert.ok(!ids.has('content_text_obfuscation'), 'preheader padding is not obfuscation');
  });
});

describe('address-check typo hints', () => {
  const base = { check: 'ipqs' as const, email: 'no-reply@sap.com', roles: ['reply_to' as const] };
  it('a mailbox-provider hint for an authenticated organisation is shown but not counted', () => {
    const f = convertIpqs({ ...base, authenticated: true }, rep('no-reply@sap.com', { suggestedDomain: 'mac.com' })).findings.find((x) => x.id === 'sender_address_misspelt_domain');
    assert.equal(f?.severity, 'info');
    const u = convertUserCheck({ check: 'usercheck', email: 'no-reply@sap.com', roles: ['reply_to'], authenticated: true }, { email: 'no-reply@sap.com', domain: 'sap.com', didYouMean: 'no-reply@mac.com' } as EmailCheck).findings.find((x) => x.id === 'sender_address_misspelt_domain');
    assert.equal(u?.severity, 'info');
  });
  it('authentication plays no part (F-09): the same hint is noise unauthenticated too', () => {
    assert.equal(convertIpqs(base, rep('no-reply@sap.com', { suggestedDomain: 'mac.com' })).findings.find((x) => x.id === 'sender_address_misspelt_domain')?.severity, 'info');
  });
  it('still counts for a real one-edit typo of a provider, or when the suggestion is another organisation', () => {
    assert.equal(convertIpqs({ ...base, email: 'jo@gmial.com', authenticated: true }, rep('jo@gmial.com', { suggestedDomain: 'gmail.com' })).findings.find((x) => x.id === 'sender_address_misspelt_domain')?.severity, 'medium');
    assert.equal(convertIpqs({ ...base, email: 'service@paypa1.com', authenticated: true }, rep('service@paypa1.com', { suggestedDomain: 'paypal.com' })).findings.find((x) => x.id === 'sender_address_misspelt_domain')?.severity, 'medium');
  });
});

describe('evasion rules: marketing layout is not hiding, real hiding still counts', () => {
  const salad = 'Lorem ipsum dolor sit amet consectetur adipiscing elit sed do eiusmod tempor incididunt ut labore et dolore magna aliqua Ut enim ad minim veniam quis nostrud exercitation ullamco laboris nisi ut aliquip ex ea commodo consequat';
  it('counts unique text hidden with display:none or zero font size', () => {
    assert.ok(hiddenText(`<p>Hello</p><div style="display:none">${salad}</div>`) > 150);
    assert.ok(hiddenText(`<p>Hello</p><span style="font-size:0px">${salad}</span>`) > 150);
  });
  it('ignores responsive variants, layout cells with readable children, duplicated labels and non-zero sizes', () => {
    assert.equal(hiddenText(`<style>@media (max-width:600px){ .mob { display:block !important } }</style><div class="mob" style="display:none">${salad}</div>`), 0);
    assert.equal(hiddenText(`<td style="font-size:0px"><div style="font-size:16px">${salad}</div></td>`), 0);
    assert.equal(hiddenText(`<img alt="${salad}"><div style="visibility:hidden; opacity:0">[ ${salad} ] [[https://x.example/?a=1&b=2]]</div>`), 0);
    assert.equal(hiddenText(`<p style="font-size:0.9em">${salad}</p><p style="opacity:0.5">${salad}</p>`), 0);
    assert.equal(hiddenText(`<p>Hello</p><div style="mso-hide:all">${salad}</div>`), 0);
  });
  const content = (text: string) => analyzeContent({ subject: 'Hi', text, html: null, linkCount: 0, attachments: [], displayName: null, fromDomain: 'x.example', fromIsFreeMail: false }).findings.find((f) => f.id === 'content_text_obfuscation');
  it('invisible characters count only inside words', () => {
    assert.equal(content(`Webinar  ‍͏  ‍͏ ­ ‌ ‍ ‌ ‍ ‌ ‍ text`), undefined);
    assert.ok(content('Please confirm your pa​ss​word, ac​co​unt and in​vo​ice today'));
  });
});
