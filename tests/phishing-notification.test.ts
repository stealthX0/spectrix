/**
 * Fake signing / sharing notifications from a real (often compromised) mailbox, and requests that pose as the recipient's
 * own organisation. End to end on a real message (anonymised: tests/fixtures/eml/esign-lure-compromised-partner.eml), plus
 * the legitimate look-alikes that must stay quiet.
 */
import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { parseEmailFile } from '../src/lib/emailFile';
import { parseSubmission } from '../shared/phishing/parse';
import { computeVerdict, type CheckRow } from '../shared/phishing/verdict';
import { analyzeNotificationImpersonation, type NotificationInput } from '../shared/phishing/platform';

const ok = (id: string): CheckRow => ({ id, label: id, status: 'complete', result: 'ok' });
const link = (url: string, text: string | null) => ({ url, text, registrableDomain: new URL(url).hostname.split('.').slice(-2).join('.') });
const run = (over: Partial<NotificationInput>) => analyzeNotificationImpersonation({ subject: null, text: '', fromDomain: 'vendor.example', display: null, recipientDomains: ['acme.example'], links: [], ...over });
const ids = (fs: { id: string; severity: string }[]) => fs.map((f) => `${f.id}:${f.severity}`);

describe('real e-sign lure from a compromised partner mailbox', () => {
  it('is high-risk Suspicious although SPF, DKIM, DMARC and ARC all pass', async () => {
    const raw = readFileSync('tests/fixtures/eml/esign-lure-compromised-partner.eml', 'utf8');
    const file = await parseEmailFile(new File([raw], 'message.eml'));
    const r = await parseSubmission({ headers: file.headers, body: file.body });
    const v = computeVerdict({ parse: r, findings: r.findings, checks: [...r.checks, ok('sender.ip.x'), ok('sender.domain.x'), ok('urls.openphish'), ok('urls.provider.virustotal')], now: Date.parse('2026-11-20') });
    assert.equal(v.label, 'suspicious', `got ${v.label} (risk ${v.risk}): ${v.reasons.map((x) => x.title).join('; ')}`);
    assert.equal(v.highRisk?.id, 'notification_lure_pattern');
    const f = r.findings.find((x) => x.id === 'notification_platform_impersonation');
    assert.equal(f?.severity, 'high');
    assert.match(f!.title, /RSign.*View & Sign Document.*klclick1\.com/);
    assert.match(f!.detail, /click-tracking redirect/);
    assert.equal(r.findings.find((x) => x.id === 'content_claims_recipient_org')?.severity, 'high');
  });
});

describe('notification impersonation: what stays quiet', () => {
  const esign = 'Please review and sign the agreement in DocuSign.';
  it('a genuine DocuSign notification sent by DocuSign', () => {
    assert.deepEqual(run({ fromDomain: 'docusign.net', text: esign, links: [link('https://na3.docusign.net/Signing/x', 'REVIEW DOCUMENT')] }), []);
  });
  it('a partner who sends a real DocuSign link from their own mailbox, or forwards one', () => {
    assert.deepEqual(run({ text: esign, links: [link('https://na3.docusign.net/Signing/x', 'Review document')] }), []);
    assert.deepEqual(run({ subject: 'Fwd: Please DocuSign: contract', text: esign, links: [link('https://na3.docusign.net/Signing/x', 'View document')] }), []);
  });
  it('a partner sharing a file from their own SharePoint', () => {
    assert.deepEqual(run({ text: 'Sam shared a file with you on SharePoint.', links: [link('https://vendor.sharepoint.com/:b:/s/x', 'Open file')] }), []);
  });
  it('a message that only mentions a platform, without notification wording', () => {
    assert.deepEqual(run({ text: 'We moved our contracts from DocuSign to paper. Sign now if you like.', links: [link('https://shop.example/x', 'Open document')] }), []);
  });
  it('flags the button that leaves the platform (high) and a notification with no platform link (medium)', () => {
    assert.deepEqual(ids(run({ text: esign, links: [link('https://evil.example/x', 'Review Document'), link('https://na3.docusign.net/x', 'click here')] })), ['notification_platform_impersonation:high']);
    assert.deepEqual(ids(run({ text: esign, links: [link('https://evil.example/x', 'click here')] })), ['notification_platform_impersonation:medium']);
  });
});

describe('a request posing as the recipient\'s own organisation', () => {
  it('flags an address at the recipient\'s domain shown as the sender, or the recipient\'s name as the sign-off', () => {
    assert.deepEqual(ids(run({ text: 'From:\n\nAcme (cl@acme.example)\n\nTo: you' })), ['content_claims_recipient_org:high']);
    assert.deepEqual(ids(run({ text: 'Please see the policy.\n\nThank you,\nAcme\n000-000' })), ['content_claims_recipient_org:medium']);
  });
  it('ignores quoted reply headers, replies, ordinary sign-offs and internal mail', () => {
    assert.deepEqual(run({ text: 'Done.\n\nFrom: Jane Doe <j.doe@acme.example>\nSent: Monday\nTo: Sam\nSubject: x' }), []);
    assert.deepEqual(run({ subject: 'RE: order', text: 'From: Jane <j.doe@acme.example> wrote' }), []);
    assert.deepEqual(run({ text: 'See attached.\n\nThanks,\nSam Taylor' }), []);
    assert.deepEqual(run({ fromDomain: 'acme.example', text: 'From: Jane (j.doe@acme.example)\n\nThanks,\nAcme IT' }), []);
    assert.deepEqual(run({ text: 'An email from j.doe@acme.example bounced.' }), []);
  });
});
