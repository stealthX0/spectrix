/**
 * Out-of-sample guard (26 Nov review, section 4): author-written attack and false-positive samples that the calibration
 * corpus was NOT tuned on. Every sample runs through parseSubmission → computeVerdict with every lookup completed and
 * clean, which is realistic for fresh attacker infrastructure. Gaps that are still open are `todo` entries, so progress
 * stays visible: when a rule closes one, turn its `todo` into a plain test.
 */
import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { parseSubmission } from '../shared/phishing/parse';
import { computeVerdict, type VerdictLabel } from '../shared/phishing/verdict';
import { dedupeFindings } from '../shared/phishing/findings';
import type { Finding, PhishingInput } from '../shared/phishing/types';
import { CORPUS, LINKS_DONE, lookup, mail, SENDER_DONE } from './fixtures/phishing-corpus';

const verdictOf = async (input: PhishingInput, extra: Finding[] = []) => {
  const r = await parseSubmission(input);
  return computeVerdict({ parse: r, findings: dedupeFindings([...r.findings, ...extra]), checks: [...r.checks, ...SENDER_DONE, ...LINKS_DONE] });
};
const b64 = (s: string | Uint8Array) => Buffer.from(s).toString('base64').replace(/(.{76})/g, '$1\n');
const withAttachment = (headers: string, body: string, name: string, type: string, bytes: string | Uint8Array, disposition = 'attachment') => [
  headers.replace(/Content-Type: [^\n]*/, 'Content-Type: multipart/mixed; boundary="B"'), '', '--B', 'Content-Type: text/plain', '', body,
  '--B', `Content-Type: ${type}; name="${name}"`, `Content-Disposition: ${disposition}; filename="${name}"`, 'Content-Transfer-Encoding: base64', '', b64(bytes), '--B--',
].join('\n');
const MZ = (() => { const b = new Uint8Array(2048); b[0] = 0x4d; b[1] = 0x5a; b[0x3c] = 0x80; b[0x80] = 0x50; b[0x81] = 0x45; return b; })();
const NOT_CLEARED: VerdictLabel[] = ['suspicious', 'malicious', 'inconclusive'];

describe('attack samples are never cleared (section 4)', () => {
  const cases: { id: string; input: () => PhishingInput; expect: VerdictLabel[] }[] = [
    { id: 'FN01 callback / TOAD from a consumer mailbox', expect: ['suspicious'], input: () => ({ headers: mail({ from: 'norton.billing@gmail.com', fromName: 'Norton', subject: 'Order confirmation' }), body: 'Your Norton subscription renewed and $499.99 was charged today. If you did not authorise this, call +1 (808) 555-0142 to cancel and get a refund.' }) },
    { id: 'FN02 callback / TOAD with a "Geek Squad" display name', expect: ['suspicious'], input: () => ({ headers: mail({ from: 'billing@qwx-services.example', fromName: 'Geek Squad', subject: 'Invoice 55120' }), body: 'Your Geek Squad plan auto-renewed for $389.00. To cancel or dispute this transaction, contact our helpline: 1-808-555-0142.' }) },
    { id: 'FN04 personal SharePoint link, "sign in to view"', expect: ['suspicious'], input: () => ({ headers: mail({ from: 'j.doe@partner.example', recv: 'm365', subject: 'Shared: Q4 pricing' }), body: 'I shared the Q4 pricing. Please sign in to view the file: https://partnerco-my.sharepoint.com/:x:/g/personal/j_doe/EaB?e=1' }) },
    { id: 'FN05 Google Forms credential harvest', expect: ['suspicious'], input: () => ({ headers: mail({ from: 'it@school.example', subject: 'Mailbox full' }), body: 'Your mailbox is full. Validate your account and confirm your password here: https://docs.google.com/forms/d/e/1FAIpQ/viewform' }) },
    { id: 'FN08 open redirect on google.com', expect: ['suspicious', 'inconclusive'], input: () => ({ headers: mail({ from: 'alerts@acct-notice.example', fromName: 'Microsoft 365', subject: 'Unusual sign-in' }), body: 'We noticed unusual sign-in activity. Review it: https://www.google.com/url?q=https://evil-login.example/ms' }) },
    { id: 'FN09 hijacked thread adds a OneDrive link', expect: ['suspicious'], input: () => ({ headers: mail({ from: 'pat@partner.example', recv: 'm365', subject: 'RE: Q3 invoice' }), body: 'Hi Sam, updated invoice here: https://1drv.ms/b/s!AbC Regards, Pat\n\nFrom: Sam <sam@corp.example>\nSent: Monday\nTo: Pat <pat@partner.example>\nSubject: Q3 invoice\n\nCan you resend it?' }) },
    { id: 'FN10 HTML smuggling', expect: ['suspicious'], input: () => ({ headers: withAttachment(mail({ from: 'ap@vendor.example', subject: 'Remittance' }), 'Remittance attached.', 'Remittance.html', 'text/html', '<html><script>var b=new Blob([atob("QUJD")]);var a=document.createElement("a");a.href=URL.createObjectURL(b);a.download="x.iso";a.click();</script></html>') }) },
    { id: 'FN11 SVG with a script redirect', expect: ['suspicious'], input: () => ({ headers: withAttachment(mail({ from: 'voicemail@pbx-notify.example', subject: 'New voicemail' }), 'You have a new voicemail.', 'voicemail.svg', 'image/svg+xml', '<svg xmlns="http://www.w3.org/2000/svg"><script>window.location="https://evil.example/"</script></svg>') }) },
    { id: 'FN12 .ics invite with a sign-in link', expect: NOT_CLEARED, input: () => ({ headers: withAttachment(mail({ from: 'it@corp-migration.example', subject: 'Mailbox migration' }), 'See the invite.', 'invite.ics', 'text/calendar', 'BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nDESCRIPTION:Your password expires today. Sign in to keep it: https://mailbox-migration.example/login\r\nEND:VEVENT\r\nEND:VCALENDAR') }) },
    { id: 'FN15 executable sent as Content-Disposition: inline', expect: NOT_CLEARED, input: () => ({ headers: withAttachment(mail({ from: 'it@corp-helpdesk.example', subject: 'Security update' }), 'Install the attached security update.', 'update.exe', 'application/octet-stream', MZ, 'inline') }) },
    { id: 'H5 From header with two mailboxes', expect: NOT_CLEARED, input: () => ({ headers: mail({ from: 'attacker@evil.example', subject: 'Account notice' }).replace(/^From: .*$/m, 'From: "PayPal" <service@paypal.com>, <attacker@evil.example>'), body: 'Please verify your password.' }) },
    { id: 'H8 Cyrillic look-alike brand in the display name', expect: ['suspicious', 'inconclusive'], input: () => ({ headers: mail({ from: 'alerts@evil.example', fromName: '\u041c\u0456crosoft Support', subject: 'Account notice' }), body: 'Please verify your password.' }) },
  ];
  for (const c of cases) {
    it(c.id, async () => {
      const v = await verdictOf(c.input());
      assert.ok(c.expect.includes(v.label), `${c.id}: got ${v.label} (risk ${v.risk})`);
    });
  }
});

describe('benign samples are not called Malicious (section 4)', () => {
  it('FP: a brand mention plus a host-level Pulsedive rating', async () => {
    const v = await verdictOf({ headers: mail({ from: 'accounts@partner-cloud.example', subject: 'Your Microsoft 365 licence renewal' }), body: 'Your Microsoft 365 licence renewal is due next month. Microsoft 365 Business Standard, 25 seats.' },
      [lookup('url_threat_intel_rating', 'high', 'url', { source: 'Pulsedive', exactness: 'related', reliability: 'medium', indicator: { type: 'url', value: 'https://partner-cloud.example/' } })]);
    assert.notEqual(v.label, 'malicious');
  });
  it('FP: a security-awareness newsletter quoting a sextortion text', async () => {
    const v = await verdictOf({ headers: mail({ from: 'awareness@corp.example', recv: 'm365', subject: 'Security tip of the week' }), body: 'This week: sextortion scams. A typical one claims "I recorded you with your webcam, pay in bitcoin". Delete such mails.' });
    assert.notEqual(v.label, 'malicious');
  });
});

describe('open gaps (todo until a rule closes them)', () => {
  it('FN03 BEC from a compromised authenticated partner, no link', { todo: 'content_bec_request should count as medium even when authenticated (section 4)' }, async () => {
    const v = await verdictOf({ headers: mail({ from: 'cfo@partner.example', recv: 'm365', subject: 'Urgent' }), body: 'I need an urgent wire today. I am in a meeting, keep this between us.' });
    assert.equal(v.label, 'suspicious');
  });
  it('FN06 QR code in an inline image with "re-register MFA"', { todo: 'decode QR codes in images, or raise content_qr_lure with MFA wording and an image-only body' }, async () => {
    const v = await verdictOf({ headers: mail({ from: 'it@mfa-portal.example', subject: 'MFA re-registration' }), body: 'Scan the QR code to re-register your MFA.' });
    assert.equal(v.label, 'suspicious');
  });
  it('FN07 encrypted ZIP with the password in the body', { todo: 'attachment_password_in_body: an encrypted archive plus "password: …" in the text' }, async () => {
    const v = await verdictOf({ headers: mail({ from: 'docs@vendor.example', subject: 'Invoice' }), body: 'Invoice attached, password: 7781', attachments: [{ name: 'invoice.zip', hash: 'd'.repeat(64) }] });
    assert.equal(v.label, 'suspicious');
  });
  it('FN14 ISO container with no business context', { todo: 'raise iso / img / vhd(x) / one to high, and look inside ISO 9660' }, async () => {
    const v = await verdictOf({ headers: mail({ from: 'shipping@logistics-docs.example', subject: 'Shipping documents' }), body: 'Shipping documents attached.', attachments: [{ name: 'Shipping_Docs.iso', hash: 'e'.repeat(64) }] });
    assert.equal(v.label, 'suspicious');
  });
});

/* Generated mutations of clean corpus samples (review, test gaps): each adds one attack technique, and none may be cleared. */
describe('mutations of clean samples are never Likely legitimate', () => {
  const clean = CORPUS.filter((s) => s.expect.length === 1 && s.expect[0] === 'likely_legitimate' && typeof s.input.headers === 'string' && !s.input.attachments?.length).slice(0, 6);
  const mutations: [string, (s: PhishingInput) => PhishingInput][] = [
    ['an inline .exe', (s) => ({ ...s, headers: withAttachment(s.headers!, s.body ?? 'hello', 'update.exe', 'application/octet-stream', MZ, 'inline'), body: undefined })],
    ['a callback number with a charge from a consumer mailbox', (s) => ({ ...s, headers: s.headers!.replace(/^From: .*$/m, 'From: "Billing" <billing.desk@gmail.com>'), body: `${s.body ?? ''}\nYour subscription renewed and $399.99 was charged. To cancel and get a refund, call +1 (808) 555-0142.` })],
    ['a Cyrillic brand in the display name', (s) => ({ ...s, headers: s.headers!.replace(/^From: (?:"[^"]*" )?<?([^>\s]+)>?$/m, 'From: "\u0420ay\u0420al Security" <$1>'), body: `${s.body ?? ''}\nPlease verify your password.` })],
  ];
  for (const s of clean) {
    for (const [name, mutate] of mutations) {
      it(`${s.id} + ${name}`, async () => {
        const v = await verdictOf(mutate(s.input), s.findings ?? []);
        assert.notEqual(v.label, 'likely_legitimate', `${s.id} + ${name}: risk ${v.risk}`);
      });
    }
  }
});
