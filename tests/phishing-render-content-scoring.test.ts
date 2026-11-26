/**
 * How the rendered pages (Browserless) and the attachments' content analysis count in the phishing verdict. Each scenario
 * is an otherwise clean, authenticated message (a compromised mailbox is where this evidence matters most) with one link.
 */
import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { computeVerdict, type CheckRow, type Verdict } from '../shared/phishing/verdict';
import { parseSubmission } from '../shared/phishing/parse';
import { dedupeFindings, makeFinding } from '../shared/phishing/findings';
import { renderResult } from '../shared/phishing/renderedPage';
import { attachmentContentResult } from '../shared/phishing/attachmentContent';
import { analyzePage } from '../shared/pageAnalysis';
import { emptyPage, type PageCapture, type SandboxCaptureResult } from '../shared/pageCapture';
import type { UrlSignal } from '../shared/types';
import type { ContentReport } from '../shared/fileContent/types';
import type { CheckResult, Finding } from '../shared/phishing/types';

const HEADERS = `Received: from mail-ej1-f43.google.com (209.85.218.43) by DM6PR12MB1111.namprd12.prod.outlook.com (2603:10b6:5:1::2) with Microsoft SMTP Server; Wed, 4 Nov 2026 09:00:04 +0000
Authentication-Results: spf=pass (sender IP is 209.85.218.43) smtp.mailfrom=partner.example; dkim=pass (signature was verified) header.d=partner.example;dmarc=pass action=none header.from=partner.example;compauth=pass reason=100
Return-Path: <bounce@partner.example>
From: Alice Partner <alice@partner.example>
To: me@corp.example
Subject: Document
Date: Wed, 4 Nov 2026 09:00:00 +0000
Message-ID: <1@partner.example>
Content-Type: text/plain`;
const LINK = 'https://docs-share.evil.example/view';
const ok = (id: string): CheckRow => ({ id, label: id, status: 'complete', result: 'ok' });
const COMPLETE = [ok('sender.ip.1'), ok('sender.domain.1'), ok('sender.auth.1'), ok('sender.spf.1'), ok('urls.openphish'), ok('urls.provider.virustotal')];

const cap = (text = '', page = {}): PageCapture => ({
  requestedUrl: LINK, finalUrl: LINK, finalHost: 'docs-share.evil.example', status: 200, documents: [{ url: LINK, status: 200 }], title: 'Document', lang: 'en',
  meta: [], metaRefresh: null, canonical: null, headers: [], cookies: [], text, favicon: null, forms: [], iframes: [], links: { total: 0, externalHosts: [] },
  requests: [], hosts: [], downloads: [], tls: null, truncated: [], page: { ...emptyPage(), ...page },
} as unknown as PageCapture);
const captured = (signals: UrlSignal[], c = cap()): SandboxCaptureResult => ({ status: 'captured', reason: null, url: LINK, capturedAt: '2026-11-26T10:00:00.000Z', capture: c, signals, screenshot: null, providers: [], trace: null, closed: true, quota: null, rawHtml: null } as SandboxCaptureResult);
const sig = (id: string, severity: UrlSignal['severity'], over: Partial<UrlSignal> = {}): UrlSignal => ({ id, severity, source: 'sandbox', title: id, confidence: 'high', ...over });
const rendered = (signals: UrlSignal[], c?: PageCapture) => renderResult({ role: 'body', url: LINK }, { status: 'done', result: captured(signals, c) });

const DEVICE_CODE = cap(['Microsoft Teams', 'You have been invited to a secure meeting.', 'To join the meeting, enter this code at https://microsoft.com/devicelogin', 'HXQ4M8BTP', 'Copy code', 'Code expires in 14:59'].join('\n'),
  { actions: [{ kind: 'button', text: 'Copy code', target: null, targetHost: null, visible: true }] });
const PASSWORD = sig('sandbox-password-form', 'high', { group: 'sandbox-credential-form' });
const report = (findings: { rule: string; severity: 'high' | 'medium' | 'low'; title: string }[]) => ({ findings, urls: [], embedded: [], complete: true }) as unknown as ContentReport;
const FILE = { index: 0, filename: 'invoice.docm', sha256: 'a'.repeat(64) };

async function verdictWith(extra: { findings: Finding[]; checks: CheckResult[] }): Promise<Verdict> {
  const r = await parseSubmission({ headers: HEADERS, body: `Hi, please review the document here: ${LINK}\nThanks, Alice` } as never);
  return computeVerdict({ parse: r, findings: dedupeFindings([...r.findings, ...extra.findings]), checks: [...r.checks, ...COMPLETE, ...extra.checks], now: Date.parse('2026-11-26') });
}
const one = (x: { findings: Finding[]; check: CheckResult }) => ({ findings: x.findings, checks: [x.check] });

describe('rendered pages in the phishing verdict', () => {
  it('the baseline message is likely legitimate', async () => {
    assert.equal((await verdictWith({ findings: [], checks: [] })).label, 'likely_legitimate');
  });

  it('a conclusive combination on a rendered page is Malicious, as it is in URL Intelligence', async () => {
    const r = rendered(analyzePage(DEVICE_CODE, []).signals, DEVICE_CODE);
    const c = r.findings.find((f) => f.id === 'url_rendered_conclusive')!;
    assert.equal(c.severity, 'critical');
    assert.ok(c.evidence?.some((e) => /^A ✓/.test(e)) && c.evidence.some((e) => /^B ✓/.test(e)) && c.evidence.some((e) => /^C ✓/.test(e)), 'every signal is evidence');
    assert.ok(!r.findings.some((f) => f.severity === 'critical' && f.id !== 'url_rendered_conclusive'), 'the combination is not also folded into the trait finding');
    const v = await verdictWith(one(r));
    assert.equal(v.label, 'malicious');
    assert.equal(v.rule?.id, 'rendered_page_conclusive');
    assert.ok(v.risk >= 85);
    assert.ok(v.actions.some((a) => /entered credentials/.test(a)));
  });

  it('a partial combination is not conclusive and cannot make the message Malicious', async () => {
    const partial = cap(DEVICE_CODE.text!.replace('HXQ4M8BTP', 'XXXXXXXXX'), DEVICE_CODE.page);
    const r = rendered(analyzePage(partial, []).signals, partial);
    assert.ok(!r.findings.some((f) => f.id === 'url_rendered_conclusive'));
    assert.notEqual((await verdictWith(one(r))).label, 'malicious');
  });

  it('a forged combination (signals claimed, evidence missing) is re-validated away', async () => {
    const forged = sig('sandbox-conclusive-device-code', 'critical', { combination: { technique: 'device-code', name: 'Device code phishing', conclusive: true, missing: [], signals: [{ key: 'A', label: 'x', matched: true, evidence: '' }] } as never });
    const r = rendered([forged]);
    assert.ok(!r.findings.some((f) => f.id === 'url_rendered_conclusive'));
    assert.notEqual((await verdictWith(one(r))).label, 'malicious');
  });

  it('a credential form alone is Suspicious; with a lure it is Suspicious (high risk), never Malicious', async () => {
    const alone = await verdictWith(one(rendered([PASSWORD])));
    assert.equal(alone.label, 'suspicious');
    assert.equal(alone.highRisk, null);

    const withBrand = await verdictWith(one(rendered([PASSWORD, sig('sandbox-brand-title-microsoft', 'medium', { title: 'Page title names microsoft' })])));
    assert.equal(withBrand.label, 'suspicious');
    assert.equal(withBrand.highRisk?.id, 'rendered_credential_lure');
    assert.ok(withBrand.risk >= 75 && withBrand.risk < 85);

    const asks = makeFinding({ id: 'content_credential_request', dimension: 'content', severity: 'medium', title: 'Asks to sign in', detail: 'x', source: 'content-rules', exactness: 'exact', reliability: 'high' });
    const r = rendered([PASSWORD]);
    const withWording = await verdictWith({ findings: [...r.findings, asks], checks: [r.check] });
    assert.equal(withWording.highRisk?.id, 'rendered_credential_lure');
    assert.ok(withWording.actions.some((a) => /entered a password or code on the linked page/.test(a)));
  });

  it('other page traits count by severity: high is Suspicious, medium alone does not decide', async () => {
    assert.equal((await verdictWith(one(rendered([sig('sandbox-fake-captcha', 'high')])))).label, 'suspicious');
    assert.equal((await verdictWith(one(rendered([sig('sandbox-brand-title-microsoft', 'medium')])))).label, 'inconclusive');
  });
});

describe('attachment content analysis in the phishing verdict', () => {
  it('a high trait inside the file is Suspicious; a medium one does not decide alone', async () => {
    assert.equal((await verdictWith(attachmentContentResult(FILE, { status: 'done', report: report([{ rule: 'macro', severity: 'high', title: 'Macro runs automatically' }]) }))).label, 'suspicious');
    assert.equal((await verdictWith(attachmentContentResult(FILE, { status: 'done', report: report([{ rule: 'pdf', severity: 'medium', title: 'PDF opens a link' }]) }))).label, 'inconclusive');
  });

  it('a timed-out or crashed analysis counts as possible evasion and the file is a critical gap', async () => {
    const v = await verdictWith(attachmentContentResult(FILE, { status: 'stopped', stop: 'timeout' }));
    assert.ok(v.contributions.some((c) => c.findingId === 'attachment_content_traits' && c.counted > 0));
    assert.ok(v.gaps.some((g) => g.critical && /inside of the file was not read/.test(g.text)));
    assert.notEqual(v.label, 'likely_legitimate');
  });

  it('an analysis that could not start is a visible gap that blocks "likely legitimate", never an evasion finding', async () => {
    const x = attachmentContentResult(FILE, { status: 'stopped', stop: 'unavailable' });
    assert.deepEqual(x.findings, []);
    assert.equal(x.checks[0].status, 'skipped');
    const v = await verdictWith(x);
    assert.equal(v.label, 'inconclusive');
    assert.ok(v.gaps.some((g) => g.critical && /invoice\.docm: the inside of the file was not read/.test(g.text)));
    const notRun = await verdictWith(attachmentContentResult(FILE, { status: 'not_run', reason: 'No Web Worker support.' }));
    assert.equal(notRun.label, 'inconclusive');
  });
});
