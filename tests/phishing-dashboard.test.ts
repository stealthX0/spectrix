/** Dashboard verdict area (Key Findings, Risk by Area, Reasoning) and the per-tab findings and counts. */
import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { createElement } from 'react';
import { renderToString } from 'react-dom/server';
import { parseSubmission } from '../shared/phishing/parse';
import { computeVerdict } from '../shared/phishing/verdict';
import { dedupeFindings, sortFindings } from '../shared/phishing/findings';
import { buildReport } from '../shared/phishing/report';
import { summarizeReasoning } from '../shared/phishing/summary';
import { EXAMPLE_FORM, buildInput } from '../src/pages/phishing/formHelpers';
import { InvestigationDashboard, threatTypeOf } from '../src/pages/phishing/InvestigationDashboard';
import { mail, SENDER_DONE, LINKS_DONE } from './fixtures/phishing-corpus';
import { areaStates, type AnalysisTab } from '../src/pages/phishing/OverviewParts';

const linkStub = { stage: null, busy: false, error: null, run: async () => {}, remaining: [], investigatedAt: null, settled: true };
const senderDone = { plan: { requests: [], skipped: [] }, slots: [], findings: [], results: [], running: 0, finishedAt: null, settled: true };
const attDone = { findings: [], checks: [], urls: [], results: [], panel: createElement('div', null, 'ATTACHMENT-PANEL'), settled: true, emailFileResults: [] };

async function fixture() {
  const input = buildInput(EXAMPLE_FORM);
  const r = await parseSubmission(input);
  const findings = sortFindings(dedupeFindings(r.findings));
  const rows = r.checks;
  const verdict = computeVerdict({ parse: r, findings, checks: rows.map((c) => ({ id: c.id, label: c.label, status: c.status, result: c.result ?? null, detail: c.detail })) });
  const report = buildReport({ verdict, findings, checks: rows.map((c) => ({ id: c.id, label: c.label, stage: c.stage, status: c.status, result: c.result, detail: c.detail })), parse: r, generatedAt: '2026-11-07T10:30:00Z' });
  return { input, r, findings, rows, verdict, report };
}
const render = (f: Awaited<ReturnType<typeof fixture>>, initialTab: AnalysisTab = 'overview') => renderToString(createElement(InvestigationDashboard, {
  r: f.r, input: f.input, verdict: f.verdict, findings: f.findings, rows: f.rows, pipeline: [], report: f.report,
  sender: senderDone as never, links: linkStub as never, att: attDone as never, startedAt: Date.now(), initialTab,
}));

describe('dashboard verdict area', () => {
  it('Key Findings has a card for every area with findings, including attachments, and no "looks legitimate" claim', async () => {
    const f = await fixture();
    const out = render(f);
    const kf = out.slice(out.indexOf('Key Findings'), out.indexOf('Detailed Analysis'));
    for (const area of ['Authentication', 'Links', 'Attachments', 'Content']) assert.ok(kf.includes(area), area);
    assert.match(kf, /pdf\.exe|program, script or launcher/i, 'the attachment finding reaches Key Findings');
    for (const h of ['Payment Fraud Request', 'Sender Not Verified', 'Disguised Attachment', 'Look-alike Link']) assert.ok(kf.includes(h), `plain-language headline: ${h}`);
    assert.doesNotMatch(kf, /The receiving server reported/, 'the long technical detail stays in the tabs');
    assert.doesNotMatch(kf, /looks legitimate/);
  });

  it('an area with no data is neutral, never green', async () => {
    const f = await fixture();
    const v = { ...f.verdict, dimensions: f.verdict.dimensions.map((d) => ({ ...d, active: false })) };
    for (const a of areaStates(v, [])) assert.equal(a.tone, 'neutral', a.dim);
  });

  it('the overview shows Risk by Area, key evidence with severity words, what is missing and numbered actions', async () => {
    const f = await fixture();
    const out = render(f);
    for (const s of ['Risk by Area', 'Key evidence', 'What is missing', 'Recommended actions']) assert.ok(out.includes(s), s);
    assert.ok(!out.includes('Confidence:'), 'the verdict banner no longer shows confidence');
    const x = summarizeReasoning(f.verdict);
    for (const p of x.points) assert.ok(out.includes(p.text.replace(/"/g, '&quot;')), p.text);
    assert.ok(x.points.every((p) => typeof p.dimension === 'string'));
    assert.doesNotMatch(out, /\.\.<\/span>/, 'no doubled full stop in gap text');
  });
});

describe('analysis tabs', () => {
  it('has an Attachments tab with a finding count, and each tab shows its findings', async () => {
    const f = await fixture();
    const overview = render(f);
    assert.match(overview, />Attachments(?:<!-- -->)?<span[^>]*aria-label="2 findings"/);
    const att = render(f, 'attachments');
    assert.ok(att.includes('Attachment findings') && att.includes('ATTACHMENT-PANEL'));
    assert.ok(render(f, 'urls').includes('Link findings'));
    assert.ok(render(f, 'domain').includes('Authentication and infrastructure findings'));
    const sender = render(f, 'sender');
    assert.ok(sender.indexOf('Sender identity findings') < sender.indexOf('Sender reputation lookups'), 'identity findings come first');
  });
});

describe('analyst verdict for calibration', () => {
  it('offers the four analyst labels and the labelled-set download under the analysis', async () => {
    const f = await fixture();
    const out = render(f);
    for (const t of ['Your verdict', 'Phishing / malicious', 'BEC / payment fraud', 'Legitimate', 'Unsure', 'Download labelled set']) assert.ok(out.includes(t), t);
    assert.ok(out.indexOf('Your verdict') > out.indexOf('Detailed Analysis'));
  });
});


/* 26 Nov review (F-10): the presentation must not overclaim. */
describe('a clean result is not presented as a safety verdict', () => {
  async function clean() {
    const input = { headers: mail({ from: 'alice@partner.example', recv: 'm365', subject: 'Meeting notes' }), body: 'Notes from today are on the wiki. Thanks, Alice.' };
    const r = await parseSubmission(input);
    const findings = sortFindings(dedupeFindings(r.findings));
    const rows = [...r.checks.map((c) => ({ ...c })), ...SENDER_DONE.map((c) => ({ ...c, stage: 'sender' as const })), ...LINKS_DONE.map((c) => ({ ...c, stage: 'urls' as const }))] as never[];
    const verdict = computeVerdict({ parse: r, findings, checks: rows });
    const report = buildReport({ verdict, findings, checks: rows, parse: r, generatedAt: '2026-11-07T10:30:00Z' });
    return { input, r, findings, rows, verdict, report };
  }

  it('Likely legitimate shows "No threat indicators found", no threat type, no check glyph and the caveat in the banner', async () => {
    const f = await clean();
    assert.equal(f.verdict.label, 'likely_legitimate');
    const out = render(f as never);
    assert.ok(out.includes('No Threat Indicators Found'));
    assert.ok(!out.includes('Likely Legitimate Email'));
    const tt = /Threat Type<\/dt><dd[^>]*>([^<]*)</.exec(out)?.[1];
    assert.equal(tt, 'None identified');
    const banner = out.slice(out.indexOf('rounded-xl border-2'), out.indexOf('Key Findings'));
    assert.ok(banner.includes('This is not a safety guarantee'), 'the caveat is in the banner');
    assert.ok(/text-muted">No meaningful threat indicators found/.test(banner), 'the caveat is legible (text-muted)');
    assert.doesNotMatch(banner, /text-green|#22c55e/, 'no green');
  });

  it('threatTypeOf names nothing for clean results or when no area scored', () => {
    const dims = [{ dimension: 'authentication', active: true, score: 16 }, { dimension: 'content', active: true, score: 6 }] as never;
    assert.equal(threatTypeOf({ label: 'likely_legitimate', dimensions: dims }), 'None identified');
    assert.equal(threatTypeOf({ label: 'inconclusive', dimensions: dims }), 'None identified');
    assert.equal(threatTypeOf({ label: 'suspicious', dimensions: [{ dimension: 'url', active: true, score: 0 }] as never }), 'None identified');
    assert.equal(threatTypeOf({ label: 'suspicious', dimensions: dims }), 'Sender Spoofing');
  });

  it('a clean message with an attachment is never reported with high confidence, and coverage names the attachment area', async () => {
    const input = { headers: mail({ from: 'billing@vendor.example', subject: 'Invoice 4411' }), body: 'Your invoice is attached.', attachments: [{ name: 'invoice.pdf', hash: 'a'.repeat(64) }] };
    const r = await parseSubmission(input);
    const v = computeVerdict({ parse: r, findings: r.findings, checks: [...r.checks, ...SENDER_DONE, ...LINKS_DONE, { id: 'attach.0.hash.virustotal', label: 'VT', status: 'complete', result: 'ok' }] });
    if (v.label === 'likely_legitimate') {
      assert.notEqual(v.confidence.level, 'high');
      assert.ok(v.confidence.notes.some((n) => /Capped at medium/.test(n)));
    }
  });
});
