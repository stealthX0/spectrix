/** Dashboard verdict area (Key Findings, Risk by Area, Reasoning) and the per-tab findings and counts. */
import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { createElement } from 'react';
import { renderToString } from 'react-dom/server';
import { parseSubmission } from '../shared/phishing/parse';
import { computeVerdict } from '../shared/phishing/verdict';
import { dedupeFindings, sortFindings } from '../shared/phishing/findings';
import { buildReport, caseIdOf, parseStoredReport, renderJson, renderMarkdown, renderTicketText } from '../shared/phishing/report';
import { summarizeReasoning } from '../shared/phishing/summary';
import { EXAMPLE_FORM, buildInput } from '../src/pages/phishing/formHelpers';
import { InvestigationDashboard, runOpenInGraph, threatTypeOf } from '../src/pages/phishing/InvestigationDashboard';
import { callUrlStage } from '../src/pages/phishing/hooks';
import { mail, SENDER_DONE, LINKS_DONE } from './fixtures/phishing-corpus';
import { areaStates, type AnalysisTab } from '../src/pages/phishing/OverviewParts';

const linkStub = { stage: null, busy: false, error: null, run: async () => {}, remaining: [], investigatedAt: null, settled: true, active: false };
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
    assert.match(overview, />Attachments(?:<!-- -->)?<span aria-hidden="true"><span[^>]*>2<\/span><\/span><span class="sr-only">, <!-- -->2 findings<\/span>/);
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

/* 26 Nov review (F-16, F-17): cancelled requests are not errors, and a failing hand-off never leaves the button stuck. */
describe('link-stage aborts and the graph hand-off', () => {
  it('a request cancelled with its own controller sets no error, even when a newer controller is current', async () => {
    const errors: string[] = [];
    const data: unknown[] = [];
    const stale = new AbortController();
    const current = new AbortController(); // what abort.current would point at after StrictMode's second mount
    const send = (signal: AbortSignal) => new Promise<never>((_, reject) => signal.addEventListener('abort', () => reject(Object.assign(new Error('signal is aborted without reason'), { name: 'AbortError' }))));
    const p = callUrlStage(send, stale.signal, { data: (d) => data.push(d), error: (m) => errors.push(m) });
    stale.abort();
    assert.equal(await p, null);
    assert.equal(errors.length, 0);
    assert.equal(current.signal.aborted, false);
    // a real failure on a live controller is still reported
    await callUrlStage(async () => { throw new Error('HTTP 500'); }, current.signal, { data: () => {}, error: (m) => errors.push(m) });
    assert.deepEqual(errors, ['HTTP 500']);
    // a response that arrives after its run was cancelled is dropped
    const late = new AbortController();
    const q = callUrlStage(async () => { late.abort(); return { ranked: [] } as never; }, late.signal, { data: (d) => data.push(d), error: (m) => errors.push(m) });
    assert.equal(await q, null);
    assert.equal(data.length, 0);
  });

  it('a throwing hand-off ends with a visible error and the button usable again', async () => {
    const states: { busy: boolean; error: string | null }[] = [];
    const deps = { handOff: () => {}, save: async () => {}, go: () => { throw new Error('must not navigate'); } };
    await runOpenInGraph(() => { throw new Error('mergeDelta failed'); }, (s) => states.push(s), deps);
    assert.deepEqual(states[0], { busy: true, error: null });
    assert.equal(states.at(-1)?.busy, false);
    assert.match(states.at(-1)?.error ?? '', /could not be opened: mergeDelta failed/);
    // a failing save is handled the same way
    states.length = 0;
    await runOpenInGraph(() => ({ id: 'g1' }) as never, (s) => states.push(s), { ...deps, save: async () => { throw new Error('quota exceeded'); } });
    assert.equal(states.at(-1)?.busy, false);
    assert.match(states.at(-1)?.error ?? '', /quota exceeded/);
    // and the happy path navigates
    let went = '';
    await runOpenInGraph(() => ({ id: 'g 2' }) as never, () => {}, { ...deps, go: (p) => { went = p; } });
    assert.equal(went, '/investigate/g%202');
  });
});

/* 26 Nov review (F-11, F-14, F-15): Case ID, accessible tabs, full-report print. */
describe('Case ID, tabs and print', () => {
  it('the Case ID comes from the report and is in every export', async () => {
    const f = await fixture();
    const report = buildReport({ verdict: f.verdict, findings: f.findings, checks: f.rows as never, parse: f.r, generatedAt: '2026-11-07T10:30:00Z', caseId: caseIdOf('h-mi8x3k2a-4f9q') });
    assert.equal(report.caseId, 'PHI-MI8X3K2A-4F9Q');
    assert.match(renderTicketText(report), /Case ID: PHI-MI8X3K2A-4F9Q/);
    assert.match(renderMarkdown(report), /Case ID: `PHI-MI8X3K2A-4F9Q`/);
    assert.equal(JSON.parse(renderJson(report)).caseId, 'PHI-MI8X3K2A-4F9Q');
    assert.equal(parseStoredReport(JSON.parse(renderJson(report)))?.caseId, 'PHI-MI8X3K2A-4F9Q');
    assert.equal(parseStoredReport({ ...JSON.parse(renderJson(report)), caseId: '<b>x</b>' })?.caseId, null, 'a stored Case ID is validated');
    const out = render({ ...f, report });
    assert.ok(out.includes('PHI-MI8X3K2A-4F9Q'), 'the dashboard shows the same Case ID');
  });

  it('the tab bar is a WAI-ARIA tablist whose tabs control labelled panels', async () => {
    const out = render(await fixture());
    assert.match(out, /role="tablist" aria-label="Detailed analysis sections"/);
    assert.match(out, /role="tab" id="ph-db-tab-overview" aria-selected="true" aria-controls="ph-db-panel-overview" tabindex="0"/);
    assert.match(out, /role="tab" id="ph-db-tab-urls" aria-selected="false" aria-controls="ph-db-panel-urls" tabindex="-1"/);
    for (const id of ['overview', 'sender', 'urls', 'attachments', 'domain', 'content', 'evidence']) assert.match(out, new RegExp(`role="tabpanel" id="ph-db-panel-${id}" aria-labelledby="ph-db-tab-${id}"`), id);
    assert.ok(out.includes('class="ph-tablist'), 'the print CSS hides the tab bar');
  });

  it('printing renders the whole report (ReportView), and the interactive dashboard is hidden in print', async () => {
    const out = render(await fixture());
    const print = out.slice(out.indexOf('ph-print-report'), out.indexOf('Email Investigation Dashboard'));
    assert.match(print, /hidden print:block/);
    assert.ok(print.includes('full report (defanged)'), 'ReportView is rendered for print');
    assert.match(print, /Findings \(/);
    assert.match(print, /Checks \(/);
    assert.match(out, /<header class="[^"]*print:hidden/);
  });
});
