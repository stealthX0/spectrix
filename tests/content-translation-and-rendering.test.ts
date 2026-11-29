/**
 * Machine translation of a file's wording (File page and phishing attachments), the phishing page's attachment content
 * analysis, attachment URLs in the link stage, and the rendered-page (Browserless) stage.
 */
import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { analyzeContentWithWording } from '../shared/fileContent/analyze';
import { applyWordingTranslation, wordingFindings, type FileTranslateResponse, type FileTranslation } from '../shared/fileContent/wording';
import type { ContentFinding, ContentReport, UrlRecord } from '../shared/fileContent/types';
import { attachmentContentResult, rankedAttachmentUrls } from '../shared/phishing/attachmentContent';
import { RENDER_MAX, pickRenderTargets, renderResult, renderVerdict, type RenderTarget } from '../shared/phishing/renderedPage';
import { CREDENTIAL_GROUP } from '../shared/pageAnalysis';
import type { SandboxCaptureResult } from '../shared/pageCapture';
import { embeddedAttachmentParts, parseSubmission } from '../shared/phishing/parse';
import { computeVerdict } from '../shared/phishing/verdict';
import { pointsFor } from '../shared/phishing/verdictRules';
import { assembleUrlStage, triageLinks, validateUrlRequest } from '../shared/phishing/urlTriage';
import { translateWording, type FileTranslateDeps } from '../src/lib/fileTranslate';
import { lookupOrder } from '../src/pages/phishing/hooks';
import { BUSY_RETRY_MS, NOT_OPTED_IN, RECIPIENT_NOTE, captureUrl, renderRefusal, runRenders, startRows, withRecipientNote, type RenderRow } from '../src/pages/phishing/renderStage';
import { onRequestPost as translateHandler } from '../worker/api/file/translate';
import { costFor } from '../worker/_lib/ratelimit';
import { ctxFor, jsonRes, mockFetch } from './helpers';

const enc = (s: string) => new TextEncoder().encode(s);
const RU = 'Уважаемый клиент, ваша учетная запись будет заблокирована в течение 24 часов. Подтвердите пароль немедленно по ссылке ниже, чтобы избежать закрытия аккаунта.';
const EN = 'Dear customer, your account will be blocked within 24 hours. Confirm your password immediately using the link below to avoid closing the account.';
const titles = (f: ContentFinding[]) => f.map((x) => x.title);
const SHARE = 'https://contoso365-my.sharepoint.com/:f:/r/personal/accounts_contoso_example/_layouts/15/onedrive.aspx?id=%2fpersonal%2fDocuments&share=cgp87Ua18nA1SL3Qvq-zpfYvEgUD&xsdata=MDV8MDJ8YWxpY2VAY29ycC5leGFtcGxlfDE2&sdata=dGVzdDEyMzQ1Njc4OTA#top';
const translated = (over: Partial<FileTranslation> = {}): FileTranslation => ({ status: 'translated', engine: 'azure', language: { code: 'ru', name: 'Russian' }, text: EN, detail: 'Machine-translated from Russian to English by Azure Translator before the wording rules ran.', ...over });

describe('file wording: foreign-language text is translated, then analysed', () => {
  it('the analysis hands back the foreign-language text (kept out of the report) and marks the wording not analysed', async () => {
    const { report, wording } = await analyzeContentWithWording(enc(RU), 'notice.txt');
    assert.ok(wording, 'wording source returned');
    assert.ok(wording!.language.code && wording!.language.code !== 'en', String(wording!.language.code));
    assert.ok(wording!.text.includes('Подтвердите'));
    assert.ok(titles(report.findings).some((t) => /Wording could not be analysed \(/.test(t)));
    assert.ok(!('wording' in report), 'the text to translate is not part of the report (exports never carry it)');
    assert.equal(report.complete, false);
  });

  it('English text needs no translation', async () => {
    const { wording } = await analyzeContentWithWording(enc(EN), 'en.txt');
    assert.equal(wording, null);
  });

  it('a translation reruns the wording rules on the English text and clears the gap', async () => {
    const { report, wording } = await analyzeContentWithWording(enc(RU), 'notice.txt');
    const after = applyWordingTranslation(report, wording!, translated());
    const t = titles(after.findings);
    assert.ok(t.some((x) => /Wording machine-translated from Russian \(Azure Translator\)/.test(x)), t.join(' | '));
    assert.ok(t.some((x) => /^Wording typical of phishing \(translated from Russian\)/.test(x)), t.join(' | '));
    assert.ok(!t.some((x) => /could not be analysed/.test(x)));
    assert.equal(after.complete, true);
    assert.equal(after.stats.findings, after.findings.length);
  });

  it('a failed translation keeps "could not be analysed", with the reason, and the report stays partial', async () => {
    const { report, wording } = await analyzeContentWithWording(enc(RU), 'notice.txt');
    const after = applyWordingTranslation(report, wording!, { status: 'unavailable', language: { code: 'ru', name: 'Russian' }, detail: 'Azure Translator: not configured (no AZURE_TRANSLATOR_KEY).' });
    const f = after.findings.find((x) => /could not be analysed/.test(x.title));
    assert.ok(f?.partial);
    assert.match(f!.detail ?? '', /not configured/);
    assert.match(f!.detail ?? '', /does NOT mean the content is clean/);
    assert.equal(after.complete, false);
  });

  it('wordingFindings without a translation behaves like the content rule', () => {
    assert.ok(titles(wordingFindings('x.txt', RU, 0)).some((t) => /could not be analysed/.test(t)));
    assert.deepEqual(wordingFindings('x.txt', 'short', 0), []);
  });
});

describe('translateWording (browser): Azure first, the on-device translator as fallback', () => {
  const req = { source: 'ru', languageName: 'Russian', pieces: ['кусок'], partial: false };
  const res = (o: Partial<FileTranslateResponse>): FileTranslateResponse => ({ status: 'unavailable', language: { code: 'ru', name: 'Russian' }, partial: false, detail: 'Azure Translator: rate limit reached.', attempts: [], ...o });
  const deps = (server: FileTranslateDeps['server'], o: Partial<FileTranslateDeps> = {}): FileTranslateDeps => ({
    server, hasBrowser: () => false, browserName: () => 'Chrome',
    browser: async () => ({ ok: false, reason: 'needs_download', detail: 'needs a download' }), ...o,
  });
  const src = { language: { code: 'ru', name: 'Russian' }, text: RU };

  it('uses the server translation', async () => {
    const sent: string[] = [];
    const t = await translateWording(src, deps(async (text) => { sent.push(text); return res({ status: 'translated', engine: 'azure', text: EN, detail: 'by Azure' }); }));
    assert.equal(t.status, 'translated');
    assert.equal(t.text, EN);
    assert.deepEqual(sent, [RU]);
  });
  it('sends at most 20,000 characters and says so', async () => {
    let len = 0;
    const t = await translateWording({ ...src, text: 'я '.repeat(15_000) }, deps(async (text) => { len = text.length; return res({ status: 'translated', engine: 'azure', text: 'x', detail: 'ok' }); }));
    assert.equal(len, 20_000);
    assert.equal(t.partial, true);
  });
  it('falls back to the browser translator when the server returns a request', async () => {
    const t = await translateWording(src, deps(async () => res({ request: req }), { hasBrowser: () => true, browser: async () => ({ ok: true, value: { engine: 'browser', source: 'ru', pieces: req.pieces, out: ['EN text'] } }) }));
    assert.equal(t.status, 'translated');
    assert.equal(t.engine, 'browser');
    assert.match(t.detail, /Chrome's built-in translator/);
    assert.match(t.detail, /rate limit/);
  });
  it('a browser translator that never answers is given up on, so the report is not held for ever', async () => {
    const t = await translateWording(src, deps(async () => res({ request: req }), { hasBrowser: () => true, browserTimeoutMs: 20, browser: () => new Promise(() => {}) }));
    assert.equal(t.status, 'unavailable');
    assert.match(t.detail, /did not answer/);
  });
  it('reports why nothing translated, never throws for a failed request', async () => {
    const noBrowser = await translateWording(src, deps(async () => res({ request: req })));
    assert.equal(noBrowser.status, 'unavailable');
    assert.match(noBrowser.detail, /no built-in translator/);
    const needsDownload = await translateWording(src, deps(async () => res({ request: req }), { hasBrowser: () => true }));
    assert.match(needsDownload.detail, /needs a download/);
    const down = await translateWording(src, deps(async () => { throw new Error('HTTP 500'); }));
    assert.equal(down.status, 'unavailable');
    assert.match(down.detail, /HTTP 500/);
  });
});

describe('POST /api/file/translate', () => {
  const call = async (body: unknown, env: Record<string, unknown> = {}) => {
    const res = await translateHandler(ctxFor('/api/file/translate', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body), env }));
    return { status: res.status, body: await res.json() as { data: FileTranslateResponse } };
  };
  const quiet = async <T,>(fn: () => Promise<T>): Promise<T> => { const orig = console.log; console.log = () => {}; try { return await fn(); } finally { console.log = orig; } };

  it('translates with Azure Translator and returns the English text; the key never appears in the response', async () => {
    const seen: string[] = [];
    const m = mockFetch([(url, init) => {
      if (!url.hostname.endsWith('cognitive.microsofttranslator.com')) return undefined;
      const b = JSON.parse(String(init?.body)) as { Text: string }[];
      seen.push(...b.map((x) => x.Text));
      return jsonRes(b.map(() => ({ translations: [{ text: EN, to: 'en' }] })));
    }]);
    try {
      const r = await quiet(() => call({ text: RU }, { AZURE_TRANSLATOR_KEY: 'test-azure-key-not-real' }));
      assert.equal(r.status, 200);
      assert.equal(r.body.data.status, 'translated');
      assert.equal(r.body.data.engine, 'azure');
      assert.ok(r.body.data.text?.includes('Dear customer'));
      assert.ok(seen.join(' ').includes('Подтвердите'));
      assert.ok(!JSON.stringify(r.body).includes('test-azure-key-not-real'));
    } finally { m.restore(); }
  });
  it('without a key: a visible "not configured" attempt and the pieces for the browser, nothing sent', async () => {
    const m = mockFetch([]);
    try {
      const r = await call({ text: RU });
      assert.equal(r.body.data.status, 'unavailable');
      assert.match(r.body.data.attempts[0]?.detail ?? '', /not configured/);
      assert.ok(r.body.data.request?.pieces.length);
      assert.equal(r.body.data.text, undefined);
      assert.equal(m.calls.length, 0);
    } finally { m.restore(); }
  });
  it('rejects bad input', async () => {
    assert.equal((await call({})).status, 400);
    assert.equal((await call({ text: '   ' })).status, 400);
    assert.equal((await call({ text: 'я'.repeat(20_001) })).status, 400);
  });
  it('has its own rate-limit cost', () => assert.equal(costFor('/api/file/translate'), 2));
});

/* ---------------------------------------------------------------- phishing: attachment content */

const report = (findings: ContentFinding[], urls: UrlRecord[] = [], complete = true): ContentReport => ({
  version: 1, name: 'a.docm', size: 10, sha256: 'a'.repeat(64), kind: 'ooxml', typeLabel: 'Office Open XML document', entries: [], findings, urls, urlTotal: urls.length, urlsCut: 0, urlsRejected: 0,
  embedded: [], notOpened: [], truncated: [], excerpt: '', stats: { files: 1, urls: urls.length, findings: findings.length, bytesRead: 10, ms: 1 }, complete,
});
const url = (u: string, rank: number): UrlRecord => ({ url: u, host: new URL(u).hostname, sources: [{ entry: 'a', kind: 'hyperlink' }], hits: 1, rank, reasons: [], hasUserinfo: false });
const subject = { index: 0, filename: 'invoice.docm', sha256: 'b'.repeat(64) };

describe('phishing attachments: content analysis findings and checks', () => {
  it('structural traits fold into one finding at the worst severity; lure wording into another', () => {
    const r = report([
      { rule: 'macro-exec', severity: 'high', title: 'Macro runs a program' },
      { rule: 'macro-auto', severity: 'medium', title: 'Macro runs on open' },
      { rule: 'lure-wording', severity: 'medium', title: 'Wording typical of phishing: Urgency', evidence: [{ entry: 'a', excerpt: 'Urgency: act now' }] },
      { rule: 'completeness', severity: 'info', title: 'note' },
      { rule: 'url-enrichment', severity: 'high', title: 'link is malicious' },
    ]);
    const { findings, checks } = attachmentContentResult(subject, { status: 'done', report: r });
    const traits = findings.find((f) => f.id === 'attachment_content_traits')!;
    assert.equal(traits.severity, 'high');
    assert.equal(traits.dimension, 'attachment');
    assert.deepEqual(traits.indicator, { type: 'hash', value: subject.sha256 });
    assert.match(traits.title, /\+1 more/);
    assert.ok(!traits.evidence!.some((e) => /link is malicious/.test(e)), 'lookup results are reported by their own stage');
    const lure = findings.find((f) => f.id === 'attachment_lure_wording')!;
    assert.equal(lure.severity, 'medium');
    assert.equal(findings.length, 2);
    assert.equal(checks[0].id, 'attach.0.content');
    assert.equal(checks[0].status, 'complete');
    assert.match(checks[0].result ?? '', /3 traits, highest high/);
  });
  it('an analysis that timed out is suspicious and a failed step; a cancelled one is a skipped step', () => {
    const t = attachmentContentResult(subject, { status: 'stopped', stop: 'timeout' });
    assert.equal(t.findings[0].id, 'attachment_content_traits');
    assert.equal(t.findings[0].severity, 'medium');
    assert.equal(t.checks[0].status, 'failed');
    const c = attachmentContentResult(subject, { status: 'stopped', stop: 'cancelled' });
    assert.equal(c.findings.length, 0);
    assert.equal(c.checks[0].status, 'skipped');
    assert.equal(attachmentContentResult(subject, { status: 'not_run', reason: 'no worker' }).checks[0].status, 'skipped');
  });
  it('no traits is a complete check, never a finding; partial results say so', () => {
    const { findings, checks } = attachmentContentResult(subject, { status: 'done', report: report([], [], false) });
    assert.equal(findings.length, 0);
    assert.equal(checks[0].result, 'no suspicious traits found');
    assert.match(checks[0].detail ?? '', /Partial/);
  });
  it('the wording translation is its own visible row: complete when translated, failed when not', () => {
    const ok = attachmentContentResult(subject, { status: 'done', report: report([]), translation: translated() });
    assert.equal(ok.checks.find((c) => c.id === 'attach.0.translate')?.status, 'complete');
    const bad = attachmentContentResult(subject, { status: 'done', report: report([]), translation: { status: 'unavailable', language: { code: 'ru', name: 'Russian' }, detail: 'no key' } });
    const row = bad.checks.find((c) => c.id === 'attach.0.translate')!;
    assert.equal(row.status, 'failed');
    assert.match(row.result ?? '', /Russian: not translated/);
  });
  it('scores: the new ids are mapped, and a high content trait raises the verdict score', async () => {
    assert.equal(pointsFor({ id: 'attachment_content_traits', severity: 'high' } as never).points, 18);
    assert.equal(pointsFor({ id: 'url_rendered_credential_form', severity: 'high' } as never).mapped, true);
    const parse = await parseSubmission({ headers: 'From: a@example.com\nTo: b@example.org\nSubject: hi\nDate: Tue, 3 Nov 2026 18:04:00 +0000\n', body: 'hello' });
    const base = computeVerdict({ parse, findings: parse.findings, checks: parse.checks });
    const extra = attachmentContentResult(subject, { status: 'done', report: report([{ rule: 'macro-exec', severity: 'high', title: 'Macro runs a program' }]) }).findings;
    const withContent = computeVerdict({ parse, findings: [...parse.findings, ...extra], checks: parse.checks });
    assert.ok(withContent.risk > base.risk, `${withContent.risk} > ${base.risk}`);
  });
  it('attachment URLs are merged by rank across files, without duplicates', () => {
    const list = rankedAttachmentUrls([report([], [url('https://a.example/1', 40), url('https://b.example/', 90)]), report([], [url('https://c.example/', 70), url('https://b.example/', 30)])]);
    assert.deepEqual(list.map((u) => u.url), ['https://b.example/', 'https://c.example/', 'https://a.example/1']);
  });
  it('the attachments of a pasted raw message line up with the parse result (embedded first)', async () => {
    const b64 = Buffer.from('hello attachment').toString('base64');
    const raw = ['From: a@example.com', 'To: b@example.org', 'Subject: x', 'MIME-Version: 1.0', 'Content-Type: multipart/mixed; boundary="B"', '', '--B', 'Content-Type: text/plain', '', 'body', '--B',
      'Content-Type: text/plain; name="notes.txt"', 'Content-Disposition: attachment; filename="notes.txt"', 'Content-Transfer-Encoding: base64', '', b64, '--B--', ''].join('\n');
    const parts = embeddedAttachmentParts({ headers: raw });
    const r = await parseSubmission({ headers: raw });
    assert.equal(parts[0]?.filename, 'notes.txt');
    assert.equal(r.attachments[0]?.filename, 'notes.txt');
    assert.equal(new TextDecoder().decode(parts[0]!.bytes!), 'hello attachment');
  });
});

/* ---------------------------------------------------------------- link stage and rendered pages */

const stage = (links: { url: string; sources: ('text' | 'sender' | 'attachment' | 'anchor')[] }[]) => {
  const { items, claimed } = triageLinks(links.map((l) => ({ ...l, text: null, count: 1 })), { senderDomains: [], claimedBrands: [], claimedDomains: [] });
  return assembleUrlStage({ ranked: items.map(({ parsed: _p, ...rest }) => rest), lookups: {}, lookupErrors: {}, openphish: { status: 'skipped', feedSize: null, fetchedAt: null }, claimedBrands: claimed, deepCandidates: items.map((i) => i.url), deepChecked: [], skipped: [], merged: 0, truncated: false, maxDeep: 1 });
};

describe('attachment URLs in the link stage', () => {
  it('"attachment" is an accepted link source and is named as a ranking reason', () => {
    const v = validateUrlRequest({ links: [{ url: 'https://evil.example/x', sources: ['attachment'] }] });
    assert.ok(v.ok && v.value.links[0].sources?.includes('attachment'));
    const st = stage([{ url: 'https://evil.example/x', sources: ['attachment'] }]);
    assert.ok(st.ranked[0].reasons.includes('Found inside an attachment'));
  });
  it('full lookups go to the top attachment URL, the sender domain and the top body link first', () => {
    const st = stage([
      { url: 'https://xyz.example/', sources: ['sender'] },
      { url: 'https://body-one.example/login', sources: ['anchor'] },
      { url: 'https://body-two.example/', sources: ['text'] },
      { url: 'https://attach.example/payload?utm_source=x', sources: ['attachment'] },
    ]);
    const order = lookupOrder(st, 'https://attach.example/payload');
    assert.equal(order[0], st.ranked.find((l) => l.sources.includes('attachment'))!.url);
    assert.equal(order[1], 'https://xyz.example/');
    assert.ok(order.indexOf(st.ranked.find((l) => l.sources.includes('anchor') || l.sources.includes('text'))!.url) === 2);
    const done = { ...st, lookups: { [order[0]]: {} as never } };
    assert.ok(!lookupOrder(done, 'https://attach.example/payload').includes(order[0]), 'a link looked up already is not repeated');
  });
});

describe('rendered pages (Browserless): at most 3, in priority order', () => {
  it('picks the top attachment link, the sender domain and the top body link, each once', () => {
    const ranked = [
      { url: 'https://xyz.example/', sources: ['sender' as const] },
      { url: 'https://attach.example/a', sources: ['attachment' as const] },
      { url: 'https://body.example/', sources: ['anchor' as const] },
      { url: 'https://body2.example/', sources: ['text' as const] },
    ];
    const t = pickRenderTargets(ranked, 'https://attach.example/a');
    assert.deepEqual(t.map((x) => x.role), ['attachment', 'sender', 'body']);
    assert.deepEqual(t.map((x) => x.url), ['https://attach.example/a', 'https://xyz.example/', 'https://body.example/']);
    assert.ok(t.length <= RENDER_MAX);
    assert.deepEqual(pickRenderTargets([{ url: 'https://only.example/', sources: ['sender', 'anchor'] }], null).map((x) => x.role), ['sender'], 'one URL is rendered once');
    assert.deepEqual(pickRenderTargets([], 'https://attach.example/a'), []);
  });

  const captured = (signals: SandboxCaptureResult['signals'], over: Partial<SandboxCaptureResult> = {}): SandboxCaptureResult => ({ status: 'captured', reason: null, url: 'https://evil.example/', capturedAt: '2026-11-26T00:00:00Z', capture: null, signals, screenshot: null, providers: [], trace: null, closed: true, quota: null, rawHtml: null, ...over });
  const target: RenderTarget = { role: 'body', url: 'https://evil.example/' };

  it('turns a credential form into a finding and the verdict line; other traits into a second finding', () => {
    const r = renderResult(target, { status: 'done', result: captured([
      { id: 'cred', severity: 'high', source: 'sandbox', title: 'Password form posts to another site', group: CREDENTIAL_GROUP, confidence: 'high' },
      { id: 'kit', severity: 'medium', source: 'sandbox', title: 'Phishing kit script' },
      { id: 'n', severity: 'info', source: 'sandbox', title: 'note' },
    ]) });
    const cred = r.findings.find((f) => f.id === 'url_rendered_credential_form')!;
    assert.equal(cred.severity, 'high');
    assert.equal(cred.reliability, 'high');
    assert.deepEqual(cred.indicator, { type: 'url', value: target.url });
    assert.equal(r.findings.find((f) => f.id === 'url_rendered_page_signal')?.severity, 'medium');
    assert.equal(r.check.status, 'complete');
    assert.equal(r.check.id, 'urls.render.body');
    assert.match(r.check.result ?? '', /credential form/);
  });
  it('a clean page adds nothing and is never called safe; skipped and failed renders are visible rows', () => {
    const clean = renderResult(target, { status: 'done', result: captured([]) });
    assert.equal(clean.findings.length, 0);
    assert.match(renderVerdict([]).text, /not proof of safety/);
    assert.equal(renderResult(target, { status: 'done', result: captured([], { status: 'skipped', reason: 'Browserless not configured' }) }).check.status, 'skipped');
    assert.equal(renderResult(target, { status: 'done', result: captured([], { status: 'failed', reason: 'timeout' }) }).check.status, 'failed');
    assert.equal(renderResult(target, { status: 'skipped', reason: 'recipient link' }).check.status, 'skipped');
  });
  it('refuses links without a finished lookup and out-of-scope targets, but not recipient-specific links', () => {
    const lookup = { signals: [] } as never;
    assert.equal(renderRefusal({ role: 'body', url: 'https://x.example/reset?token=abcdef1234567890abcdef' }, lookup, undefined), null);
    assert.equal(renderRefusal({ role: 'body', url: SHARE }, lookup, undefined), null);
    assert.match(renderRefusal(target, undefined, 'HTTP 500') ?? '', /lookup failed \(HTTP 500\)/);
    assert.match(renderRefusal(target, undefined, undefined) ?? '', /did not finish/);
    assert.match(renderRefusal(target, { signals: [{ source: 'scope' }] } as never, undefined) ?? '', /not sent to external services/);
    assert.equal(renderRefusal(target, lookup, undefined), null);
  });

  it('a recipient-specific share link is rendered without Outlook recipient data, and its check says the sender may see it', async () => {
    const calls: string[] = [];
    const { rows, update } = collect();
    await runRenders([{ role: 'body', url: SHARE }], () => null, { capture: async (u) => { calls.push(u); return captured([], { url: u }); }, sleep: async () => {} }, new AbortController().signal, update);
    assert.equal(calls.length, 1);
    assert.ok(!/xsdata|sdata/.test(calls[0]) && /share=cgp87Ua18nA1SL3Qvq/.test(calls[0]) && calls[0].endsWith('#top'));
    assert.ok(rows[0].status === 'final' && rows[0].outcome.status === 'done');
    const t: RenderTarget = { role: 'body', url: SHARE };
    const c = withRecipientNote(t, renderResult(t, { status: 'done', result: captured([]) }).check);
    assert.ok(c.detail?.includes(RECIPIENT_NOTE));
    assert.equal(withRecipientNote(target, renderResult(target, { status: 'done', result: captured([]) }).check).detail?.includes(RECIPIENT_NOTE), false);
    assert.equal(captureUrl('https://a.example/p'), 'https://a.example/p');
    assert.equal(captureUrl('https://a.example/p?xsdata=QQ'), 'https://a.example/p');
  });

  const targets: RenderTarget[] = [{ role: 'attachment', url: 'https://a.example/' }, { role: 'sender', url: 'https://b.example/' }, { role: 'body', url: 'https://c.example/' }];
  const collect = () => { const rows: RenderRow[] = []; return { rows, update: (i: number, r: RenderRow) => { rows[i] = r; } }; };

  it('runs at most 2 browsers at once, and every target ends final', async () => {
    let live = 0, peak = 0;
    const order: string[] = [];
    const { rows, update } = collect();
    await runRenders(targets, () => null, {
      capture: async (u) => { live++; peak = Math.max(peak, live); order.push(u); await new Promise((r) => setTimeout(r, 5)); live--; return captured([], { url: u }); },
      sleep: async () => {},
    }, new AbortController().signal, update);
    assert.equal(peak, 2);
    assert.deepEqual(order, targets.map((t) => t.url), 'started in priority order');
    assert.ok(rows.every((r) => r.status === 'final'));
  });
  it('a refused target is skipped without a request; a capture the allowance refused stops the rest; busy is retried once', async () => {
    const refusedCalls: string[] = [];
    const first = collect();
    await runRenders(targets, (t) => (t.role === 'attachment' ? 'recipient link' : null), { capture: async (u) => { refusedCalls.push(u); return captured([]); }, sleep: async () => {} }, new AbortController().signal, first.update);
    assert.ok(first.rows[0].status === 'final' && first.rows[0].outcome.status === 'skipped');
    assert.ok(!refusedCalls.includes(targets[0].url), 'a refused target is never requested');

    const calls: string[] = [];
    const { rows, update } = collect();
    await runRenders(targets, () => null, {
      capture: async (u) => { calls.push(u); return captured([], { status: 'skipped', reason: 'Sandbox capture limit for this client reached' }); },
      sleep: async () => {},
    }, new AbortController().signal, update);
    assert.equal(calls.length, 2, 'the two in flight finish; after the allowance refused one, no further capture is requested');
    assert.ok(rows[2].status === 'final' && rows[2].outcome.status === 'skipped' && /capture limit/.test(rows[2].outcome.reason));

    const waits: number[] = [];
    let n = 0;
    const second = collect();
    await runRenders([targets[0]], () => null, {
      capture: async () => (n++ === 0 ? captured([], { status: 'busy', reason: 'busy' }) : captured([])),
      sleep: async (ms) => { waits.push(ms); },
    }, new AbortController().signal, second.update);
    assert.equal(n, 2);
    assert.deepEqual(waits, [BUSY_RETRY_MS]);
    assert.ok(second.rows[0].status === 'final' && second.rows[0].outcome.status === 'done' && second.rows[0].outcome.result.status === 'captured');
  });

  it('renders nothing unless "Visit the links" was ticked: each chosen page is a visible skipped step', () => {
    const off = startRows(targets, false);
    assert.equal(off.run, false);
    assert.equal(off.rows.length, 3);
    for (const r of off.rows) {
      assert.ok(r.status === 'final' && r.outcome.status === 'skipped' && r.outcome.reason === NOT_OPTED_IN);
      const res = renderResult(r.target, (r as Extract<RenderRow, { status: 'final' }>).outcome);
      assert.equal(res.check.status, 'skipped');
      assert.equal(res.findings.length, 0);
      assert.match(res.check.detail ?? '', /Visit the links/);
    }
    const on = startRows(targets, true);
    assert.equal(on.run, true);
    assert.ok(on.rows.every((r) => r.status === 'queued'));
    assert.equal(startRows([], true).run, false);
  });
});
