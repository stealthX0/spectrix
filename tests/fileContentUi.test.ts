import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'node:fs';
import { describe, it } from 'node:test';
import { createElement, type ReactElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { ContentAnalysis, type ContentAnalysisProps } from '../src/pages/file/ContentAnalysis';
import { canCapture, canLookup, captureView, lookupView, shownUrl } from '../src/pages/file/contentView';
import { emptyState, type PipelineState } from '../src/lib/fileContentPipeline';
import { NOT_AN_ALL_CLEAR } from '../shared/fileContent/score';
import type { ContentReport, UrlRecord } from '../shared/fileContent/types';
import type { UrlLookup } from '../shared/types';

const EVIL = 'https://evil.example/<script>alert(1)</script>?q="onmouseover=x';
const rec = (url: string, rank = 50): UrlRecord => ({ url, host: 'evil.example', sources: [{ entry: 'doc.docx › <b>word/document.xml</b>', kind: 'hyperlink' }], hits: 2, rank, reasons: ['hyperlink'], hasUserinfo: false });
const report = (over: Partial<ContentReport> = {}): ContentReport => ({
  version: 1, name: '<img src=x onerror=alert(1)>.docx', size: 1234, sha256: 'a'.repeat(64), kind: 'ooxml', typeLabel: 'Office Open XML document',
  entries: [{ id: 0, parent: null, path: '<img src=x onerror=alert(1)>.docx', depth: 0, size: 1234, compressedSize: null, kind: 'ooxml', typeLabel: 'Office Open XML document', sha256: 'a'.repeat(64), flags: ['macro-document'], status: 'opened', reason: null }],
  findings: [{ rule: 'x', severity: 'high', title: '<script>alert("t")</script> bad', detail: 'a <b>detail</b>', evidence: [{ entry: '<i>entry</i>', excerpt: 'javascript:alert(1) <svg onload=x>' }] }],
  urls: [rec(EVIL)], urlTotal: 14, urlsCut: 0, urlsRejected: 0, embedded: [], notOpened: [{ entry: 'a › b.rar', reason: 'RAR archives are not opened' }], truncated: [{ limit: 'ratio', detail: 'An entry claims a ratio above 250:1.' }],
  excerpt: '<script>steal()</script> Dear user', stats: { files: 3, urls: 14, findings: 1, bytesRead: 10, ms: 5 }, complete: false, ...over,
});
const noop = () => undefined;
const props = (over: Partial<ContentAnalysisProps> = {}): ContentAnalysisProps => ({
  state: { status: 'done', report: report() }, pipe: emptyState(), onCancel: noop, onLookupUrl: noop, onCaptureUrl: noop, onLookupHash: noop, onOpenGraph: noop, onCopyMarkdown: noop, redact: true, onRedactChange: noop, findings: report().findings, ...over,
});
const html = (p: ContentAnalysisProps) => renderToStaticMarkup(createElement(() => ContentAnalysis(p) as ReactElement));

function find(node: unknown, pred: (el: ReactElement) => boolean): ReactElement | null {
  if (!node || typeof node !== 'object') return null;
  if (Array.isArray(node)) { for (const n of node) { const r = find(n, pred); if (r) return r; } return null; }
  const el = node as ReactElement & { props?: { children?: unknown } };
  if ('type' in el && pred(el)) return el;
  return find(el.props?.children, pred);
}
const text = (node: unknown): string => (typeof node === 'string' ? node : Array.isArray(node) ? node.map(text).join('') : node && typeof node === 'object' ? text((node as { props?: { children?: unknown } }).props?.children) : '');

describe('content analysis section: hostile content', () => {
  const out = html(props());
  it('renders every extracted value as escaped text, never as markup', () => {
    assert.ok(!out.includes('<script>'), 'no raw <script> from the file');
    assert.ok(!/<img src=x/.test(out), 'no raw <img> from the file name');
    assert.ok(!out.includes('<svg onload'), 'no raw svg from evidence');
    assert.ok(!out.includes('<b>word/document.xml</b>'));
    assert.ok(out.includes('&lt;script&gt;'), 'it is shown, escaped');
    assert.ok(out.includes('&lt;img src=x onerror=alert(1)&gt;'));
  });
  it('shows no live links and no inline HTML sinks', () => {
    assert.ok(!/<a[\s>]/.test(out), 'there is no anchor at all in the section');
    assert.ok(!/href=/.test(out));
    assert.ok(!/ on[a-z]+=/i.test(out.replace(/&lt;[^]*?&gt;/g, '')), 'no event-handler attributes from file content');
  });
  it('defangs URLs and hosts', () => {
    const visible = out.replace(/<[^>]*>/g, ' '); // text nodes only; the shared CopyButton also puts 40 characters in an aria-label
    assert.ok(visible.includes('hxxps://evil[.]example'), 'the URL is shown defanged');
    assert.ok(!visible.includes('https://evil.example'), 'the raw URL is not shown as text');
    assert.ok(!/href=["']?https?:/i.test(out), 'and is never an href');
    assert.equal(shownUrl('http://a.example/x'), 'hxxp://a[.]example/x');
  });
  it('the source files never use dangerouslySetInnerHTML or bind extracted values to href', () => {
    const files = [...readdirSync('src/pages/file').map((f) => `src/pages/file/${f}`), 'src/pages/FilePage.tsx'];
    for (const f of files) {
      const src = readFileSync(f, 'utf8');
      assert.ok(!/dangerouslySetInnerHTML/.test(src), `${f} must not use dangerouslySetInnerHTML`);
      if (f.includes('/file/')) assert.ok(!/<a\s/.test(src), `${f} must not render links to extracted values`);
    }
  });
});

describe('content analysis section: wording and states', () => {
  it('always says the result is not an all-clear, even with no findings', () => {
    const clean = html(props({ findings: [], state: { status: 'done', report: report({ findings: [], truncated: [], notOpened: [], complete: true }) } }));
    assert.ok(clean.includes('not an all-clear'));
    assert.ok(clean.includes(NOT_AN_ALL_CLEAR.slice(0, 40)));
    assert.ok(!/\bsafe\b to open|is safe|looks safe|clean file/i.test(clean.replace(/not proof of safety|does not make them safe/g, '')));
  });
  it('lists truncation and not-opened parts instead of hiding them', () => {
    const out = html(props());
    assert.ok(out.includes('Analysis truncated: a limit was reached'));
    assert.ok(out.includes('An entry claims a ratio above 250:1.'));
    assert.ok(out.includes('Not opened (1)'));
    assert.ok(out.includes('RAR archives are not opened'));
  });
  it('a stopped analysis says so plainly; a failed one gives the reason; idle renders nothing', () => {
    assert.match(html(props({ state: { status: 'stopped', reason: 'timeout' } })), /Analysis stopped: limit reached \(time\)/);
    assert.match(html(props({ state: { status: 'stopped', reason: 'cancelled' } })), /Analysis cancelled/);
    assert.match(html(props({ state: { status: 'failed', message: 'worker crashed' } })), /could not be analysed: worker crashed/);
    assert.equal(html(props({ state: { status: 'idle' } })), '');
  });
  it('shows progress with a Cancel button that calls onCancel', () => {
    let cancelled = 0;
    const p = props({ state: { status: 'running', files: 7, entry: 'x' }, onCancel: () => { cancelled++; } });
    const out = html(p);
    assert.match(out, /7 files so far/);
    assert.match(out, /Cancel/);
    const tree = ContentAnalysis(p) as ReactElement;
    const btn = find(tree, (el) => el.type === 'button' && text(el).includes('Cancel'));
    assert.ok(btn, 'a Cancel button exists');
    (btn!.props as { onClick: () => void }).onClick();
    assert.equal(cancelled, 1);
  });
  it('the URL table shows the true total versus shown, per-URL states and the manual buttons', () => {
    const lookup = (status: 'skipped' | 'failed' | 'done', extra: object = {}) => status === 'done'
      ? { status, result: { verdict: 'suspicious', providers: [{ name: 'URLhaus', ok: true, ms: 1 }, { name: 'VirusTotal', ok: false, ms: 0, skipped: true, error: 'Request budget reached (4/min)' }], signals: [], ...extra } as unknown as UrlLookup } as const
      : { status, reason: status === 'skipped' ? "Spectrix's request limit was reached again" : 'Could not reach the API.' } as const;
    const r = report({ urls: [rec('https://a.example/1'), rec('https://b.example/2'), rec('https://c.example/3'), rec('https://d.example/4')], urlTotal: 14, urlsCut: 10 });
    const pipe: PipelineState = { ...emptyState(1), urls: [
      { record: r.urls[0], lookup: lookup('done'), capture: { status: 'skipped', reason: 'Not attempted: browser allowance used' } },
      { record: r.urls[1], lookup: lookup('skipped'), capture: { status: 'idle' } },
      { record: r.urls[2], lookup: lookup('failed'), capture: { status: 'failed', reason: 'boom' } },
      { record: r.urls[3], lookup: { status: 'idle' }, capture: { status: 'idle' } },
    ] };
    const out = html(props({ state: { status: 'done', report: r }, pipe }));
    assert.match(out, /14 URLs found; 4 listed, 10 not kept/);
    assert.match(out, /Suspicious/);
    assert.match(out, /1 of 2 sources answered\. Not answered: VirusTotal: Request budget reached \(4\/min\)/);
    assert.match(out, /Not attempted: browser allowance used/);
    assert.match(out, /request limit was reached again/);
    assert.match(out, /Could not reach the API\./);
    assert.ok((out.match(/>Look up</g) ?? []).length >= 3, 'idle, skipped and failed rows offer Look up');
    assert.ok((out.match(/>Capture</g) ?? []).length >= 3, 'idle, skipped and failed rows offer Capture');
  });
  it('view helpers: states map to buttons and visible reasons', () => {
    assert.equal(canLookup({ status: 'done', result: {} as never }), false);
    assert.equal(canLookup({ status: 'running' }), false);
    assert.equal(canCapture({ status: 'failed', reason: 'x' }), true);
    assert.equal(lookupView({ status: 'skipped', reason: 'limit' }).detail, 'limit');
    assert.equal(captureView({ status: 'idle' }).label, 'Not captured');
  });
});
