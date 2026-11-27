/**
 * The rendered-page results as the analyst sees them (CaptureResults, shared by URL Intelligence and the URL Sandbox,
 * first load and end of session): the hidden fields never render, the technique block does, captured text is escaped
 * and nothing captured becomes a link.
 */
import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createElement } from 'react';
import { renderToString } from 'react-dom/server';
import { CaptureResults } from '../src/components/sandbox/CaptureResults';
import { CaptureView } from '../src/components/sandbox/CaptureView';
import type { SandboxCaptureResult as Result } from '../shared/pageCapture';
import { pageCapture } from './fixtures/sandbox';
import { analyzePage } from '../shared/pageAnalysis';
import { emptyPage, reduceLiveCapture, type PageCapture, type SandboxCaptureResult } from '../shared/pageCapture';

const DOM_HASH = 'a'.repeat(64);
const SCRIPT_HASH = 'c'.repeat(64);
const FAV_HASH = 'b'.repeat(64);
const PAGE = 'https://share.evil-docs.example/view';
const CONSENT = 'https://login.microsoftonline.com/common/oauth2/v2.0/authorize?client_id=11111111-2222-3333-4444-555555555555&scope=offline_access%20Mail.Read%20Mail.Send%20Files.ReadWrite.All&redirect_uri=https%3A%2F%2Fcb.evil-docs.example%2Fauth';

/** A full capture, plus the three fields the model used to have (a stale or hostile payload may still carry them). */
function full(): SandboxCaptureResult {
  const capture = {
    requestedUrl: PAGE, finalUrl: PAGE, finalHost: 'share.evil-docs.example', status: 200, documents: [{ url: PAGE, status: 200 }],
    title: 'DocuSign: Review document <b>bold</b>', lang: 'en', meta: [], metaRefresh: null, canonical: null, headers: [],
    cookies: [{ name: 'sid', secure: true, httpOnly: true, sameSite: null }],
    text: 'You have a new document to review and sign. <img src=x onerror=alert(1)> <a href="https://evil.example/">click</a>',
    favicon: { url: `${PAGE}/f.ico`, sha256: FAV_HASH, bytes: 10, contentType: 'image/x-icon' },
    forms: [], iframes: [], links: { total: 1, externalHosts: [] }, requests: [], hosts: ['share.evil-docs.example', 'cdn.evil.example'], downloads: [], tls: null, truncated: [],
    page: { ...emptyPage(), actions: [{ kind: 'button', text: 'Review document', target: CONSENT, targetHost: 'login.microsoftonline.com', visible: true }] },
    securityHeaders: { grade: 'F', score: 5, missing: ['content-security-policy', 'strict-transport-security'] },
    domSha256: DOM_HASH, domBytes: 1234,
    scripts: [{ src: 'https://cdn.evil.example/kit.js', host: 'cdn.evil.example', inline: false, bytes: 4242, sha256: SCRIPT_HASH, flags: ['packer'], available: true }],
  } as unknown as PageCapture;
  const { signals } = analyzePage(capture, [{ inline: true, src: null, host: null, text: `eval(function(p,a,c,k,e,d){return p}('x',1,1,'a'.split('|')));${'var _0xabcd12=1;'.repeat(40)} eval(atob("aGk=")); eval(atob("aGk=")); eval(x);` }]);
  return {
    status: 'captured', reason: null, url: PAGE, capturedAt: '2026-11-23T10:00:00.000Z', capture, signals, screenshot: null,
    providers: [{ name: 'Browserless capture', ok: true, ms: 1 }], trace: null, closed: true, quota: null, rawHtml: null,
  };
}

describe('CaptureResults: hidden fields', () => {
  it('never shows the security-header grade, the rendered-DOM hash or the scripts section, in text, labels or hashes', () => {
    const html = renderToString(createElement(CaptureResults, { result: full() }));
    for (const gone of ['Security headers', 'grade F', 'strict-transport-security', 'content-security-policy', 'Rendered DOM', DOM_HASH, 'Scripts (', 'Hashes and features only', SCRIPT_HASH, '4242 B', 'not readable', 'kit.js']) {
      assert.ok(!html.includes(gone), gone);
    }
    assert.ok(html.includes(FAV_HASH), 'the favicon hash stays');
    assert.ok(html.includes('Cookies set (names only)'), 'cookies stay');
    assert.match(html, /Contacted hosts/);
    assert.match(html, /heavily obfuscated/, 'script analysis still produces its finding');
  });
});

describe('CaptureResults: attack technique block and visible text', () => {
  it('shows "Attack technique detected" with the technique, severity and defanged evidence', () => {
    const html = renderToString(createElement(CaptureResults, { result: full() }));
    assert.match(html, /Attack technique detected \(\d\)/);
    assert.match(html, /OAuth consent phishing/);
    assert.match(html, /client_id 11111111-2222-3333-4444-555555555555/);
    assert.match(html, /login\[\.\]microsoftonline\[\.\]com/, 'hosts in evidence are defanged');
    assert.match(html, /not an all-clear|does not mean the site is safe/);
  });

  it('no finding is rendered twice; findings outside the technique block are listed under "Other findings"', () => {
    const r = full();
    const html = renderToString(createElement(CaptureResults, { result: r })).replace(/<!-- -->/g, '');
    const esc = (t: string) => renderToString(createElement('i', null, t)).slice(3, -4);
    for (const s of r.signals) assert.equal(html.split(esc(s.title)).length - 1, 1, s.id);
    assert.match(html, /Other findings \(\d+\)/);
  });

  it('shows "No known technique matched" (and the not-an-all-clear wording) when nothing matched', () => {
    const r = full();
    const html = renderToString(createElement(CaptureResults, { result: { ...r, signals: [] } }));
    assert.match(html, /No known technique matched/);
    assert.match(html, /not an all-clear/);
  });

  it('"What the page says" is escaped plain text; nothing captured is a link or markup', () => {
    const html = renderToString(createElement(CaptureResults, { result: full() }));
    assert.match(html, /What the page says/);
    assert.ok(html.includes('&lt;img src=x onerror=alert(1)&gt;'), 'page text is escaped');
    assert.ok(html.includes('&lt;b&gt;bold&lt;/b&gt;'), 'the title is escaped');
    assert.ok(!/<img[^>]*onerror/i.test(html));
    assert.ok(!/<a\s/i.test(html), 'no links at all');
    assert.ok(!html.includes('https://login.microsoftonline.com'), 'no live identity URL');
  });

  it('the end-of-session result (text dropped) says so instead of showing text', () => {
    const r = full();
    const html = renderToString(createElement(CaptureResults, { result: { ...r, capture: reduceLiveCapture(r.capture!) } }));
    assert.match(html, /Not kept for this capture/);
  });

  it('the same block renders through CaptureView, which both pages and the end-of-session re-analysis use', () => {
    const html = renderToString(createElement(CaptureView, { result: full(), lookup: null, saveFlags: null, actions: false, state: { label: 'End of session', at: '2026-11-23T10:01:00.000Z', pageUrl: PAGE } } as never));
    assert.match(html, /Attack technique detected/);
    for (const [file, re] of [['../src/pages/url/AutoCapture.tsx', /<CaptureView result=\{result\}/], ['../src/pages/SandboxPage.tsx', /<CaptureView result=\{first\}/], ['../src/pages/SandboxPage.tsx', /<CaptureView result=\{finalAnalysis\.result\}/]] as const) {
      assert.match(readFileSync(new URL(file, import.meta.url), 'utf8'), re, file);
    }
  });
});

describe('CaptureResults: page translation', () => {
  const base = (translation: Result['translation']): Result => ({ status: 'captured', reason: null, url: 'https://x.example/', capturedAt: '2026-11-27T00:00:00Z', capture: pageCapture({ text: 'Hallo' }), signals: [], screenshot: null, providers: [], trace: null, closed: true, quota: null, rawHtml: null, translation });
  it('shows the English text the rules read, or that the wording was not analysed', () => {
    const ok = renderToString(createElement(CaptureResults, { result: base({ status: 'translated', language: { code: 'de', name: 'German' }, engine: 'azure', partial: false, detail: 'Machine-translated from German.', text: 'Your account has been locked.' }) }));
    assert.match(ok, /Machine translation from German/);
    assert.match(ok, /Your account has been locked\./);
    const gap = renderToString(createElement(CaptureResults, { result: base({ status: 'unavailable', language: { code: 'de', name: 'German' }, partial: false, detail: 'not configured', text: null }) }));
    assert.match(gap, /not machine-translated: its wording was not analysed/);
    assert.doesNotMatch(renderToString(createElement(CaptureResults, { result: base(null) })), /machine-translat/i);
  });
});
